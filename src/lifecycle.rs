//! What happens to a cluster after a human acts on it: promotion to a
//! breadboard issue, growth comments, fixed detection and regression.

use std::cmp::Ordering;

use anyhow::{bail, Result};
use serde_json::Value;

use crate::app::AppState;
use crate::board::fenced;
use crate::db::ClusterRow;
use crate::triage::score;

/// Sort key for a version string: numeric components, release stage, then the
/// numeric prerelease identifiers. Build metadata (`+...`) never affects
/// precedence. Stages order `dev < beta < rc < release`, so
/// `1.4-dev.20260101` sorts before `1.4-rc.1`, which sorts before `1.4`.
pub fn version_key(v: &str) -> (Vec<u64>, u8, Vec<u64>) {
    let v = v.split('+').next().unwrap_or(v);
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let nums = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse().ok())
            .collect()
    };
    let mut triple = nums(core);
    while triple.len() < 3 {
        triple.push(0);
    }
    // 0 dev, 1 beta (and any other named prerelease), 2 rc, 3 release.
    let stage = match pre {
        None => 3,
        Some(p) => {
            let name: String = p
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect::<String>()
                .to_ascii_lowercase();
            match name.as_str() {
                "dev" => 0,
                "rc" => 2,
                _ => 1,
            }
        }
    };
    (triple, stage, pre.map(nums).unwrap_or_default())
}

pub fn version_cmp(a: &str, b: &str) -> Ordering {
    version_key(a).cmp(&version_key(b))
}

/// A version string must start with a digit and contain only version
/// characters (`[0-9A-Za-z.+-]`). This keeps empty, whitespace, markdown and
/// other malformed values out of stored release plans.
pub fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}

/// Confidence wording from how much evidence there is.
fn confidence(c: &ClusterRow) -> &'static str {
    match (c.count, c.installs) {
        (_, i) if i >= 3 => "high (several independent installs)",
        (n, _) if n >= 3 => "medium (repeated, few installs)",
        _ => "low (a single report so far)",
    }
}

/// Breadboard priority from a score.
pub fn priority_for(total: i32) -> &'static str {
    match total {
        t if t >= 150 => "urgent",
        t if t >= 110 => "high",
        t if t >= 60 => "medium",
        _ => "low",
    }
}

fn one_line(s: &str, max: usize) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max)
        .collect()
}

/// Display name for a cluster kind in filed issues.
fn kind_name(kind: &str) -> &'static str {
    match kind {
        "manual" => "manual bug report",
        "request" => "feature request",
        _ => match kind {
            "crash" => "crash",
            "freeze" => "freeze",
            _ => "behavior",
        },
    }
}

/// How a kind was found, for the issue body.
fn found_by(kind: &str) -> &'static str {
    match kind {
        "manual" => {
            "a user-filed manual bug report (written by the user, scrubbed client-side and server-side)"
        }
        "request" => {
            "a user-filed feature request (written by the user, scrubbed client-side and server-side)"
        }
        _ => "opt-in user bug reports (scrubbed client-side and server-side)",
    }
}

/// Text from a report that may be published: only what an identifier, a path
/// or a version is made of. Anyone can send a report, so a field that should
/// hold a function name can hold anything. Nothing for all other text.
fn technical(s: &str, max: usize) -> Option<String> {
    let s = s.trim();
    let plain = |c: char| c.is_ascii_alphanumeric() || " _:<>{}#$&*,;.()[]+-/='!~".contains(c);
    // Two words in a row are somebody's text, and no name of a function.
    let keywords = [
        "as", "dyn", "impl", "for", "mut", "const", "fn", "unsafe", "extern", "operator",
        "unsigned", "long",
    ];
    let mut parts = s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ' '));
    let prose = parts.any(|part| {
        let words: Vec<_> = part.split(' ').filter(|w| !w.is_empty()).collect();
        let name = |w: &str| !keywords.contains(&w);
        words.windows(2).any(|two| name(two[0]) && name(two[1]))
    });
    let ok = !s.is_empty() && s.len() <= max && s.chars().all(plain) && !s.contains("//");
    (ok && !prose).then(|| s.to_string())
}

/// `file:line`, without the folders above the project.
fn place(file: Option<&str>, line: Option<u64>) -> Option<String> {
    let file = technical(file?, 200).filter(|f| !f.contains(' '))?;
    let file = match file.contains("/home/") {
        true => file.rsplit('/').next()?.to_string(),
        false => crate::fingerprint::normalize_location(&file),
    };
    Some(line.map_or(file.clone(), |l| format!("{file}:{l}")))
}

/// Parts of the reporting itself, which are on top of the stack of a panic.
fn is_reporting(frame: &Value) -> bool {
    let Some(symbol) = frame["symbol"].as_str() else {
        return false;
    };
    let normal = crate::fingerprint::normalize_symbol(symbol);
    crate::fingerprint::is_noise(&normal)
        || normal.starts_with("__rustc")
        || frame["file"]
            .as_str()
            .is_some_and(|f| f.ends_with("src/bug/panic.rs"))
}

/// One frame as it may be published.
fn public_frame(frame: &Value) -> Option<String> {
    if let Some(symbol) = frame["symbol"].as_str() {
        let symbol = technical(symbol, 200)?;
        let at = place(frame["file"].as_str(), frame["line"].as_u64());
        return Some(at.map_or(symbol.clone(), |at| format!("{symbol} ({at})")));
    }
    let module = frame["module"].as_str()?.rsplit('/').next()?;
    let module = technical(module, 100).filter(|m| !m.contains(' '))?;
    Some(format!("{module}+{:#x}", frame["offset"].as_u64()?))
}

/// What a report says about where the program failed, and nothing that a person
/// or the app wrote: no title, note, message or log line.
#[derive(Debug, Default, PartialEq)]
pub struct Facts {
    signal: Option<String>,
    location: Option<String>,
    frames: Vec<String>,
}

pub fn facts(raw: &str) -> Facts {
    let Ok(v) = serde_json::from_str::<Value>(raw) else {
        return Facts::default();
    };
    let marker = v["markers"].as_array().and_then(|m| {
        let problem = |m: &&Value| matches!(m["kind"].as_str(), Some("panic" | "crash"));
        m.iter().rev().find(problem)
    });
    let of_marker = marker
        .and_then(|m| m["frames"].as_array())
        .filter(|f| !f.is_empty());
    let frames = of_marker.or(v["live_stack"].as_array());
    let text = |key: &str| marker.and_then(|m| m[key].as_str());
    Facts {
        signal: text("signal")
            .filter(|s| {
                s.len() <= 12
                    && s.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            })
            .map(String::from),
        location: text("location").and_then(|l| place(Some(l), None)),
        frames: frames
            .into_iter()
            .flatten()
            .filter(|f| !is_reporting(f))
            .filter_map(public_frame)
            .take(8)
            .collect(),
    }
}

impl Facts {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn text(&self) -> String {
        let signal = self.signal.iter().map(|s| format!("signal {s}"));
        let location = self.location.iter().map(|l| format!("panic at {l}"));
        let frames = self.frames.iter().map(|f| format!("  {f}"));
        signal
            .chain(location)
            .chain(frames)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// The title of an issue. The one of the cluster can be a person's words.
fn issue_title(c: &ClusterRow, samples: &[Facts]) -> String {
    let what = kind_name(&c.kind);
    let at = samples
        .iter()
        .find_map(|f| f.frames.first().or(f.location.as_ref()));
    match at {
        Some(at) => format!("[breadbug] {what} in {}", one_line(at, 100)),
        None => format!("[breadbug] {what} for {}", c.app),
    }
}

/// The issue body: how it was found, confidence, and what the bug is. Issues
/// are copied to public repositories, so it says that there is more to read,
/// and where, but not what.
pub fn issue_body(c: &ClusterRow, samples: &[Facts], cluster_url: Option<&str>) -> String {
    let counted = |all: &std::collections::BTreeMap<String, u64>| {
        let known = all.iter().filter_map(|(v, n)| {
            let v = technical(v, 64).filter(|v| !v.contains(' '))?;
            Some(format!("{v} ({n})"))
        });
        let known = known.collect::<Vec<_>>().join(", ");
        if known.is_empty() {
            "unknown".to_string()
        } else {
            known
        }
    };
    let mut b = String::new();
    b.push_str("Filed from user reports by breadbug-server.\n\n");
    b.push_str(&format!(
        "**How it was found:** {}, grouped by breadbug-server.\n\n",
        found_by(&c.kind)
    ));
    b.push_str(&format!("**Confidence:** {}.\n\n", confidence(c)));
    b.push_str(&format!(
        "**What it is:** a {} in `{}`: {} report(s) from {} install(s), first seen {}, last seen {}.\n\n",
        kind_name(&c.kind),
        c.app,
        c.count,
        c.installs,
        crate::admin::fmt_utc(c.first_seen),
        crate::admin::fmt_utc(c.last_seen),
    ));
    b.push_str(&format!(
        "Affected app versions: {}\n\n",
        counted(&c.versions)
    ));
    b.push_str(&format!("OS builds: {}\n\n", counted(&c.os_builds)));
    let mut stacks: Vec<String> = Vec::new();
    for facts in samples.iter().filter(|f| !f.is_empty()) {
        let text = facts.text();
        if !stacks.contains(&text) {
            stacks.push(text);
        }
    }
    if !stacks.is_empty() {
        b.push_str("Where it failed (from the reports, not checked):\n\n");
    }
    for stack in stacks {
        b.push_str(&fenced(&stack));
        b.push_str("\n\n");
    }
    b.push_str(
        "What people and the app wrote is left out, since issues are public. Maintainers find it \
         in the private notes of this issue on breadboard.\n\n",
    );
    match cluster_url {
        Some(base) => b.push_str(&format!(
            "Cluster #{} in breadbug-server: {base}/{}",
            c.id, c.id
        )),
        None => b.push_str(&format!("Cluster #{} in breadbug-server.", c.id)),
    }
    b
}

/// Most of a report's text that goes into a private note.
const NOTE_PER_REPORT: usize = 8 * 1024;

/// What people and the app wrote in one report, for the private note.
fn written(raw: &str) -> Option<String> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let mut out = String::new();
    let mut add = |name: &str, text: Option<&str>| {
        if let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) {
            out.push_str(&format!("{name}: {text}\n"));
        }
    };
    add("Title", v["title"].as_str());
    add("Wants", v["want"].as_str());
    add("Notes", v["notes"].as_str());
    for m in v["markers"].as_array().into_iter().flatten() {
        add(
            m["kind"].as_str().unwrap_or("marker"),
            m["message"].as_str(),
        );
    }
    let logs = v["logs"].as_array().into_iter().flatten();
    let bad = logs.filter(|l| matches!(l["level"].as_str(), Some("WARN" | "ERROR")));
    let bad: Vec<_> = bad.collect();
    for l in bad.iter().rev().take(10).rev() {
        add(l["level"].as_str().unwrap_or("log"), l["msg"].as_str());
    }
    (!out.is_empty()).then(|| out.chars().take(NOTE_PER_REPORT / 4).collect())
}

/// Bring the private note of a cluster's issue in line with the reports that
/// still exist: a report that was deleted here must not live on there.
pub fn sync_private_note(s: &AppState, cluster_id: i64) -> Result<()> {
    let Some(board) = s.board() else {
        return Ok(());
    };
    let Some((key, before)) = s.db.private_note(cluster_id)? else {
        return Ok(());
    };
    let samples = s.db.cluster_samples(cluster_id, 5)?;
    let parts: Vec<String> = samples
        .iter()
        .filter_map(|r| {
            let version = r.app_version.as_deref().unwrap_or("unknown version");
            let at = crate::admin::fmt_utc(r.received_at);
            Some(format!("{at}, {version}\n{}", written(&r.raw)?))
        })
        .collect();
    let now = (!parts.is_empty()).then(|| parts.join("\n"));
    let hash = now
        .as_ref()
        .map(|t| crate::crypto::sha256_hex(t.as_bytes()));
    if hash == before {
        return Ok(());
    }
    board.set_private_note(&key, now.as_deref())?;
    s.db.set_private_note(cluster_id, hash.as_deref())
}

/// Hourly, and after a deletion: every issue whose note is out of date.
pub fn sync_private_notes(s: &AppState) -> Result<()> {
    if s.board().is_none() {
        return Ok(());
    }
    for id in s.db.clusters_with_issue()? {
        if let Err(e) = sync_private_note(s, id) {
            tracing::warn!(cluster = id, error = %e, "a private note was not updated");
        }
    }
    Ok(())
}

/// Create the breadboard issue for a cluster and record it. Fails (without
/// side effects) if the cluster already has an issue, or breadboard is not
/// configured or errors.
pub fn promote(s: &AppState, cluster_id: i64) -> Result<String> {
    let Some(board) = s.board() else {
        bail!("breadboard is not configured (BREADBUG_BOARD_URL and token)");
    };
    if !s.db.begin_promotion(cluster_id)? {
        bail!("this cluster already has an issue, was merged, or does not exist");
    }
    let result = (|| -> Result<(String, String)> {
        let c =
            s.db.cluster(cluster_id)?
                .ok_or_else(|| anyhow::anyhow!("no such cluster"))?;
        let samples: Vec<Facts> =
            s.db.cluster_samples(cluster_id, 3)?
                .iter()
                .map(|r| facts(&r.raw))
                .collect();
        let total = score(&c, crate::app::now_unix(), s.rules()).total;
        let priority = priority_for(total);
        let title = issue_title(&c, &samples);
        let key = board.create_issue(
            &board.project_for(&c.app),
            &title,
            &issue_body(&c, &samples, s.cfg.cluster_url.as_deref()),
            priority,
            &["breadbug", &c.kind],
        )?;
        Ok((key, priority.to_string()))
    })();
    match result {
        Ok((key, priority)) => {
            s.db.finish_promotion(cluster_id, &key, &priority)?;
            // The issue stands without it, and the hourly pass tries again.
            if let Err(e) = sync_private_note(s, cluster_id) {
                tracing::warn!(cluster = cluster_id, error = %e, "no private note yet");
            }
            Ok(key)
        }
        Err(e) => {
            s.db.abort_promotion(cluster_id)?;
            Err(e)
        }
    }
}

/// Whether a cluster is worth an issue without anybody looking at it first.
fn is_worth_filing(s: &AppState, c: &ClusterRow) -> bool {
    let Some(least) = s.cfg.auto_file_score else {
        return false;
    };
    c.status == "new"
        && c.issue_key.is_none()
        && c.merged_into.is_none()
        && score(c, crate::app::now_unix(), s.rules()).total >= least
}

/// File an issue for one cluster, if the day's limit is not reached.
fn auto_file(s: &AppState, cluster_id: i64) -> Result<bool> {
    let now = crate::app::now_unix();
    let since = now.saturating_sub(crate::triage::DAY);
    let most = s.cfg.auto_file_per_day;
    if !s.db.claim_auto_file(cluster_id, now, since, most)? {
        return Ok(false);
    }
    match promote(s, cluster_id) {
        Ok(key) => {
            tracing::info!(cluster = cluster_id, issue = %key, "filed an issue");
            Ok(true)
        }
        Err(e) => {
            s.db.release_auto_file(cluster_id)?;
            Err(e)
        }
    }
}

/// Hourly: file what was over the limit or failed before, the worst first.
/// Returns how many were filed.
pub fn file_waiting(s: &AppState) -> Result<usize> {
    if s.board().is_none() || s.cfg.auto_file_score.is_none() {
        return Ok(0);
    }
    let now = crate::app::now_unix();
    let mut waiting = s.db.clusters()?;
    waiting.retain(|c| is_worth_filing(s, c));
    waiting.sort_by_key(|c| std::cmp::Reverse(score(c, now, s.rules()).total));
    let mut filed = 0;
    for c in waiting {
        if !auto_file(s, c.id)? {
            break;
        }
        filed += 1;
    }
    Ok(filed)
}

fn is_power_of_two_growth(count: u64, notified: u64) -> bool {
    count >= 4 && count >= notified.saturating_mul(2)
}

fn priority_rank(p: &str) -> u8 {
    match p {
        "urgent" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Run after a report joined a cluster: regression detection, then growth
/// comments and priority bumps for promoted clusters. Failures are returned
/// for logging and never affect intake.
pub fn after_report(s: &AppState, cluster_id: i64, report_version: Option<&str>) -> Result<()> {
    let Some(c) = s.db.cluster(cluster_id)? else {
        return Ok(());
    };
    let key = c.issue_key.clone().filter(|k| k != "pending");

    if c.status == "fixed" {
        let newer = match (&c.fixed_in, report_version) {
            (Some(fixed), Some(v)) => version_cmp(v, fixed) != Ordering::Less,
            // No fix version recorded: a version we have never seen before
            // that is newer than every version already in the cluster. (The
            // report that just arrived is already counted, so "never seen"
            // means its count is exactly one.)
            (None, Some(v)) => {
                c.versions.get(v) == Some(&1)
                    && c.versions.len() > 1
                    && c.versions
                        .keys()
                        .filter(|k| k.as_str() != v)
                        .all(|k| version_cmp(v, k) == Ordering::Greater)
            }
            _ => false,
        };
        if newer {
            // Do the board side effects before persisting the local state:
            // if breadboard is down or errors, the cluster stays fixed and
            // the next matching report retries the reopen instead of losing
            // it. (A partial failure can repeat the comment, which is
            // preferable to a silently dropped reopen.)
            if let (Some(board), Some(key)) = (s.board(), &key) {
                let v = report_version
                    .filter(|v| valid_version(v))
                    .unwrap_or("unknown");
                board.comment(key, &format!("Regression: a new report arrived from version `{v}`, which is not older than the fix. Reopening."))?;
                board.reopen(key)?;
            }
            s.db.set_status(cluster_id, "regressed")?;
        }
        return Ok(());
    }

    if s.board().is_some() && is_worth_filing(s, &c) {
        auto_file(s, cluster_id)?;
        return Ok(());
    }

    let (Some(board), Some(key)) = (s.board(), key) else {
        return Ok(());
    };
    let (current_priority, notified) = s.db.issue_priority(cluster_id)?;
    if !is_power_of_two_growth(c.count, notified) {
        return Ok(());
    }
    let total = score(&c, crate::app::now_unix(), s.rules()).total;
    let wanted = priority_for(total);
    let bump = priority_rank(wanted) > priority_rank(current_priority.as_deref().unwrap_or(""));
    board.comment(
        &key,
        &format!(
            "Now {} report(s) from {} install(s) across {} version(s); last seen {}.{}",
            c.count,
            c.installs,
            c.versions.len(),
            crate::admin::fmt_utc(c.last_seen),
            if bump {
                format!(" Raising priority to {wanted}.")
            } else {
                String::new()
            }
        ),
    )?;
    if bump {
        board.set_priority(&key, wanted)?;
    }
    s.db.set_notified(cluster_id, c.count, bump.then_some(wanted))?;
    Ok(())
}

/// Hourly: clusters whose board issue reached `done` are marked fixed, and a
/// cluster whose issue the board has reopened is returned to the promoted
/// state. The issue's workflow status is cached on every pass so the public
/// progress stage stays current. Returns how many changed.
/// User-facing notice text for a cluster transition. Names the application
/// and version, and says which stage was reached: fixed in development, out
/// in beta, or available in stable.
pub fn notice_text(c: &ClusterRow, event: &str, version: Option<&str>) -> String {
    let (thing, done) = match c.kind.as_str() {
        "request" => ("A feature you follow", "has been implemented"),
        _ => ("A bug you follow", "has been fixed"),
    };
    // Always name the app and the stage, even when no version is known yet.
    match (event, version) {
        ("beta", Some(v)) => format!("{thing} in {} is available in the {v} beta.", c.app),
        ("beta", None) => format!("{thing} in {} is available in the beta channel.", c.app),
        ("stable", Some(v)) => format!("{thing} in {} is available in {v} stable.", c.app),
        ("stable", None) => format!("{thing} in {} is available in the stable channel.", c.app),
        (_, Some(v)) => format!(
            "{thing} in {} {done} in {v}. Thanks for helping us improve it!",
            c.app
        ),
        (_, None) => format!(
            "{thing} in {} {done}. Thanks for helping us improve it!",
            c.app
        ),
    }
}

/// Queue notices for every follow of a cluster. Failures are returned for
/// logging and never affect the admin action or intake.
pub fn notify(
    c: &ClusterRow,
    db: &crate::db::Db,
    event: &str,
    version: Option<&str>,
) -> Result<usize> {
    db.notify_follows(
        c.id,
        event,
        &notice_text(c, event, version),
        crate::app::now_unix(),
    )
}

/// Hourly: clusters whose board issue reached `done` are marked fixed, and a
/// cluster whose issue the board has reopened is returned to the promoted
/// state. The issue's workflow status is cached on every pass so the public
/// progress stage stays current. Returns how many changed.
pub fn sync_issue_states(s: &AppState) -> Result<usize> {
    let Some(board) = s.board() else {
        return Ok(0);
    };
    let mut changed = 0;
    for (id, key) in s.db.tracked_issues()? {
        let Ok(state) = board.issue_state(&key) else {
            continue;
        };
        let _ = s.db.set_issue_status(id, &state.status);
        let Some(c) = s.db.cluster(id)? else { continue };
        let live = matches!(
            c.status.as_str(),
            "promoted" | "regressed" | "investigating" | "new"
        );
        if state.status == "done" {
            if live {
                // Persist the board's fix version when it records one, flag
                // the state as board-driven so a later reopen re-derives it,
                // and queue the notices in the same transaction so a crash
                // cannot lose them.
                let text = notice_text(&c, "fixed", state.fix_version.as_deref());
                s.db.mark_fixed_from_board_and_notify(
                    id,
                    state.fix_version.as_deref(),
                    "fixed",
                    &text,
                    crate::app::now_unix(),
                )?;
                let _ = s.notice_wake().send(());
                changed += 1;
            }
        } else if c.status == "fixed" && c.board_fixed {
            // The board moved a done issue back out of done, so re-derive the
            // public state.
            s.db.reopen_from_board(id)?;
            changed += 1;
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests;
