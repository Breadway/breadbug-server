//! Fuzzy matching for reports with no stable fingerprint (freezes without a
//! stack, behavior reports, log-only problems).
//!
//! Report text is turned into a fixed-size vector and compared by cosine
//! similarity against the centroids of existing fuzzy clusters for the same
//! app and kind. Embedding happens locally: the default [`HashEmbedder`] is
//! a feature-hashing bag of words and bigrams with no model to download, and
//! [`HttpEmbedder`] can call a local sentence-embedding service
//! (text-embeddings-inference style) when better paraphrase handling is
//! wanted. Report text never goes to a third party.

use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

use crate::schema::Report;

pub const HASH_DIM: usize = 256;
const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "when", "then", "was", "are", "has", "have",
    "had", "not", "but", "from", "into", "out", "its", "it", "is", "in", "on", "of", "to", "a",
    "an", "at", "as", "by", "be", "or", "my", "me", "i", "after", "while", "again", "just", "now",
];

pub trait Embedder: Send + Sync {
    /// A short identifier stored with each embedding, so vectors from a
    /// different model are never compared.
    fn model(&self) -> &str;
    fn embed(&self, text: &str) -> Result<Vec<f32>>;
}

/// Lowercase word tokens, numbers collapsed, redaction markers and
/// stopwords dropped.
pub fn tokens(text: &str) -> Vec<String> {
    let mut cleaned = String::with_capacity(text.len());
    let mut in_marker = false;
    for c in text.chars() {
        match c {
            '<' => in_marker = true,
            '>' if in_marker => in_marker = false,
            _ if in_marker => {}
            c => cleaned.push(c),
        }
    }
    cleaned
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| {
            if t.chars().all(|c| c.is_ascii_digit()) {
                "#".to_string()
            } else {
                t.to_string()
            }
        })
        .filter(|t| t != "#" && t.chars().count() >= 2 && !STOPWORDS.contains(&t.as_str()))
        .collect()
}

fn fnv(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn l2_normalize(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        v.iter_mut().for_each(|x| *x /= norm);
    }
}

/// Feature hashing over unigrams (weight 1) and bigrams (weight 0.5), with a
/// sign bit so collisions cancel rather than pile up.
pub struct HashEmbedder;

impl Embedder for HashEmbedder {
    fn model(&self) -> &str {
        "hash-v1-256"
    }

    fn embed(&self, text: &str) -> Result<Vec<f32>> {
        let toks = tokens(text);
        let mut v = vec![0f32; HASH_DIM];
        let mut add = |feature: &str, weight: f32| {
            let h = fnv(feature);
            let idx = (h % HASH_DIM as u64) as usize;
            let sign = if (h >> 63) & 1 == 0 { 1.0 } else { -1.0 };
            v[idx] += sign * weight;
        };
        for t in &toks {
            add(t, 1.0);
        }
        for w in toks.windows(2) {
            add(&format!("{} {}", w[0], w[1]), 0.5);
        }
        l2_normalize(&mut v);
        Ok(v)
    }
}

/// Calls a local embedding service: `POST {url}` with `{"inputs": [text]}`,
/// expecting `[[f32, ...]]`. The host must resolve only to loopback or
/// private addresses, checked at construction and again on every call, so
/// report text never leaves the machine even if DNS changes underneath us.
pub struct HttpEmbedder {
    url: String,
    host: String,
    port: u16,
    model: String,
    agent: ureq::Agent,
}

/// Loopback, RFC1918 and IPv6 unique-local only.
fn allowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback() || (seg[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Resolve `host:port` and require every address to be loopback or private.
fn resolve_allowed(host: &str, port: u16) -> Result<()> {
    let addrs: Vec<IpAddr> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolve embedding service {host}:{port}"))?
        .map(|a| a.ip())
        .collect();
    if addrs.is_empty() {
        bail!("embedding service {host}:{port} resolved to no addresses");
    }
    if let Some(bad) = addrs.iter().find(|ip| !allowed_ip(**ip)) {
        bail!("embedding service must stay on loopback or a private network (got {bad})");
    }
    Ok(())
}

impl HttpEmbedder {
    pub fn new(url: &str, model: &str) -> Result<Self> {
        let parsed = url::Url::parse(url).with_context(|| format!("parse embedding URL {url}"))?;
        if parsed.scheme() != "http"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            bail!("embedding service must be a plain local http:// URL (got {url})");
        }
        let host = match parsed.host() {
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            Some(url::Host::Domain(d)) => d.to_string(),
            None => bail!("embedding URL has no host"),
        };
        let port = parsed.port_or_known_default().unwrap_or(80);
        resolve_allowed(&host, port)?;
        Ok(Self {
            url: url.to_string(),
            host,
            port,
            model: format!("http:{model}"),
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(10))
                .redirects(0)
                .try_proxy_from_env(false)
                .build(),
        })
    }
}

impl Embedder for HttpEmbedder {
    fn model(&self) -> &str {
        &self.model
    }

    fn embed(&self, text: &str) -> Result<Vec<f32>> {
        // Re-check every time: a name that resolved inside the LAN at startup
        // must not start resolving to a public address later.
        resolve_allowed(&self.host, self.port)?;
        let resp = self
            .agent
            .post(&self.url)
            .send_json(json!({ "inputs": [text] }))
            .map_err(|e| anyhow!("embedding service: {e}"))?;
        let mut body = String::new();
        resp.into_reader()
            .take(4 * 1024 * 1024)
            .read_to_string(&mut body)?;
        let v: Value = serde_json::from_str(&body)?;
        let row = v
            .get(0)
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("unexpected embedding reply"))?;
        let mut out: Vec<f32> = row
            .iter()
            .filter_map(|x| x.as_f64().map(|f| f as f32))
            .collect();
        if out.is_empty() || out.len() != row.len() {
            bail!("embedding reply had non-numeric entries");
        }
        l2_normalize(&mut out);
        Ok(out)
    }
}

/// Minimum token-set Jaccard for the minimal-pair discriminator below.
const TWIN_MIN_JACCARD: f64 = 0.30;
/// Minimum longest-common-subsequence ratio (over the longer token
/// sequence) for the minimal-pair discriminator below.
const TWIN_MIN_LCS_RATIO: f64 = 0.50;
/// Token sequences longer than this are truncated for the discriminator, so
/// a hostile report cannot make the LCS table quadratic in its body size.
const TWIN_MAX_TOKENS: usize = 256;

/// The tokens the lexical discriminator compares: what the user said (title,
/// want, notes) and what went wrong (marker messages), once each. Log lines,
/// symbols and event names are excluded on purpose: they are context every
/// report for an app shares, and letting them dominate the comparison would
/// veto genuine paraphrases that merely share the same logs. Reports with
/// almost no user text (log-only problems) fall back to the full matching
/// text [`report_text`] uses.
pub fn discriminator_tokens(r: &Report) -> Vec<String> {
    let mut parts: Vec<&str> = Vec::new();
    for s in [&r.title, &r.want, &r.notes].into_iter().flatten() {
        parts.push(s);
    }
    for m in &r.markers {
        if let Some(msg) = &m.message {
            parts.push(msg);
        }
    }
    let toks = tokens(&parts.join("\n"));
    if toks.len() < 3 {
        tokens(&report_text(r))
    } else {
        toks
    }
}

/// Whether both reports carry the same title, token for token. Manual and
/// feature reports are filed under a short title the user chose for the
/// problem, so an identical title is strong evidence for one problem and
/// the twin veto stands down for that pair: their shared title segment
/// would otherwise inflate the template similarity of two paraphrases.
pub fn same_title(a: &Report, b: &Report) -> bool {
    let (Some(x), Some(y)) = (&a.title, &b.title) else {
        return false;
    };
    let tx: std::collections::BTreeSet<String> = tokens(x).into_iter().collect();
    let ty: std::collections::BTreeSet<String> = tokens(y).into_iter().collect();
    !tx.is_empty() && tx == ty
}

fn lcs_len(a: &[String], b: &[String]) -> usize {
    let mut dp = vec![0usize; b.len() + 1];
    for x in a {
        let mut prev = 0usize;
        for (j, y) in b.iter().enumerate() {
            let cur = dp[j + 1];
            dp[j + 1] = if x == y {
                prev + 1
            } else {
                dp[j + 1].max(dp[j])
            };
            prev = cur;
        }
    }
    dp[b.len()]
}

/// True when two token sequences read as the same sentence with the key word
/// swapped: they share a substantial template (token Jaccard at least
/// [`TWIN_MIN_JACCARD`], and at least half of the longer sequence is a common
/// subsequence in order) yet each side carries tokens the other lacks. That
/// is the shape of "video playback stutters" against "audio playback
/// stutters", which sentence embeddings score as near-identical but which are
/// different problems. Genuine paraphrases reword enough that the common
/// subsequence collapses, and identical or subset texts have no token on one
/// side to clash with, so neither is vetoed. On the labelled fixtures in
/// `tests/fixtures/` this blocks 10 of 10 hard negatives and 0 of 84
/// same-problem pairs at these constants; it can still refuse a true
/// paraphrase that differs by a single swapped word, which is the
/// precision-first trade the threshold already makes.
pub fn is_minimal_pair_twin(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let a: &[String] = &a[..a.len().min(TWIN_MAX_TOKENS)];
    let b: &[String] = &b[..b.len().min(TWIN_MAX_TOKENS)];
    let set_a: std::collections::BTreeSet<&str> = a.iter().map(String::as_str).collect();
    let set_b: std::collections::BTreeSet<&str> = b.iter().map(String::as_str).collect();
    if set_a.is_subset(&set_b) || set_b.is_subset(&set_a) {
        return false;
    }
    let inter = set_a.intersection(&set_b).count();
    let union = set_a.len() + set_b.len() - inter;
    if union == 0 || inter as f64 / (union as f64) < TWIN_MIN_JACCARD {
        return false;
    }
    let lcs = lcs_len(a, b) as f64;
    lcs / a.len().max(b.len()) as f64 >= TWIN_MIN_LCS_RATIO
}

pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

/// A mean of unit vectors, renormalised.
pub fn centroid(vectors: &[Vec<f32>]) -> Option<Vec<f32>> {
    let dim = vectors.first()?.len();
    let mut acc = vec![0f32; dim];
    for v in vectors.iter().filter(|v| v.len() == dim) {
        acc.iter_mut().zip(v).for_each(|(a, x)| *a += x);
    }
    l2_normalize(&mut acc);
    Some(acc)
}

pub fn to_bytes(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

pub fn from_bytes(b: &[u8]) -> Vec<f32> {
    b.chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// The text a report is matched on: what the user said and what went wrong,
/// not machine facts (those are the same for everyone). The report kind is
/// deliberately absent: it is already a hard filter in candidate lookup, and
/// including it would add the same token to every vector and raise every
/// same-kind score.
pub fn report_text(r: &Report) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(t) = &r.title {
        // A manual report's title names the problem: count it twice, like notes.
        parts.push(t.clone());
        parts.push(t.clone());
    }
    if let Some(w) = &r.want {
        // A request's want names the feature: same weight as the title.
        parts.push(w.clone());
        parts.push(w.clone());
    }
    if let Some(n) = &r.notes {
        // The user's own words are the strongest signal: count them twice.
        parts.push(n.clone());
        parts.push(n.clone());
    }
    for m in &r.markers {
        if let Some(msg) = &m.message {
            parts.push(msg.clone());
        }
        if let Some(loc) = &m.location {
            parts.push(loc.clone());
        }
    }
    for l in r
        .logs
        .iter()
        .chain(&r.daemon_logs)
        .filter(|l| l.level == "WARN" || l.level == "ERROR")
    {
        parts.push(l.msg.clone());
    }
    for f in &r.live_stack {
        if let Some(s) = &f.symbol {
            parts.push(s.clone());
        }
    }
    for e in r.events.iter().rev().take(10) {
        parts.push(e.name.clone());
    }
    parts.join("\n")
}

/// A short title for a new fuzzy cluster.
pub fn title_for(r: &Report) -> String {
    let basis = r
        .title
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .or_else(|| r.notes.as_deref().filter(|n| !n.trim().is_empty()))
        .or_else(|| r.markers.iter().find_map(|m| m.message.as_deref()))
        .or_else(|| {
            r.logs
                .iter()
                .rev()
                .find(|l| l.level == "ERROR" || l.level == "WARN")
                .map(|l| l.msg.as_str())
        })
        .unwrap_or("");
    let line = basis.lines().next().unwrap_or("").trim();
    let t: String = line.chars().take(100).collect();
    if t.is_empty() {
        format!("{} report for {}", r.report_type.as_str(), r.app.id)
    } else {
        t
    }
}

#[cfg(test)]
mod tests;
