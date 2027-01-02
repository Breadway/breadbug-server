# breadbug-server

The server side of [breadbug](https://git.breadway.dev/Breadway/bread/src/branch/main/docs/breadbug.md):
it receives opt-in crash, freeze and bug reports from bread apps, re-scrubs
them, stores them, groups duplicates, and feeds a triage inbox.

## API (public listener, port 8120)

| Method | Path | Notes |
|--------|------|-------|
| `POST` | `/v1/reports` | Body: the report JSON, exactly as previewed by the client. Headers: `X-Breadbug-Install` (32 hex, random per install), `X-Breadbug-Sha256` (hash of the body, checked). `201 {receipt, deletion_token, status}`; an identical resend returns `200` with the original receipt. `400` invalid, `413` too large, `429` rate limited (`Retry-After`), `503` busy or full |
| `DELETE` | `/v1/reports/{receipt}` | `Authorization: Bearer <deletion_token>`. `204` on success; `404` for a wrong token and an unknown receipt alike |
| `GET` | `/v1/reports/{receipt}/status` | Coarse state only, rate limited: `received`, `duplicate` (a known problem others reported too), `investigating`, `fixed` (+ `fixed_in` when a fix version was recorded) or `closed`. Linked issues and fixed clusters also carry `progress`: `accepted`, `in_development`, `fixed`, `targeting_release`, `completed`, `declined` or `deferred`. Clusters with release plans carry `releases` with per-channel `planned`, `shipped` and `shipped_in` for `beta` and `stable` (per application release, never per BOS release). Nothing else about the cluster or other reporters is revealed |
| `POST` | `/v1/reports/{receipt}/follow` | Follow the issue behind a report, no account. The reporter sends `Authorization: Bearer <deletion_token>` (no install id needed); any other subscriber sends `X-Breadbug-Install` (ban-checked). `201 {follow_token, status}` on the first follow; following again rotates the token and returns `200` with the new `follow_token`, so a lost first response is recoverable. `404` unknown receipt, `409` stored but not grouped yet, `403` banned, or a well-formed deletion token that does not match with no valid install id (a non-matching token sent together with a valid `X-Breadbug-Install` is followed as that subscriber instead), `400` when neither a well-formed deletion token nor a valid install id is sent |
| `DELETE` | `/v1/follows/{follow_token}` | Stop following. `204` on success, `404` for an unknown token |
| `GET` | `/v1/follows/{follow_token}/notifications` | Pending notices for a follow (`fixed`, `beta`, `stable`, each with a stable id and text naming the app and stage). Non-destructive peek: a notice stays pending until it is acked. Ack with `POST /v1/follows/{follow_token}/notifications/ack` (body `{"ids":[...]}`), and use `GET /v1/follows/{follow_token}/notifications/wait` to hold until a notice is queued (the no-client-poll channel). `404` for an unknown token |
| `GET` | `/healthz` | liveness |

The wire format is schema 1; see `src/schema.rs` and
`tests/fixtures/report_v1.json`.

## Triage inbox (admin listener, port 8121)

Set `BREADBUG_ADMIN_TOKEN_SHA256` (hex SHA-256 of a long random token) to enable
the admin UI on its own listener; never route it publicly. Sign in at
`/admin/login`, or send `Authorization: Bearer <token>`. Cookie sessions are
HttpOnly, SameSite=Strict, and cookie-session POSTs to the admin actions need
the page's CSRF token. Bearer-authenticated actions skip that check, and the
sign-in form at `/admin/login` is not CSRF-checked because no session exists
yet (it is rate limited instead). The UI
sends a CSP with no scripts and escapes every value from a report.

* **Inbox**: clusters ranked by an explainable score (kind, volume, distinct
  installs, recency, version spread; tune with `BREADBUG_TRIAGE_RULES`).
* **Cluster page**: score breakdown, versions and OS builds, the latest
  reports' notes, messages and stacks; set status, mark fixed in a version,
  merge a duplicate cluster into this one.
* **Quarantine**: reports the server's scrub found something in; release,
  delete, or delete and ban the install.
* **Promote**: files a breadboard issue for the cluster (project from the app,
  priority from the score) with how it was found, a confidence level, counts,
  versions and the stack. Issues are copied to public repositories, so titles,
  notes, messages and log lines stay out: they go to the issue's private notes
  on breadboard, and leave there when the report is deleted. Needs `BREADBUG_BOARD_URL` and a
  dedicated minimum-scope token (`BREADBUG_BOARD_TOKEN_FILE`); override the app
  to project mapping with `BREADBUG_BOARD_PROJECTS=clip=CLIP,...`. After
  promotion, each doubling of the report count (from 4) comments on the issue
  and may raise its priority (never lower it); an issue reaching `done` marks
  the cluster fixed, reading the shipped version from a `fixed-in:<version>`
  label on the issue if present (breadboard has no fix-version field of its
  own); a report from a version not older than the recorded fix
  (or, with no fix version, newer than anything seen) marks it `regressed`,
  comments and reopens the issue. Set `BREADBUG_CLUSTER_URL` to the public
  base of this server's cluster pages and promoted issues link back to the
  cluster at `<BREADBUG_CLUSTER_URL>/<id>`.
* **Filed by itself**: with `BREADBUG_AUTO_FILE_SCORE` set, a new cluster whose
  score reaches it is promoted without anyone looking (a crash scores 100), at
  most `BREADBUG_AUTO_FILE_PER_DAY` (10) in 24 hours. The worst of the rest
  follow in the hourly pass. Quarantined reports never count.
* **Missing symbols**: build-ids the symbol store lacks.

## Running

```sh
cargo run   # data in ./data, public listener 127.0.0.1:8120
```

Configuration is environment variables (`src/config.rs`): `BREADBUG_DATA_DIR`,
`BREADBUG_PUBLIC_ADDR`, `BREADBUG_ADMIN_ADDR`, `BREADBUG_ADMIN_TOKEN_SHA256`,
`BREADBUG_MAX_BODY_BYTES`, `BREADBUG_RETENTION_DAYS`,
`BREADBUG_BOARD_URL`, `BREADBUG_BOARD_TOKEN_FILE` (or `BREADBUG_BOARD_TOKEN`), `BREADBUG_BOARD_PROJECTS`,
`BREADBUG_CLUSTER_URL`,
`BREADBUG_TRIAGE_RULES`, `BREADBUG_SYMBOL_DIR`, `BREADBUG_SYMBOL_BASE_URL`, `BREADBUG_SYMBOL_CACHE_DIR`, `BREADBUG_FUZZY_THRESHOLD`, `BREADBUG_EMBED_URL`, `BREADBUG_EMBED_MODEL`,
`BREADBUG_PER_INSTALL_PER_HOUR`, `BREADBUG_PER_NETWORK_PER_HOUR`,
`BREADBUG_GLOBAL_PER_HOUR`, `BREADBUG_MAX_IN_FLIGHT`, `BREADBUG_TRUST_PROXY`
(set behind Caddy), `BREADBUG_MAX_DB_BYTES`.

## Deploying

Checklist (nothing here is done by CI):

1. DNS for `bugs.breadway.dev` at Aegis and the Caddy blocks from the infra
   repo, then `./deploy.sh` there.
2. On Hestia: the legacy `/srv/breadbug-symbols` directory can stay mounted
   read-only as a fallback. New symbols are fetched from
   `BREADBUG_SYMBOL_BASE_URL` (default
   `https://github.com/Breadway/breadbug-symbols/releases/download`; the server
   appends `symbols-<xx>/<build-id>.debug`) and
   cached under `BREADBUG_SYMBOL_CACHE_DIR` (`/data/symbol-cache`) in the
   writable data volume. A `.env` with `BREADBUG_ADMIN_TOKEN_SHA256`
   (`printf '%s' "$TOKEN" | sha256sum`) and `BREADBUG_PUBLIC_BIND` set to the
   host Tailscale address (so the LAN cannot bypass the edge), optionally
   `BREADBUG_BOARD_URL`, `BREADBUG_BOARD_TOKEN_SOURCE` (the token on the host,
   owned by uid 10001 with mode 0400) and
   `BREADBUG_BOARD_TOKEN_FILE=/run/secrets/board-token`.
3. `docker compose -f packaging/docker-compose.yml up -d --build`. Embeddings
   come from the Arc A380 through the host-side TEI `/embed` shim on the
   packaging bridge gateway; compose pins the network to `172.24.0.0/16` with
   gateway `172.24.0.1` and pins `host.docker.internal` to that gateway, so
   `http://host.docker.internal:7311/embed` reaches the shim there. There is
   no local embedding sidecar. Check `curl -s http://$BREADBUG_PUBLIC_BIND:7206/healthz`
   on Hestia and the public hostname.
4. Install the network isolation rules before trusting the deploy. A bridge
   network alone still lets the container reach every host-published
   service on the gateway, so install `packaging/network-isolation.sh` to
   `/usr/local/sbin/breadbug-network-isolation.sh` and
   `packaging/breadbug-network-isolation.service` to
   `/etc/systemd/system/`, then `systemctl daemon-reload` and
   `systemctl enable --now breadbug-network-isolation.service`. Because
   embeddings reach the host shim through the packaging gateway, set
   `BREADBUG_EMBED_HOST_PORT` to the shim port from step 3 (7311) in a unit
   drop-in (`systemctl edit breadbug-network-isolation.service`) before
   enabling, so the rules allow that one gateway path and no other. Verify from
   inside the container namespace that a host-published port on the gateway
   is now refused, for example with
   `docker run --rm --network container:breadbug-server alpine:3.20 wget -qO- -T 3 http://<gateway>:<host-published-port>/`
   (take `<gateway>` from `docker network inspect packaging_breadbug`), and
   that `curl -s http://$BREADBUG_PUBLIC_BIND:7206/healthz` on the host still
   answers.
   Re-run the unit after changing networks (`systemctl restart
   breadbug-network-isolation.service`); see `docs/threat-model.md`.
5. Confirm the log line `clustering uses the local embedding service` names
   `http:all-MiniLM-L6-v2`; if it says the built-in embedder, the URL did not
   resolve to a private address and clustering silently degraded.
6. Reach the admin UI only over Tailscale/LAN at `127.0.0.1:7216` on Hestia
   (for example through an SSH tunnel); it is never routed publicly.
7. Point `endpoint` in `breadbug.toml` (default `https://bugs.breadway.dev`)
   at it from a test machine and send a saved test report.
8. Before changing the model or threshold, re-run the evaluation in
   `docs/embedding-eval.md`. Switching models re-embeds clusters on the next
   maintenance pass; changing the threshold does not re-cluster existing
   reports.


`packaging/docker-compose.yml` runs it isolated on Hestia; the public hostname
is routed by the Aegis Caddy (see the infra repo). Nothing here is deployed
by CI.

Clients (BOS Settings and the bread apps) build against
[docs/feedback-api.md](docs/feedback-api.md): the reporting, following,
progress, release and notification contract with fixtures.

See [docs/threat-model.md](docs/threat-model.md) and
[CONTRIBUTING.md](CONTRIBUTING.md).

# Backup and deletion contract

Run `python3 packaging/backup.py data/breadbug.db /private/backup/breadbug.db
--retention-days 90` with the configured retention duration. This uses SQLite's
consistent backup API, deletes expired raw rows in the backup, securely clears
freed pages and vacuums before atomic replacement. Keep exactly one generation
at the destination. Never copy a live database or its WAL as a backup.

Expiry inside the snapshot detaches the reports from their clusters before
deleting them: cluster counters, versions and OS builds are rebuilt from the
survivors, a fuzzy cluster's title is regenerated from its oldest survivor (or
neutralised), install hashes with no surviving report are dropped and empty
clusters nobody acted on are removed. A fuzzy centroid that included an
expired report is cleared instead of recomputed, because per-report vectors
are not stored in the database.

Deleting a report (by receipt, by an admin, or by retention purge) first takes
it out of its cluster, so a note-derived cluster title, its embedding centroid
and its install hash do not outlive the raw row. Clusters a human acted on keep
their issue or merge link with a neutral title once their last report is gone.

Explicit deletions propagate on the next successful rotation because the new
snapshot comes from the current database. Until rotation the previous backup
can still contain a deleted report. Failed rotation preserves the previous
generation, so monitor job failures and rotate before restoring. Additional
filesystem snapshots or off-site generations are outside this tool's contract
and must be expired by the operator. Back up the private install-HMAC secret
separately with restricted access.

## License

The project is licensed under the MIT License; see [LICENSE](LICENSE).

Third-party components and their licences are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
