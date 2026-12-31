# Third-party components

* `bread-scrub`, part of [Breadway/bread](https://git.breadway.dev/Breadway/bread)
  (`feature/breadbug-scrubber` branch), MIT. It is a Cargo git dependency, not
  vendored source.
* Rust crates pinned in `Cargo.lock`, including `axum`, `rusqlite` (with the
  bundled SQLite library, public domain), `tokio`, `ureq`, `serde` and
  `toml`, distributed under MIT, Apache-2.0 and BSD licences.
* The JSON fixtures under `tests/fixtures/` are synthetic payloads authored
  for the test suite and contain no third-party content.
