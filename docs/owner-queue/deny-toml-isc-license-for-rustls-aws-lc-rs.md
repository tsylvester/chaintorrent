# Add `ISC` license to `deny.toml` for `rustls`, `aws-lc-rs`, and `tokio-rustls`

- **Kind:** decision
- **Status:** open
- **Source:** Third-party crate pinning & transitive verification run in `wt-30` (`revise`, `8a2763e8`), requested under owner approval for pinning known-good crates, HTTP client (`hyper`/`hyper-util`/`http`/`http-body-util`), and Windows KnownFolders (`known-folders = "1.4.2"`). Verbatim `cargo deny check` failures against unmodified `deny.toml`:
  - `aws-lc-rs v1.20.0`: `license = "ISC AND (Apache-2.0 OR ISC)"` -> `rejected: license is not explicitly allowed` (`ISC`)
  - `aws-lc-sys v0.48.0`: `license = "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)"` -> `rejected: license is not explicitly allowed` (`ISC`)
  - `rustls-webpki v0.103.17` (via `rustls v0.23.49`): `license = "ISC"` -> `rejected: license is not explicitly allowed` (`ISC`)
  - `untrusted v0.9.0` (via `rustls-webpki v0.103.17`): `license = "ISC"` -> `rejected: license is not explicitly allowed` (`ISC`)
  - Note: `OpenSSL` is **not** needed (`aws-lc-sys 0.48.0` no longer lists `OpenSSL` in its license expression). `cargo audit` passed with `0` vulnerabilities across all `445` dependencies.
  - Additional verified constraint recorded during the same probe: `alloy = "2.5.0"` with `features = ["std", "hyper", "rpc-client", "rpc-types"]` resolves cleanly with **zero `reqwest`** and passes unmodified `deny.toml`; enabling `provider-http`, `providers`, or `contract` on `alloy` pulls `crypto-bigint 0.5.5`, which fails `deny.toml:31` and `RUSTSEC-2026-0387`.
- **Blocks:** Pinning and wiring `rustls = "0.23.49"`, `aws-lc-rs = "1.20.0"`, and `tokio-rustls = "0.26.6"` in `[workspace.dependencies]` or any `XA-11` TLS 1.3 adapter package. Does **not** block the 8 `deny.toml`-clean pins (`alloy`, `http`, `http-body-util`, `hyper`, `hyper-util`, `known-folders`, `rustls-pki-types`, `sha2`) or any non-TLS Story-1 adapter.
- **Question:** Approve adding `"ISC"` (OSI-approved, FSF Free/Libre) to `[licenses].allow` in `deny.toml` so `rustls = "0.23.49"`, `aws-lc-rs = "1.20.0"`, and `tokio-rustls = "0.26.6"` can be pinned and wired?
- **Compliant options:**
  - **Option A (Recommended):** Add `"ISC"` to `[licenses].allow` in `deny.toml`, then pin `aws-lc-rs = "1.20.0"`, `rustls = "0.23.49"`, and `tokio-rustls = "0.26.6"` in root `Cargo.toml`.
  - **Option B:** Reject `"ISC"` in `deny.toml` and select a non-`ISC` TLS 1.3 / post-quantum hybrid (`RFC 10024` `0x11ED`/`0x11EC`) library stack.
- **Resolution:** pending owner decision.
