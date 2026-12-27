//! Plan-only `pub(crate)` hedged resolution helper owning `ResolvePackage` (`SI-20` `CacheOnly` `[LocalPlaintextCas, IngestSource]` zero-remote-traffic bypass vs. `DefaultHedged` strict 5-stage hedged `PR-03` source order via `clock-port` timers, `PR-06` plaintext CAS isolation, `PR-07` authenticated `consumption-stage-port` decryption gate, `PR-08` non-blocking upstream serve, dead-root marking, and bounded grant-wait fallback when ingest is unavailable) and `SynthesizeOutagePackument` (`PR-09` zero-metadata-store synthesis failing closed on competing alias roots).
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers`], [`protocol_products`], [`resolution_stage_port`], [`clock_port`], [`hashing_port`], [`chain_port`], [`storage_port`], [`transport_port`], [`discovery_port`], [`cas_port`], [`ingest_port`], [`custody_port`], and [`consumption_stage_port`].
//!
//! Requirements:
//! - `PR-03`
//! - `PR-06`
//! - `PR-07`
//! - `PR-08`
//! - `PR-09`
//! - `SI-20`
