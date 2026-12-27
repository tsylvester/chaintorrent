//! Persistent keyring custody process-boundary adapter package implementing `custody-port` (`CustodyIdentifier::Keyring`, `CustodyBlobVersion::V1`) for `DeviceRole::Root`-confined `holder_seed`, root authority keys, publisher seeds, and `R_Z`-erased single-use `IssuanceSecret` custody (`IW-02`, `IW-04`, `IW-05`, `CR-05`, `CR-07`, `SI-05`, `PR-04`, `XA-03`, `XA-04`).
//!
//! Depends strictly inward on `custody-port`, declared inner-call family ports (`credential-store-port`, `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `entropy-port`, `kdf-port`, `signature-port`, `chain-port`), Ring 1 `boundary-wrappers` and `protocol-products`, and lockfile-pinned serialization, constant-time, zeroization, async-runtime, and tracing crates, with zero production edges to sibling concrete or adapter packages and composition-root-only production imports.
//! Planned across four flat child node folders (`settings`, `declaration`, `error`, and `adapter`) plus two coverage-guided fuzz targets (`fuzz/fuzz_targets/settings.rs` and `fuzz/fuzz_targets/adapter.rs`; zero `bench.rs`), verifying re-derived public keys and held-envelope credential decryption before retiring old blobs and wrapping keys (`IW-04`), implementing committed `RecoverRootFromHolderSeed` over `holder_seed` and `CustodyRecoveryMode` alongside non-breaking `E-UX-05` `DeviceRole::Root` + `XA-02` local presence enforcement on `ReadCustodiedMaterial` (`9_u8`) for backup export (`R-PORT-COMPAT`), and emitting secret-free direct `tracing` spans and structured outcome events with zero measured durations verified in `#[cfg(test)]` exclusively via `telemetry-capture/capture` alongside real inner concretes and `test-support` `port_substitute`s wired strictly in `[dev-dependencies]`.

pub mod settings;

pub mod declaration;

pub mod error;

pub mod adapter;
