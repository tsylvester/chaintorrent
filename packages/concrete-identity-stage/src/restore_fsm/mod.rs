//! Plan-only fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore FSM above committed `ICustodyPort::invoke` (zero `custody-port` API churn `R-PORT-COMPAT`): `SI-20`/`SI-14`/`reconcile_custody` crash resume, 3-layer `Reader` refusal, 2-branch gate, `CT-KEY-COMMIT-V1` + AAD + `B_freeze` continuity, 2-of-3 `XA-06` `chain-port/quorum_view` via `clock-port` `τ_soft`, `S4B` pre-binding (`Chain_PQ` native; `Base` fail-closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`), `PreserveBindings` vs. on-chain-first `ML-DSA-87` `ExplicitRotation`, single-call `RecoverRootFromHolderSeed` (`<= 256`) + `PersistEntitlementEnvelope` (`4_u8`) `> 256` backfill (`E-UX-05`) + `CD-04` fallback, and `LC-13` active-signer audit.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::recovery_bundle`], [`crate::backup_policy`], [`boundary_wrappers`], [`protocol_products`], [`clock_port`], [`idempotency_store_port`], [`hashing_port`], [`kdf_port`], [`signature_port`], [`chain_forms_port`], [`chain_port`], [`chain_port::quorum_view`], [`custody_port`], [`pairing_stage_port`], [`wallet_port`], [`identity_port`], [`submission_port`], and [`identity_stage_port::declaration`].
//!
//! Requirements:
//! - `IW-05`
//! - `CR-07`
//! - `LC-01`
//! - `LC-13`
//! - `CD-04`
//! - `SI-14`
//! - `SI-15`
//! - `SI-20`
//! - `XA-02`
//! - `XA-03`
//! - `XA-06`
//! - `E-UX-05`
//! - `X33`
