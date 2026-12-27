//! Plan-only `Send`-future `IIdentityStagePort::invoke` (`Fresh` and `ResumeByKey`) concrete for `IdentityStageIdentifier::AccountLifecycle` across all `11` `IdentityStageOperationKind`s enforcing pre-decode acceptance, delegating `RecoverIdentity` to `restore_fsm`, coordinating `Q17g` pairing via `pairing-stage-port`, `EC-04` revoked-device local purge, `Compensable` `IW-02`/`IW-04` in-place custody upgrade, `IW-06` authority rotation, `X33` `ML-DSA-87` rotation guard, lease-fenced `idempotency-store-port`/`at-rest-cipher-port` custody, and passing `identity-stage-port/call` producer/consumer contract runners.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::recovery_bundle`], [`crate::offline_kit`], [`crate::backup_policy`], [`crate::restore_fsm`], [`boundary_wrappers`], [`protocol_products`], [`identity_stage_port::declaration`], [`identity_stage_port::error`], [`identity_stage_port::port`], [`identity_stage_port::acceptance`], [`identity_stage_port::call`], and [`identity_stage_port::reconcile`].
//! Also cross-references [`entropy_port`], [`clock_port`], [`idempotency_store_port`], [`at_rest_cipher_port`], [`hashing_port`], [`kdf_port`], [`signature_port`], [`chain_forms_port`], [`envelope_port`], [`chain_port`], [`chain_port::quorum_view`], [`custody_port`], [`pairing_stage_port`], [`wallet_port`], [`identity_port`], and [`submission_port`].
//!
//! Requirements:
//! - `IW-01@v3`
//! - `IW-02@v3`
//! - `IW-03@v3`
//! - `IW-04@v3`
//! - `IW-05@v3`
//! - `IW-06@v3`
//! - `IW-07@v3`
//! - `EC-04@v3`
//! - `LC-13@v3`
//! - `X33@v3`
//! - `XA-03@v4`
//! - `XA-04`
//! - `E-UX-05`
