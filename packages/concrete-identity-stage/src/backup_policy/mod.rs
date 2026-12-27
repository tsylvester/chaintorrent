//! Plan-only deterministic 4-state `BackupStatus` (`NotApplicableCacheOnly`, `Unbacked`, `StaleNeedsRebackup`, `Verified`), 4-tier progressive gate evaluator (Tier 0 `SI-20` silence; Tier 1 non-blocking installs and async First Finder; Tier 2 blocking `PC-01`+publisher seed, `PC-03`, `RO-02`, `LC-05` paid resale, `IW-05` `Reader` pairing, `IW-06`/`LC-01` rotation; Tier 3 `SI-18` explicit removal confirm), and mandatory 4-phase zero-plaintext setup round-trip verification persisting principal-bound `BackupVerificationReceipt` `v1` in `ST-04` `Configuration` + `ConsentItemIdentifier::RecoveryConfirmation`.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::error`], [`crate::recovery_bundle`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::compatibility_suite`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`], [`custody_port::reconcile`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`pairing_stage_port::port`], [`pairing_stage_port::acceptance`], [`pairing_stage_port::call`], [`wallet_port::declaration`], [`wallet_port::error`], [`wallet_port::port`], [`wallet_port::acceptance`], [`wallet_port::call`], [`identity_port::declaration`], [`identity_port::error`], [`identity_port::port`], [`identity_port::acceptance`], [`identity_port::call`]
//!
//! Requirements:
//! - `IW-05`
//! - `CR-07`
//! - `SI-11`
//! - `SI-14`
//! - `SI-15`
//! - `SI-18`
//! - `SI-19`
//! - `SI-20`
//! - `ST-04`
//! - `XA-02`
//! - `PC-01`
//! - `PC-03`
//! - `RO-02`
//! - `LC-01`
//! - `LC-05`
