//! Plan-only deterministic 4-state `BackupStatus` (`NotApplicableCacheOnly`, `Unbacked`, `StaleNeedsRebackup`, `Verified`), 4-tier progressive gate evaluator (Tier 0 `SI-20` silence; Tier 1 non-blocking installs and async First Finder; Tier 2 blocking `PC-01`+publisher seed, `PC-03`, `RO-02`, `LC-05` paid resale, `IW-05` `Reader` pairing, `IW-06`/`LC-01` rotation; Tier 3 `SI-18` explicit removal confirm), and mandatory 4-phase zero-plaintext setup round-trip verification persisting principal-bound `BackupVerificationReceipt` `v1` in `ST-04` `Configuration` + `ConsentItemIdentifier::RecoveryConfirmation`.
//!
//! Cross-references [`crate::settings`], [`crate::error`], [`crate::recovery_bundle`], [`boundary_wrappers`], [`protocol_products`], [`hashing_port`], [`signature_port`], [`custody_port`], [`pairing_stage_port`], [`wallet_port`], and [`identity_port`].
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
