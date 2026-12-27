//! Plan-only fail-closed `S0`–`S9` fresh-profile `DeviceRole::Root` restore FSM above committed `ICustodyPort::invoke` (zero `custody-port` API churn `R-PORT-COMPAT`): `SI-20`/`SI-14`/`reconcile_custody` crash resume, 3-layer `Reader` refusal, 2-branch gate, `CT-KEY-COMMIT-V1` + AAD + `B_freeze` continuity, 2-of-3 `XA-06` `chain-port/quorum_view` via `clock-port` `τ_soft`, `S4B` pre-binding (`Chain_PQ` native; `Base` fail-closed pending `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`), `PreserveBindings` vs. on-chain-first `ML-DSA-87` `ExplicitRotation`, single-call `RecoverRootFromHolderSeed` (`<= 256`) + `PersistEntitlementEnvelope` (`4_u8`) `> 256` backfill (`E-UX-05`) + `CD-04` fallback, and `LC-13` active-signer audit.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::recovery_bundle`], [`crate::backup_policy`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`identity_stage_port::declaration`], [`identity_stage_port::error`], [`identity_stage_port::acceptance`]
//! - Process & custody inner ports: [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], [`kdf_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], [`chain_forms_port::call`]
//! - Ledger inner port: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`chain_port::quorum_view`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`], [`custody_port::reconcile`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`pairing_stage_port::port`], [`pairing_stage_port::acceptance`], [`pairing_stage_port::call`], [`wallet_port::declaration`], [`wallet_port::error`], [`wallet_port::port`], [`wallet_port::acceptance`], [`wallet_port::call`], [`identity_port::declaration`], [`identity_port::error`], [`identity_port::port`], [`identity_port::acceptance`], [`identity_port::call`]
//! - Settlement inner port: [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], [`submission_port::call`], [`submission_port::reconcile`]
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
