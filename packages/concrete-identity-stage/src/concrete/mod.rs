//! Plan-only `Send`-future `IIdentityStagePort::invoke` (`Fresh` and `ResumeByKey`) concrete for `IdentityStageIdentifier::AccountLifecycle` across all `11` `IdentityStageOperationKind`s enforcing pre-decode acceptance, delegating `RecoverIdentity` to `restore_fsm`, coordinating `Q17g` pairing via `pairing-stage-port`, `EC-04` revoked-device local purge, `Compensable` `IW-02`/`IW-04` in-place custody upgrade, `IW-06` authority rotation, `X33` `ML-DSA-87` rotation guard, lease-fenced `idempotency-store-port`/`at-rest-cipher-port` custody, and passing `identity-stage-port/call` producer/consumer contract runners.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::recovery_bundle`], [`crate::offline_kit`], [`crate::backup_policy`], [`crate::restore_fsm`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`identity_stage_port::declaration`], [`identity_stage_port::error`], [`identity_stage_port::port`], [`identity_stage_port::acceptance`], [`identity_stage_port::call`], [`identity_stage_port::reconcile`]
//! - Process & custody inner ports: [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], [`entropy_port::call`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`at_rest_cipher_port::declaration`], [`at_rest_cipher_port::error`], [`at_rest_cipher_port::port`], [`at_rest_cipher_port::acceptance`], [`at_rest_cipher_port::call`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], [`kdf_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], [`chain_forms_port::call`], [`envelope_port::declaration`], [`envelope_port::error`], [`envelope_port::port`], [`envelope_port::acceptance`], [`envelope_port::call`]
//! - Ledger inner port: [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`chain_port::quorum_view`]
//! - Custody & identity inner ports: [`custody_port::declaration`], [`custody_port::error`], [`custody_port::port`], [`custody_port::acceptance`], [`custody_port::call`], [`custody_port::reconcile`], [`pairing_stage_port::declaration`], [`pairing_stage_port::error`], [`pairing_stage_port::port`], [`pairing_stage_port::acceptance`], [`pairing_stage_port::call`], [`wallet_port::declaration`], [`wallet_port::error`], [`wallet_port::port`], [`wallet_port::acceptance`], [`wallet_port::call`], [`identity_port::declaration`], [`identity_port::error`], [`identity_port::port`], [`identity_port::acceptance`], [`identity_port::call`]
//! - Settlement inner port: [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], [`submission_port::call`], [`submission_port::reconcile`]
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
