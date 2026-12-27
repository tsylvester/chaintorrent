//! Plan-only `Send`-future `ISubmissionPort` adapter node folder for `adapter-submission-paymaster` (`SubmissionIdentifier::Paymaster`, `SubmissionFundingMode::Sponsored`).
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//! Also cross-references [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::call`], [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::call`], [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], and [`submission_port::call`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
