//! Stage-1 `Base` `IChainPort` process-boundary adapter over [`crate::settings`], [`crate::service_declaration`], [`crate::error`], [`crate::rpc_transport`], [`crate::abi_bindings`], and [`crate::archive_decoder`].
//!
//! Cross-references Ring 1 and algebraic capability dependencies [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], and [`pairing_capability::pairing_trait`].
//! Cross-references inner family-port dependencies [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], and [`chain_forms_port::call`].
//! Cross-references envelope, proof, and chain-port dependencies [`envelope_port::declaration`], [`envelope_port::error`], [`envelope_port::port`], [`envelope_port::acceptance`], [`envelope_port::call`], [`proof_port::declaration`], [`proof_port::error`], [`proof_port::port`], [`proof_port::acceptance`], [`proof_port::call`], [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], and [`chain_port::quorum_view`].
//!
//! Implements `Send`-future `IChainPort` across all thirteen cohesive read-only ledger, proof-verification, archive-recovery, and fee-estimation operations for Stage-1 public-plaintext `Base` (`LC-03`, `S23`) over [`crate::rpc_transport`], [`crate::abi_bindings`], [`crate::archive_decoder`], split `clock-port/call`, and declared inner ports, reporting secret-free direct `tracing` spans and structured outcome events with zero measured durations (`RO-04`, `RO-05`) and privately owning the EVM Solidity Foundry `contracts/evm` counterpart suite.
//!
//! Requirements:
//! - `IC-05`
//! - `CR-02@v4`
//! - `CR-03@v4`
//! - `CR-04@v3`
//! - `CR-08`
//! - `CR-09@v4`
//! - `CR-11@v3`
//! - `LC-01`
//! - `LC-02`
//! - `LC-03`
//! - `LC-04`
//! - `LC-05`
//! - `LC-06`
//! - `LC-07`
//! - `LC-08`
//! - `LC-09`
//! - `LC-10`
//! - `LC-11`
//! - `LC-12`
//! - `LC-13@v4`
//! - `FF-04`
//! - `R10`
//! - `CD-03`
//! - `CD-04`
//! - `PC-02`
//! - `PC-03`
//! - `PC-07`
//! - `LI-01`
//! - `XA-04`
//! - `XA-06@v3`
//! - `XA-10@v3`
//! - `XA-11@v2`
//! - `LC08`
//! - `S23`
//! - `BS20`
//! - `BS36`
//! - `R-14`
//! - `X33@v2`
//! - `E93`
//! - `RO-04`
//! - `RO-05`
//! - `AS-13`
//!
//! Architectural surface:
//! - `BaseChainAdapter` implementing dynamically dispatchable `Send + Sync` `IChainPort` ([`chain_port::port`]) across all thirteen cohesive operations (`INCLUDED`/`SOFT`/`HARD`/`SETTLED` tier mapping, `BS36` zero-gas paginated `evaluate_authorization_batch`, `FF-04` state-locked `deployment_id`, `R10` dynamic unbounded supply, `LI-01` `ContentTermsProduct` and `BS20` `Deployment.locators` reads, archive `E_n` recovery via [`crate::archive_decoder`], mandatory Day-1 `bytes64` `pq_key_commitment` with `ML-DSA-87` rotation calldata check `X33@v2`, and L2+L1 fee estimation) with cancel-safe futures, zero lock guards across `.await`, and zero network side effects at construction.
//! - Pre-decode `ChainAccessScope` enforcement and `chain-port/acceptance` receipt gating ahead of `decode_receipt`, preserving unconsumed single-use inputs by move on pre-effect refusals and mapping member failures through [`crate::error`] without aliasing `ServiceDeclarationRefusal` from [`crate::service_declaration`].
//! - Secret-free direct `tracing` spans and structured outcome events with zero durations or timers (`RO-04`, `RO-05`), plus `#[cfg(test)]` contract verification against `chain-port/call` producer/consumer runners, `chain-port/port_substitute` port-contract runners, `clock-port/port_substitute`, real declared inner concretes in `[dev-dependencies]`, private EVM Solidity Foundry `contracts/evm` verification (`forge build`, `forge fmt --check`, `forge test`, `Slither`, negative `R-27` suites), and `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero production dependency).
#![cfg_attr(
    test,
    doc = "",
    doc = "Cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
