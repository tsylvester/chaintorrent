//! Internal Stage-1 `Base` EVM ABI bindings and pairing-precompile codecs over [`crate::error`], [`canonical_codec::evm_abi`], [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], [`pairing_capability::bn254_arkworks`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], and [`chain_forms_port::call`].
//!
//! Cross-references protocol-product dependencies [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! Confines private `alloy` ABI bindings over [`canonical_codec::evm_abi`] and `EIP-2537` `BLS12-381` plus `EIP-196`/`197` `BN254` pairing-precompile codecs over `pairing-capability` matching `adapter-chain-base`'s privately owned EVM Solidity Foundry `contracts/evm` counterpart suite with zero vendor or contract-type leakage.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `CR-09@v4`
//! - `LC-01`
//! - `LC-03`
//! - `FF-04`
//! - `R10`
//! - `LC-11`
//! - `CD-03`
//! - `LI-01`
//! - `LC08`
//! - `R-14`
//! - `S23`
//! - `BS20`
//! - `BS36`
//!
//! Architectural surface:
//! - Package-visible (`pub(crate)`) ABI encoders and strict canonical decoders bridging `protocol-products` boundary products and [`chain_forms_port::call`] Stage-1 `evm` transcripts against private `contracts/evm` (`ParameterSets`, `PairingLib`, `DeliveryVerifier`, `IdentityAccount`, `Binding`, `Registry`, `Erc721Entitlement`, `EnvelopeKeys`, `Locks`, `Escrow`, `Claims`, `VerifierKeys`, `P256AttestationVerifier`, and `AdapterRegistry`).
//! - Pre-parse byte-length and canonical 32-byte word checks over [`canonical_codec::evm_abi`] refusing truncated, non-canonical, or oversized ABI payloads into [`crate::error`], plus `EIP-2537` `BLS12-381` and `EIP-196`/`197` `BN254` precompile wire-encoding adapters over [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], and [`pairing_capability::bn254_arkworks`].
//! - `#[cfg(any(test, feature = "test-support"))]` ABI payload fixtures and shrinking malformed ABI-encoding generators seeding coverage-guided fuzz target `fuzz/fuzz_targets/abi_bindings.rs` with persisted unit-test regression replay.
