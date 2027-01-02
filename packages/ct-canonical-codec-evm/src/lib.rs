//! Stage-1 `Base`-only `L1-CT` canonical 32-byte word EVM ABI codec over [`ct_canonical_frame`].
//!
//! `ct-canonical-codec-evm` sits in `L1-CT` (`ChainTorrent` protocol core) with zero plan-selected
//! implementations, depends on `L0` [`ct_canonical_frame`] plus private pure-data `alloy-primitives`
//! and `alloy-sol-types`, and is consumed by Stage-1 `Base` EVM boundary consumers
//! (`concrete-chain-forms-evm` and `adapter-chain-base`) while excluded from `L0` crates,
//! `chaintorrent-products`, `plan-engine`, and `host-settings`.
//!
//! Owned capability folder:
//! - [`evm_abi`]: stateless schema-driven 32-byte word EVM canonical ABI codec (`EvmAbiCodec`,
//!   `EVM_ABI_WORD_BYTES`, `EvmAbiCodecConstructorParams`) implementing
//!   [`ct_canonical_frame::field_frame::ICanonicalWordCodec`] with private pure-data
//!   `alloy-primitives` and `alloy-sol-types`, plus `test-support` builders and shrinking malformed
//!   EVM ABI wire-byte `proptest` generator `arb_malformed_evm_abi_bytes`.

#![forbid(unsafe_code)]

pub mod evm_abi;
