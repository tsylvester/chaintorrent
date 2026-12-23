//! Stage-1 `Base` EVM chain-forms concrete package implementing `chain-forms-port` for `ChainFormsIdentifier::Evm` (`EvmWords256`, `eip155:<chain_id>`) over `boundary-wrappers`, `canonical-codec`, `protocol-products`, and private pure-data `alloy-primitives` and `alloy-sol-types`, holding zero signature-concrete, `entropy-port`, or algebraic-capability dependency.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys (`CR-09`, `LC-13`), the static `EvmChainFormsDeclaration` (`ChainFormsIdentifier::Evm`, `256`-bit `EvmWords256` layout, `bytes20` principal addressing, `CAIP-2` `eip155:<chain_id>` explicit-`IntentNonce` intent scoping with zero `secp256k1` post-quantum rotation or `Chain_PQ` migration authority, and zero inner family or signature-concrete selections; `CR-09`, `LC-13`, `BS33`, `S32`, `X33`), and uniquely owned secret-free thread-safe `EvmChainFormsError` recovering unconsumed single-use deployment-allocation, claim-voucher, and signed-intent wrappers by move and confining `canonical-codec` and `alloy-*` refusals with zero vendor type leakage.
//! Exposes the synchronous cohesive `IChainFormsPort` concrete implementation covering `bytes20` principal derivation, `256`-bit EVM ABI `ChainedSchnorr`, `UnchainedLnp22`, `AlternativeDConjunctive` (`S32`), and recipient PoP statement transcripts, and `EIP-712` explicit-`IntentNonce` unsigned-intent framing, signed-intent assembly, and transcript extraction (`X33`) over `canonical-codec/evm_abi` and private `alloy-primitives` and `alloy-sol-types`, verified via `chain-forms-port` `test-support` producer and consumer contract test runners.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
