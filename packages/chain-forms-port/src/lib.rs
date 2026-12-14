//! Family-port package for Stage-1 `evm` and Stage-2 `pq` chain-canonical transcript and explicit-nonce signed-intent forms.
//!
//! Owns the closed `ChainFormsIdentifier` member identifier across `evm` and `pq`, Stage-1 `evm` (`bytes20` identity and EIP-712 explicit-`IntentNonce` signed-intent), Stage-2 `pq` (`bytes64` identity and `CAIP-2` `chainpq:<chain_id>` 512-bit `ML-DSA-87` explicit-`IntentNonce` signed-intent), and delivery-statement (`ChainedSchnorr`, `UnchainedLnp22`, and `AlternativeDConjunctive`) form descriptors and static member declarations without concrete, vendor, or algebraic-capability types on the port, together with concrete-independent `ChainFormsDisposition` and `ChainFormsRefusalDetail` failure classifications and thread-safe `ChainFormsError` carrying opaque member sources.
//! Exposes the cohesive dynamically dispatchable `IChainFormsPort` trait transforming protocol statements and explicit-`IntentNonce` intents into `evm` or `pq` chain-canonical products over `boundary-wrappers` and `protocol-products`, the chain-forms word-layout (`256`-bit `evm` versus `512`-bit `pq`) and identity-width (`20 B` versus `64 B`) acceptance function, the single `chain-forms-port` family call entrypoint, and `test-support` form generators and reusable producer and consumer contract runners.

pub mod acceptance;
pub mod call;
pub mod declaration;
pub mod error;
pub mod port;
