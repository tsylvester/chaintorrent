//! Stage-2 `Chain_PQ` chain-forms concrete package implementing `chain-forms-port` for `ChainFormsIdentifier::Pq` (`PqWords512`, `chainpq:<chain_id>`) over `boundary-wrappers`, `canonical-codec`, `protocol-products`, and private `tiny-keccak` (`cshake`), holding zero signature-concrete, `entropy-port`, or algebraic-capability dependency.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys (`CR-09`, `LC-13`, `LC04`), the static `PqChainFormsDeclaration` (`ChainFormsIdentifier::Pq`, `512`-bit `PqWords512` layout, `bytes64` native principal addressing `LC04`, `CAIP-2` `chainpq:<chain_id>` explicit-`IntentNonce` intent scoping with `ML-DSA-87`-only signing and rotation authority `BS32`/`X33`, and zero inner family or signature-concrete selections; `CR-09`, `LC-13`, `LC04`, `BS32`, `BS33`, `S32`, `X33`), and uniquely owned secret-free thread-safe `PqChainFormsError` recovering unconsumed single-use deployment-allocation, claim-voucher, and signed-intent wrappers by move and confining `canonical-codec` and `cSHAKE256-512` refusals with zero vendor type leakage.
//! Exposes the synchronous cohesive `IChainFormsPort` concrete implementation covering `bytes64` native principal derivation (`LC04`), `512`-bit big-endian `QRVM` `UnchainedLnp22`, `AlternativeDConjunctive` (`S32`), and recipient PoP statement transcripts (`BS33`), and `CAIP-2` `chainpq:<chain_id>` `ML-DSA-87` explicit-`IntentNonce` unsigned-intent framing, signed-intent assembly, and transcript extraction (`BS32`, `X33`) over `canonical-codec/field_frame` and private `tiny-keccak` (`cshake`), verified via `chain-forms-port` `test-support` producer and consumer contract test runners.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
