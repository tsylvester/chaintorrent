//! Classical `BLAKE3`/`Bao` `1 KiB`-leaf verified-streaming Merkle, raw `bytes64` digest, and extendable-output (`XOF`) concrete package implementing `hashing-port` for `HashingIdentifier::Blake3Bao` (`CommitmentSchemeId::Blake3Bao1k`, `HashingSecurityTier::Classical128`) over `boundary-wrappers`, `protocol-products`, `blake3`, and `bao`.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys, the static `HashingMemberDeclaration` for `HashingIdentifier::Blake3Bao` (`1 KiB` leaves, `6.25%` outboard, `Classical128` classical `Base` ciphertext and sidecar suites under Option C1 refusing `PlaintextPublic` and `ClaimSet`), and uniquely owned secret-free thread-safe `Blake3BaoError` confining `blake3` and `bao` failures and preserving unconsumed `SingleUseWrapper` inputs by move with zero vendor type leakage.
//! Exposes the synchronous `IHashingPort` concrete implementation dispatching over private `blake3` and `bao` and `protocol-products` Merkle commitment products, raw `bytes64` digests, and extendable-output `XOF` outputs, verified against `hashing-port` `test-support` producer and consumer contract test runners and benchmarked via `criterion`.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
