//! Post-quantum sponge and verified-streaming Merkle concrete package implementing `hashing-port` for `CT-MERKLE-512-4K-V1` over `boundary-wrappers`, `protocol-products`, and pure-Rust `tiny-keccak`.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys, the static `CT-MERKLE-512-4K-V1` declaration (`4 KiB` leaves, `3.125%` outboard, Option C1 universal `Public`, `Keyed`, and `Absent` plaintext-root disclosure modes, and `SHAKE256` extendable-output derivation), thread-safe `CtMerkleError` over slice, outboard, and custody-challenge refusals with zero vendor type leakage, and the package-internal `tiny-keccak` (`cSHAKE256-512`, `KMAC256`, and `SHAKE256`) tree, streaming-slice, and `5,256 B` audit-packet engine enforcing `u64le(i)` leaf indexing, `u64le(total_len)` length binding, and all-zero root rejection.
//! Exposes the `IHashingPort` concrete implementation dispatching over `protocol-products` Merkle commitment products, raw `bytes64` digests, and extendable-output `XOF` outputs, verified against `hashing-port` `test-support` producer and consumer contract test runners and benchmarked via `criterion`.

pub mod concrete;
pub mod declaration;
pub mod error;
pub mod settings;
pub(crate) mod tree_engine;
