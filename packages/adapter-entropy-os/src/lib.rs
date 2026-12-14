//! Operating-system cryptographic randomness process-boundary adapter package implementing `entropy-port` over `boundary-wrappers`, `getrandom`, and `rand_core`.
//!
//! Owns the strict zero-setting configuration admission for `EntropyIdentifier::Os` refusing extra configuration keys and admitting holder-scoped least-authority `EntropyHandleScope` draw-width intervals, the static `EntropyDeclaration` for operating-system CSPRNG draws, and the uniquely owned thread-safe `OsEntropyError` confining `getrandom` failures with zero vendor type leakage.
//! Exposes the `IEntropyPort` adapter implementation drawing bounded random byte sequences through `getrandom` and `rand_core` into memory-only zeroizing `SecretWrapper`-backed `EntropyDrawProduct` outputs, verified against `entropy-port` `test-support` producer, consumer, and port contract test runners.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
