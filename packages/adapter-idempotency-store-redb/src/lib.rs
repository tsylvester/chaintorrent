//! Embedded `redb` durable idempotency and saga-custody process-boundary adapter package implementing `idempotency-store-port` over `boundary-wrappers`, `protocol-products`, `clock-port`, `filesystem-port`, `at-rest-cipher-port`, `redb`, `zeroize`, and non-blocking runtime-agnostic `Send` futures.
//!
//! Owns holder-scoped `IdempotencyNamespace`, lease and retention bounds, and operational call-deadline configuration admission narrowing untrusted JSON documents for `IdempotencyStoreIdentifier::Redb`, the static `IdempotencyStoreDeclaration` declaring fixed inner `clock-port`, `filesystem-port`, and `at-rest-cipher-port` selections, and the uniquely owned thread-safe `RedbIdempotencyStoreError` preserving inner `ClockError`, `FilesystemError`, and `AtRestCipherError` causes and unconsumed single-use custody slots while confining `redb` storage failures with zero vendor or runtime type leakage.
//! Exposes the `Send`-future `IIdempotencyStorePort` adapter implementation over private `redb` `stage_leases_and_outcomes` and `saga_runs` tables enforcing monotonic `FencingToken` leases, encrypted `single_use_wrapper` custody erased on claim or expiry (`CR-07`), and additive-versioned data-only settlement outcome records holding zero stored errors (`XA-03`), verified against `idempotency-store-port` `test-support` producer, consumer, and port contract test runners.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
