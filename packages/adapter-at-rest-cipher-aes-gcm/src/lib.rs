//! Authenticated `AES-256-GCM` at-rest secret-custody process-boundary adapter package implementing `at-rest-cipher-port` over `boundary-wrappers`, `protocol-products`, `entropy-port`, `clock-port`, RustCrypto `aes-gcm`, `zeroize`, and non-blocking `tokio` execution.
//!
//! Owns holder-scoped `DeviceCustodyRole`, `AtRestCustodyPurpose`, and operational call-deadline configuration admission narrowing untrusted JSON documents for `AtRestCipherIdentifier::Aes256Gcm`, the static `AtRestCipherDeclaration` refusing `MemoryOnly` secrets and declaring fixed inner `entropy-port` and `clock-port` selections, and the uniquely owned thread-safe `Aes256GcmAtRestError` preserving inner `EntropyError` and `ClockError` causes and unconsumed `AtRestRecoverableInput` wrappers while confining `aes-gcm` failures with zero vendor or runtime type leakage.
//! Exposes the `Send`-future `IAtRestCipherPort` adapter implementation (`Seal`, `Open`, and `Erase`) over private `aes-gcm` enforcing `DeviceCustodyRole::Reader` confinement (`IW-05`) and deterministic `zeroize` key-slot erasure on claim or expiry (`CR-07`), verified against `at-rest-cipher-port` `test-support` producer, consumer, and port contract test runners and `telemetry-capture` (`test-support`) instrumentation verification.

pub mod adapter;
pub mod declaration;
pub mod error;
pub mod settings;
