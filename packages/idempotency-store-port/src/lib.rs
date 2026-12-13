//! Family-port package for durable lease-fenced idempotency, in-flight single-use input custody, and data-only settlement outcome records across process boundaries.
//!
//! Owns the family's member identifier, retention and lease-duration form bounds, keyed-digest input fingerprint slots, encrypted single-use custody slots, data-only outcome records carrying output product encodings or observed service settlement facts without stored errors or error codes, concrete-independent failure dispositions and refusal details (`LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `ReplayedFailure`) with pre-custody move recovery of unconsumed single-use inputs, the dynamically dispatchable `IIdempotencyStorePort` trait enforcing monotonic fencing tokens and superseded-token write rejection, the family form and retention acceptance function, the single family call entrypoint, and the `test-support` stateful in-memory port substitute and contract test runners over `boundary-wrappers` and `protocol-products`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

#[cfg(any(test, feature = "test-support"))]
pub mod port_substitute;
