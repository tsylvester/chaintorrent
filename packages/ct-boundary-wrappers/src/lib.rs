//! `L0` `chain-foundation` shared-product boundary wrappers (`#![forbid(unsafe_code)]`,
//! `wasm32-unknown-unknown --no-default-features` clean, zero `alloy-*`/`tokio`/process-boundary
//! dependencies) providing zeroize-on-drop secret custody with `KMAC256` keyed-digest
//! fingerprinting and form-descriptor-only diagnostic rendering, move-only `!Clone` single-use
//! boundary custody with borrow-only receipt inspection and single `commit` consumption, and stage
//! idempotency key, monotonic fencing-token, input-fingerprint, and additive-versioned data-only
//! settlement outcome-record primitives.

#![forbid(unsafe_code)]

pub mod idempotency_primitives;
pub mod secret_wrapper;
pub mod single_use_wrapper;
