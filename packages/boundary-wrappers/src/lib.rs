//! Upstream shared-product boundary wrappers providing zeroize-on-drop secret custody with keyed-digest fingerprinting and form-descriptor-only diagnostic rendering, move-only single-use boundary custody with borrow-only receipt inspection and single commit consumption, and stage idempotency key, monotonic fencing-token, input-fingerprint, and data-only settlement outcome-record primitives.

pub mod idempotency_primitives;
pub mod secret_wrapper;
pub mod single_use_wrapper;
