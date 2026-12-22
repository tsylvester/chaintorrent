//! Uniquely owned thread-safe `Aes256GcmAtRestError` confining `aes-gcm` failures while preserving inner `EntropyError` and `ClockError` causes and unconsumed `AtRestRecoverableInput` wrappers.
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`entropy_port::declaration`], [`entropy_port::error`], [`clock_port::declaration`], [`clock_port::error`], [`at_rest_cipher_port::declaration`], and [`at_rest_cipher_port::error`].
