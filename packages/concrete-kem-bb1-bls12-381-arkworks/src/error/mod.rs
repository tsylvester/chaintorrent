//! Uniquely owned secret-safe thread-safe `Bb1Bls12_381ArkworksError` preserving inner `EntropyError`, `HashingError`, and `KdfError` failures unchanged and returning unconsumed single-use inputs by move with zero vendor or algebraic-capability type leakage.
//!
//! Composes [`crate::declaration`], [`entropy_port::declaration`], [`entropy_port::error`], [`hashing_port::declaration`], [`hashing_port::error`], [`kdf_port::declaration`], [`kdf_port::error`], [`kem_port::declaration`], and [`kem_port::error`].
