//! `L0` `chain-foundation` post-quantum cryptographic sponge, `SHA-512`, `KMAC256`,
//! `CT-KEY-COMMIT-V1` key-commitment, and `O(log N)` bounded-stack verified-streaming
//! `CT-MERKLE-512-4K-V1` Merkle verification kernel (`#![forbid(unsafe_code)]`,
//! `wasm32-unknown-unknown --no-default-features` clean, zero `alloy-*`/`tokio`/process-boundary
//! dependencies, `0 KB` lookup tables, zero IEEE-754 floating-point operations).
//!
//! Exposes two flat child modules over [`ct_boundary_wrappers`] and [`ct_canonical_frame`] with
//! zero root re-exports and zero vendor type leakage:
//! - [`primitives`]: `NIST SP 800-185` `cSHAKE256-512` (domain-separated `64`-byte digest and
//!   extendable-output `XOF`), `FIPS 202` `SHAKE256`, `NIST SP 800-185` `KMAC256` (single-key
//!   derivation and zeroizing canonical dual-PRF combiner), `FIPS 180-4` `SHA-512` (`64`-byte
//!   digest), `subtle` constant-time digest and slice equality, and scheme-bound `bytes64`
//!   `CT-KEY-COMMIT-V1` public-key commitment derivation and verification (`CR-05`, `CR-11`,
//!   `S42`).
//! - [`merkle`]: `CT-MERKLE-512-4K-V1` `4 KiB`-leaf left-balanced Bao-isomorphic `O(log N)`
//!   bounded-stack incremental streaming commitment writer/finalizer (with zero `64 MiB`
//!   monolithic buffer ceiling), `3.125%` pre-order outboard streamer and geometry formulas,
//!   `u64le(i)` leaf-index and `u64le(total_len)` root-length domain framing, canonical `0`-byte
//!   empty-leaf root verification, incremental `O(log N)` verified-streaming slice reader/verifier
//!   for `<= 1 MiB` slices with boundary-leaf witnesses, and single-leaf Merkle inclusion proof
//!   extraction and root-to-leaf constant-time verification (`CR-02`, `CR-11`, `EC-02`, `SW-04`).

#![forbid(unsafe_code)]

pub mod merkle;
pub mod primitives;
