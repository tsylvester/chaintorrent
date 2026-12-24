//! Checked-overflow `AES-256-CTR` payload-cipher concrete package implementing `cipher-port` for `CipherIdentifier::Aes256Ctr` over `boundary-wrappers`, `protocol-products`, and private RustCrypto `aes` and `ctr`.
//!
//! Owns strict zero-setting configuration admission refusing extra configuration keys (`CR-01`), the static `CipherMemberDeclaration` for `CipherIdentifier::Aes256Ctr` over `64/64` disjoint counter blocks (refusing `96/32`) with `2^68` addressable-byte extent, and uniquely owned secret-free thread-safe `Aes256CtrError` over counter-window overflow and alignment refusals with single-use key and IV move recovery (`CR-01`, `CR-07`) and zero vendor type leakage.
//! Exposes the synchronous `ICipherPort` concrete implementation over private `aes` and `ctr` with checked `(IV << 64) | block_index` counter overflow and zeroized keystream buffers, verified against `cipher-port` `test-support` producer and consumer contract test runners and benchmarked via `criterion` (`E93`).

pub mod settings;

pub mod declaration;

pub mod error;

pub mod concrete;
