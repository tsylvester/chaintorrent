//! Zeroize-on-drop secret boundary wrapper with `KMAC256` keyed-digest fingerprinting,
//! custody-class persistence gating, form-descriptor-only diagnostic rendering, and
//! test-configuration constant-time equality.
//!
//! This `L0` leaf shared-product folder in `ct-boundary-wrappers` depends on zero upstream
//! workspace folders (`wasm32-unknown-unknown --no-default-features` clean) and owns the
//! foundational in-memory secret custody surface consumed across boundary wrappers, shared
//! protocol products, verification kernels, algebraic capabilities, and family ports:
//! - Closed custody classification `SecretCustodyClass` (`Clone`, `Copy`, `Debug`, `PartialEq`,
//!   `Eq`, `PartialOrd`, `Ord`, `Hash`; `CustodyProtected`, `MemoryOnly`) with
//!   `SecretCustodyClass::ALL`, total canonical spelling `SecretCustodyClass::name`
//!   (`"custody_protected"`, `"memory_only"`), and distinct nonzero discriminant tag
//!   `SecretCustodyClass::tag` (`1_u8`, `2_u8`).
//! - Closed secret material identifier `SecretMaterialKind` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) covering custody-protected material
//!   (`IdentitySigningKey`, `PostQuantumAnchorKey`, `RecipientEnvelopeSecret`, `IssuanceSecret`,
//!   `HolderSeed`, `PublisherDerivationSeed`, `WrappingKey`) and strictly memory-only material
//!   (`DecryptedCredential`, `PieceGroupKey`, `VerificationSecret`, `CipherState`,
//!   `EphemeralPairingSecret`, `TrapdoorSetupIntermediate`, `ProtocolWitness`,
//!   `DerivedKeyMaterial`, `EntropyDraw`), with `SecretMaterialKind::ALL`, total snake-case
//!   canonical spelling `SecretMaterialKind::name`, distinct nonzero discriminant tag
//!   `SecretMaterialKind::tag` (`1_u8..=16_u8`), and deterministic custody mapping
//!   `SecretMaterialKind::custody_class`.
//! - Closed bounded form descriptor `SecretFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`,
//!   `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) declaring one variant per `SecretMaterialKind`,
//!   each carrying `declared_byte_length: usize` bounded on wrapper construction to
//!   `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]` (`MIN_SECRET_BYTE_LENGTH = 1` so empty
//!   buffers carrying zero secret material are refused, `MAX_SECRET_BYTE_LENGTH = 8_388_608` so
//!   multi-megabyte post-quantum lattice trapdoor and witness secrets fit within a bounded
//!   per-wrapper heap allocation ceiling), with `SecretFormDescriptor::material_kind`,
//!   `SecretFormDescriptor::custody_class`, and `SecretFormDescriptor::declared_byte_length`.
//! - Owned wrapper `SecretWrapper` holding its closed `SecretFormDescriptor` alongside private
//!   heap-allocated secret bytes (`Vec<u8>`, never `Copy`, never reference-shared via `Arc` or
//!   `Rc`), constructed exclusively through
//!   `SecretWrapper::try_new(params: SecretWrapperConstructorParams) -> SecretWrapperReturn`
//!   (`Result<SecretWrapper, SecretWrapperError>`).
//! - Controlled in-place borrows via `SecretWrapper::expose_secret_bytes(&self) -> &[u8]` for
//!   in-memory cryptographic and receipt-decoder operations and
//!   `SecretWrapper::expose_for_custody(&self) -> SecretCustodyBytesReturn<'_>`
//!   (`Result<&[u8], SecretWrapperError>`) refusing persistent or at-rest custody access on
//!   `SecretCustodyClass::MemoryOnly` secrets (preventing persistence of decrypted credentials,
//!   piece-group keys, and ephemeral runtime secrets or conflation with identity custody material).
//! - Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting via
//!   `SecretWrapper::keyed_digest(&self, params: KeyedDigestParams<'_>) -> KeyedDigestReturn`
//!   (`Result<KeyedDigest, SecretWrapperError>`) producing a `64`-byte
//!   (`KEYED_DIGEST_BYTE_LENGTH = 64`) `KeyedDigest` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`,
//!   `PartialOrd`, `Ord`, `Hash`) over `KeyedDigestParams` without copying or exposing raw secret
//!   bytes: `digest_key: &[u8]` is bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`
//!   (`MAX_DIGEST_KEY_BYTE_LENGTH = 1024`, accommodating 512-bit and composite PRF keys while
//!   bounding sponge key intake), `customization: &[u8]` to
//!   `1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH = 256`,
//!   requiring explicit domain separation within bounded `NIST SP 800-185` customization-string
//!   overhead), and `context: &[u8]` to `0..=MAX_DIGEST_CONTEXT_BYTE_LENGTH`
//!   (`MAX_DIGEST_CONTEXT_BYTE_LENGTH = 65_536`, bounding per-call public transcript sponge
//!   absorption).
//! - Secret-free typed error `SecretWrapperError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`,
//!   `Display`, `std::error::Error`, `Send + Sync + 'static`) enumerating
//!   `ZeroDeclaredByteLength`,
//!   `DeclaredByteLengthExceedsMaximum { declared_byte_length: usize, max_byte_length: usize }`,
//!   `ByteLengthMismatch { declared_byte_length: usize, actual_byte_length: usize }`,
//!   `MemoryOnlySecretPersistenceRefused { material_kind: SecretMaterialKind }`, `EmptyDigestKey`,
//!   `DigestKeyExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`,
//!   `EmptyDigestCustomization`,
//!   `DigestCustomizationExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`,
//!   and `DigestContextExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`.
//! - Form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` implementations on
//!   `SecretWrapper`, `Drop` and `zeroize::ZeroizeOnDrop` scrubbing private secret bytes in place
//!   on every exit path, `#[cfg(any(test, feature = "test-support"))]`
//!   `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` over form descriptor and secret content, and
//!   `#[cfg(any(test, feature = "test-support"))]` builders
//!   (`SecretWrapperConstructorParamsOverrides`, `build_secret_wrapper_constructor_params`,
//!   `build_secret_wrapper`, `KeyedDigestParamsOverrides`, `build_keyed_digest_params`,
//!   `KeyedDigestOverrides`, `build_keyed_digest`).
//!
//! Requirements:
//! - `CR-07`
//! - `IW-04`
//!
//! Branches (`SecretCustodyClass`, `SecretMaterialKind`, and `SecretFormDescriptor` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `SecretCustodyClass::ALL` and `SecretMaterialKind::ALL` are inspected across
//!   adjacent pairs and `BTreeSet` insertion, and `SecretFormDescriptor` instances are compared
//!   across distinct variants and distinct `declared_byte_length` parameters.
//!   Decision: derived `Ord` ranks every parameterless variant in strictly ascending `ALL` and
//!   `tag` order (`1_u8..=N_u8`) and orders `SecretFormDescriptor` deterministically by variant
//!   then `declared_byte_length`.
//!   Dependency: `Ord::cmp`, `SecretCustodyClass::tag`, and `SecretMaterialKind::tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags
//!   and deterministic descriptor ordering.
//!
//! Branches (`SecretCustodyClass::name`):
//! - `BRANCH-CUSTODY-CLASS-SPELLING`:
//!   Condition: `self` is any closed `SecretCustodyClass` variant (`CustodyProtected` or
//!   `MemoryOnly`).
//!   Decision: exhaustive `match` maps `CustodyProtected` to `"custody_protected"` and
//!   `MemoryOnly` to `"memory_only"`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SecretCustodyClass::tag`):
//! - `BRANCH-CUSTODY-CLASS-TAG`:
//!   Condition: `self` is any closed `SecretCustodyClass` variant (`CustodyProtected` or
//!   `MemoryOnly`).
//!   Decision: exhaustive `match` maps `CustodyProtected` to `1_u8` and `MemoryOnly` to `2_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`SecretMaterialKind::name`):
//! - `BRANCH-MATERIAL-KIND-SPELLING`:
//!   Condition: `self` is any closed `SecretMaterialKind` variant.
//!   Decision: exhaustive `match` maps each of the 16 variants to its distinct canonical
//!   snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` identifier spelling.
//!
//! Branches (`SecretMaterialKind::tag`):
//! - `BRANCH-MATERIAL-KIND-TAG`:
//!   Condition: `self` is any closed `SecretMaterialKind` variant.
//!   Decision: exhaustive `match` maps each of the 16 variants to its distinct nonzero `u8`
//!   framing tag in `1_u8..=16_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `u8` framing tag.
//!
//! Branches (`SecretMaterialKind::custody_class`):
//! - `BRANCH-MATERIAL-KIND-CUSTODY-PROTECTED`:
//!   Condition: `self` is `IdentitySigningKey`, `PostQuantumAnchorKey`, `RecipientEnvelopeSecret`,
//!   `IssuanceSecret`, `HolderSeed`, `PublisherDerivationSeed`, or `WrappingKey`.
//!   Decision: exhaustive `match` classifies identity, post-quantum anchor, recipient envelope,
//!   issuance, seed, and wrapping secret kinds as eligible for encrypted custody persistence.
//!   Dependency: none.
//!   Outcome: returns `SecretCustodyClass::CustodyProtected`.
//! - `BRANCH-MATERIAL-KIND-MEMORY-ONLY`:
//!   Condition: `self` is `DecryptedCredential`, `PieceGroupKey`, `VerificationSecret`,
//!   `CipherState`, `EphemeralPairingSecret`, `TrapdoorSetupIntermediate`, `ProtocolWitness`,
//!   `DerivedKeyMaterial`, or `EntropyDraw`.
//!   Decision: exhaustive `match` classifies decrypt-capable credentials, piece-group keys,
//!   verification secrets, cipher state, pairing ephemera, trapdoor setup intermediates, protocol
//!   witnesses, transient KDF outputs, and entropy draws as memory-only material forbidden from
//!   persistent custody.
//!   Dependency: none.
//!   Outcome: returns `SecretCustodyClass::MemoryOnly`.
//!
//! Branches (`SecretFormDescriptor::material_kind`):
//! - `BRANCH-FORM-DESCRIPTOR-MATERIAL-KIND`:
//!   Condition: `self` is any closed `SecretFormDescriptor` variant.
//!   Decision: exhaustive `match` maps the form descriptor variant to its corresponding
//!   `SecretMaterialKind` identifier.
//!   Dependency: none.
//!   Outcome: returns the matching `SecretMaterialKind`.
//!
//! Branches (`SecretFormDescriptor::custody_class`):
//! - `BRANCH-FORM-DESCRIPTOR-CUSTODY-CLASS`:
//!   Condition: `self` is any closed `SecretFormDescriptor` variant.
//!   Decision: delegates custody classification to `SecretMaterialKind::custody_class` over
//!   `self.material_kind()`.
//!   Dependency: `SecretMaterialKind::custody_class`.
//!   Outcome: returns `SecretCustodyClass::CustodyProtected` or `SecretCustodyClass::MemoryOnly`
//!   for the descriptor's material kind.
//!
//! Branches (`SecretFormDescriptor::declared_byte_length`):
//! - `BRANCH-FORM-DESCRIPTOR-DECLARED-BYTE-LENGTH`:
//!   Condition: `self` is any closed `SecretFormDescriptor` variant.
//!   Decision: exhaustive `match` extracts the variant's `declared_byte_length` value.
//!   Dependency: none.
//!   Outcome: returns `declared_byte_length: usize`.
//!
//! Branches (`SecretFormDescriptor::fmt` for `std::fmt::Display`):
//! - `BRANCH-FORM-DESCRIPTOR-DISPLAY`:
//!   Condition: `SecretFormDescriptor` formatted through `std::fmt::Display`.
//!   Decision: formats `<material_kind>:<custody_class>:<declared_byte_length>B` from
//!   `self.material_kind().name()`, `self.custody_class().name()`, and
//!   `self.declared_byte_length()`.
//!   Dependency: `SecretMaterialKind::name`, `SecretCustodyClass::name`, and
//!   `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the canonical form-descriptor summary and returns `std::fmt::Result`.
//!
//! Branches (`SecretWrapper::try_new`):
//! - `BRANCH-TRY-NEW-ZERO-DECLARED-LENGTH`:
//!   Condition: `params.form_descriptor.declared_byte_length() == 0`.
//!   Decision: rejects zero-width form descriptor below `MIN_SECRET_BYTE_LENGTH` (`1`) and scrubs
//!   `params.secret_bytes` in place prior to error return.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.secret_bytes` and returns
//!   `Err(SecretWrapperError::ZeroDeclaredByteLength)`.
//! - `BRANCH-TRY-NEW-DECLARED-LENGTH-EXCEEDS-MAXIMUM`:
//!   Condition: `params.form_descriptor.declared_byte_length() > MAX_SECRET_BYTE_LENGTH`
//!   (`8_388_608`).
//!   Decision: rejects form descriptor exceeding `MAX_SECRET_BYTE_LENGTH` and scrubs
//!   `params.secret_bytes` in place prior to error return.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.secret_bytes` and returns
//!   `Err(SecretWrapperError::DeclaredByteLengthExceedsMaximum { declared_byte_length, max_byte_length: MAX_SECRET_BYTE_LENGTH })`.
//! - `BRANCH-TRY-NEW-BYTE-LENGTH-MISMATCH`:
//!   Condition: `params.form_descriptor.declared_byte_length()` lies within
//!   `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]` and
//!   `params.secret_bytes.len() != params.form_descriptor.declared_byte_length()`.
//!   Decision: rejects payload whose actual byte length disagrees with `declared_byte_length` and
//!   scrubs `params.secret_bytes` in place prior to error return.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `params.secret_bytes` and returns
//!   `Err(SecretWrapperError::ByteLengthMismatch { declared_byte_length, actual_byte_length })`.
//! - `BRANCH-TRY-NEW-VALID`:
//!   Condition: `params.form_descriptor.declared_byte_length()` lies within
//!   `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]` and
//!   `params.secret_bytes.len() == params.form_descriptor.declared_byte_length()`.
//!   Decision: admits `params.form_descriptor` and moves `params.secret_bytes` directly into
//!   private zeroize-on-drop custody without copying the heap allocation.
//!   Dependency: none.
//!   Outcome: returns `Ok(SecretWrapper)` holding `form_descriptor` and private secret bytes.
//!
//! Branches (`SecretWrapper::form_descriptor`):
//! - `BRANCH-INSPECT-FORM-DESCRIPTOR`:
//!   Condition: `SecretWrapper` borrowed by shared reference.
//!   Decision: reads `form_descriptor` without touching private secret bytes.
//!   Dependency: none.
//!   Outcome: returns `SecretFormDescriptor` by value.
//!
//! Branches (`SecretWrapper::expose_secret_bytes`):
//! - `BRANCH-EXPOSE-SECRET-BYTES-BORROW`:
//!   Condition: `SecretWrapper` borrowed by shared reference for in-memory cryptographic or
//!   receipt-decoder evaluation.
//!   Decision: borrows the private secret byte slice in place with zero heap allocation and zero
//!   byte copy.
//!   Dependency: none.
//!   Outcome: returns `&[u8]` of exact length `self.form_descriptor().declared_byte_length()`.
//!
//! Branches (`SecretWrapper::expose_for_custody`):
//! - `BRANCH-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY`:
//!   Condition: `self.form_descriptor().custody_class()` equals `SecretCustodyClass::MemoryOnly`.
//!   Decision: refuses persistent or at-rest custody exposure for memory-only material (including
//!   `DecryptedCredential` and `PieceGroupKey`) so decrypt-capable and ephemeral secrets are never
//!   persisted or conflated with identity custody material.
//!   Dependency: `SecretFormDescriptor::custody_class`.
//!   Outcome: returns
//!   `Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused { material_kind: self.form_descriptor().material_kind() })`
//!   without exposing secret bytes.
//! - `BRANCH-EXPOSE-FOR-CUSTODY-ADMITTED`:
//!   Condition: `self.form_descriptor().custody_class()` equals
//!   `SecretCustodyClass::CustodyProtected`.
//!   Decision: admits custody-protected secret material for encrypted custody persistence and
//!   borrows the private secret byte slice in place without copying.
//!   Dependency: `SecretFormDescriptor::custody_class`.
//!   Outcome: returns `Ok(&[u8])` borrowing the private secret bytes.
//!
//! Branches (`SecretWrapper::keyed_digest`):
//! - `BRANCH-KEYED-DIGEST-EMPTY-KEY`:
//!   Condition: `params.digest_key.is_empty()`.
//!   Decision: refuses unkeyed fingerprinting before sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(SecretWrapperError::EmptyDigestKey)` without exposing secret bytes.
//! - `BRANCH-KEYED-DIGEST-KEY-EXCEEDS-MAXIMUM`:
//!   Condition: `params.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH` (`1024`).
//!   Decision: refuses oversized digest key exceeding `MAX_DIGEST_KEY_BYTE_LENGTH` before sponge
//!   initialization.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(SecretWrapperError::DigestKeyExceedsMaximum { actual_byte_length: params.digest_key.len(), max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH })`.
//! - `BRANCH-KEYED-DIGEST-EMPTY-CUSTOMIZATION`:
//!   Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]` and
//!   `params.customization.is_empty()`.
//!   Decision: refuses un-domain-separated `KMAC256` fingerprinting before sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(SecretWrapperError::EmptyDigestCustomization)`.
//! - `BRANCH-KEYED-DIGEST-CUSTOMIZATION-EXCEEDS-MAXIMUM`:
//!   Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]` and
//!   `params.customization.len() > MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`256`).
//!   Decision: refuses customization domain tag exceeding `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`
//!   before sponge initialization.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(SecretWrapperError::DigestCustomizationExceedsMaximum { actual_byte_length: params.customization.len(), max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH })`.
//! - `BRANCH-KEYED-DIGEST-CONTEXT-EXCEEDS-MAXIMUM`:
//!   Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]`,
//!   `params.customization.len()` lies within `[1, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH]`, and
//!   `params.context.len() > MAX_DIGEST_CONTEXT_BYTE_LENGTH` (`65_536`).
//!   Decision: refuses oversized public transcript context exceeding
//!   `MAX_DIGEST_CONTEXT_BYTE_LENGTH` before sponge initialization.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(SecretWrapperError::DigestContextExceedsMaximum { actual_byte_length: params.context.len(), max_byte_length: MAX_DIGEST_CONTEXT_BYTE_LENGTH })`.
//! - `BRANCH-KEYED-DIGEST-SUCCESS`:
//!   Condition: `params.digest_key.len()` lies within `[1, MAX_DIGEST_KEY_BYTE_LENGTH]`,
//!   `params.customization.len()` lies within `[1, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH]`, and
//!   `params.context.len() <= MAX_DIGEST_CONTEXT_BYTE_LENGTH`.
//!   Decision: feeds `tiny_keccak::Kmac::v256(params.digest_key, params.customization)` with the
//!   injective frame `[material_kind.tag(), custody_class.tag()]`,
//!   `u32::try_from(declared_byte_length)` little-endian bytes,
//!   `u32::try_from(params.context.len())` little-endian bytes, `params.context`, and the borrowed
//!   private secret byte slice (prefixing fixed-width classification tags and `u32` lengths so
//!   distinct secret classifications and `context`/`secret_bytes` boundaries cannot collide while
//!   streaming directly without an intermediate copy buffer), finalizing a `64`-byte
//!   `NIST SP 800-185` `KMAC256` digest without copying or exposing raw secret bytes.
//!   Dependency: `tiny_keccak::Kmac::v256` and `tiny_keccak::Hasher` (`update`, `finalize`).
//!   Outcome: returns `Ok(KeyedDigest)` carrying `bytes: [u8; KEYED_DIGEST_BYTE_LENGTH]`.
//!
//! Branches (`SecretWrapper::fmt` for `std::fmt::Debug`):
//! - `BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY`:
//!   Condition: `SecretWrapper` formatted via `std::fmt::Debug` (including inside product
//!   wrappers, error values, or direct workspace instrumentation).
//!   Decision: emits struct diagnostic output containing `form_descriptor` alone and never reads,
//!   encodes, summarizes, or formats any byte of the private secret buffer.
//!   Dependency: `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes the form-descriptor-only `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`SecretWrapper::fmt` for `std::fmt::Display`):
//! - `BRANCH-DISPLAY-FORM-DESCRIPTOR-ONLY`:
//!   Condition: `SecretWrapper` formatted via `std::fmt::Display`.
//!   Decision: formats `SecretWrapper(<form_descriptor>)` delegating exclusively to
//!   `SecretFormDescriptor`'s `Display` output and never reads or emits any byte of the private
//!   secret buffer.
//!   Dependency: `SecretFormDescriptor::fmt` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the form-descriptor-only `Display` output and returns `std::fmt::Result`.
//!
//! Branches (`SecretWrapper::clone`):
//! - `BRANCH-CLONE-INDEPENDENT-ZEROIZING-CUSTODY`:
//!   Condition: multi-use `SecretWrapper` duplicated via `Clone::clone`.
//!   Decision: copies `form_descriptor` and allocates an independent private `Vec<u8>` buffer
//!   under its own `Drop` zeroization custody without reference-sharing (`Arc` or `Rc`).
//!   Dependency: none.
//!   Outcome: returns an independent `SecretWrapper` whose private buffer zeroizes on drop.
//!
//! Branches (`SecretWrapper::drop`):
//! - `BRANCH-DROP-ZEROIZES-SECRET-BYTES`:
//!   Condition: `SecretWrapper` drops at scope exit, interval-end purge, cancellation,
//!   replacement, or error unwind.
//!   Decision: overwrites every byte of the private secret buffer in place with `0_u8` prior to
//!   releasing heap memory.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: leaves zero residual secret bytes in the wrapper's buffer before deallocation.
//!
//! Branches (`SecretWrapperError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `SecretWrapperError` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats the bound violation or persistence-refusal message from
//!   non-secret length bounds or `SecretMaterialKind::name` alone.
//!   Dependency: `SecretMaterialKind::name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`SecretWrapper::ct_eq` and `SecretWrapper::eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-CT-EQ-MATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry
//!   identical `SecretFormDescriptor` values (`SecretMaterialKind` tag, `SecretCustodyClass` tag,
//!   and `declared_byte_length`) and identical secret byte slices.
//!   Decision: combines constant-time tag comparisons with constant-time byte-slice comparison
//!   over the full private buffers without early data-dependent branching, and `PartialEq::eq`
//!   converts the resulting `subtle::Choice` via `bool::from`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-TEST-CT-EQ-MISMATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in
//!   `SecretFormDescriptor` (`SecretMaterialKind` or `declared_byte_length`) or in any secret byte
//!   position.
//!   Decision: combines constant-time tag comparisons with constant-time byte-slice comparison
//!   across both wrappers, yielding a zero `subtle::Choice` whenever either descriptor or content
//!   differs, and `PartialEq::eq` converts that `subtle::Choice` via `bool::from`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns
//!   `false`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_construction_and_custody;
#[cfg(test)]
mod test_digest_and_lifecycle;

use tiny_keccak::{Hasher, Kmac};
use zeroize::Zeroize;

pub use self::interface::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, KeyedDigestReturn,
    MAX_DIGEST_CONTEXT_BYTE_LENGTH, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
    MAX_DIGEST_KEY_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH,
    SecretCustodyBytesReturn, SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError, SecretWrapperReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    KeyedDigestOverrides, KeyedDigestParamsOverrides, SecretWrapperConstructorParamsOverrides,
    build_keyed_digest, build_keyed_digest_params, build_secret_wrapper,
    build_secret_wrapper_constructor_params,
};

impl SecretCustodyClass {
    /// All closed [`SecretCustodyClass`] variants in canonical ascending `tag` and `Ord` order.
    pub const ALL: [Self; 2] = [Self::CustodyProtected, Self::MemoryOnly];

    /// Returns the total canonical snake-case spelling for this custody class.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CustodyProtected => "custody_protected",
            Self::MemoryOnly => "memory_only",
        }
    }

    /// Returns the distinct nonzero `u8` injective framing tag for this custody class.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::CustodyProtected => 1_u8,
            Self::MemoryOnly => 2_u8,
        }
    }
}

impl SecretMaterialKind {
    /// All closed [`SecretMaterialKind`] variants in canonical ascending `tag` (`1_u8..=16_u8`) and `Ord` order.
    pub const ALL: [Self; 16] = [
        Self::IdentitySigningKey,
        Self::PostQuantumAnchorKey,
        Self::RecipientEnvelopeSecret,
        Self::IssuanceSecret,
        Self::HolderSeed,
        Self::PublisherDerivationSeed,
        Self::WrappingKey,
        Self::DecryptedCredential,
        Self::PieceGroupKey,
        Self::VerificationSecret,
        Self::CipherState,
        Self::EphemeralPairingSecret,
        Self::TrapdoorSetupIntermediate,
        Self::ProtocolWitness,
        Self::DerivedKeyMaterial,
        Self::EntropyDraw,
    ];

    /// Returns the total canonical snake-case spelling for this secret material kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdentitySigningKey => "identity_signing_key",
            Self::PostQuantumAnchorKey => "post_quantum_anchor_key",
            Self::RecipientEnvelopeSecret => "recipient_envelope_secret",
            Self::IssuanceSecret => "issuance_secret",
            Self::HolderSeed => "holder_seed",
            Self::PublisherDerivationSeed => "publisher_derivation_seed",
            Self::WrappingKey => "wrapping_key",
            Self::DecryptedCredential => "decrypted_credential",
            Self::PieceGroupKey => "piece_group_key",
            Self::VerificationSecret => "verification_secret",
            Self::CipherState => "cipher_state",
            Self::EphemeralPairingSecret => "ephemeral_pairing_secret",
            Self::TrapdoorSetupIntermediate => "trapdoor_setup_intermediate",
            Self::ProtocolWitness => "protocol_witness",
            Self::DerivedKeyMaterial => "derived_key_material",
            Self::EntropyDraw => "entropy_draw",
        }
    }

    /// Returns the distinct nonzero `u8` injective framing tag (`1_u8..=16_u8`) for this secret material kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::IdentitySigningKey => 1_u8,
            Self::PostQuantumAnchorKey => 2_u8,
            Self::RecipientEnvelopeSecret => 3_u8,
            Self::IssuanceSecret => 4_u8,
            Self::HolderSeed => 5_u8,
            Self::PublisherDerivationSeed => 6_u8,
            Self::WrappingKey => 7_u8,
            Self::DecryptedCredential => 8_u8,
            Self::PieceGroupKey => 9_u8,
            Self::VerificationSecret => 10_u8,
            Self::CipherState => 11_u8,
            Self::EphemeralPairingSecret => 12_u8,
            Self::TrapdoorSetupIntermediate => 13_u8,
            Self::ProtocolWitness => 14_u8,
            Self::DerivedKeyMaterial => 15_u8,
            Self::EntropyDraw => 16_u8,
        }
    }

    /// Classifies whether this secret material kind is eligible for encrypted custody persistence or strictly memory-only.
    #[must_use]
    pub const fn custody_class(self) -> SecretCustodyClass {
        match self {
            Self::IdentitySigningKey
            | Self::PostQuantumAnchorKey
            | Self::RecipientEnvelopeSecret
            | Self::IssuanceSecret
            | Self::HolderSeed
            | Self::PublisherDerivationSeed
            | Self::WrappingKey => SecretCustodyClass::CustodyProtected,
            Self::DecryptedCredential
            | Self::PieceGroupKey
            | Self::VerificationSecret
            | Self::CipherState
            | Self::EphemeralPairingSecret
            | Self::TrapdoorSetupIntermediate
            | Self::ProtocolWitness
            | Self::DerivedKeyMaterial
            | Self::EntropyDraw => SecretCustodyClass::MemoryOnly,
        }
    }
}

impl SecretFormDescriptor {
    /// Returns the [`SecretMaterialKind`] identifier corresponding to this form descriptor variant.
    #[must_use]
    pub const fn material_kind(self) -> SecretMaterialKind {
        match self {
            Self::IdentitySigningKey { .. } => SecretMaterialKind::IdentitySigningKey,
            Self::PostQuantumAnchorKey { .. } => SecretMaterialKind::PostQuantumAnchorKey,
            Self::RecipientEnvelopeSecret { .. } => SecretMaterialKind::RecipientEnvelopeSecret,
            Self::IssuanceSecret { .. } => SecretMaterialKind::IssuanceSecret,
            Self::HolderSeed { .. } => SecretMaterialKind::HolderSeed,
            Self::PublisherDerivationSeed { .. } => SecretMaterialKind::PublisherDerivationSeed,
            Self::WrappingKey { .. } => SecretMaterialKind::WrappingKey,
            Self::DecryptedCredential { .. } => SecretMaterialKind::DecryptedCredential,
            Self::PieceGroupKey { .. } => SecretMaterialKind::PieceGroupKey,
            Self::VerificationSecret { .. } => SecretMaterialKind::VerificationSecret,
            Self::CipherState { .. } => SecretMaterialKind::CipherState,
            Self::EphemeralPairingSecret { .. } => SecretMaterialKind::EphemeralPairingSecret,
            Self::TrapdoorSetupIntermediate { .. } => SecretMaterialKind::TrapdoorSetupIntermediate,
            Self::ProtocolWitness { .. } => SecretMaterialKind::ProtocolWitness,
            Self::DerivedKeyMaterial { .. } => SecretMaterialKind::DerivedKeyMaterial,
            Self::EntropyDraw { .. } => SecretMaterialKind::EntropyDraw,
        }
    }

    /// Returns the [`SecretCustodyClass`] governing persistence eligibility for this form descriptor.
    #[must_use]
    pub const fn custody_class(self) -> SecretCustodyClass {
        self.material_kind().custody_class()
    }

    /// Extracts the `declared_byte_length` carried by this form descriptor variant.
    #[must_use]
    pub const fn declared_byte_length(self) -> usize {
        match self {
            Self::IdentitySigningKey {
                declared_byte_length,
            }
            | Self::PostQuantumAnchorKey {
                declared_byte_length,
            }
            | Self::RecipientEnvelopeSecret {
                declared_byte_length,
            }
            | Self::IssuanceSecret {
                declared_byte_length,
            }
            | Self::HolderSeed {
                declared_byte_length,
            }
            | Self::PublisherDerivationSeed {
                declared_byte_length,
            }
            | Self::WrappingKey {
                declared_byte_length,
            }
            | Self::DecryptedCredential {
                declared_byte_length,
            }
            | Self::PieceGroupKey {
                declared_byte_length,
            }
            | Self::VerificationSecret {
                declared_byte_length,
            }
            | Self::CipherState {
                declared_byte_length,
            }
            | Self::EphemeralPairingSecret {
                declared_byte_length,
            }
            | Self::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
            | Self::ProtocolWitness {
                declared_byte_length,
            }
            | Self::DerivedKeyMaterial {
                declared_byte_length,
            }
            | Self::EntropyDraw {
                declared_byte_length,
            } => declared_byte_length,
        }
    }
}

impl std::fmt::Display for SecretFormDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}B",
            self.material_kind().name(),
            self.custody_class().name(),
            self.declared_byte_length()
        )
    }
}

impl SecretWrapper {
    /// Validates `params` bounds and moves `params.secret_bytes` into zeroize-on-drop custody, scrubbing `params.secret_bytes` in place on any refusal.
    pub fn try_new(mut params: SecretWrapperConstructorParams) -> SecretWrapperReturn {
        let declared_byte_length = params.form_descriptor.declared_byte_length();
        if declared_byte_length == 0 {
            params.secret_bytes.as_mut_slice().zeroize();
            #[cfg(test)]
            test::observe_scrubbed_slice(&params.secret_bytes);
            params.secret_bytes.zeroize();
            return Err(SecretWrapperError::ZeroDeclaredByteLength);
        }
        if declared_byte_length > MAX_SECRET_BYTE_LENGTH {
            params.secret_bytes.as_mut_slice().zeroize();
            #[cfg(test)]
            test::observe_scrubbed_slice(&params.secret_bytes);
            params.secret_bytes.zeroize();
            return Err(SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            });
        }
        let actual_byte_length = params.secret_bytes.len();
        if actual_byte_length != declared_byte_length {
            params.secret_bytes.as_mut_slice().zeroize();
            #[cfg(test)]
            test::observe_scrubbed_slice(&params.secret_bytes);
            params.secret_bytes.zeroize();
            return Err(SecretWrapperError::ByteLengthMismatch {
                declared_byte_length,
                actual_byte_length,
            });
        }
        Ok(Self {
            form_descriptor: params.form_descriptor,
            secret_bytes: params.secret_bytes,
        })
    }

    /// Returns this wrapper's closed [`SecretFormDescriptor`] without touching private secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SecretFormDescriptor {
        self.form_descriptor
    }

    /// Borrows the private secret byte slice in place for in-memory cryptographic or receipt-decoder operations.
    #[must_use]
    pub fn expose_secret_bytes(&self) -> &[u8] {
        &self.secret_bytes
    }

    /// Borrows the private secret byte slice for encrypted at-rest custody persistence, refusing [`SecretCustodyClass::MemoryOnly`] material.
    pub fn expose_for_custody(&self) -> SecretCustodyBytesReturn<'_> {
        match self.form_descriptor.custody_class() {
            SecretCustodyClass::MemoryOnly => {
                Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: self.form_descriptor.material_kind(),
                })
            }
            SecretCustodyClass::CustodyProtected => Ok(&self.secret_bytes),
        }
    }

    /// Computes a `64`-byte domain-separated `NIST SP 800-185` `KMAC256` [`KeyedDigest`] over injective form framing, context, and private secret bytes.
    pub fn keyed_digest(&self, params: KeyedDigestParams<'_>) -> KeyedDigestReturn {
        if params.digest_key.is_empty() {
            return Err(SecretWrapperError::EmptyDigestKey);
        }
        if params.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH {
            return Err(SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: params.digest_key.len(),
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            });
        }
        if params.customization.is_empty() {
            return Err(SecretWrapperError::EmptyDigestCustomization);
        }
        if params.customization.len() > MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH {
            return Err(SecretWrapperError::DigestCustomizationExceedsMaximum {
                actual_byte_length: params.customization.len(),
                max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
            });
        }
        if params.context.len() > MAX_DIGEST_CONTEXT_BYTE_LENGTH {
            return Err(SecretWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: params.context.len(),
                max_byte_length: MAX_DIGEST_CONTEXT_BYTE_LENGTH,
            });
        }
        let declared_byte_length = self.form_descriptor.declared_byte_length();
        let Ok(declared_len_u32) = u32::try_from(declared_byte_length) else {
            return Err(SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            });
        };
        let Ok(context_len_u32) = u32::try_from(params.context.len()) else {
            return Err(SecretWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: params.context.len(),
                max_byte_length: MAX_DIGEST_CONTEXT_BYTE_LENGTH,
            });
        };

        let mut kmac = Kmac::v256(params.digest_key, params.customization);
        kmac.update(&[
            self.form_descriptor.material_kind().tag(),
            self.form_descriptor.custody_class().tag(),
        ]);
        kmac.update(&declared_len_u32.to_le_bytes());
        kmac.update(&context_len_u32.to_le_bytes());
        kmac.update(params.context);
        kmac.update(&self.secret_bytes);

        let mut bytes = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
        kmac.finalize(&mut bytes);
        Ok(KeyedDigest { bytes })
    }
}

impl std::fmt::Debug for SecretWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretWrapper")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl std::fmt::Display for SecretWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretWrapper({})", self.form_descriptor)
    }
}

impl Clone for SecretWrapper {
    fn clone(&self) -> Self {
        Self {
            form_descriptor: self.form_descriptor,
            secret_bytes: self.secret_bytes.clone(),
        }
    }
}

impl Drop for SecretWrapper {
    fn drop(&mut self) {
        self.secret_bytes.as_mut_slice().zeroize();
        #[cfg(test)]
        test::observe_scrubbed_slice(&self.secret_bytes);
        self.secret_bytes.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for SecretWrapper {}

impl std::fmt::Display for SecretWrapperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroDeclaredByteLength => write!(
                f,
                "secret form descriptor declared byte length must be at least {MIN_SECRET_BYTE_LENGTH}"
            ),
            Self::DeclaredByteLengthExceedsMaximum {
                declared_byte_length,
                max_byte_length,
            } => write!(
                f,
                "secret form descriptor declared byte length {declared_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ByteLengthMismatch {
                declared_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "secret byte length {actual_byte_length} does not match declared byte length {declared_byte_length}"
            ),
            Self::MemoryOnlySecretPersistenceRefused { material_kind } => write!(
                f,
                "memory-only secret material kind {} cannot be exposed for persistent custody",
                material_kind.name()
            ),
            Self::EmptyDigestKey => write!(f, "keyed digest key must not be empty"),
            Self::DigestKeyExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "keyed digest key byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::EmptyDigestCustomization => {
                write!(f, "keyed digest customization domain tag must not be empty")
            }
            Self::DigestCustomizationExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "keyed digest customization byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::DigestContextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "keyed digest context byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
        }
    }
}

impl std::error::Error for SecretWrapperError {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SecretWrapper {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let material_match = self
            .form_descriptor
            .material_kind()
            .tag()
            .ct_eq(&other.form_descriptor.material_kind().tag());
        let custody_match = self
            .form_descriptor
            .custody_class()
            .tag()
            .ct_eq(&other.form_descriptor.custody_class().tag());
        let length_match = self
            .form_descriptor
            .declared_byte_length()
            .ct_eq(&other.form_descriptor.declared_byte_length());
        let bytes_match = self
            .secret_bytes
            .as_slice()
            .ct_eq(other.secret_bytes.as_slice());
        material_match & custody_match & length_match & bytes_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SecretWrapper {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SecretWrapper {}
