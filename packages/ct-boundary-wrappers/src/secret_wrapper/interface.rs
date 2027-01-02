//! Public boundary types, closed secret form descriptors, keyed-digest types, constants, and typed error surface for [`super`].

/// Minimum declared and actual secret payload length in bytes (`1`).
pub const MIN_SECRET_BYTE_LENGTH: usize = 1;

/// Maximum declared and actual secret payload length in bytes (`8_388_608`, 8 MiB).
pub const MAX_SECRET_BYTE_LENGTH: usize = 8_388_608;

/// Fixed output length in bytes of a `NIST SP 800-185` `KMAC256` [`KeyedDigest`] (`64`).
pub const KEYED_DIGEST_BYTE_LENGTH: usize = 64;

/// Maximum byte length of [`KeyedDigestParams::digest_key`] (`1024`).
pub const MAX_DIGEST_KEY_BYTE_LENGTH: usize = 1024;

/// Maximum byte length of [`KeyedDigestParams::customization`] (`256`).
pub const MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH: usize = 256;

/// Maximum byte length of [`KeyedDigestParams::context`] (`65_536`, 64 KiB).
pub const MAX_DIGEST_CONTEXT_BYTE_LENGTH: usize = 65_536;

/// Closed persistence custody classification for secret material held in a [`SecretWrapper`].
///
/// # Examples
///
/// ```
/// // Covers: CR-07, BRANCH-CUSTODY-CLASS-SPELLING
/// // Contract: SecretCustodyClass::name maps CustodyProtected and MemoryOnly to canonical snake-case spellings.
/// // Arrange: both closed SecretCustodyClass variants.
/// // Act: read canonical spellings via SecretCustodyClass::name.
/// // Assert: CustodyProtected maps to "custody_protected" and MemoryOnly maps to "memory_only".
/// use ct_boundary_wrappers::secret_wrapper::SecretCustodyClass;
///
/// // Arrange
/// let protected = SecretCustodyClass::CustodyProtected;
/// let memory_only = SecretCustodyClass::MemoryOnly;
///
/// // Act
/// let protected_name = protected.name();
/// let memory_only_name = memory_only.name();
///
/// // Assert
/// assert_eq!(protected_name, "custody_protected");
/// assert_eq!(memory_only_name, "memory_only");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretCustodyClass {
    /// Material eligible for encrypted at-rest custody persistence through [`SecretWrapper::expose_for_custody`].
    CustodyProtected,
    /// Material confined strictly to process memory and refused by [`SecretWrapper::expose_for_custody`].
    MemoryOnly,
}

/// Closed identifier enumerating every secret material kind governed by [`SecretWrapper`].
///
/// # Examples
///
/// ```
/// // Covers: CR-07, BRANCH-MATERIAL-KIND-CUSTODY-PROTECTED
/// // Contract: custody-eligible secret material kinds classify as SecretCustodyClass::CustodyProtected.
/// // Arrange: SecretMaterialKind::IdentitySigningKey.
/// // Act: classify custody eligibility via SecretMaterialKind::custody_class.
/// // Assert: returns SecretCustodyClass::CustodyProtected.
/// use ct_boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
///
/// // Arrange
/// let kind = SecretMaterialKind::IdentitySigningKey;
///
/// // Act
/// let class = kind.custody_class();
///
/// // Assert
/// assert_eq!(class, SecretCustodyClass::CustodyProtected);
/// ```
///
/// ```
/// // Covers: CR-07, BRANCH-MATERIAL-KIND-MEMORY-ONLY
/// // Contract: decrypt-capable and ephemeral secret material kinds classify as SecretCustodyClass::MemoryOnly.
/// // Arrange: SecretMaterialKind::DecryptedCredential and SecretMaterialKind::PieceGroupKey.
/// // Act: classify custody eligibility via SecretMaterialKind::custody_class.
/// // Assert: both return SecretCustodyClass::MemoryOnly.
/// use ct_boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
///
/// // Arrange
/// let credential_kind = SecretMaterialKind::DecryptedCredential;
/// let piece_key_kind = SecretMaterialKind::PieceGroupKey;
///
/// // Act
/// let credential_class = credential_kind.custody_class();
/// let piece_key_class = piece_key_kind.custody_class();
///
/// // Assert
/// assert_eq!(credential_class, SecretCustodyClass::MemoryOnly);
/// assert_eq!(piece_key_class, SecretCustodyClass::MemoryOnly);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretMaterialKind {
    /// Classical identity signing secret key (`CustodyProtected`).
    IdentitySigningKey,
    /// Post-quantum anchor signing secret key (`CustodyProtected`).
    PostQuantumAnchorKey,
    /// Asymmetric recipient envelope decryption secret (`CustodyProtected`).
    RecipientEnvelopeSecret,
    /// Credential or capability issuance secret (`CustodyProtected`).
    IssuanceSecret,
    /// Holder root derivation seed (`CustodyProtected`).
    HolderSeed,
    /// Publisher deterministic derivation seed (`CustodyProtected`).
    PublisherDerivationSeed,
    /// At-rest symmetric wrapping key (`CustodyProtected`).
    WrappingKey,
    /// Decrypted bearer or holder credential (`MemoryOnly`).
    DecryptedCredential,
    /// Content piece-group symmetric decryption key (`MemoryOnly`).
    PieceGroupKey,
    /// Ephemeral or stage-scoped verification secret (`MemoryOnly`).
    VerificationSecret,
    /// Active symmetric cipher or AEAD stream state (`MemoryOnly`).
    CipherState,
    /// Ephemeral key-agreement or pairing secret (`MemoryOnly`).
    EphemeralPairingSecret,
    /// Toxic-waste trapdoor setup intermediate (`MemoryOnly`).
    TrapdoorSetupIntermediate,
    /// Zero-knowledge or algebraic protocol witness (`MemoryOnly`).
    ProtocolWitness,
    /// Transient key-derivation output material (`MemoryOnly`).
    DerivedKeyMaterial,
    /// Raw entropy draw prior to derivation (`MemoryOnly`).
    EntropyDraw,
}

/// Closed bounded form descriptor pairing a [`SecretMaterialKind`] variant with its `declared_byte_length`.
///
/// # Examples
///
/// ```
/// // Covers: CR-07, IW-04, BRANCH-FORM-DESCRIPTOR-DISPLAY
/// // Contract: Display formats SecretFormDescriptor as <material_kind>:<custody_class>:<declared_byte_length>B.
/// // Arrange: SecretFormDescriptor::PieceGroupKey with declared_byte_length 32.
/// // Act: format the form descriptor via std::fmt::Display.
/// // Assert: formatted string equals "piece_group_key:memory_only:32B".
/// use ct_boundary_wrappers::secret_wrapper::SecretFormDescriptor;
///
/// // Arrange
/// let descriptor = SecretFormDescriptor::PieceGroupKey {
///     declared_byte_length: 32,
/// };
///
/// // Act
/// let rendered = descriptor.to_string();
///
/// // Assert
/// assert_eq!(rendered, "piece_group_key:memory_only:32B");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretFormDescriptor {
    /// Classical identity signing secret key form descriptor.
    IdentitySigningKey {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Post-quantum anchor signing secret key form descriptor.
    PostQuantumAnchorKey {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Asymmetric recipient envelope decryption secret form descriptor.
    RecipientEnvelopeSecret {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Credential or capability issuance secret form descriptor.
    IssuanceSecret {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Holder root derivation seed form descriptor.
    HolderSeed {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Publisher deterministic derivation seed form descriptor.
    PublisherDerivationSeed {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// At-rest symmetric wrapping key form descriptor.
    WrappingKey {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Decrypted bearer or holder credential form descriptor.
    DecryptedCredential {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Content piece-group symmetric decryption key form descriptor.
    PieceGroupKey {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Ephemeral or stage-scoped verification secret form descriptor.
    VerificationSecret {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Active symmetric cipher or AEAD stream state form descriptor.
    CipherState {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Ephemeral key-agreement or pairing secret form descriptor.
    EphemeralPairingSecret {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Toxic-waste trapdoor setup intermediate form descriptor.
    TrapdoorSetupIntermediate {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Zero-knowledge or algebraic protocol witness form descriptor.
    ProtocolWitness {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Transient key-derivation output material form descriptor.
    DerivedKeyMaterial {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
    /// Raw entropy draw form descriptor.
    EntropyDraw {
        /// Declared secret byte length bounded to `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
}

/// Constructor input moving heap-allocated secret bytes under [`SecretWrapper`] zeroize-on-drop custody.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretWrapperConstructorParams {
    /// Closed form descriptor declaring material classification and exact byte length.
    pub form_descriptor: SecretFormDescriptor,
    /// Owned secret byte buffer moved into private zeroize-on-drop custody without reallocation.
    pub secret_bytes: Vec<u8>,
}

/// Owned zeroize-on-drop secret boundary wrapper with custody-class persistence gating and form-descriptor-only rendering.
///
/// # Examples
///
/// ```
/// // Covers: CR-07, BRANCH-EXPOSE-FOR-CUSTODY-ADMITTED
/// // Contract: custody-protected secret material is admitted for encrypted at-rest custody persistence.
/// // Arrange: construct a 4-byte IdentitySigningKey SecretWrapper.
/// // Act: call SecretWrapper::expose_for_custody.
/// // Assert: returns Ok borrowing the exact 4-byte secret slice.
/// use ct_boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
///     SecretWrapperError,
/// };
///
/// // Arrange
/// let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: 4,
///     },
///     secret_bytes: vec![0x10, 0x20, 0x30, 0x40],
/// })?;
///
/// // Act
/// let custody_bytes = wrapper.expose_for_custody()?;
///
/// // Assert
/// assert_eq!(custody_bytes, &[0x10, 0x20, 0x30, 0x40]);
/// Ok::<(), SecretWrapperError>(())
/// ```
///
/// ```
/// // Covers: CR-07, BRANCH-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY
/// // Contract: memory-only secret material is refused when persistent custody exposure is requested.
/// // Arrange: construct a 4-byte DecryptedCredential SecretWrapper.
/// // Act: call SecretWrapper::expose_for_custody.
/// // Assert: returns Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused) for DecryptedCredential.
/// use ct_boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
///     SecretWrapperConstructorParams, SecretWrapperError,
/// };
///
/// // Arrange
/// let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::DecryptedCredential {
///         declared_byte_length: 4,
///     },
///     secret_bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
/// })?;
///
/// // Act
/// let refusal = wrapper.expose_for_custody();
///
/// // Assert
/// assert_eq!(
///     refusal,
///     Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
///         material_kind: SecretMaterialKind::DecryptedCredential,
///     })
/// );
/// Ok::<(), SecretWrapperError>(())
/// ```
///
/// ```
/// // Covers: CR-07, IW-04, BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY
/// // Contract: Debug and Display on SecretWrapper emit only form_descriptor metadata and never secret bytes.
/// // Arrange: construct a SecretWrapper holding ASCII secret payload "TOP_SECRET_KEY!!".
/// // Act: format the wrapper with Debug and Display.
/// // Assert: rendered strings match form-descriptor-only text and omit the secret payload.
/// use ct_boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
///     SecretWrapperError,
/// };
///
/// // Arrange
/// let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 16,
///     },
///     secret_bytes: b"TOP_SECRET_KEY!!".to_vec(),
/// })?;
///
/// // Act
/// let debug_text = format!("{wrapper:?}");
/// let display_text = format!("{wrapper}");
///
/// // Assert
/// assert_eq!(
///     debug_text,
///     "SecretWrapper { form_descriptor: WrappingKey { declared_byte_length: 16 } }"
/// );
/// assert_eq!(display_text, "SecretWrapper(wrapping_key:custody_protected:16B)");
/// assert!(!debug_text.contains("TOP_SECRET"));
/// assert!(!display_text.contains("TOP_SECRET"));
/// Ok::<(), SecretWrapperError>(())
/// ```
pub struct SecretWrapper {
    pub(super) form_descriptor: SecretFormDescriptor,
    pub(super) secret_bytes: Vec<u8>,
}

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting parameters consumed by [`SecretWrapper::keyed_digest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyedDigestParams<'a> {
    /// Keying material for `KMAC256`, bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Non-empty domain customization string `S` for `KMAC256`, bounded to `1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`.
    pub customization: &'a [u8],
    /// Optional public transcript context bytes, bounded to `0..=MAX_DIGEST_CONTEXT_BYTE_LENGTH`.
    pub context: &'a [u8],
}

/// Fixed `64`-byte `NIST SP 800-185` `KMAC256` digest produced by [`SecretWrapper::keyed_digest`].
///
/// # Examples
///
/// ```
/// // Covers: CR-07, IW-04, BRANCH-KEYED-DIGEST-SUCCESS
/// // Contract: valid KeyedDigestParams produces a deterministic 64-byte domain-separated KMAC256 KeyedDigest.
/// // Arrange: construct a 4-byte HolderSeed SecretWrapper and valid KeyedDigestParams.
/// // Act: compute keyed_digest twice with identical parameters and once with an altered customization tag.
/// // Assert: identical parameters match in all 64 bytes while altered customization produces a distinct digest.
/// use ct_boundary_wrappers::secret_wrapper::{
///     KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
///     SecretWrapperConstructorParams, SecretWrapperError,
/// };
///
/// // Arrange
/// let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 4,
///     },
///     secret_bytes: vec![0x01, 0x02, 0x03, 0x04],
/// })?;
/// let params = KeyedDigestParams {
///     digest_key: b"idempotency-prf-key",
///     customization: b"chaintorrent.stage.input.v1",
///     context: b"stage-42",
/// };
/// let other_domain_params = KeyedDigestParams {
///     digest_key: b"idempotency-prf-key",
///     customization: b"chaintorrent.stage.input.v2",
///     context: b"stage-42",
/// };
///
/// // Act
/// let first = wrapper.keyed_digest(params)?;
/// let second = wrapper.keyed_digest(params)?;
/// let other_domain = wrapper.keyed_digest(other_domain_params)?;
///
/// // Assert
/// assert_eq!(first.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
/// assert_eq!(first, second);
/// assert_ne!(first, other_domain);
/// Ok::<(), SecretWrapperError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyedDigest {
    /// Raw `64`-byte `KMAC256` output tag.
    pub bytes: [u8; KEYED_DIGEST_BYTE_LENGTH],
}

/// Secret-free typed error returned by [`SecretWrapper`] construction, custody persistence gating, and keyed fingerprinting.
///
/// # Examples
///
/// ```
/// // Covers: CR-07, IW-04, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// // Contract: Display on SecretWrapperError renders non-secret bound and material-kind diagnostics alone.
/// // Arrange: SecretWrapperError::MemoryOnlySecretPersistenceRefused for PieceGroupKey.
/// // Act: render the error through std::fmt::Display.
/// // Assert: formatted message equals the exact secret-free persistence-refusal text naming "piece_group_key".
/// use ct_boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
///
/// // Arrange
/// let error = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
///     material_kind: SecretMaterialKind::PieceGroupKey,
/// };
///
/// // Act
/// let message = error.to_string();
///
/// // Assert
/// assert_eq!(
///     message,
///     "memory-only secret material kind piece_group_key cannot be exposed for persistent custody"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecretWrapperError {
    /// [`SecretFormDescriptor::declared_byte_length`] is `0`, below [`MIN_SECRET_BYTE_LENGTH`].
    ZeroDeclaredByteLength,
    /// [`SecretFormDescriptor::declared_byte_length`] exceeds [`MAX_SECRET_BYTE_LENGTH`].
    DeclaredByteLengthExceedsMaximum {
        /// Declared byte length carried by the rejected form descriptor.
        declared_byte_length: usize,
        /// Maximum permitted secret byte length ([`MAX_SECRET_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Supplied `secret_bytes.len()` disagrees with [`SecretFormDescriptor::declared_byte_length`].
    ByteLengthMismatch {
        /// Declared byte length required by the form descriptor.
        declared_byte_length: usize,
        /// Actual byte length of the rejected secret buffer.
        actual_byte_length: usize,
    },
    /// Persistent custody exposure was requested on [`SecretCustodyClass::MemoryOnly`] secret material.
    MemoryOnlySecretPersistenceRefused {
        /// Closed material kind whose custody class forbids persistence.
        material_kind: SecretMaterialKind,
    },
    /// [`KeyedDigestParams::digest_key`] was empty.
    EmptyDigestKey,
    /// [`KeyedDigestParams::digest_key`] exceeded [`MAX_DIGEST_KEY_BYTE_LENGTH`].
    DigestKeyExceedsMaximum {
        /// Actual byte length of the supplied digest key.
        actual_byte_length: usize,
        /// Maximum permitted digest key byte length ([`MAX_DIGEST_KEY_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// [`KeyedDigestParams::customization`] was empty.
    EmptyDigestCustomization,
    /// [`KeyedDigestParams::customization`] exceeded [`MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`].
    DigestCustomizationExceedsMaximum {
        /// Actual byte length of the supplied customization tag.
        actual_byte_length: usize,
        /// Maximum permitted customization byte length ([`MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// [`KeyedDigestParams::context`] exceeded [`MAX_DIGEST_CONTEXT_BYTE_LENGTH`].
    DigestContextExceedsMaximum {
        /// Actual byte length of the supplied transcript context.
        actual_byte_length: usize,
        /// Maximum permitted transcript context byte length ([`MAX_DIGEST_CONTEXT_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
}

/// Two-arm outcome returned by [`SecretWrapper::try_new`].
pub type SecretWrapperReturn = Result<SecretWrapper, SecretWrapperError>;

/// Two-arm borrowed slice outcome returned by [`SecretWrapper::expose_for_custody`].
pub type SecretCustodyBytesReturn<'a> = Result<&'a [u8], SecretWrapperError>;

/// Two-arm digest outcome returned by [`SecretWrapper::keyed_digest`].
pub type KeyedDigestReturn = Result<KeyedDigest, SecretWrapperError>;
