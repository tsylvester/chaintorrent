//! Public constants, closed domain/version/member/suite/operation/role/purpose/key-binding/target/erasure/declaration identifiers, and admission return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

pub use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, MAX_SETTLED_OUTPUT_SLOTS, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
pub use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH,
};
pub use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
pub use protocol_products::envelope_and_pop_forms::{
    AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES, MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
};

pub use super::interface_custody_and_decl::{
    AtRestCanonicalDeclarationParams, AtRestCipherDeclaration,
    AtRestCipherDeclarationConstructorParams, AtRestCipherDeclarationTryNewReturn,
    AtRestCipherPlanParams, AtRestComputedOutputForms, AtRestCustodySubject,
    AtRestCustodySubjectCommitError, AtRestEraseInputSlots, AtRestInputSlotForms,
    AtRestOpenInputSlots, AtRestPlanParamsValidationReturn, AtRestRecoverableInput,
    AtRestRecoverableInputParts, AtRestSealInputSlots, CustodySubjectCommitReturn,
    ReconstructCustodySubjectParams, ReconstructCustodySubjectReturn, StageCustodyPlaintextParams,
    StageCustodyPlaintextReturn,
};
pub use super::interface_error::AtRestCipherDeclarationError;
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_error::{
    AtRestCiphertextStrategy, AtRestContextStrategy, AtRestCustodySubjectStrategy,
    AtRestDeclarationConformanceCheck, AtRestDeclarationConformanceDeps,
    AtRestDeclarationConformanceError, AtRestDeclarationConformanceFn,
    AtRestDeclarationConformanceParams, AtRestDeclarationConformancePayload,
    AtRestDeclarationConformanceReturn, AtRestDeclarationConformanceSuccessReturn,
    AtRestDeclarationProductSample, AtRestDeclarationRegressionCase, AtRestErasureReceiptStrategy,
};
pub use super::interface_products::{
    AtRestAadTranscriptReturn, AtRestAssociatedDataContext, AtRestAuthenticationTagReturn,
    AtRestCiphertextConstructorParams, AtRestCiphertextDecodeReceiptReturn,
    AtRestCiphertextFormDescriptor, AtRestCiphertextFormResolveReturn, AtRestCiphertextProduct,
    AtRestCiphertextReceiptParams, AtRestCiphertextSliceReturn, AtRestCiphertextTryNewReturn,
    AtRestCiphertextView, AtRestContextConstructorParams, AtRestContextDecodeReceiptReturn,
    AtRestContextFormDescriptor, AtRestContextFormDescriptorAdmissionReturn,
    AtRestContextReceiptParams, AtRestContextTryNewReturn, AtRestContextView,
    AtRestErasureReceiptConstructorParams, AtRestErasureReceiptDecodeReceiptReturn,
    AtRestErasureReceiptFormDescriptor, AtRestErasureReceiptFormResolveReturn,
    AtRestErasureReceiptProduct, AtRestErasureReceiptReceiptParams,
    AtRestErasureReceiptTryNewReturn, AtRestErasureReceiptView, AtRestKeyedDigestReturn,
    AtRestPlaintextByteBoundsReturn, AtRestPlaintextFormAdmissionReturn,
    AtRestPlaintextFormDescriptor, AtRestPlaintextFormWireReturn, HolderKeyringContextView,
    InFlightLeaseContextView, PairwiseReaderSyncContextView, PlaintextByteBounds,
    SettledOutcomeSlotContextView,
};

/// Canonical `256`-bit `AES-256-GCM` symmetric key byte width (`32`, preserving `128`-bit Grover margin).
pub const AT_REST_AES_256_KEY_BYTES: usize = 32;

/// Minimum admitted at-rest custody plaintext byte length (`1`, matching [`MIN_SECRET_BYTE_LENGTH`]).
pub const MIN_AT_REST_PLAINTEXT_BYTES: usize = MIN_SECRET_BYTE_LENGTH;

/// Maximum admitted at-rest custody plaintext byte length (`8_388_608`, matching [`MAX_SECRET_BYTE_LENGTH`]).
pub const MAX_AT_REST_PLAINTEXT_BYTES: usize = MAX_SECRET_BYTE_LENGTH;

/// Inclusive minimum plaintext byte length for `Q17g` pairwise `envelope_secrets` sync (`16`, `32 - 16`).
pub const MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES: usize = 16;

/// Inclusive maximum plaintext byte length for `Q17g` pairwise `envelope_secrets` sync (`262_128`, `262_144 - 16`).
pub const MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES: usize = 262_128;

/// Fixed wire width of a serialized [`AtRestPlaintextFormDescriptor`] (`10`).
pub const AT_REST_PLAINTEXT_FORM_WIRE_BYTES: usize = 10;

/// Minimum admitted `ciphertext || tag` AEAD payload byte length (`17`, `1 + 16`).
pub const MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES: usize = 17;

/// Maximum admitted `ciphertext || tag` AEAD payload byte length (`8_388_624`, `8_388_608 + 16`).
pub const MAX_AT_REST_CIPHERTEXT_AND_TAG_BYTES: usize = 8_388_624;

/// Exact minimum versioned encoded byte length of [`AtRestAssociatedDataContext`] (`139`, `SettledOutcome*Evm`).
pub const MIN_AT_REST_CONTEXT_ENCODED_BYTES: usize = 139;

/// Exact maximum versioned encoded byte length of [`AtRestAssociatedDataContext`] (`7_620`, `Pairwise*ReaderPq` with `RotationGuardedMlDsa87`).
pub const MAX_AT_REST_CONTEXT_ENCODED_BYTES: usize = 7_620;

/// Fixed `V1` header byte width of [`AtRestCiphertextProduct`] ahead of `ciphertext_and_tag` (`222`).
pub const AT_REST_CIPHERTEXT_FIXED_HEADER_BYTES: usize = 222;

/// Maximum versioned encoded byte length of [`AtRestCiphertextProduct`] (`8_388_846`, `222 + 8_388_624`).
pub const MAX_AT_REST_CIPHERTEXT_PRODUCT_ENCODED_BYTES: usize = 8_388_846;

/// Exact versioned encoded byte length of [`AtRestErasureReceiptProduct`] (`198`).
pub const AT_REST_ERASURE_RECEIPT_ENCODED_BYTES: usize = 198;

/// ASCII domain-separation prefix (`b"CT-AT-REST-AAD-V1"`, `17` bytes) prepended by [`AtRestAssociatedDataContext::encode_aad_transcript`].
pub const AT_REST_AAD_DOMAIN_TAG: &[u8] = b"CT-AT-REST-AAD-V1";

/// `NIST SP 800-185` `KMAC256` customization string folding `32_768`-byte chunks of large product encodings.
pub const AT_REST_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.at-rest-cipher.encoding-chunk.v1";

/// `NIST SP 800-185` `KMAC256` customization string finalizing `<Product>::keyed_digest`.
pub const AT_REST_KEYED_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.at-rest-cipher.digest.v1";

#[cfg(any(test, feature = "test-support"))]
pub(super) use super::interface_error::{
    InternalBytes32Strategy, InternalBytes64Strategy, InternalConformanceUnitReturn,
    InternalCustodyStrategyVec, InternalNonceStrategy, InternalReaderHandshakeSample,
    InternalReaderHandshakeStrategy,
};
pub(super) const CIPHERTEXT_FORM_WIRE_BYTES: usize = 13;
pub(super) const ERASURE_RECEIPT_FORM_WIRE_BYTES: usize = 3;
pub(super) const KEYED_DIGEST_CHUNK_BYTES: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedDigestDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
}

pub(super) type InternalAdmissionReturn<T> = Result<T, AtRestCipherDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), AtRestCipherDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, AtRestCipherDeclarationError>;
pub(super) type InternalSliceReturn<'a> = Result<&'a [u8], AtRestCipherDeclarationError>;
pub(super) type InternalFixedBytesReturn<const N: usize> =
    Result<[u8; N], AtRestCipherDeclarationError>;
pub(super) type InternalU8Return = Result<u8, AtRestCipherDeclarationError>;
pub(super) type InternalU16Return = Result<u16, AtRestCipherDeclarationError>;
pub(super) type InternalU32Return = Result<u32, AtRestCipherDeclarationError>;
pub(super) type InternalU64Return = Result<u64, AtRestCipherDeclarationError>;
pub(super) type InternalSecretWrapperReturn = Result<SecretWrapper, AtRestCipherDeclarationError>;
pub(super) type InternalPrincipalIdReturn = Result<PrincipalId, AtRestCipherDeclarationError>;
pub(super) type InternalPqCommitmentReturn = Result<PqKeyCommitment, AtRestCipherDeclarationError>;
pub(super) type InternalHandshakeCommitmentReturn =
    Result<HandshakeKeyCommitment, AtRestCipherDeclarationError>;
pub(super) type InternalDigestDimensionsReturn =
    Result<CheckedDigestDimensions, AtRestCipherDeclarationError>;

/// Closed identifier naming every closed-set identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Additive canonical encoding-version identifier set (`"encoding_version"`, wire code `2`).
    EncodingVersion,
    /// Family member identifier set (`"member_identifier"`, wire code `3`).
    MemberIdentifier,
    /// Authenticated cipher-suite identifier set (`"cipher_suite"`, wire code `4`).
    CipherSuite,
    /// Cohesive port operation identifier set (`"operation"`, wire code `5`).
    Operation,
    /// Device custody-role identifier set (`"device_role"`, wire code `6`).
    DeviceRole,
    /// At-rest custody-purpose identifier set (`"custody_purpose"`, wire code `7`).
    CustodyPurpose,
    /// Symmetric key-binding mode identifier set (`"key_binding_mode"`, wire code `8`).
    KeyBindingMode,
    /// Custody plaintext target-kind identifier set (`"plaintext_target_kind"`, wire code `9`).
    PlaintextTargetKind,
    /// Custody erasure-reason identifier set (`"erasure_reason"`, wire code `10`).
    ErasureReason,
    /// Saga finality-mode identifier set (`"finality_mode"`, wire code `11`).
    FinalityMode,
    /// Crash-repetition policy identifier set (`"crash_repetition"`, wire code `12`).
    CrashRepetition,
    /// Cross-slot relation rule identifier set (`"slot_relation"`, wire code `13`).
    SlotRelation,
    /// Fixed inner family dependency identifier set (`"inner_dependency"`, wire code `14`).
    InnerDependency,
    /// Associated-data context form-descriptor set (`"context_form"`, wire code `15`).
    ContextForm,
    /// Ciphertext outer form-kind identifier set (`"ciphertext_form_kind"`, wire code `16`).
    CiphertextFormKind,
    /// Erasure-receipt outer form-kind identifier set (`"erasure_receipt_form_kind"`, wire code `17`).
    ErasureReceiptFormKind,
}

/// Two-arm boundary admission return type for [`AtRestCipherDomain`].
pub type AtRestCipherDomainAdmissionReturn =
    Result<AtRestCipherDomain, AtRestCipherDeclarationError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every boundary product frame (`"v1"`, wire code `1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherEncodingVersion {
    /// Initial `1`-byte-tagged deterministic big-endian binary encoding (`"v1"`, wire code `1`).
    V1,
}

/// Two-arm boundary admission return type for [`AtRestCipherEncodingVersion`].
pub type AtRestCipherEncodingVersionAdmissionReturn =
    Result<AtRestCipherEncodingVersion, AtRestCipherDeclarationError>;

/// Closed member identifier for `at-rest-cipher-port` (`"aes_256_gcm"`, wire code `1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherIdentifier {
    /// Authenticated `AES-256-GCM` at-rest secret-custody cipher member (`"aes_256_gcm"`, wire code `1`).
    Aes256Gcm,
}

/// Two-arm boundary admission return type for [`AtRestCipherIdentifier`].
pub type AtRestCipherIdentifierAdmissionReturn =
    Result<AtRestCipherIdentifier, AtRestCipherDeclarationError>;

/// Closed authenticated symmetric cipher-suite identifier (`"aes_256_gcm_96_nonce_128_tag"`, wire code `1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherSuiteIdentifier {
    /// `256`-bit key, `96`-bit (`12`-byte) nonce, `128`-bit (`16`-byte) authentication tag `AES-256-GCM` suite.
    Aes256Gcm96Nonce128Tag,
}

/// Two-arm boundary admission return type for [`AtRestCipherSuiteIdentifier`].
pub type AtRestCipherSuiteIdentifierAdmissionReturn =
    Result<AtRestCipherSuiteIdentifier, AtRestCipherDeclarationError>;

/// Closed operation identifier naming the cohesive `IAtRestCipherPort` operations (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherOperation {
    /// Authenticated encryption of staged secret-custody plaintext bytes (`"seal"`, wire code `1`).
    Seal,
    /// Authenticated decryption and reconstruction of a custodied subject (`"open"`, wire code `2`).
    Open,
    /// Deterministic key-slot or ciphertext material erasure on claim, expiry, revocation, retirement, or compensation (`"erase"`, wire code `3`).
    Erase,
}

/// Two-arm boundary admission return type for [`AtRestCipherOperation`].
pub type AtRestCipherOperationAdmissionReturn =
    Result<AtRestCipherOperation, AtRestCipherDeclarationError>;

/// Closed MVP device custody-role identifier (`IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v4, IW-05@v4, BRANCH-ROLE-KEYRING-REFUSES-MEMORY-ONLY, BRANCH-ROLE-KEYRING-ADMITS-ROOT-CUSTODY-PROTECTED, BRANCH-ROLE-KEYRING-ADMITS-READER-DEVICE-AND-ENVELOPE, BRANCH-ROLE-KEYRING-REFUSES-READER-ROOT-CONFINED-SECRETS
/// // Contract: DeviceCustodyRole admits all seven CustodyProtected secret kinds on Root, confines Reader to device-signer/envelope/wrapping keys, and refuses MemoryOnly kinds on both roles.
/// // Arrange: Root and Reader roles alongside HolderSeed, RecipientEnvelopeSecret, and DecryptedCredential material kinds.
/// // Act: query admits_secret_material_in_keyring across both roles.
/// // Assert: Root admits HolderSeed and refuses DecryptedCredential; Reader admits RecipientEnvelopeSecret and refuses HolderSeed and DecryptedCredential.
/// use at_rest_cipher_port::declaration::DeviceCustodyRole;
/// use boundary_wrappers::secret_wrapper::SecretMaterialKind;
///
/// // Arrange
/// let root = DeviceCustodyRole::Root;
/// let reader = DeviceCustodyRole::Reader;
///
/// // Act
/// let root_seed = root.admits_secret_material_in_keyring(SecretMaterialKind::HolderSeed);
/// let reader_seed = reader.admits_secret_material_in_keyring(SecretMaterialKind::HolderSeed);
/// let reader_env =
///     reader.admits_secret_material_in_keyring(SecretMaterialKind::RecipientEnvelopeSecret);
/// let root_mem = root.admits_secret_material_in_keyring(SecretMaterialKind::DecryptedCredential);
/// let reader_mem =
///     reader.admits_secret_material_in_keyring(SecretMaterialKind::DecryptedCredential);
///
/// // Assert
/// assert!(root_seed);
/// assert!(!reader_seed);
/// assert!(reader_env);
/// assert!(!root_mem);
/// assert!(!reader_mem);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceCustodyRole {
    /// Primary root authority device holding full custody-protected keyring secrets (`"root"`, wire code `1`).
    Root,
    /// Paired secondary reader device confined to its own `ML-DSA-87` signer, synced `envelope_secrets`, and local wrapping key (`"reader"`, wire code `2`).
    Reader,
}

/// Two-arm boundary admission return type for [`DeviceCustodyRole`].
pub type DeviceCustodyRoleAdmissionReturn = Result<DeviceCustodyRole, AtRestCipherDeclarationError>;

/// Closed at-rest secret-custody purpose identifier (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCustodyPurpose {
    /// Persistent holder or reader keyring secret-custody blob (`"holder_keyring"`, wire code `1`).
    HolderKeyring,
    /// Durable saga store in-flight lease single-use input custody (`"in_flight_lease"`, wire code `2`).
    InFlightLease,
    /// Durable saga store settled encrypted output-slot custody (`"settled_outcome_slot"`, wire code `3`).
    SettledOutcomeSlot,
    /// `Q17g` pairwise reader-device `envelope_secrets` synchronization payload (`"pairwise_reader_sync"`, wire code `4`).
    PairwiseReaderSync,
}

/// Two-arm boundary admission return type for [`AtRestCustodyPurpose`].
pub type AtRestCustodyPurposeAdmissionReturn =
    Result<AtRestCustodyPurpose, AtRestCipherDeclarationError>;

/// Closed symmetric key-binding mode distinguishing adapter-managed erasable key slots from caller-derived `Q17g` pairwise session keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestKeyBindingMode {
    /// Adapter-managed erasable symmetric wrapping-key slot (`"holder_managed_slot"`, wire code `1`).
    HolderManagedSlot,
    /// Caller-derived `32`-byte `Q17g` pairwise session key (`"pairwise_session_derived"`, wire code `2`).
    PairwiseSessionDerived,
}

/// Two-arm boundary admission return type for [`AtRestKeyBindingMode`].
pub type AtRestKeyBindingModeAdmissionReturn =
    Result<AtRestKeyBindingMode, AtRestCipherDeclarationError>;

/// Two-arm session-key form validation return type for [`AtRestKeyBindingMode::validate_session_key_form`].
pub type AtRestSessionKeyFormValidationReturn =
    Result<Option<SecretFormDescriptor>, AtRestCipherDeclarationError>;

/// Two-arm borrowed `32`-byte session-key validation return type for [`AtRestKeyBindingMode::validate_session_key`].
pub type AtRestSessionKeyValidationReturn<'a> =
    Result<Option<&'a [u8; AT_REST_AES_256_KEY_BYTES]>, AtRestCipherDeclarationError>;

/// Closed plaintext target-kind identifier classifying custody-capable and always-memory-only subject kinds (`1_u8..=12_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestPlaintextTargetKind {
    /// Multi-use [`SecretWrapper`] buffer (`"secret_buffer"`, wire code `1`).
    SecretBuffer,
    /// Single-use `SingleUseWrapper` buffer (`"single_use_buffer"`, wire code `2`).
    SingleUseBuffer,
    /// Recipient or pairwise `EnvelopeSecretKeyProduct` (`"envelope_secret_key"`, wire code `3`).
    EnvelopeSecretKey,
    /// Single-use custody-protected `IssuanceSecretProduct` (`"issuance_secret"`, wire code `4`).
    IssuanceSecret,
    /// Single-use registry-allocated `SingleUseDeploymentId` (`"allocated_deployment_id"`, wire code `5`).
    AllocatedDeploymentId,
    /// Single-use `SignedIntentProduct` (`"signed_intent"`, wire code `6`).
    SignedIntent,
    /// Single-use `ClaimVoucherProduct` (`"claim_voucher"`, wire code `7`).
    ClaimVoucher,
    /// Always-refused memory-only `CredentialProduct` / `SingleUseCredentialProduct` (`"decrypted_credential"`, wire code `8`).
    DecryptedCredential,
    /// Always-refused memory-only `ReissueWitnessProduct` (`"reissue_witness"`, wire code `9`).
    ReissueWitness,
    /// Always-refused memory-only `EncapsulatedKeyProduct` / `SingleUseEncapsulatedKeyProduct` (`"encapsulated_key"`, wire code `10`).
    EncapsulatedKey,
    /// Always-refused memory-only `PieceGroupKeyProduct` / `SingleUsePieceGroupKeyProduct` (`"piece_group_key"`, wire code `11`).
    PieceGroupKey,
    /// Always-refused memory-only `WrapCoinsProduct` (`"wrap_coins"`, wire code `12`).
    WrapCoins,
}

/// Two-arm boundary admission return type for [`AtRestPlaintextTargetKind`].
pub type AtRestPlaintextTargetKindAdmissionReturn =
    Result<AtRestPlaintextTargetKind, AtRestCipherDeclarationError>;

/// Closed lifecycle erasure-reason identifier (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestErasureReason {
    /// Single-use custody record or pairwise sync payload claimed by its consumer (`"claimed"`, wire code `1`).
    Claimed,
    /// In-flight lease or settled outcome retention window expired (`"lease_expired"`, wire code `2`).
    LeaseExpired,
    /// Device or paired reader profile revoked (`"device_revoked"`, wire code `3`).
    DeviceRevoked,
    /// Superseded keyring blob retired after migration or key rotation (`"upgrade_retired"`, wire code `4`).
    UpgradeRetired,
    /// Saga compensation purged custodied material (`"compensation_purged"`, wire code `5`).
    CompensationPurged,
}

/// Two-arm boundary admission return type for [`AtRestErasureReason`].
pub type AtRestErasureReasonAdmissionReturn =
    Result<AtRestErasureReason, AtRestCipherDeclarationError>;

/// Closed saga finality-mode classification for member declarations (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherFinalityMode {
    /// Reversible via compensation (`"compensable"`, wire code `1`).
    Compensable,
    /// Resumable under lease fencing (`"resumable"`, wire code `2`).
    Resumable,
    /// Terminal post-refusal-window finalizer (`"terminal"`, wire code `3`).
    Terminal,
}

/// Two-arm boundary admission return type for [`AtRestCipherFinalityMode`].
pub type AtRestCipherFinalityModeAdmissionReturn =
    Result<AtRestCipherFinalityMode, AtRestCipherDeclarationError>;

/// Closed crash-repetition policy classification for member declarations (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCrashRepetitionPolicy {
    /// Fresh random `96`-bit nonce per `Seal` call and idempotent material erasure (`"fresh_nonce_per_seal_idempotent_erase"`, wire code `1`).
    FreshNoncePerSealIdempotentErase,
    /// Store-lease-fenced execution (`"store_lease_fenced"`, wire code `2`).
    StoreLeaseFenced,
}

/// Two-arm boundary admission return type for [`AtRestCrashRepetitionPolicy`].
pub type AtRestCrashRepetitionPolicyAdmissionReturn =
    Result<AtRestCrashRepetitionPolicy, AtRestCipherDeclarationError>;

/// Closed cross-slot relation rule identifier required by `at-rest-cipher-port` declarations (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestSlotRelationRule {
    /// Plaintext form is admitted for the target associated-data context form (`"plaintext_admitted_for_context"`, wire code `1`).
    PlaintextAdmittedForContext,
    /// Ciphertext form's `context_form` and `suite` match the operation's context and suite slots (`"ciphertext_matches_context_and_suite"`, wire code `2`).
    CiphertextMatchesContextAndSuite,
    /// Optional pairwise session-key slot presence, material kind, and `32`-byte width match `key_binding_mode` and `suite` (`"session_key_width_matches_suite"`, wire code `3`).
    SessionKeyWidthMatchesSuite,
    /// Erasure reason is admitted for the context's custody purpose (`"erasure_reason_admitted_for_purpose"`, wire code `4`).
    ErasureReasonAdmittedForPurpose,
}

/// Two-arm boundary admission return type for [`AtRestSlotRelationRule`].
pub type AtRestSlotRelationRuleAdmissionReturn =
    Result<AtRestSlotRelationRule, AtRestCipherDeclarationError>;

/// Closed inner dependency identifier declared by `at-rest-cipher-port` members (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestInnerDependencyKind {
    /// Process entropy source supplying fresh `96`-bit AEAD nonces and key-slot identifiers (`"process_entropy"`, wire code `1`).
    ProcessEntropy,
    /// Process clock source supplying bounded deadline and timestamp observations (`"process_clock"`, wire code `2`).
    ProcessClock,
}

/// Two-arm boundary admission return type for [`AtRestInnerDependencyKind`].
pub type AtRestInnerDependencyKindAdmissionReturn =
    Result<AtRestInnerDependencyKind, AtRestCipherDeclarationError>;

/// Closed outer form-kind identifier for [`AtRestCiphertextFormDescriptor`] (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCiphertextFormKind {
    /// Encrypted persistent holder or reader keyring blob (`"holder_keyring_blob"`, wire code `1`).
    HolderKeyringBlob,
    /// Encrypted durable store in-flight lease custody record (`"in_flight_lease_record"`, wire code `2`).
    InFlightLeaseRecord,
    /// Encrypted durable store settled output-slot record (`"settled_outcome_record_slot"`, wire code `3`).
    SettledOutcomeRecordSlot,
    /// Encrypted `Q17g` pairwise `envelope_secrets` synchronization payload (`"pairwise_envelope_sync_payload"`, wire code `4`).
    PairwiseEnvelopeSyncPayload,
}

/// Two-arm boundary admission return type for [`AtRestCiphertextFormKind`].
pub type AtRestCiphertextFormKindAdmissionReturn =
    Result<AtRestCiphertextFormKind, AtRestCipherDeclarationError>;

/// Closed outer form-kind identifier for [`AtRestErasureReceiptFormDescriptor`] (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestErasureReceiptFormKind {
    /// Keyring key-slot/ciphertext erasure confirmation (`"holder_keyring"`, wire code `1`).
    HolderKeyring,
    /// In-flight lease custody erasure confirmation (`"in_flight_lease"`, wire code `2`).
    InFlightLease,
    /// Settled output-slot custody erasure confirmation (`"settled_outcome_slot"`, wire code `3`).
    SettledOutcomeSlot,
    /// Pairwise reader-sync custody erasure confirmation (`"pairwise_reader_sync"`, wire code `4`).
    PairwiseReaderSync,
}

/// Two-arm boundary admission return type for [`AtRestErasureReceiptFormKind`].
pub type AtRestErasureReceiptFormKindAdmissionReturn =
    Result<AtRestErasureReceiptFormKind, AtRestCipherDeclarationError>;
