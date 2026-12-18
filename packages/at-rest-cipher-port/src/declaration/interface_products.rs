//! Closed bounded form descriptors, typed views, constructor/receipt parameter structs, return aliases, and owned boundary product wrappers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES, EnvelopeAlgebraIdentifier,
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use super::interface::{
    AT_REST_PLAINTEXT_FORM_WIRE_BYTES, AtRestCipherSuiteIdentifier, AtRestErasureReason,
    DeviceCustodyRole,
};
use super::interface_error::AtRestCipherDeclarationError;

/// Inclusive `[min_bytes, max_bytes]` byte-length bounds computed strictly from closed form descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlaintextByteBounds {
    /// Inclusive minimum byte length.
    pub min_bytes: usize,
    /// Inclusive maximum byte length.
    pub max_bytes: usize,
}

/// Two-arm byte-bounds return type for [`AtRestPlaintextFormDescriptor`] and [`AtRestCiphertextFormDescriptor`].
pub type AtRestPlaintextByteBoundsReturn =
    Result<PlaintextByteBounds, AtRestCipherDeclarationError>;

/// Two-arm fixed `10`-byte wire serialization return type for [`AtRestPlaintextFormDescriptor::encode_wire_bytes`].
pub type AtRestPlaintextFormWireReturn =
    Result<[u8; AT_REST_PLAINTEXT_FORM_WIRE_BYTES], AtRestCipherDeclarationError>;

/// Two-arm boundary admission and context-validation return type for [`AtRestPlaintextFormDescriptor`].
pub type AtRestPlaintextFormAdmissionReturn =
    Result<AtRestPlaintextFormDescriptor, AtRestCipherDeclarationError>;

/// Closed bounded plaintext form descriptor computable strictly from declarations and input slot descriptors (`CR-07`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestPlaintextFormDescriptor {
    /// Multi-use [`boundary_wrappers::secret_wrapper::SecretWrapper`] buffer form.
    SecretBuffer {
        /// Underlying closed secret form descriptor.
        secret_form: SecretFormDescriptor,
    },
    /// Single-use [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] buffer form.
    SingleUseBuffer {
        /// Underlying closed single-use form descriptor.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Recipient (`CustodyProtected`) or pairwise (`MemoryOnly`) envelope secret-key form.
    EnvelopeSecretKey {
        /// Underlying closed envelope secret-key form descriptor.
        key_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// Single-use custody-protected issuance-secret form.
    IssuanceSecret {
        /// Underlying closed issuance-secret form descriptor.
        issuance_form: IssuanceSecretFormDescriptor,
    },
    /// Single-use registry-allocated `deployment_id` form (`64` bytes).
    AllocatedDeploymentId {
        /// Underlying closed deployment-identifier form descriptor.
        deployment_form: DeploymentIdFormDescriptor,
    },
    /// Single-use signed-intent custody form.
    SignedIntent {
        /// Underlying closed signed-intent form descriptor.
        intent_form: SignedIntentFormDescriptor,
    },
    /// Single-use claim-voucher custody form.
    ClaimVoucher {
        /// Underlying closed claim-voucher form descriptor.
        voucher_form: ClaimVoucherFormDescriptor,
    },
    /// Always-refused memory-only decrypted credential form (`CR-07`).
    DecryptedCredential {
        /// Underlying closed credential product form descriptor.
        credential_form: CredentialProductFormDescriptor,
        /// Whether held inside `SingleUseCredentialProduct` (`true`) or `CredentialProduct` (`false`).
        single_use: bool,
    },
    /// Always-refused memory-only mint/transfer reissue-witness form (`CR-07`).
    ReissueWitness {
        /// Underlying closed reissue-witness form descriptor.
        witness_form: ReissueWitnessFormDescriptor,
    },
    /// Always-refused memory-only encapsulated-key form (`CR-07`).
    EncapsulatedKey {
        /// Underlying closed encapsulated-key form descriptor.
        encapsulated_key_form: EncapsulatedKeyFormDescriptor,
        /// Whether held inside `SingleUseEncapsulatedKeyProduct` (`true`) or `EncapsulatedKeyProduct` (`false`).
        single_use: bool,
    },
    /// Always-refused memory-only symmetric piece-group key form (`CR-07`).
    PieceGroupKey {
        /// Underlying closed piece-group key form descriptor.
        piece_group_key_form: PieceGroupKeyFormDescriptor,
        /// Whether held inside `SingleUsePieceGroupKeyProduct` (`true`) or `PieceGroupKeyProduct` (`false`).
        single_use: bool,
    },
    /// Always-refused memory-only single-use wrap-coins form (`CR-07`, `IW-05`).
    WrapCoins {
        /// Underlying closed wrap-coins form descriptor.
        wrap_coins_form: WrapCoinsFormDescriptor,
    },
}

/// Closed bounded associated-data context form descriptor (`1_u8..=14_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestContextFormDescriptor {
    /// Root holder keyring context over an `EvmBytes20` principal (`"holder_keyring_root_evm"`, wire code `1`).
    HolderKeyringRootEvm,
    /// Root holder keyring context over a `ProtocolBytes64` principal (`"holder_keyring_root_pq"`, wire code `2`).
    HolderKeyringRootPq,
    /// Reader device keyring context over an `EvmBytes20` principal (`"holder_keyring_reader_evm"`, wire code `3`).
    HolderKeyringReaderEvm,
    /// Reader device keyring context over a `ProtocolBytes64` principal (`"holder_keyring_reader_pq"`, wire code `4`).
    HolderKeyringReaderPq,
    /// Saga store in-flight lease custody context over an `EvmBytes20` principal (`"in_flight_lease_evm"`, wire code `5`).
    InFlightLeaseEvm,
    /// Saga store in-flight lease custody context over a `ProtocolBytes64` principal (`"in_flight_lease_pq"`, wire code `6`).
    InFlightLeasePq,
    /// Saga store settled multi-use encrypted output-slot context over an `EvmBytes20` principal (`"settled_outcome_multi_use_evm"`, wire code `7`).
    SettledOutcomeMultiUseEvm,
    /// Saga store settled multi-use encrypted output-slot context over a `ProtocolBytes64` principal (`"settled_outcome_multi_use_pq"`, wire code `8`).
    SettledOutcomeMultiUsePq,
    /// Saga store settled single-use claim-once encrypted output-slot context over an `EvmBytes20` principal (`"settled_outcome_single_use_evm"`, wire code `9`).
    SettledOutcomeSingleUseEvm,
    /// Saga store settled single-use claim-once encrypted output-slot context over a `ProtocolBytes64` principal (`"settled_outcome_single_use_pq"`, wire code `10`).
    SettledOutcomeSingleUsePq,
    /// `Q17g` pure `ML-KEM-1024` pairwise reader-sync context over an `EvmBytes20` principal (`"pairwise_ml_kem_1024_reader_evm"`, wire code `11`).
    PairwiseMlKem1024ReaderEvm,
    /// `Q17g` pure `ML-KEM-1024` pairwise reader-sync context over a `ProtocolBytes64` principal (`"pairwise_ml_kem_1024_reader_pq"`, wire code `12`).
    PairwiseMlKem1024ReaderPq,
    /// `Q17g` hybrid `MLKEM1024-P384` pairwise reader-sync context over an `EvmBytes20` principal (`"pairwise_ml_kem_1024_p384_reader_evm"`, wire code `13`).
    PairwiseMlKem1024P384ReaderEvm,
    /// `Q17g` hybrid `MLKEM1024-P384` pairwise reader-sync context over a `ProtocolBytes64` principal (`"pairwise_ml_kem_1024_p384_reader_pq"`, wire code `14`).
    PairwiseMlKem1024P384ReaderPq,
}

/// Two-arm boundary admission return type for [`AtRestContextFormDescriptor`].
pub type AtRestContextFormDescriptorAdmissionReturn =
    Result<AtRestContextFormDescriptor, AtRestCipherDeclarationError>;

/// Closed bounded ciphertext form descriptor inheriting `suite`, `context_form`, and `plaintext_form` from `Seal` input slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCiphertextFormDescriptor {
    /// Encrypted persistent holder or reader keyring blob.
    HolderKeyringBlob {
        /// Authenticated symmetric cipher suite.
        suite: AtRestCipherSuiteIdentifier,
        /// Inherited associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
        /// Inherited custody plaintext form descriptor.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
    /// Encrypted durable store in-flight lease custody record.
    InFlightLeaseRecord {
        /// Authenticated symmetric cipher suite.
        suite: AtRestCipherSuiteIdentifier,
        /// Inherited associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
        /// Inherited custody plaintext form descriptor.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
    /// Encrypted durable store settled output-slot record.
    SettledOutcomeRecordSlot {
        /// Authenticated symmetric cipher suite.
        suite: AtRestCipherSuiteIdentifier,
        /// Inherited associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
        /// Inherited custody plaintext form descriptor.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
    /// Encrypted `Q17g` pairwise reader `envelope_secrets` synchronization payload.
    PairwiseEnvelopeSyncPayload {
        /// Authenticated symmetric cipher suite.
        suite: AtRestCipherSuiteIdentifier,
        /// Inherited associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
        /// Inherited custody plaintext form descriptor.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
}

/// Two-arm resolution and validation return type for [`AtRestCiphertextFormDescriptor`].
pub type AtRestCiphertextFormResolveReturn =
    Result<AtRestCiphertextFormDescriptor, AtRestCipherDeclarationError>;

/// Closed bounded erasure-receipt form descriptor inheriting `suite` and `context_form` from `Erase` input slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestErasureReceiptFormDescriptor {
    /// Keyring key-slot/ciphertext erasure receipt form.
    HolderKeyring {
        /// Authenticated symmetric cipher suite.
        suite: AtRestCipherSuiteIdentifier,
        /// Inherited associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
    },
    /// In-flight lease custody erasure receipt form.
    InFlightLease {
        /// Authenticated symmetric cipher suite.
        suite: AtRestCipherSuiteIdentifier,
        /// Inherited associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
    },
    /// Settled output-slot custody erasure receipt form.
    SettledOutcomeSlot {
        /// Authenticated symmetric cipher suite.
        suite: AtRestCipherSuiteIdentifier,
        /// Inherited associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
    },
    /// Pairwise reader-sync custody erasure receipt form.
    PairwiseReaderSync {
        /// Authenticated symmetric cipher suite.
        suite: AtRestCipherSuiteIdentifier,
        /// Inherited associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
    },
}

/// Two-arm validation return type for [`AtRestErasureReceiptFormDescriptor::validate`].
pub type AtRestErasureReceiptFormResolveReturn =
    Result<AtRestErasureReceiptFormDescriptor, AtRestCipherDeclarationError>;

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type AtRestKeyedDigestReturn = Result<KeyedDigest, AtRestCipherDeclarationError>;

/// Two-arm associated-data transcript return type for [`AtRestAssociatedDataContext::encode_aad_transcript`].
pub type AtRestAadTranscriptReturn = Result<Vec<u8>, AtRestCipherDeclarationError>;

/// Decoded associated-data context view for persistent holder and reader keyring blobs (`CR-07`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HolderKeyringContextView {
    /// Validated holder principal (`EvmBytes20` or `ProtocolBytes64`).
    pub holder_principal: PrincipalId,
    /// Target device custody role (`Root` or `Reader`).
    pub device_role: DeviceCustodyRole,
    /// Holder's post-quantum `ML-DSA-87` anchor commitment (`InitialMlDsa87Anchor` or `RotationGuardedMlDsa87`).
    pub pq_anchor_commitment: PqKeyCommitment,
    /// Device's own handshake/signer key commitment (`MlDsa87` required on `DeviceCustodyRole::Reader`).
    pub device_signer_commitment: HandshakeKeyCommitment,
    /// Non-zero `64`-byte local wrapping-key slot identifier.
    pub wrapping_key_slot_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Monotonic nonzero keyring blob version (`>= 1`).
    pub keyring_blob_version: u32,
}

/// Decoded associated-data context view for durable saga store in-flight lease single-use custody.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InFlightLeaseContextView {
    /// Validated holder principal (`EvmBytes20` or `ProtocolBytes64`).
    pub holder_principal: PrincipalId,
    /// Deterministic stage or inner-call idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Authoritative nonzero monotonic lease fencing token.
    pub fencing_token: FencingToken,
    /// Non-zero `64`-byte secret-safe input payload fingerprint.
    pub input_fingerprint: InputFingerprint,
    /// Zero-based custody input slot index within the stage payload.
    pub custody_slot_index: u16,
}

/// Decoded associated-data context view for durable saga store settled encrypted output-slot custody.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SettledOutcomeSlotContextView {
    /// Validated holder principal (`EvmBytes20` or `ProtocolBytes64`).
    pub holder_principal: PrincipalId,
    /// Deterministic stage or inner-call idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Authoritative nonzero monotonic lease fencing token under which settlement completed.
    pub fencing_token: FencingToken,
    /// Explicit additive settlement outcome-record schema version.
    pub record_version: SettlementOutcomeRecordVersion,
    /// Encrypted output-slot custody mode (`EncryptedMultiUse` or `EncryptedSingleUseClaimOnce`).
    pub custody_mode: OutputSlotCustodyMode,
    /// Zero-based settled output slot index (`< MAX_SETTLED_OUTPUT_SLOTS`).
    pub slot_index: u16,
}

/// Decoded associated-data context view for `Q17g` pairwise reader `envelope_secrets` synchronization (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PairwiseReaderSyncContextView {
    /// Pairwise device-pairing envelope algebra (`MlKem1024Pairwise` or `MlKem1024P384Pairwise`).
    pub pairwise_algebra: EnvelopeAlgebraIdentifier,
    /// Validated holder principal (`EvmBytes20` or `ProtocolBytes64`).
    pub holder_principal: PrincipalId,
    /// Target paired device custody role (must equal [`DeviceCustodyRole::Reader`]).
    pub target_role: DeviceCustodyRole,
    /// Holder's root `ML-DSA-87` post-quantum anchor commitment.
    pub root_pq_commitment: PqKeyCommitment,
    /// Reader device's `ML-DSA-87` signer commitment (must be distinct from `root_pq_commitment`).
    pub reader_device_commitment: HandshakeKeyCommitment,
    /// Non-zero `64`-byte `Q17g` pairwise pairing transcript digest.
    pub pairing_transcript_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte on-chain device-admission transaction digest.
    pub admission_transaction_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Closed decoded typed view for [`AtRestAssociatedDataContext`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AtRestContextView {
    /// Persistent holder or reader keyring context view.
    HolderKeyring(HolderKeyringContextView),
    /// Saga store in-flight lease custody context view.
    InFlightLease(InFlightLeaseContextView),
    /// Saga store settled encrypted output-slot context view.
    SettledOutcomeSlot(SettledOutcomeSlotContextView),
    /// `Q17g` pairwise reader-device `envelope_secrets` synchronization context view.
    PairwiseReaderSync(PairwiseReaderSyncContextView),
}

/// Form-encoder input parameters for [`AtRestAssociatedDataContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestContextConstructorParams {
    /// Expected closed [`AtRestContextFormDescriptor`].
    pub form_descriptor: AtRestContextFormDescriptor,
    /// Typed associated-data context view matching `form_descriptor`.
    pub view: AtRestContextView,
}

/// Receipt-decoder conformance parameters for [`AtRestAssociatedDataContext::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AtRestContextReceiptParams {
    /// Accepted [`AtRestContextFormDescriptor`] checked before wire decoding.
    pub accepted_form: AtRestContextFormDescriptor,
}

/// Two-arm form-encoder return type for [`AtRestAssociatedDataContext::try_new`].
pub type AtRestContextTryNewReturn =
    Result<AtRestAssociatedDataContext, AtRestCipherDeclarationError>;

/// Two-arm receipt-decoder return type for [`AtRestAssociatedDataContext::decode_receipt`].
pub type AtRestContextDecodeReceiptReturn = Result<AtRestContextView, AtRestCipherDeclarationError>;

/// Owned authenticated associated-data context boundary product pairing [`AtRestContextFormDescriptor`] with a private `V1`-prefixed deterministic big-endian encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestAssociatedDataContext {
    pub(super) form_descriptor: AtRestContextFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Two-arm borrowed ciphertext payload slice return type for [`AtRestCiphertextView::ciphertext_payload_bytes`].
pub type AtRestCiphertextSliceReturn<'a> = Result<&'a [u8], AtRestCipherDeclarationError>;

/// Two-arm `16`-byte authentication-tag extraction return type for [`AtRestCiphertextView::authentication_tag_bytes`].
pub type AtRestAuthenticationTagReturn =
    Result<[u8; AES_256_GCM_TAG_BYTES], AtRestCipherDeclarationError>;

/// Decoded typed view for [`AtRestCiphertextProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestCiphertextView {
    /// Validated closed [`AtRestCiphertextFormDescriptor`].
    pub form_descriptor: AtRestCiphertextFormDescriptor,
    /// Non-zero `64`-byte ciphertext custody record identifier.
    pub ciphertext_custody_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte wrapping-key slot or pairwise session-key commitment identifier.
    pub key_slot_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte associated-data transcript commitment digest.
    pub aad_commitment_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `12`-byte `AES-256-GCM` nonce.
    pub nonce: [u8; AES_256_GCM_NONCE_BYTES],
    /// Non-zero `ciphertext || tag` AEAD buffer matching `form_descriptor.ciphertext_and_tag_byte_bounds()`.
    pub ciphertext_and_tag: Vec<u8>,
}

/// Form-encoder input parameters for [`AtRestCiphertextProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestCiphertextConstructorParams {
    /// Expected closed [`AtRestCiphertextFormDescriptor`].
    pub form_descriptor: AtRestCiphertextFormDescriptor,
    /// Typed ciphertext view matching `form_descriptor`.
    pub view: AtRestCiphertextView,
}

/// Receipt-decoder conformance parameters for [`AtRestCiphertextProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AtRestCiphertextReceiptParams {
    /// Accepted [`AtRestCiphertextFormDescriptor`] checked before wire decoding.
    pub accepted_form: AtRestCiphertextFormDescriptor,
}

/// Two-arm form-encoder return type for [`AtRestCiphertextProduct::try_new`].
pub type AtRestCiphertextTryNewReturn =
    Result<AtRestCiphertextProduct, AtRestCipherDeclarationError>;

/// Two-arm receipt-decoder return type for [`AtRestCiphertextProduct::decode_receipt`].
pub type AtRestCiphertextDecodeReceiptReturn =
    Result<AtRestCiphertextView, AtRestCipherDeclarationError>;

/// Owned authenticated secret-custody ciphertext boundary product pairing [`AtRestCiphertextFormDescriptor`] with a private `V1`-prefixed deterministic big-endian encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestCiphertextProduct {
    pub(super) form_descriptor: AtRestCiphertextFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`AtRestErasureReceiptProduct`] (`CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AtRestErasureReceiptView {
    /// Validated closed [`AtRestErasureReceiptFormDescriptor`].
    pub form_descriptor: AtRestErasureReceiptFormDescriptor,
    /// Non-zero `64`-byte erased ciphertext custody record identifier.
    pub erased_ciphertext_custody_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte erased wrapping-key slot or pairwise session-key commitment identifier.
    pub erased_key_slot_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte associated-data transcript commitment digest bound at seal time.
    pub aad_commitment_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Purpose-admitted lifecycle erasure reason.
    pub erasure_reason: AtRestErasureReason,
    /// Confirmation that underlying key or ciphertext custody material was deterministically zeroized (`must be true`).
    pub key_material_zeroized: bool,
}

/// Form-encoder input parameters for [`AtRestErasureReceiptProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AtRestErasureReceiptConstructorParams {
    /// Expected closed [`AtRestErasureReceiptFormDescriptor`].
    pub form_descriptor: AtRestErasureReceiptFormDescriptor,
    /// Typed erasure-receipt view matching `form_descriptor`.
    pub view: AtRestErasureReceiptView,
}

/// Receipt-decoder conformance parameters for [`AtRestErasureReceiptProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AtRestErasureReceiptReceiptParams {
    /// Accepted [`AtRestErasureReceiptFormDescriptor`] checked before wire decoding.
    pub accepted_form: AtRestErasureReceiptFormDescriptor,
}

/// Two-arm form-encoder return type for [`AtRestErasureReceiptProduct::try_new`].
pub type AtRestErasureReceiptTryNewReturn =
    Result<AtRestErasureReceiptProduct, AtRestCipherDeclarationError>;

/// Two-arm receipt-decoder return type for [`AtRestErasureReceiptProduct::decode_receipt`].
pub type AtRestErasureReceiptDecodeReceiptReturn =
    Result<AtRestErasureReceiptView, AtRestCipherDeclarationError>;

/// Owned key-zeroizing custody erasure-receipt boundary product pairing [`AtRestErasureReceiptFormDescriptor`] with a private `198`-byte `V1` encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-ERASURE-RECEIPT-TRY-NEW-VALID, BRANCH-ERASURE-RECEIPT-DECODE-VALID
/// // Contract: AtRestErasureReceiptProduct::try_new encodes a key-zeroizing erasure receipt and round-trips through decode_receipt.
/// // Arrange: InFlightLeaseEvm erasure-receipt form descriptor and non-zero 64-byte identifiers with key_material_zeroized set to true.
/// // Act: construct AtRestErasureReceiptProduct via try_new and decode via decode_receipt.
/// // Assert: decoded view equals the input AtRestErasureReceiptView.
/// use at_rest_cipher_port::declaration::{
///     AtRestCipherDeclarationError, AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor,
///     AtRestErasureReason, AtRestErasureReceiptConstructorParams,
///     AtRestErasureReceiptFormDescriptor, AtRestErasureReceiptProduct,
///     AtRestErasureReceiptReceiptParams, AtRestErasureReceiptView, BYTES64_IDENTIFIER_BYTES,
/// };
///
/// // Arrange
/// let form = AtRestErasureReceiptFormDescriptor::resolve(
///     AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
///     AtRestContextFormDescriptor::InFlightLeaseEvm,
/// );
/// let expected_view = AtRestErasureReceiptView {
///     form_descriptor: form,
///     erased_ciphertext_custody_id: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     erased_key_slot_id: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
///     aad_commitment_digest: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     erasure_reason: AtRestErasureReason::Claimed,
///     key_material_zeroized: true,
/// };
///
/// // Act
/// let receipt = AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
///     form_descriptor: form,
///     view: expected_view,
/// })?;
/// let decoded = receipt.decode_receipt(AtRestErasureReceiptReceiptParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(decoded, expected_view);
/// Ok::<(), AtRestCipherDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestErasureReceiptProduct {
    pub(super) form_descriptor: AtRestErasureReceiptFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
