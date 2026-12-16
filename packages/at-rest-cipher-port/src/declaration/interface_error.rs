//! Uniquely owned secret-free [`AtRestCipherDeclarationError`] surface and `test-support` strategy and conformance types for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::{EnvelopeAlgebraIdentifier, EnvelopeFormsError};
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::{KeyCommitmentError, SignatureSchemeId};

use super::interface::{
    AtRestCipherDomain, AtRestCipherFinalityMode, AtRestCipherIdentifier,
    AtRestCipherSuiteIdentifier, AtRestCustodyPurpose, AtRestErasureReason, AtRestKeyBindingMode,
    AtRestPlaintextTargetKind, DeviceCustodyRole,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_custody_and_decl::{
    AtRestCipherDeclarationConstructorParams, AtRestCustodySubject,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    AtRestAssociatedDataContext, AtRestCiphertextProduct, AtRestErasureReceiptProduct,
};
use super::interface_products::{
    AtRestCiphertextFormDescriptor, AtRestContextFormDescriptor,
    AtRestErasureReceiptFormDescriptor, AtRestPlaintextFormDescriptor,
};

/// Uniquely owned thread-safe secret-free error surface for [`super`] (`CR-07`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtRestCipherDeclarationError {
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] error carried unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] error carried unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError`] carried unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`protocol_products::deployment_identity::DeploymentIdentityError`] carried unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`protocol_products::key_commitment::KeyCommitmentError`] carried unchanged.
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`protocol_products::credential_forms::CredentialFormsError`] carried unchanged.
    CredentialForms(CredentialFormsError),
    /// Underlying [`protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError`] carried unchanged.
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying [`protocol_products::envelope_and_pop_forms::EnvelopeFormsError`] carried unchanged.
    EnvelopeForms(EnvelopeFormsError),
    /// Underlying [`protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError`] carried unchanged.
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed domain that rejected `unrecognized_name`.
        domain: AtRestCipherDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed domain that rejected `wire_code`.
        domain: AtRestCipherDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Product encoding buffer was empty and lacked the leading `1`-byte encoding-version tag.
    EmptyProductEncoding,
    /// Leading `1`-byte encoding-version wire code was unrecognized or unsupported.
    UnsupportedEncodingVersion {
        /// Unrecognized `u8` encoding-version wire code.
        wire_code: u8,
    },
    /// Wire buffer ended before all required fields could be decoded.
    TruncatedEncoding {
        /// Minimum expected byte count at the truncation point.
        expected_min_bytes: usize,
        /// Actual byte count available.
        actual_bytes: usize,
    },
    /// Wire buffer carried trailing bytes past the canonical frame end.
    TrailingEncodingBytes {
        /// Exact canonical byte count expected.
        expected_bytes: usize,
        /// Actual byte count supplied.
        actual_bytes: usize,
    },
    /// Fixed `10`-byte [`AtRestPlaintextFormDescriptor`] wire frame had non-zero reserved bytes or disagreed on `single_use_flag`.
    NonCanonicalPlaintextFormWire {
        /// Offending flag or reserved padding byte.
        reason_byte: u8,
    },
    /// Plaintext form descriptor declared `0` bytes (`< MIN_AT_REST_PLAINTEXT_BYTES`).
    ZeroDeclaredPlaintextLength,
    /// Plaintext form descriptor or buffer exceeded `MAX_AT_REST_PLAINTEXT_BYTES`.
    PlaintextLengthExceedsMaximum {
        /// Actual or declared plaintext byte length.
        actual_bytes: usize,
        /// Maximum permitted plaintext byte length.
        max_bytes: usize,
    },
    /// Checked `usize` or `u32` arithmetic overflowed.
    ArithmeticOverflow,
    /// Attempted to validate, stage, reconstruct, or declare `SecretCustodyClass::MemoryOnly` material for at-rest persistence (`CR-07`).
    MemoryOnlyPlaintextPersistenceRefused {
        /// Rejected plaintext target kind.
        target_kind: AtRestPlaintextTargetKind,
        /// Optional underlying secret material kind when classified by `SecretMaterialKind`.
        material_kind: Option<SecretMaterialKind>,
    },
    /// Attempted to persist `Root`-confined secret material in a `DeviceCustodyRole::Reader` keyring (`IW-05`).
    SecretMaterialForbiddenForDeviceRole {
        /// Device custody role refusing the secret material kind.
        device_role: DeviceCustodyRole,
        /// Forbidden secret material kind.
        material_kind: SecretMaterialKind,
    },
    /// Plaintext target kind is incompatible with the target `AtRestCustodyPurpose` (such as single-use stage artifacts in `HolderKeyring`).
    PlaintextTargetIncompatibleWithPurpose {
        /// Rejected plaintext target kind.
        target_kind: AtRestPlaintextTargetKind,
        /// Custody purpose refusing `target_kind`.
        purpose: AtRestCustodyPurpose,
    },
    /// Multi-use plaintext target was supplied to a single-use custody slot (`InFlightLease` or `EncryptedSingleUseClaimOnce`).
    MultiUsePlaintextRefusedForSingleUseCustody {
        /// Multi-use plaintext target kind rejected.
        target_kind: AtRestPlaintextTargetKind,
        /// Single-use custody purpose rejecting multi-use material.
        purpose: AtRestCustodyPurpose,
    },
    /// Single-use plaintext target was supplied to an `EncryptedMultiUse` settled outcome slot.
    SingleUsePlaintextRefusedForMultiUseSlot {
        /// Single-use plaintext target kind rejected.
        target_kind: AtRestPlaintextTargetKind,
    },
    /// `PairwiseReaderSync` received non-`RecipientEnvelopeSecret` material (`IW-05`).
    PairwiseSyncRefusesNonEnvelopeSecret {
        /// Rejected plaintext target kind.
        target_kind: AtRestPlaintextTargetKind,
        /// Optional underlying secret material kind.
        material_kind: Option<SecretMaterialKind>,
    },
    /// `PairwiseReaderSync` `RecipientEnvelopeSecret` plaintext bounds lay outside `16..=262_128` bytes (`IW-05`).
    PairwiseSyncPlaintextLengthOutOfBounds {
        /// Inclusive minimum pairwise plaintext byte length (`16`).
        min_bytes: usize,
        /// Inclusive maximum pairwise plaintext byte length (`262_128`).
        max_bytes: usize,
        /// Actual minimum plaintext byte length.
        actual_min_bytes: usize,
        /// Actual maximum plaintext byte length.
        actual_max_bytes: usize,
    },
    /// External pairwise session key was supplied when `AtRestKeyBindingMode::HolderManagedSlot` governs key custody.
    UnexpectedPairwiseSessionKeyForm,
    /// `AtRestKeyBindingMode::PairwiseSessionDerived` lacked its required `32`-byte derived session key.
    MissingPairwiseSessionKeyForm,
    /// Pairwise session key had wrong byte length (`!= 32`) or disallowed `SecretMaterialKind`.
    InvalidPairwiseSessionKeyForm {
        /// Rejected secret form descriptor.
        secret_form: SecretFormDescriptor,
    },
    /// Pairwise session key carried all-zero key bytes (`[0_u8; 32]`).
    ZeroPairwiseSessionKeyBytes,
    /// Outer ciphertext or erasure-receipt descriptor variant disagreed with `context_form.purpose()`.
    InvalidContextPurposeForVariant {
        /// Custody purpose required by the outer descriptor variant.
        expected_purpose: AtRestCustodyPurpose,
        /// Actual custody purpose projected by `context_form`.
        actual_purpose: AtRestCustodyPurpose,
    },
    /// Associated-data context form descriptor disagreed with view or accepted receipt form.
    ContextFormMismatch {
        /// Expected context form descriptor.
        expected_form: AtRestContextFormDescriptor,
        /// Actual context form descriptor encountered.
        actual_form: AtRestContextFormDescriptor,
    },
    /// Plaintext form descriptor disagreed with subject or expected staging form.
    PlaintextFormMismatch {
        /// Expected plaintext form descriptor.
        expected_form: AtRestPlaintextFormDescriptor,
        /// Actual plaintext form descriptor encountered.
        actual_form: AtRestPlaintextFormDescriptor,
    },
    /// Ciphertext form descriptor disagreed with view or accepted receipt form.
    CiphertextFormMismatch {
        /// Expected ciphertext form descriptor.
        expected_form: AtRestCiphertextFormDescriptor,
        /// Actual ciphertext form descriptor encountered.
        actual_form: AtRestCiphertextFormDescriptor,
    },
    /// Erasure-receipt form descriptor disagreed with view or accepted receipt form.
    ErasureReceiptFormMismatch {
        /// Expected erasure-receipt form descriptor.
        expected_form: AtRestErasureReceiptFormDescriptor,
        /// Actual erasure-receipt form descriptor encountered.
        actual_form: AtRestErasureReceiptFormDescriptor,
    },
    /// Device custody role disagreed with context descriptor or plan parameters.
    DeviceRoleMismatch {
        /// Expected optional device role.
        expected_role: Option<DeviceCustodyRole>,
        /// Actual optional device role supplied.
        actual_role: Option<DeviceCustodyRole>,
    },
    /// `DeviceCustodyRole::Reader` device signer commitment used a non-`MlDsa87` signature scheme (`IW-05`).
    NonMlDsa87ReaderDeviceSigner {
        /// Non-`MlDsa87` signature scheme encountered.
        actual_scheme: SignatureSchemeId,
    },
    /// `wrapping_key_slot_id` or `key_slot_id` / `erased_key_slot_id` was all-zero (`[0_u8; 64]`).
    ZeroWrappingKeySlotId,
    /// `HolderKeyringContextView::keyring_blob_version` was `0`.
    ZeroKeyringBlobVersion,
    /// `SettledOutcomeSlotContextView::custody_mode` was not encrypted at rest.
    NonEncryptedOutcomeCustodyMode {
        /// Non-encrypted output-slot custody mode encountered.
        custody_mode: OutputSlotCustodyMode,
    },
    /// `SettledOutcomeSlotContextView::slot_index` was `>= MAX_SETTLED_OUTPUT_SLOTS` (`16`).
    OutcomeSlotIndexOutOfBounds {
        /// Rejected zero-based slot index.
        slot_index: u16,
        /// Exclusive upper slot bound (`16`).
        max_slots: usize,
    },
    /// `PairwiseReaderSyncContextView::pairwise_algebra` was not a `Q17g` pairwise device-pairing algebra (`IW-05`).
    NonPairwiseEnvelopeAlgebra {
        /// Rejected non-pairwise envelope algebra.
        algebra: EnvelopeAlgebraIdentifier,
    },
    /// `PairwiseReaderSyncContextView` had identical `64`-byte root anchor and reader device commitments (`IW-05`).
    SelfPairingReaderDeviceCommitment,
    /// `PairwiseReaderSyncContextView::pairing_transcript_digest` was all-zero (`[0_u8; 64]`).
    ZeroPairingTranscriptDigest,
    /// `PairwiseReaderSyncContextView::admission_transaction_digest` was all-zero (`[0_u8; 64]`).
    ZeroAdmissionTransactionDigest,
    /// `ciphertext_custody_id` or `erased_ciphertext_custody_id` was all-zero (`[0_u8; 64]`).
    ZeroCiphertextCustodyId,
    /// `aad_commitment_digest` was all-zero (`[0_u8; 64]`).
    ZeroAadCommitmentDigest,
    /// `12`-byte `AES-256-GCM` nonce was all-zero (`[0_u8; 12]`).
    ZeroNonceBytes,
    /// `ciphertext_and_tag` buffer was all-zero.
    ZeroCiphertextAndTagBytes,
    /// `ciphertext_and_tag.len()` lay outside `ciphertext_and_tag_byte_bounds()`.
    CiphertextAndTagLengthOutOfBounds {
        /// Inclusive minimum permitted byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted byte length.
        max_bytes: usize,
        /// Actual byte length encountered.
        actual_bytes: usize,
    },
    /// `erasure_reason` is not admitted for the target `AtRestCustodyPurpose`.
    ErasureReasonIncompatibleWithPurpose {
        /// Rejected lifecycle erasure reason.
        erasure_reason: AtRestErasureReason,
        /// Target custody purpose.
        purpose: AtRestCustodyPurpose,
    },
    /// `AtRestErasureReceiptView::key_material_zeroized` was `false` (or non-`1_u8` on wire, `CR-07`).
    IncompleteKeyMaterialZeroization,
    /// Caller-supplied `ProductKeyedDigestParams::context` exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`).
    DigestContextExceedsMaximum {
        /// Actual `context` byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted `context` byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` digest transcript sizing overflowed.
    DigestTranscriptLengthOverflow {
        /// Caller `context` byte length.
        context_bytes: usize,
        /// Product `encoding` byte length.
        encoding_bytes: usize,
    },
    /// `AtRestCipherPlanParams::key_binding_mode` disagreed with `purpose.key_binding_mode()`.
    InvalidPlanKeyBindingForPurpose {
        /// Target custody purpose.
        purpose: AtRestCustodyPurpose,
        /// Inconsistent key-binding mode supplied.
        key_binding_mode: AtRestKeyBindingMode,
    },
    /// `AtRestCipherDeclarationConstructorParams::supported_suite` disagreed with `member_identifier.suite()`.
    DeclarationSuiteMismatch {
        /// Declared member identifier.
        member_identifier: AtRestCipherIdentifier,
        /// Expected cipher suite for `member_identifier`.
        expected_suite: AtRestCipherSuiteIdentifier,
        /// Actual cipher suite supplied.
        actual_suite: AtRestCipherSuiteIdentifier,
    },
    /// `accepted_operations` omitted one or more cohesive `AtRestCipherOperation::ALL` variants.
    NonCohesiveDeclaredOperations,
    /// `accepted_context_forms` was empty.
    EmptyAcceptedContextForms,
    /// `accepted_plaintext_target_kinds` was empty.
    EmptyAcceptedPlaintextTargets,
    /// `max_plaintext_bytes` lay outside `1..=MAX_AT_REST_PLAINTEXT_BYTES` (or below `MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES` when pairwise sync is accepted).
    DeclaredPlaintextCeilingOutOfBounds {
        /// Inclusive minimum required plaintext ceiling.
        min_bytes: usize,
        /// Inclusive maximum permitted plaintext ceiling.
        max_bytes: usize,
        /// Actual `max_plaintext_bytes` declared.
        actual_bytes: usize,
    },
    /// `required_slot_relations` omitted one or more `AtRestSlotRelationRule::ALL` rules.
    IncompleteRequiredSlotRelations,
    /// `(performs_irreversible_side_effect, finality_mode, can_refuse_after_irreversible_effect)` was inconsistent.
    InconsistentIrreversibleFinalityDeclaration {
        /// Declared `performs_irreversible_side_effect` flag.
        performs_irreversible_side_effect: bool,
        /// Declared optional `finality_mode`.
        finality_mode: Option<AtRestCipherFinalityMode>,
        /// Declared `can_refuse_after_irreversible_effect` flag.
        can_refuse_after_irreversible_effect: bool,
    },
}

/// Boxed `proptest` strategy producing [`AtRestAssociatedDataContext`] samples.
#[cfg(any(test, feature = "test-support"))]
pub type AtRestContextStrategy = BoxedStrategy<AtRestAssociatedDataContext>;

/// Boxed `proptest` strategy producing [`AtRestCiphertextProduct`] samples.
#[cfg(any(test, feature = "test-support"))]
pub type AtRestCiphertextStrategy = BoxedStrategy<AtRestCiphertextProduct>;

/// Boxed `proptest` strategy producing [`AtRestErasureReceiptProduct`] samples.
#[cfg(any(test, feature = "test-support"))]
pub type AtRestErasureReceiptStrategy = BoxedStrategy<AtRestErasureReceiptProduct>;

/// Boxed `proptest` strategy producing move-only [`AtRestCustodySubject`] samples.
#[cfg(any(test, feature = "test-support"))]
pub type AtRestCustodySubjectStrategy = BoxedStrategy<AtRestCustodySubject>;

/// Closed identifier naming every invariant verified by [`super::run_at_rest_cipher_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestDeclarationConformanceCheck {
    /// Valid [`AtRestAssociatedDataContext`] `decode_receipt` round-trip and canonical re-encode check.
    ContextValidRoundTrip,
    /// Deterministic `AT_REST_AAD_DOMAIN_TAG`-prefixed associated-data transcript stability check.
    ContextAadTranscriptDeterminism,
    /// Malformed [`AtRestAssociatedDataContext`] `decode_receipt` refusal check.
    ContextMalformedRefusal,
    /// Valid [`AtRestCiphertextProduct`] `decode_receipt` round-trip and slice-projection check.
    CiphertextValidRoundTrip,
    /// Malformed [`AtRestCiphertextProduct`] `decode_receipt` refusal check.
    CiphertextMalformedRefusal,
    /// Valid [`AtRestErasureReceiptProduct`] `decode_receipt` round-trip check.
    ErasureReceiptValidRoundTrip,
    /// Malformed [`AtRestErasureReceiptProduct`] `decode_receipt` refusal check.
    ErasureReceiptMalformedRefusal,
    /// Admitted [`AtRestCustodySubject`] non-consuming staging and `try_new` reconstruction round-trip check.
    CustodySubjectStagingRoundTrip,
    /// `MemoryOnly`, `Reader`-role, and `PairwiseReaderSync` policy refusal check (`CR-07`, `IW-05`).
    MemoryOnlyAndRolePolicyRefusal,
    /// Cohesive [`super::AtRestCipherDeclaration`] validation and canonical member admission check.
    MemberDeclarationValidation,
}

/// Cloneable sample payload carried inside an [`AtRestDeclarationRegressionCase`] for deterministic replay.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AtRestDeclarationProductSample {
    /// Associated-data context product sample.
    Context(AtRestAssociatedDataContext),
    /// Secret-custody ciphertext product sample.
    Ciphertext(AtRestCiphertextProduct),
    /// Custody erasure-receipt product sample.
    ErasureReceipt(AtRestErasureReceiptProduct),
    /// Staged custody-subject plaintext frame paired with `(context_form, plaintext_form)`.
    CustodyPlaintext {
        /// Target associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
        /// Expected custody plaintext form descriptor.
        plaintext_form: AtRestPlaintextFormDescriptor,
        /// Canonical staged plaintext frame bytes reconstructed and re-staged on replay.
        staged_bytes: Vec<u8>,
    },
    /// `(context_form, plaintext_form)` pairing expected to fail `MemoryOnly`, `Reader`, or `PairwiseReaderSync` policy checks.
    PolicyPair {
        /// Target associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
        /// Disallowed plaintext form descriptor.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
    /// Member declaration constructor parameters expected to pass or fail `AtRestCipherDeclaration::try_new`.
    MemberDeclaration {
        /// Declaration constructor parameters replayed against `try_new`.
        params: AtRestCipherDeclarationConstructorParams,
        /// Whether `params` is expected to succeed (`true`) or fail closed (`false`).
        expect_valid: bool,
    },
    /// Raw fuzz byte vector replayed across all untrusted `declaration` boundary intakes.
    RawFuzzInput {
        /// Reduced raw byte vector persisted from fuzzing.
        raw_bytes: Vec<u8>,
    },
}

/// Persisted product-form and policy regression fixture replayed ahead of seeded `proptest` cases.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationRegressionCase {
    /// Target [`AtRestDeclarationConformanceCheck`] governing expected pass/refusal behavior.
    pub check: AtRestDeclarationConformanceCheck,
    /// Cloneable sample replayed against `check`.
    pub sample: AtRestDeclarationProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_at_rest_cipher_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_at_rest_cipher_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationConformanceParams {
    /// Number of seeded `proptest` samples executed per strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_at_rest_cipher_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationConformancePayload {
    /// Persisted regression fixtures replayed ahead of new seeded `proptest` samples.
    pub regression_cases: Vec<AtRestDeclarationRegressionCase>,
}

/// Success return record emitted by [`super::run_at_rest_cipher_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationConformanceSuccessReturn {
    /// Total verified regression fixtures and seeded `proptest` samples.
    pub cases_verified: usize,
}

/// Secret-free typed conformance error returned by [`super::run_at_rest_cipher_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtRestDeclarationConformanceError {
    /// A valid product, custody-subject, or declaration sample unexpectedly failed validation or decoding.
    ValidSampleRejected {
        /// Violated conformance check.
        check: AtRestDeclarationConformanceCheck,
        /// Reduced failing regression fixture.
        minimized_regression: Box<AtRestDeclarationRegressionCase>,
        /// Underlying secret-free declaration error.
        error: Box<AtRestCipherDeclarationError>,
    },
    /// Canonical re-encoding or `AAD` transcript evaluation produced divergent bytes.
    NonDeterministicEncoding {
        /// Violated conformance check.
        check: AtRestDeclarationConformanceCheck,
        /// Reduced failing regression fixture.
        minimized_regression: Box<AtRestDeclarationRegressionCase>,
        /// First observed byte length.
        first_byte_length: usize,
        /// Second observed byte length.
        second_byte_length: usize,
    },
    /// A malformed encoding, `MemoryOnly` subject, forbidden role/pairwise pairing, or invalid declaration was unexpectedly accepted.
    InvalidSampleAccepted {
        /// Violated conformance check.
        check: AtRestDeclarationConformanceCheck,
        /// Reduced failing regression fixture.
        minimized_regression: Box<AtRestDeclarationRegressionCase>,
    },
    /// Checked `usize::checked_add(1)` case counter overflowed.
    CaseCounterOverflow {
        /// Last verified case count prior to overflow.
        verified_before_overflow: usize,
    },
}

/// Two-arm conformance runner return type for [`super::run_at_rest_cipher_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type AtRestDeclarationConformanceReturn =
    Result<AtRestDeclarationConformanceSuccessReturn, AtRestDeclarationConformanceError>;

/// Four-slot standalone function signature alias for [`super::run_at_rest_cipher_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type AtRestDeclarationConformanceFn = fn(
    &AtRestDeclarationConformanceDeps,
    AtRestDeclarationConformanceParams,
    AtRestDeclarationConformancePayload,
) -> AtRestDeclarationConformanceReturn;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConformanceUnitReturn = Result<(), AtRestDeclarationConformanceError>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalBytes64Strategy =
    BoxedStrategy<[u8; protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalBytes32Strategy =
    BoxedStrategy<[u8; boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalNonceStrategy =
    BoxedStrategy<[u8; protocol_products::envelope_and_pop_forms::AES_256_GCM_NONCE_BYTES]>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InternalReaderHandshakeSample {
    pub(super) hs_form: protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor,
    pub(super) bytes: [u8; protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalReaderHandshakeStrategy = BoxedStrategy<InternalReaderHandshakeSample>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalCustodyStrategyVec = Vec<AtRestCustodySubjectStrategy>;
