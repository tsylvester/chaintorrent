//! Move-only custody-subject staging, single-use commit, reconstruction, pre-effect recovery wrappers, plan parameters, slot-form envelopes, computed output forms, and member declaration types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyProduct, PieceGroupKeyProduct, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct,
};
use protocol_products::credential_forms::{
    CredentialProduct, IssuanceSecretProduct, ReissueWitnessProduct, SingleUseCredentialProduct,
};
use protocol_products::deployment_identity::SingleUseDeploymentId;
use protocol_products::envelope_and_pop_forms::{EnvelopeSecretKeyProduct, WrapCoinsProduct};
use protocol_products::intent_and_voucher_forms::{ClaimVoucherProduct, SignedIntentProduct};

use super::interface::{
    AtRestCipherFinalityMode, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestCrashRepetitionPolicy, AtRestCustodyPurpose,
    AtRestErasureReason, AtRestInnerDependencyKind, AtRestKeyBindingMode,
    AtRestPlaintextTargetKind, AtRestSlotRelationRule, DeviceCustodyRole,
};
use super::interface_error::AtRestCipherDeclarationError;
use super::interface_products::{
    AtRestCiphertextFormDescriptor, AtRestContextFormDescriptor,
    AtRestErasureReceiptFormDescriptor, AtRestPlaintextFormDescriptor,
};

/// Move-only custody-subject union carrying any custody-capable or memory-only upstream boundary wrapper (`CR-07`, `IW-05`).
pub enum AtRestCustodySubject {
    /// Multi-use [`SecretWrapper`] buffer.
    SecretBuffer(SecretWrapper),
    /// Move-only [`SingleUseWrapper`] buffer.
    SingleUseBuffer(SingleUseWrapper),
    /// Recipient (`CustodyProtected`) or `Q17g` pairwise (`MemoryOnly`) [`EnvelopeSecretKeyProduct`].
    EnvelopeSecretKey(EnvelopeSecretKeyProduct),
    /// Move-only custody-protected [`IssuanceSecretProduct`].
    IssuanceSecret(IssuanceSecretProduct),
    /// Move-only registry-allocated [`SingleUseDeploymentId`].
    AllocatedDeploymentId(SingleUseDeploymentId),
    /// Move-only [`SignedIntentProduct`].
    SignedIntent(SignedIntentProduct),
    /// Move-only [`ClaimVoucherProduct`].
    ClaimVoucher(ClaimVoucherProduct),
    /// Memory-only [`CredentialProduct`] (always refused for persistence).
    DecryptedCredential(CredentialProduct),
    /// Move-only memory-only [`SingleUseCredentialProduct`] (always refused for persistence).
    SingleUseDecryptedCredential(SingleUseCredentialProduct),
    /// Move-only memory-only [`ReissueWitnessProduct`] (always refused for persistence).
    ReissueWitness(ReissueWitnessProduct),
    /// Memory-only [`EncapsulatedKeyProduct`] (always refused for persistence).
    EncapsulatedKey(EncapsulatedKeyProduct),
    /// Move-only memory-only [`SingleUseEncapsulatedKeyProduct`] (always refused for persistence).
    SingleUseEncapsulatedKey(SingleUseEncapsulatedKeyProduct),
    /// Memory-only [`PieceGroupKeyProduct`] (always refused for persistence).
    PieceGroupKey(PieceGroupKeyProduct),
    /// Move-only memory-only [`SingleUsePieceGroupKeyProduct`] (always refused for persistence).
    SingleUsePieceGroupKey(SingleUsePieceGroupKeyProduct),
    /// Move-only memory-only [`WrapCoinsProduct`] (always refused for persistence).
    WrapCoins(WrapCoinsProduct),
}

/// Non-consuming borrow-staging parameters for [`AtRestCustodySubject::stage_custody_plaintext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageCustodyPlaintextParams {
    /// Expected [`AtRestPlaintextFormDescriptor`] checked before exposing or decoding wrapper bytes.
    pub expected_plaintext_form: AtRestPlaintextFormDescriptor,
    /// Target [`AtRestContextFormDescriptor`] governing role, multiplicity, and `Q17g` pairwise policy checks.
    pub context_form: AtRestContextFormDescriptor,
}

/// Two-arm non-consuming staging return type for [`AtRestCustodySubject::stage_custody_plaintext`].
pub type StageCustodyPlaintextReturn = Result<SecretWrapper, AtRestCipherDeclarationError>;

/// Move-only pre-effect commit refusal pairing a secret-free [`AtRestCipherDeclarationError`] with the unconsumed [`AtRestCustodySubject`].
pub struct AtRestCustodySubjectCommitError {
    pub(super) reason: AtRestCipherDeclarationError,
    pub(super) unconsumed: Box<AtRestCustodySubject>,
}

/// Two-arm consuming post-seal commit return type for [`AtRestCustodySubject::commit_after_seal`].
pub type CustodySubjectCommitReturn =
    Result<Option<SingleUseCommitReceipt>, AtRestCustodySubjectCommitError>;

/// Post-open reconstruction parameters for [`AtRestCustodySubject::reconstruct_from_decrypted`].
pub struct ReconstructCustodySubjectParams {
    /// Expected [`AtRestPlaintextFormDescriptor`] governing upstream `try_new` reconstruction.
    pub plaintext_form: AtRestPlaintextFormDescriptor,
    /// Validated [`AtRestContextFormDescriptor`] under which decryption succeeded.
    pub context_form: AtRestContextFormDescriptor,
    /// Zeroize-on-drop [`SecretWrapper`] holding the decrypted canonical custody plaintext frame.
    pub decrypted_plaintext: SecretWrapper,
}

/// Two-arm post-open subject reconstruction return type for [`AtRestCustodySubject::reconstruct_from_decrypted`].
pub type ReconstructCustodySubjectReturn =
    Result<AtRestCustodySubject, AtRestCipherDeclarationError>;

/// Closed 3-arm non-empty move-only pre-effect recovery sum returning unconsumed custody subjects and `Q17g` pairwise session keys on `at-rest-cipher-port/error` refusals (`CR-07@v4`, `IW-05@v4`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v4, IW-05@v4, BRANCH-RECOVERABLE-INPUT-PROJECTIONS-AND-PARTS
/// // Contract: AtRestRecoverableInput projects closed form descriptors and single-use multiplicity without exposing raw secret bytes and destructures into AtRestRecoverableInputParts by move.
/// // Arrange: a move-only SingleUseDeploymentId subject and a 32-byte DerivedKeyMaterial pairwise session key staged in AtRestRecoverableInput::SubjectWithPairwise.
/// // Act: inspect subject_form, pairwise_session_key_form, and has_single_use_subject, then consume via into_parts.
/// // Assert: descriptors match CanonicalBytes64 and DerivedKeyMaterial, has_single_use_subject is true, and into_parts yields both Some(subject) and Some(pairwise_session_key).
/// use at_rest_cipher_port::declaration::{
///     AT_REST_AES_256_KEY_BYTES, AtRestCustodySubject, AtRestPlaintextFormDescriptor,
///     AtRestRecoverableInput,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, build_single_use_deployment_id,
/// };
///
/// // Arrange
/// let key_form = SecretFormDescriptor::DerivedKeyMaterial {
///     declared_byte_length: AT_REST_AES_256_KEY_BYTES,
/// };
/// let session_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: key_form,
///     secret_bytes: vec![0x9A_u8; AT_REST_AES_256_KEY_BYTES],
/// })
/// .expect("32-byte derived session key satisfies bounds");
/// let recoverable = AtRestRecoverableInput::SubjectWithPairwise {
///     subject: AtRestCustodySubject::AllocatedDeploymentId(build_single_use_deployment_id(
///         Default::default(),
///     )),
///     pairwise_session_key: session_key,
/// };
///
/// // Act
/// let subject_form = recoverable.subject_form();
/// let session_key_form = recoverable.pairwise_session_key_form();
/// let is_single_use = recoverable.has_single_use_subject();
/// let parts = recoverable.into_parts();
///
/// // Assert
/// assert_eq!(
///     subject_form,
///     Some(AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
///         deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     })
/// );
/// assert_eq!(session_key_form, Some(key_form));
/// assert!(is_single_use);
/// assert!(parts.subject.is_some());
/// assert!(parts.pairwise_session_key.is_some());
/// ```
pub enum AtRestRecoverableInput {
    /// Unconsumed [`AtRestCustodySubject`] preserved without an external pairwise session key.
    CustodySubject(AtRestCustodySubject),
    /// Unconsumed `32`-byte `Q17g` pairwise session-key [`SecretWrapper`] preserved without an unconsumed custody subject.
    PairwiseSessionKey(SecretWrapper),
    /// Unconsumed [`AtRestCustodySubject`] paired with an unconsumed `32`-byte `Q17g` pairwise session-key [`SecretWrapper`].
    SubjectWithPairwise {
        /// Unconsumed [`AtRestCustodySubject`] preserved across pre-effect refusals.
        subject: AtRestCustodySubject,
        /// Unconsumed `32`-byte `Q17g` pairwise session-key [`SecretWrapper`].
        pairwise_session_key: SecretWrapper,
    },
}

/// Move-only destructuring record returned by [`AtRestRecoverableInput::into_parts`] with at least one `Some` field.
pub struct AtRestRecoverableInputParts {
    /// Optional unconsumed [`AtRestCustodySubject`] extracted by move.
    pub subject: Option<AtRestCustodySubject>,
    /// Optional unconsumed `32`-byte `Q17g` pairwise session-key [`SecretWrapper`] extracted by move.
    pub pairwise_session_key: Option<SecretWrapper>,
}

/// Stage plan parameters governing `at-rest-cipher-port` slot acceptance and output-form computation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherPlanParams {
    /// Selected cohesive operation (`Seal`, `Open`, or `Erase`).
    pub operation: AtRestCipherOperation,
    /// Target at-rest custody purpose (`HolderKeyring`, `InFlightLease`, `SettledOutcomeSlot`, or `PairwiseReaderSync`).
    pub purpose: AtRestCustodyPurpose,
    /// Selected authenticated symmetric cipher suite.
    pub suite: AtRestCipherSuiteIdentifier,
    /// Symmetric key-binding mode (`HolderManagedSlot` or `PairwiseSessionDerived`).
    pub key_binding_mode: AtRestKeyBindingMode,
    /// Required device role (`Some(Root | Reader)` on `HolderKeyring`, `Some(Reader)` on `PairwiseReaderSync`, `None` on saga lease/outcome slots).
    pub device_role: Option<DeviceCustodyRole>,
}

/// Two-arm validation return type for [`AtRestCipherPlanParams::validate`].
pub type AtRestPlanParamsValidationReturn =
    Result<AtRestCipherPlanParams, AtRestCipherDeclarationError>;

/// Input slot form descriptors for an `AtRestCipherOperation::Seal` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestSealInputSlots {
    /// Form descriptor of the custody plaintext subject slot.
    pub plaintext_form: AtRestPlaintextFormDescriptor,
    /// Form descriptor of the authenticated associated-data context slot.
    pub context_form: AtRestContextFormDescriptor,
    /// Optional `32`-byte `Q17g` pairwise session-key slot form (`Some` solely under `PairwiseSessionDerived`).
    pub pairwise_session_key_form: Option<SecretFormDescriptor>,
}

/// Input slot form descriptors for an `AtRestCipherOperation::Open` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestOpenInputSlots {
    /// Form descriptor of the authenticated ciphertext slot.
    pub ciphertext_form: AtRestCiphertextFormDescriptor,
    /// Form descriptor of the authenticated associated-data context slot.
    pub context_form: AtRestContextFormDescriptor,
    /// Optional `32`-byte `Q17g` pairwise session-key slot form (`Some` solely under `PairwiseSessionDerived`).
    pub pairwise_session_key_form: Option<SecretFormDescriptor>,
}

/// Input slot form descriptors for an `AtRestCipherOperation::Erase` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestEraseInputSlots {
    /// Form descriptor of the authenticated ciphertext slot being erased.
    pub ciphertext_form: AtRestCiphertextFormDescriptor,
    /// Form descriptor of the authenticated associated-data context slot.
    pub context_form: AtRestContextFormDescriptor,
    /// Lifecycle erasure reason governing the transition.
    pub erasure_reason: AtRestErasureReason,
}

/// Closed input-slot form envelope across `Seal`, `Open`, and `Erase` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestInputSlotForms {
    /// Input slot forms for [`AtRestCipherOperation::Seal`].
    Seal(AtRestSealInputSlots),
    /// Input slot forms for [`AtRestCipherOperation::Open`].
    Open(AtRestOpenInputSlots),
    /// Input slot forms for [`AtRestCipherOperation::Erase`].
    Erase(AtRestEraseInputSlots),
}

/// Closed output-slot form descriptor computed from [`AtRestCipherDeclaration`], [`AtRestCipherPlanParams`], and [`AtRestInputSlotForms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestComputedOutputForms {
    /// Computed [`AtRestCiphertextFormDescriptor`] emitted by `Seal`.
    SealedCiphertext {
        /// Ciphertext form inheriting `suite`, `context_form`, and `plaintext_form`.
        ciphertext_form: AtRestCiphertextFormDescriptor,
    },
    /// Computed [`AtRestPlaintextFormDescriptor`] recovered by `Open`.
    OpenedPlaintext {
        /// Plaintext form inherited directly from `ciphertext_form.plaintext_form()`.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
    /// Computed [`AtRestErasureReceiptFormDescriptor`] emitted by `Erase`.
    ErasureConfirmed {
        /// Erasure-receipt form inheriting `suite` and `context_form`.
        erasure_receipt_form: AtRestErasureReceiptFormDescriptor,
    },
}

/// Parameters for infallible [`AtRestCipherDeclaration::canonical_for_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCanonicalDeclarationParams {
    /// Declared member identifier whose canonical declaration is requested.
    pub identifier: AtRestCipherIdentifier,
}

/// Constructor parameters for [`AtRestCipherDeclaration::try_new`], holding unordered capability sets in `BTreeSet`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherDeclarationConstructorParams {
    /// Declared member identifier.
    pub member_identifier: AtRestCipherIdentifier,
    /// Supported authenticated symmetric cipher suite.
    pub supported_suite: AtRestCipherSuiteIdentifier,
    /// Ordered set of cohesive port operations accepted by the member.
    pub accepted_operations: BTreeSet<AtRestCipherOperation>,
    /// Ordered set of associated-data context form descriptors accepted by the member.
    pub accepted_context_forms: BTreeSet<AtRestContextFormDescriptor>,
    /// Ordered set of custody plaintext target kinds accepted by the member (`must omit always-memory-only kinds`).
    pub accepted_plaintext_target_kinds: BTreeSet<AtRestPlaintextTargetKind>,
    /// Maximum supported custody plaintext byte ceiling (`1..=MAX_AT_REST_PLAINTEXT_BYTES`).
    pub max_plaintext_bytes: usize,
    /// Ordered set of cross-slot relation rules enforced by the member.
    pub required_slot_relations: BTreeSet<AtRestSlotRelationRule>,
    /// Ordered set of fixed inner dependencies called by the member.
    pub declared_inner_dependencies: BTreeSet<AtRestInnerDependencyKind>,
    /// Whether the member itself performs an outside-service irreversible side effect.
    pub performs_irreversible_side_effect: bool,
    /// Finality mode when `performs_irreversible_side_effect` is `true` (`None` when `false`).
    pub finality_mode: Option<AtRestCipherFinalityMode>,
    /// Crash-repetition policy declared by the member.
    pub crash_repetition_policy: AtRestCrashRepetitionPolicy,
    /// Whether the member can raise a runtime value refusal or process-boundary failure after fold admission.
    pub can_raise_runtime_refusal_or_failure: bool,
    /// Whether the member can raise a refusal after performing its own irreversible side effect.
    pub can_refuse_after_irreversible_effect: bool,
}

/// Two-arm validation and construction return type for [`AtRestCipherDeclaration::try_new`].
pub type AtRestCipherDeclarationTryNewReturn =
    Result<AtRestCipherDeclaration, AtRestCipherDeclarationError>;

/// Validated member declaration for `at-rest-cipher-port` consumed by pre-run DAG acceptance and the fold (`CR-07@v4`, `IW-05@v4`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v4, IW-05@v4, BRANCH-DECLARATION-TRY-NEW-AND-CANONICAL-VALID@v3
/// // Contract: AtRestCipherDeclaration::canonical_for_member infallibly constructs the cohesive Aes256Gcm declaration excluding always-memory-only targets and declaring ProcessEntropy and ProcessClock inner dependencies.
/// // Arrange: AtRestCanonicalDeclarationParams carrying AtRestCipherIdentifier::Aes256Gcm.
/// // Act: construct the canonical member declaration and query plaintext target admission and declared_inner_dependencies.
/// // Assert: SecretBuffer is admitted, always-memory-only DecryptedCredential is refused, and declared_inner_dependencies equals {ProcessEntropy, ProcessClock}.
/// use std::collections::BTreeSet;
/// use at_rest_cipher_port::declaration::{
///     AtRestCanonicalDeclarationParams, AtRestCipherDeclaration, AtRestCipherIdentifier,
///     AtRestInnerDependencyKind, AtRestPlaintextTargetKind,
/// };
///
/// // Arrange
/// let params = AtRestCanonicalDeclarationParams {
///     identifier: AtRestCipherIdentifier::Aes256Gcm,
/// };
///
/// // Act
/// let declaration = AtRestCipherDeclaration::canonical_for_member(params);
///
/// // Assert
/// assert!(declaration.admits_plaintext_target_kind(AtRestPlaintextTargetKind::SecretBuffer));
/// assert!(
///     !declaration.admits_plaintext_target_kind(AtRestPlaintextTargetKind::DecryptedCredential)
/// );
/// assert_eq!(
///     declaration.declared_inner_dependencies(),
///     &BTreeSet::from(AtRestInnerDependencyKind::ALL)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherDeclaration {
    pub(super) member_identifier: AtRestCipherIdentifier,
    pub(super) supported_suite: AtRestCipherSuiteIdentifier,
    pub(super) accepted_operations: BTreeSet<AtRestCipherOperation>,
    pub(super) accepted_context_forms: BTreeSet<AtRestContextFormDescriptor>,
    pub(super) accepted_plaintext_target_kinds: BTreeSet<AtRestPlaintextTargetKind>,
    pub(super) max_plaintext_bytes: usize,
    pub(super) required_slot_relations: BTreeSet<AtRestSlotRelationRule>,
    pub(super) declared_inner_dependencies: BTreeSet<AtRestInnerDependencyKind>,
    pub(super) performs_irreversible_side_effect: bool,
    pub(super) finality_mode: Option<AtRestCipherFinalityMode>,
    pub(super) crash_repetition_policy: AtRestCrashRepetitionPolicy,
    pub(super) can_raise_runtime_refusal_or_failure: bool,
    pub(super) can_refuse_after_irreversible_effect: bool,
}
