//! Secret-free validation error enum and named two-arm `Result` return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, InputFingerprint, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCommitProvenanceKind,
    CasCrashRepetitionBehavior, CasCrossSlotRelation, CasDeclarationDomain,
    CasEvictionFormDescriptor, CasEvictionWarningKind, CasFinalityMode, CasHitAccessBoundaryForm,
    CasIdentifier, CasInheritedProperty, CasInnerSelectionPolicy, CasInputSlotName,
    CasOperationKind, CasOutputSlotName, CasPinFormDescriptor, CasProjectPinId, CasQuotaBytes,
    CasQuotaMode, CasRootFormDescriptor, CasSymlinkPolicyForm, CasTarballByteLimit,
    CasTarballLimitPreset,
};
use super::interface_declarations::{CasMemberDeclaration, CasOperationDeclaration};
use super::interface_slots::CasOutputSlotForms;

/// Secret-free uniquely owned validation error returned by `cas-port::declaration` admissions, constructors, and plan fingerprinting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CasDeclarationError {
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper::keyed_digest`] validation error carried unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::idempotency_primitives::InputFingerprint::try_new`] validation error carried unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Boundary text did not match any canonical spelling in `domain`.
    UnknownBoundarySpelling {
        /// Closed domain whose spelling admission refused the text.
        domain: CasDeclarationDomain,
    },
    /// Boundary `u8` wire code was `0_u8` or outside `domain`'s declared range.
    UnknownWireCode {
        /// Closed domain whose wire-code admission refused the byte.
        domain: CasDeclarationDomain,
        /// Rejected wire-code byte.
        wire_code: u8,
    },
    /// Candidate [`MerkleRootForm`] was not `MerkleRootForm::PlaintextPublic`.
    NonPlaintextPublicCtMerkle512RootForm {
        /// Rejected non-`PlaintextPublic` Merkle root form.
        actual_form: MerkleRootForm,
    },
    /// Supplied `64`-byte live-project pin buffer was all zeros.
    AllZeroProjectPinId,
    /// Supplied bounded quota ceiling was `0`, below [`super::interface::MIN_CAS_QUOTA_BYTES`].
    ZeroQuotaByteCeiling,
    /// Supplied per-tarball byte ceiling was `0`, below [`super::interface::MIN_CAS_TARBALL_BYTE_LENGTH`].
    ZeroMaxTarballByteLength,
    /// Supplied per-tarball byte ceiling exceeded [`super::interface::MAX_CAS_TARBALL_BYTE_LENGTH`].
    MaxTarballByteLengthExceedsCeiling {
        /// Rejected declared byte ceiling.
        declared_bytes: u64,
        /// Maximum admitted byte ceiling.
        max_bytes: u64,
    },
    /// Secret-backed [`SingleUseFormDescriptor`] was supplied to a plaintext CAS input slot (`PR-04`).
    SecretSingleUseFormForbiddenInCas {
        /// Rejected secret-bearing single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Public single-use form descriptor carried a `declared_byte_length` outside `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
    SingleUseByteLengthOutOfBounds {
        /// Rejected declared payload byte length.
        declared_byte_length: usize,
        /// Inclusive minimum byte length.
        min_byte_length: usize,
        /// Inclusive maximum byte length.
        max_byte_length: usize,
    },
    /// Caller context slice exceeded [`super::interface::MAX_CAS_FINGERPRINT_CONTEXT_BYTES`].
    FingerprintContextExceedsMaximum {
        /// Actual caller context byte length.
        actual_byte_length: usize,
        /// Maximum permitted caller context byte length.
        max_byte_length: usize,
    },
    /// Checked integer arithmetic or integer width conversion overflowed during transcript framing.
    TranscriptLengthOverflow,
    /// Read-only operation (`ServeHit` or `InspectCachePolicy`) declared irreversible metadata.
    ReadOnlyOperationDeclaresIrreversibleMetadata {
        /// Offending read-only CAS operation kind.
        operation: CasOperationKind,
    },
    /// Mutating CAS operation declared `performs_irreversible_effect == false` or an empty `admitted_finality_modes` set.
    IrreversibleOperationMissingFinalityModes {
        /// Offending mutating CAS operation kind.
        operation: CasOperationKind,
    },
    /// Mutating CAS operation declared an empty `admitted_execution_scopes` set.
    IrreversibleOperationMissingExecutionScopes {
        /// Offending mutating CAS operation kind.
        operation: CasOperationKind,
    },
    /// Finalizer, compensation, or quota-eviction operation admitted disallowed `Compensable` finality.
    InvalidOperationFinalityModes {
        /// Offending CAS operation kind.
        operation: CasOperationKind,
    },
    /// Operation declared disallowed `ExecutionIdempotencyScopeKind` scopes for its kind.
    InvalidOperationExecutionScopes {
        /// Offending CAS operation kind.
        operation: CasOperationKind,
    },
    /// Operation set `can_refuse_after_own_effect` without both `can_raise_post_admission_refusal` and `Compensable` finality.
    PostEffectRefusalRequiresCompensableFinality {
        /// Offending CAS operation kind.
        operation: CasOperationKind,
    },
    /// Output slot bundle violated `operation`'s slot presence, pin-form alignment, or policy invariants.
    InvalidOutputSlotCombination {
        /// Target CAS operation kind.
        operation: CasOperationKind,
    },
    /// Output slot bundle carried an inheritance-rule set differing from `operation`'s canonical set.
    InvalidOutputInheritanceSet {
        /// Target CAS operation kind.
        operation: CasOperationKind,
    },
    /// Member declaration carried an empty `accepted_root_forms` set.
    EmptyAcceptedRootForms,
    /// Member declaration carried an empty `accepted_pin_forms` set.
    EmptyAcceptedPinForms,
    /// Member declaration carried an empty `accepted_quota_modes` set.
    EmptyAcceptedQuotaModes,
    /// Member declaration carried an empty `accepted_eviction_forms` set.
    EmptyAcceptedEvictionForms,
    /// Member declaration carried an empty `accepted_commit_provenance_kinds` set.
    EmptyAcceptedCommitProvenanceKinds,
    /// Member accepted `AuthorizedCiphertextDecryption` provenance with an empty `accepted_deployment_id_forms` set.
    MissingAcceptedDeploymentIdForms,
    /// Member declaration attempted to permit symlinks in plaintext CAS (`PR-04`).
    SymlinksNotPermittedOnCasMember,
    /// Member declaration attempted to share lifecycle/quota with ciphertext storage (`PR-05`).
    CiphertextStoreCouplingRefused,
    /// Member declaration attempted to require remote or authorization access on local CAS hits (`PR-06`).
    RemoteOrAuthOnCasHitRefused,
    /// Member declaration attempted to use a non-`PublicMultiUse` settlement output custody mode.
    NonPublicOutputSlotCustodyRefused {
        /// Rejected custody mode.
        actual_mode: OutputSlotCustodyMode,
    },
    /// Member declaration omitted one of the eight cohesive [`CasOperationKind::ALL`] entries.
    MissingCohesiveOperation {
        /// Omitted CAS operation kind.
        missing_operation: CasOperationKind,
    },
    /// Member declaration mapped `key_operation` to an operation declaration for a different kind.
    MismatchedOperationDeclarationKind {
        /// Map key operation kind.
        key_operation: CasOperationKind,
        /// Operation kind declared by the mapped [`CasOperationDeclaration`].
        declared_operation: CasOperationKind,
    },
}

/// Internal generic two-arm admission/extraction return alias shared by private implementation helpers.
pub(super) type InternalDeclarationReturn<T> = Result<T, CasDeclarationError>;

/// Internal named refusal-capability pair projected from [`super::interface::CasCompensableRefusalProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RefusalCapabilities {
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) can_refuse_after_own_effect: bool,
}

/// Two-arm boundary admission return type for [`CasDeclarationDomain`].
pub type CasDeclarationDomainAdmissionReturn = Result<CasDeclarationDomain, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasIdentifier`].
pub type CasIdentifierAdmissionReturn = Result<CasIdentifier, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasOperationKind`].
pub type CasOperationKindAdmissionReturn = Result<CasOperationKind, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasFinalityMode`].
pub type CasFinalityModeAdmissionReturn = Result<CasFinalityMode, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasAdmittedFinalityMode`].
pub type CasAdmittedFinalityModeAdmissionReturn =
    Result<CasAdmittedFinalityMode, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasCrashRepetitionBehavior`].
pub type CasCrashRepetitionBehaviorAdmissionReturn =
    Result<CasCrashRepetitionBehavior, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasPinFormDescriptor`].
pub type CasPinFormDescriptorAdmissionReturn = Result<CasPinFormDescriptor, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasQuotaMode`].
pub type CasQuotaModeAdmissionReturn = Result<CasQuotaMode, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasEvictionFormDescriptor`].
pub type CasEvictionFormDescriptorAdmissionReturn =
    Result<CasEvictionFormDescriptor, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasEvictionWarningKind`].
pub type CasEvictionWarningKindAdmissionReturn =
    Result<CasEvictionWarningKind, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasSymlinkPolicyForm`].
pub type CasSymlinkPolicyFormAdmissionReturn = Result<CasSymlinkPolicyForm, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasCiphertextIsolationForm`].
pub type CasCiphertextIsolationFormAdmissionReturn =
    Result<CasCiphertextIsolationForm, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasHitAccessBoundaryForm`].
pub type CasHitAccessBoundaryFormAdmissionReturn =
    Result<CasHitAccessBoundaryForm, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasCommitProvenanceKind`].
pub type CasCommitProvenanceKindAdmissionReturn =
    Result<CasCommitProvenanceKind, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasInputSlotName`].
pub type CasInputSlotNameAdmissionReturn = Result<CasInputSlotName, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasOutputSlotName`].
pub type CasOutputSlotNameAdmissionReturn = Result<CasOutputSlotName, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasInheritedProperty`].
pub type CasInheritedPropertyAdmissionReturn = Result<CasInheritedProperty, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasCrossSlotRelation`].
pub type CasCrossSlotRelationAdmissionReturn = Result<CasCrossSlotRelation, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasInnerSelectionPolicy`].
pub type CasInnerSelectionPolicyAdmissionReturn =
    Result<CasInnerSelectionPolicy, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasTarballLimitPreset`].
pub type CasTarballLimitPresetAdmissionReturn = Result<CasTarballLimitPreset, CasDeclarationError>;
/// Two-arm boundary admission return type for [`CasRootFormDescriptor::try_from_merkle_root_form`].
pub type CasRootFormAdmissionReturn = Result<CasRootFormDescriptor, CasDeclarationError>;
/// Two-arm constructor return type for [`CasProjectPinId::try_new`].
pub type CasProjectPinIdTryNewReturn = Result<CasProjectPinId, CasDeclarationError>;
/// Two-arm constructor return type for [`CasQuotaBytes::try_new`].
pub type CasQuotaBytesTryNewReturn = Result<CasQuotaBytes, CasDeclarationError>;
/// Two-arm constructor return type for [`CasTarballByteLimit::try_new`].
pub type CasTarballByteLimitTryNewReturn = Result<CasTarballByteLimit, CasDeclarationError>;
/// Two-arm validation return type for [`super::interface_slots::CasInputSlotForms::validate_single_use_slot`].
pub type CasSingleUseSlotCheckReturn = Result<Option<SingleUseFormDescriptor>, CasDeclarationError>;
/// Two-arm constructor return type for [`CasOutputSlotForms::try_new`].
pub type CasOutputSlotFormsTryNewReturn = Result<CasOutputSlotForms, CasDeclarationError>;
/// Two-arm fingerprinting return type for [`super::interface_slots::CasStagePlanParams::input_fingerprint`].
pub type CasPlanFingerprintReturn = Result<InputFingerprint, CasDeclarationError>;
/// Two-arm constructor return type for [`CasOperationDeclaration::try_new`].
pub type CasOperationDeclarationTryNewReturn = Result<CasOperationDeclaration, CasDeclarationError>;
/// Two-arm constructor return type for [`CasMemberDeclaration::try_new`].
pub type CasMemberDeclarationTryNewReturn = Result<CasMemberDeclaration, CasDeclarationError>;
