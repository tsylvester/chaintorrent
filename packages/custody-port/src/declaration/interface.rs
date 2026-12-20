//! Public constants, re-exported interface types, and named two-arm return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

pub use super::interface_error::CustodyDeclarationError;
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_error::{
    CustodyBlobHeaderBytesStrategy, CustodyBlobHeaderRegressionCase, CustodyBlobHeaderStrategy,
    CustodyDeclarationConformanceCheck, CustodyDeclarationConformanceDeps,
    CustodyDeclarationConformanceError, CustodyDeclarationConformanceFn,
    CustodyDeclarationConformanceParams, CustodyDeclarationConformancePayload,
    CustodyDeclarationConformanceReturn, CustodyDeclarationConformanceSuccessReturn,
    CustodyInputFormStrategy, CustodyMemberDeclarationStrategy, CustodyStagePlanParamsStrategy,
    UpgradeVerificationFormStrategy,
};
pub use super::interface_forms::{
    CustodyBlobHeader, CustodyBlobHeaderConstructorParams, CustodyBlobHeaderInfallibleParams,
    CustodyInputFormDescriptor, CustodyOutputFormDescriptor, CustodyOutputInheritanceRule,
    HeldEnvelopeSuiteForms, UpgradeVerificationFormConstructorParams,
    UpgradeVerificationFormDescriptor, UpgradeVerificationFormInfallibleParams,
    VerifiedUpgradeRoleBindings,
};
pub use super::interface_identifiers::{
    AdmittedHandshakeSchemePair, CompensableRefusalTiming, CustodyBlobVersion,
    CustodyBlobVersionProgression, CustodyCrashRepetitionBehavior, CustodyCrossSlotRelation,
    CustodyDeclarationDomain, CustodyDerivationBranch, CustodyDerivationBranchRoleNarrowing,
    CustodyFinalityMode, CustodyIdentifier, CustodyInheritedProperty, CustodyInputSlot,
    CustodyKdfProfile, CustodyOperationEffectProfile, CustodyOperationKind, CustodyOutputSlot,
    CustodyRecordKind, CustodyRecordKindRoleNarrowing, CustodyRecoveryMode,
    CustodyUserPresenceMode, DeviceAdmissionCapability, DeviceRole, IssuanceCustodyOrigin,
    LaunchStageHandshakeScheme, MultiDeviceCustodyMode, PqOrHybridHandshakeScheme,
    ReaderCustodyRecordKind, ReaderDerivationBranch, RecipientEnvelopeAlgebra,
    RoleAndFinalityScopedOperationPlan, RoleScopedRecordAndBranch, RootOnlyCompensableOperation,
    SharedCompensableOperation, SharedResumableOperation, WrappingKeyProtectionKind,
};
pub use super::interface_plan_and_decl::{
    CustodyMemberDeclaration, CustodyMemberDeclarationConstructorParams,
    CustodyMemberDeclarationInfallibleParams, CustodyRoleTopologySpec, CustodyStagePlanParams,
    CustodyStagePlanParamsConstructorParams, CustodyStagePlanParamsInfallibleParams,
};

/// Number of `1`-byte closed wire tags leading every canonical [`CustodyBlobHeader`] wire frame (`8`).
pub(super) const CUSTODY_BLOB_HEADER_TAG_BYTES: usize = 8;

/// Byte width of each big-endian `u64` generation counter in [`CustodyBlobHeader`] (`8`).
pub(super) const CUSTODY_BLOB_HEADER_GENERATION_BYTES: usize = 8;

const fn checked_wire_width() -> usize {
    let Some(a) = CUSTODY_BLOB_HEADER_TAG_BYTES.checked_add(CUSTODY_BLOB_HEADER_GENERATION_BYTES)
    else {
        return 0;
    };
    let Some(b) = a.checked_add(CUSTODY_BLOB_HEADER_GENERATION_BYTES) else {
        return 0;
    };
    let Some(c) = b.checked_add(BYTES64_IDENTIFIER_BYTES) else {
        return 0;
    };
    let Some(d) = c.checked_add(BYTES64_IDENTIFIER_BYTES) else {
        return 0;
    };
    d
}

/// Exact fixed canonical wire width in bytes of [`CustodyBlobHeader`] (`152`: eight `1`-byte tags, two `8`-byte BE `u64` generations, and two `64`-byte digests).
pub const CUSTODY_BLOB_HEADER_WIRE_BYTES: usize = checked_wire_width();

/// Pre-parse byte ceiling checked before decoding untrusted [`CustodyBlobHeader`] byte slices (`152`).
pub const MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES: usize = CUSTODY_BLOB_HEADER_WIRE_BYTES;

/// Inclusive minimum wrapping-key and derivation generation counter refusing zero-initialized memory (`1`).
pub const MIN_CUSTODY_KEY_GENERATION: u64 = 1_u64;

/// Exact cardinality of [`CredentialForm::ALL`] bounding held-envelope upgrade verification suites (`7`).
pub const MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES: usize = 7;

pub(super) type InternalAdmissionReturn<T> = Result<T, CustodyDeclarationError>;

pub(super) type IdentifierNameOfFn<T> = fn(T) -> &'static str;

pub(super) type IdentifierWireCodeOfFn<T> = fn(T) -> u8;

#[cfg(any(test, feature = "test-support"))]
pub(super) type IdentifierNameAdmissionFn<T> = fn(&str) -> InternalAdmissionReturn<T>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type IdentifierWireAdmissionFn<T> = fn(u8) -> InternalAdmissionReturn<T>;

pub(super) struct FixedBytesSplit<'a, const N: usize> {
    pub(super) fixed: [u8; N],
    pub(super) remainder: &'a [u8],
}

pub(super) type FixedBytesSplitReturn<'a, const N: usize> =
    Result<FixedBytesSplit<'a, N>, CustodyDeclarationError>;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ExpectedWireIdentifierSpec {
    pub(super) name: &'static str,
    pub(super) wire_code: u8,
}

/// Two-arm boundary admission outcome for [`CustodyDeclarationDomain`].
pub type CustodyDeclarationDomainAdmissionReturn =
    Result<CustodyDeclarationDomain, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyIdentifier`].
pub type CustodyIdentifierAdmissionReturn = Result<CustodyIdentifier, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`DeviceRole`].
pub type DeviceRoleAdmissionReturn = Result<DeviceRole, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyBlobVersion`].
pub type CustodyBlobVersionAdmissionReturn = Result<CustodyBlobVersion, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyRecordKind`].
pub type CustodyRecordKindAdmissionReturn = Result<CustodyRecordKind, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`ReaderCustodyRecordKind`].
pub type ReaderCustodyRecordKindAdmissionReturn =
    Result<ReaderCustodyRecordKind, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`WrappingKeyProtectionKind`].
pub type WrappingKeyProtectionKindAdmissionReturn =
    Result<WrappingKeyProtectionKind, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyKdfProfile`].
pub type CustodyKdfProfileAdmissionReturn = Result<CustodyKdfProfile, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyDerivationBranch`].
pub type CustodyDerivationBranchAdmissionReturn =
    Result<CustodyDerivationBranch, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`ReaderDerivationBranch`].
pub type ReaderDerivationBranchAdmissionReturn =
    Result<ReaderDerivationBranch, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`RecipientEnvelopeAlgebra`].
pub type RecipientEnvelopeAlgebraAdmissionReturn =
    Result<RecipientEnvelopeAlgebra, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`IssuanceCustodyOrigin`].
pub type IssuanceCustodyOriginAdmissionReturn =
    Result<IssuanceCustodyOrigin, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`MultiDeviceCustodyMode`].
pub type MultiDeviceCustodyModeAdmissionReturn =
    Result<MultiDeviceCustodyMode, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`DeviceAdmissionCapability`].
pub type DeviceAdmissionCapabilityAdmissionReturn =
    Result<DeviceAdmissionCapability, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyRecoveryMode`].
pub type CustodyRecoveryModeAdmissionReturn = Result<CustodyRecoveryMode, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyUserPresenceMode`].
pub type CustodyUserPresenceModeAdmissionReturn =
    Result<CustodyUserPresenceMode, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyFinalityMode`].
pub type CustodyFinalityModeAdmissionReturn = Result<CustodyFinalityMode, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CompensableRefusalTiming`].
pub type CompensableRefusalTimingAdmissionReturn =
    Result<CompensableRefusalTiming, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyCrashRepetitionBehavior`].
pub type CustodyCrashRepetitionBehaviorAdmissionReturn =
    Result<CustodyCrashRepetitionBehavior, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyOperationKind`].
pub type CustodyOperationKindAdmissionReturn =
    Result<CustodyOperationKind, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyInputSlot`].
pub type CustodyInputSlotAdmissionReturn = Result<CustodyInputSlot, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyOutputSlot`].
pub type CustodyOutputSlotAdmissionReturn = Result<CustodyOutputSlot, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyInheritedProperty`].
pub type CustodyInheritedPropertyAdmissionReturn =
    Result<CustodyInheritedProperty, CustodyDeclarationError>;

/// Two-arm boundary admission outcome for [`CustodyCrossSlotRelation`].
pub type CustodyCrossSlotRelationAdmissionReturn =
    Result<CustodyCrossSlotRelation, CustodyDeclarationError>;

/// Two-arm role-based secret-form admission outcome returned by [`DeviceRole::admit_secret_form`].
pub type SecretFormRoleAdmissionReturn = Result<CustodyRecordKind, CustodyDeclarationError>;

/// Two-arm single-use `R_Z`-erased issuance-secret admission outcome returned by [`CustodyRecordKind::admit_erased_rz_single_use_issuance`].
pub type SingleUseIssuanceAdmissionReturn = Result<SecretFormDescriptor, CustodyDeclarationError>;

/// Two-arm entitlement-envelope suite admission outcome returned by [`RecipientEnvelopeAlgebra::admit_entitlement_envelope_form`].
pub type EntitlementEnvelopeSuiteAdmissionReturn = Result<CredentialForm, CustodyDeclarationError>;

/// Two-arm boundary constructor outcome returned by [`CustodyBlobHeader::try_new`].
pub type CustodyBlobHeaderTryNewReturn = Result<CustodyBlobHeader, CustodyDeclarationError>;

/// Two-arm wire-decoding outcome returned by [`CustodyBlobHeader::decode_wire`].
pub type CustodyBlobHeaderDecodeReturn = Result<CustodyBlobHeader, CustodyDeclarationError>;

/// Two-arm boundary constructor outcome returned by [`UpgradeVerificationFormDescriptor::try_new`].
pub type UpgradeVerificationFormTryNewReturn =
    Result<UpgradeVerificationFormDescriptor, CustodyDeclarationError>;

/// Two-arm slot-relation validation outcome returned by [`CustodyInputFormDescriptor::validate_slot_relations`].
pub type CustodyInputFormValidationReturn = Result<CustodyOperationKind, CustodyDeclarationError>;

/// Two-arm boundary constructor outcome returned by [`CustodyStagePlanParams::try_new`].
pub type CustodyStagePlanParamsTryNewReturn =
    Result<CustodyStagePlanParams, CustodyDeclarationError>;

/// Two-arm boundary constructor outcome returned by [`CustodyMemberDeclaration::try_new`].
pub type CustodyMemberDeclarationTryNewReturn =
    Result<CustodyMemberDeclaration, CustodyDeclarationError>;
