//! Reusable `test-support` `Option`-override builders for stage plan parameters, member declarations, and conformance runner structs plus [`mock_run_custody_declaration_conformance`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    CustodyBlobHeaderRegressionCase, CustodyBlobVersion, CustodyCrashRepetitionBehavior,
    CustodyDeclarationConformanceCheck, CustodyDeclarationConformanceDeps,
    CustodyDeclarationConformanceParams, CustodyDeclarationConformancePayload,
    CustodyDeclarationConformanceReturn, CustodyDeclarationConformanceSuccessReturn,
    CustodyIdentifier, CustodyKdfProfile, CustodyMemberDeclaration,
    CustodyMemberDeclarationConstructorParams, CustodyMemberDeclarationInfallibleParams,
    CustodyOperationKind, CustodyRecoveryMode, CustodyRoleTopologySpec, CustodyStagePlanParams,
    CustodyStagePlanParamsConstructorParams, CustodyStagePlanParamsInfallibleParams,
    CustodyUserPresenceMode, DeviceAdmissionCapability, DeviceRole, MultiDeviceCustodyMode,
    RecipientEnvelopeAlgebra, RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation,
    WrappingKeyProtectionKind,
};
use super::mock::{CustodyBlobHeaderOverrides, build_custody_blob_header};

/// Optional field overrides for [`build_custody_stage_plan_params_infallible_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyStagePlanParamsInfallibleParamsOverrides {
    /// Optional replacement `operation_plan`.
    pub operation_plan: Option<RoleAndFinalityScopedOperationPlan>,
    /// Optional replacement `expected_blob_version`.
    pub expected_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `wrapping_key_protection`.
    pub wrapping_key_protection: Option<WrappingKeyProtectionKind>,
    /// Optional replacement `kdf_profile`.
    pub kdf_profile: Option<CustodyKdfProfile>,
    /// Optional replacement `user_presence_mode`.
    pub user_presence_mode: Option<CustodyUserPresenceMode>,
    /// Optional replacement `admits_crash_repetition`.
    pub admits_crash_repetition: Option<bool>,
}

/// Builds a valid [`CustodyStagePlanParamsInfallibleParams`].
#[must_use]
pub fn build_custody_stage_plan_params_infallible_params(
    overrides: CustodyStagePlanParamsInfallibleParamsOverrides,
) -> CustodyStagePlanParamsInfallibleParams {
    CustodyStagePlanParamsInfallibleParams {
        operation_plan: overrides.operation_plan.unwrap_or(
            RoleAndFinalityScopedOperationPlan::RootCompensable {
                operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
        ),
        expected_blob_version: overrides
            .expected_blob_version
            .unwrap_or(CustodyBlobVersion::V1),
        wrapping_key_protection: overrides
            .wrapping_key_protection
            .unwrap_or(WrappingKeyProtectionKind::OsNativeKeystore),
        kdf_profile: overrides
            .kdf_profile
            .unwrap_or(CustodyKdfProfile::Kmac256Sp800_185),
        user_presence_mode: overrides
            .user_presence_mode
            .unwrap_or(CustodyUserPresenceMode::InteractiveDaemonConfirmation),
        admits_crash_repetition: overrides.admits_crash_repetition.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_custody_stage_plan_params_constructor_params`] and [`build_custody_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `operation_kind`.
    pub operation_kind: Option<CustodyOperationKind>,
    /// Optional replacement `expected_blob_version`.
    pub expected_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `wrapping_key_protection`.
    pub wrapping_key_protection: Option<WrappingKeyProtectionKind>,
    /// Optional replacement `kdf_profile`.
    pub kdf_profile: Option<CustodyKdfProfile>,
    /// Optional replacement `user_presence_mode`.
    pub user_presence_mode: Option<CustodyUserPresenceMode>,
    /// Optional replacement `execution_scope`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement `has_wired_finalizer`.
    pub has_wired_finalizer: Option<bool>,
    /// Optional replacement `has_wired_compensation`.
    pub has_wired_compensation: Option<bool>,
    /// Optional replacement `admits_crash_repetition`.
    pub admits_crash_repetition: Option<bool>,
}

/// Alias for [`CustodyStagePlanParamsConstructorParamsOverrides`].
pub type CustodyStagePlanParamsOverrides = CustodyStagePlanParamsConstructorParamsOverrides;

/// Builds a valid [`CustodyStagePlanParamsConstructorParams`] aligned with `device_role` and `operation_kind`.
#[must_use]
pub fn build_custody_stage_plan_params_constructor_params(
    overrides: CustodyStagePlanParamsConstructorParamsOverrides,
) -> CustodyStagePlanParamsConstructorParams {
    let device_role = overrides.device_role.unwrap_or(DeviceRole::Root);
    let default_op = match device_role {
        DeviceRole::Root => CustodyOperationKind::ProvisionRootAuthority,
        DeviceRole::Reader => CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
    };
    let operation_kind = overrides.operation_kind.unwrap_or(default_op);
    let (default_scope, default_finalizer, default_compensation) = match operation_kind {
        CustodyOperationKind::ReadCustodiedMaterial => (None, false, false),
        CustodyOperationKind::FinalizeVerifiedUpgrade
        | CustodyOperationKind::PurgeRevokedDeviceCustody => (
            Some(ExecutionIdempotencyScopeKind::StageExecution),
            false,
            false,
        ),
        CustodyOperationKind::ProvisionRootAuthority
        | CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
        | CustodyOperationKind::StoreErasedRzIssuanceSecret
        | CustodyOperationKind::PersistEntitlementEnvelope
        | CustodyOperationKind::VerifyAndStageInPlaceUpgrade
        | CustodyOperationKind::RecoverRootFromHolderSeed => (
            Some(ExecutionIdempotencyScopeKind::StageExecution),
            true,
            true,
        ),
    };
    CustodyStagePlanParamsConstructorParams {
        device_role,
        operation_kind,
        expected_blob_version: overrides
            .expected_blob_version
            .unwrap_or(CustodyBlobVersion::V1),
        wrapping_key_protection: overrides
            .wrapping_key_protection
            .unwrap_or(WrappingKeyProtectionKind::OsNativeKeystore),
        kdf_profile: overrides
            .kdf_profile
            .unwrap_or(CustodyKdfProfile::Kmac256Sp800_185),
        user_presence_mode: overrides
            .user_presence_mode
            .unwrap_or(CustodyUserPresenceMode::InteractiveDaemonConfirmation),
        execution_scope: overrides.execution_scope.unwrap_or(default_scope),
        has_wired_finalizer: overrides.has_wired_finalizer.unwrap_or(default_finalizer),
        has_wired_compensation: overrides
            .has_wired_compensation
            .unwrap_or(default_compensation),
        admits_crash_repetition: overrides.admits_crash_repetition.unwrap_or(false),
    }
}

/// Builds a valid [`CustodyStagePlanParams`] via [`CustodyStagePlanParams::try_new`].
#[must_use]
pub fn build_custody_stage_plan_params(
    overrides: CustodyStagePlanParamsOverrides,
) -> CustodyStagePlanParams {
    CustodyStagePlanParams::try_new(build_custody_stage_plan_params_constructor_params(
        overrides,
    ))
    .expect("built CustodyStagePlanParamsConstructorParams satisfy role and finality invariants")
}

/// Optional field overrides for [`build_custody_member_declaration_infallible_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyMemberDeclarationInfallibleParamsOverrides {
    /// Optional replacement `identifier`.
    pub identifier: Option<CustodyIdentifier>,
    /// Optional replacement `emitted_blob_version`.
    pub emitted_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `additional_readable_blob_versions`.
    pub additional_readable_blob_versions: Option<BTreeSet<CustodyBlobVersion>>,
    /// Optional replacement `primary_outcome_record_version`.
    pub primary_outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement `additional_outcome_record_versions`.
    pub additional_outcome_record_versions: Option<BTreeSet<SettlementOutcomeRecordVersion>>,
    /// Optional replacement `role_topology`.
    pub role_topology: Option<CustodyRoleTopologySpec>,
    /// Optional replacement `primary_wrapping_protection`.
    pub primary_wrapping_protection: Option<WrappingKeyProtectionKind>,
    /// Optional replacement `additional_wrapping_protections`.
    pub additional_wrapping_protections: Option<BTreeSet<WrappingKeyProtectionKind>>,
    /// Optional replacement `primary_kdf_profile`.
    pub primary_kdf_profile: Option<CustodyKdfProfile>,
    /// Optional replacement `additional_kdf_profiles`.
    pub additional_kdf_profiles: Option<BTreeSet<CustodyKdfProfile>>,
    /// Optional replacement `primary_user_presence_mode`.
    pub primary_user_presence_mode: Option<CustodyUserPresenceMode>,
    /// Optional replacement `additional_user_presence_modes`.
    pub additional_user_presence_modes: Option<BTreeSet<CustodyUserPresenceMode>>,
    /// Optional replacement `primary_signing_scheme`.
    pub primary_signing_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `additional_signing_schemes`.
    pub additional_signing_schemes: Option<BTreeSet<SignatureSchemeId>>,
    /// Optional replacement `primary_principal_id_form`.
    pub primary_principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `additional_principal_id_forms`.
    pub additional_principal_id_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement `primary_handshake_commitment_form`.
    pub primary_handshake_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement `additional_handshake_commitment_forms`.
    pub additional_handshake_commitment_forms:
        Option<BTreeSet<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement `primary_recipient_envelope_algebra`.
    pub primary_recipient_envelope_algebra: Option<RecipientEnvelopeAlgebra>,
    /// Optional replacement `additional_recipient_envelope_algebras`.
    pub additional_recipient_envelope_algebras: Option<BTreeSet<RecipientEnvelopeAlgebra>>,
    /// Optional replacement `primary_upgrade_verification_suite`.
    pub primary_upgrade_verification_suite: Option<CredentialForm>,
    /// Optional replacement `additional_upgrade_verification_suites`.
    pub additional_upgrade_verification_suites: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement `crash_repetition_behavior`.
    pub crash_repetition_behavior: Option<CustodyCrashRepetitionBehavior>,
}

/// Builds a valid [`CustodyMemberDeclarationInfallibleParams`] defaulting to full `RootAndPairedReaders` `Keyring`.
#[must_use]
pub fn build_custody_member_declaration_infallible_params(
    overrides: CustodyMemberDeclarationInfallibleParamsOverrides,
) -> CustodyMemberDeclarationInfallibleParams {
    CustodyMemberDeclarationInfallibleParams {
        identifier: overrides.identifier.unwrap_or(CustodyIdentifier::Keyring),
        emitted_blob_version: overrides
            .emitted_blob_version
            .unwrap_or(CustodyBlobVersion::V1),
        additional_readable_blob_versions: overrides
            .additional_readable_blob_versions
            .unwrap_or_default(),
        primary_outcome_record_version: overrides
            .primary_outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        additional_outcome_record_versions: overrides
            .additional_outcome_record_versions
            .unwrap_or_default(),
        role_topology: overrides.role_topology.unwrap_or_else(|| {
            CustodyRoleTopologySpec::RootAndPairedReaders {
                primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                additional_issuance_forms: BTreeSet::from(IssuanceSecretFormDescriptor::ALL),
                primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                additional_pq_anchor_forms: BTreeSet::from(PqKeyCommitmentFormDescriptor::ALL),
                primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
                additional_recovery_modes: BTreeSet::from(CustodyRecoveryMode::ALL),
                supports_root_publisher_seed: true,
                primary_operation: CustodyOperationKind::ProvisionRootAuthority,
                additional_operations: BTreeSet::from(CustodyOperationKind::ALL),
            }
        }),
        primary_wrapping_protection: overrides
            .primary_wrapping_protection
            .unwrap_or(WrappingKeyProtectionKind::OsNativeKeystore),
        additional_wrapping_protections: overrides
            .additional_wrapping_protections
            .unwrap_or_else(|| BTreeSet::from(WrappingKeyProtectionKind::ALL)),
        primary_kdf_profile: overrides
            .primary_kdf_profile
            .unwrap_or(CustodyKdfProfile::Kmac256Sp800_185),
        additional_kdf_profiles: overrides
            .additional_kdf_profiles
            .unwrap_or_else(|| BTreeSet::from(CustodyKdfProfile::ALL)),
        primary_user_presence_mode: overrides
            .primary_user_presence_mode
            .unwrap_or(CustodyUserPresenceMode::InteractiveDaemonConfirmation),
        additional_user_presence_modes: overrides
            .additional_user_presence_modes
            .unwrap_or_else(|| BTreeSet::from(CustodyUserPresenceMode::ALL)),
        primary_signing_scheme: overrides
            .primary_signing_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        additional_signing_schemes: overrides
            .additional_signing_schemes
            .unwrap_or_else(|| BTreeSet::from(SignatureSchemeId::ALL)),
        primary_principal_id_form: overrides
            .primary_principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        additional_principal_id_forms: overrides
            .additional_principal_id_forms
            .unwrap_or_else(|| BTreeSet::from(PrincipalIdFormDescriptor::ALL)),
        primary_handshake_commitment_form: overrides
            .primary_handshake_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        additional_handshake_commitment_forms: overrides
            .additional_handshake_commitment_forms
            .unwrap_or_else(|| BTreeSet::from(HandshakeKeyCommitmentFormDescriptor::ALL)),
        primary_recipient_envelope_algebra: overrides
            .primary_recipient_envelope_algebra
            .unwrap_or(RecipientEnvelopeAlgebra::ModuleLweCat5),
        additional_recipient_envelope_algebras: overrides
            .additional_recipient_envelope_algebras
            .unwrap_or_else(|| BTreeSet::from(RecipientEnvelopeAlgebra::ALL)),
        primary_upgrade_verification_suite: overrides
            .primary_upgrade_verification_suite
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        additional_upgrade_verification_suites: overrides
            .additional_upgrade_verification_suites
            .unwrap_or_else(|| BTreeSet::from(CredentialForm::ALL)),
        crash_repetition_behavior: overrides
            .crash_repetition_behavior
            .unwrap_or(CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity),
    }
}

/// Optional field overrides for [`build_custody_member_declaration_constructor_params`] and [`build_custody_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement `identifier`.
    pub identifier: Option<CustodyIdentifier>,
    /// Optional replacement `emitted_blob_version`.
    pub emitted_blob_version: Option<CustodyBlobVersion>,
    /// Optional replacement `readable_blob_versions`.
    pub readable_blob_versions: Option<BTreeSet<CustodyBlobVersion>>,
    /// Optional replacement `outcome_record_versions`.
    pub outcome_record_versions: Option<BTreeSet<SettlementOutcomeRecordVersion>>,
    /// Optional replacement `supported_device_roles`.
    pub supported_device_roles: Option<BTreeSet<DeviceRole>>,
    /// Optional replacement `multi_device_mode`.
    pub multi_device_mode: Option<MultiDeviceCustodyMode>,
    /// Optional replacement `device_admission`.
    pub device_admission: Option<DeviceAdmissionCapability>,
    /// Optional replacement `supported_wrapping_protections`.
    pub supported_wrapping_protections: Option<BTreeSet<WrappingKeyProtectionKind>>,
    /// Optional replacement `supported_kdf_profiles`.
    pub supported_kdf_profiles: Option<BTreeSet<CustodyKdfProfile>>,
    /// Optional replacement `supported_user_presence_modes`.
    pub supported_user_presence_modes: Option<BTreeSet<CustodyUserPresenceMode>>,
    /// Optional replacement `supported_signing_schemes`.
    pub supported_signing_schemes: Option<BTreeSet<SignatureSchemeId>>,
    /// Optional replacement `supported_principal_id_forms`.
    pub supported_principal_id_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement `supported_handshake_commitment_forms`.
    pub supported_handshake_commitment_forms:
        Option<BTreeSet<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement `supported_pq_anchor_forms`.
    pub supported_pq_anchor_forms: Option<BTreeSet<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement `supported_recipient_envelope_algebras`.
    pub supported_recipient_envelope_algebras: Option<BTreeSet<RecipientEnvelopeAlgebra>>,
    /// Optional replacement `supported_erased_rz_issuance_forms`.
    pub supported_erased_rz_issuance_forms: Option<BTreeSet<IssuanceSecretFormDescriptor>>,
    /// Optional replacement `supported_upgrade_verification_suites`.
    pub supported_upgrade_verification_suites: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement `supported_recovery_modes`.
    pub supported_recovery_modes: Option<BTreeSet<CustodyRecoveryMode>>,
    /// Optional replacement `supports_root_publisher_seed`.
    pub supports_root_publisher_seed: Option<bool>,
    /// Optional replacement `crash_repetition_behavior`.
    pub crash_repetition_behavior: Option<CustodyCrashRepetitionBehavior>,
    /// Optional replacement `supported_operations`.
    pub supported_operations: Option<BTreeSet<CustodyOperationKind>>,
}

/// Alias for [`CustodyMemberDeclarationConstructorParamsOverrides`].
pub type CustodyMemberDeclarationOverrides = CustodyMemberDeclarationConstructorParamsOverrides;

/// Builds a valid [`CustodyMemberDeclarationConstructorParams`].
#[must_use]
pub fn build_custody_member_declaration_constructor_params(
    overrides: CustodyMemberDeclarationConstructorParamsOverrides,
) -> CustodyMemberDeclarationConstructorParams {
    CustodyMemberDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(CustodyIdentifier::Keyring),
        emitted_blob_version: overrides
            .emitted_blob_version
            .unwrap_or(CustodyBlobVersion::V1),
        readable_blob_versions: overrides
            .readable_blob_versions
            .unwrap_or_else(|| BTreeSet::from(CustodyBlobVersion::ALL)),
        outcome_record_versions: overrides
            .outcome_record_versions
            .unwrap_or_else(|| BTreeSet::from(SettlementOutcomeRecordVersion::ALL)),
        supported_device_roles: overrides
            .supported_device_roles
            .unwrap_or_else(|| BTreeSet::from(DeviceRole::ALL)),
        multi_device_mode: overrides
            .multi_device_mode
            .unwrap_or(MultiDeviceCustodyMode::AccountRegistryPairedReaders),
        device_admission: overrides
            .device_admission
            .unwrap_or(DeviceAdmissionCapability::AccountSignerAndRoleDelegation),
        supported_wrapping_protections: overrides
            .supported_wrapping_protections
            .unwrap_or_else(|| BTreeSet::from(WrappingKeyProtectionKind::ALL)),
        supported_kdf_profiles: overrides
            .supported_kdf_profiles
            .unwrap_or_else(|| BTreeSet::from(CustodyKdfProfile::ALL)),
        supported_user_presence_modes: overrides
            .supported_user_presence_modes
            .unwrap_or_else(|| BTreeSet::from(CustodyUserPresenceMode::ALL)),
        supported_signing_schemes: overrides
            .supported_signing_schemes
            .unwrap_or_else(|| BTreeSet::from(SignatureSchemeId::ALL)),
        supported_principal_id_forms: overrides
            .supported_principal_id_forms
            .unwrap_or_else(|| BTreeSet::from(PrincipalIdFormDescriptor::ALL)),
        supported_handshake_commitment_forms: overrides
            .supported_handshake_commitment_forms
            .unwrap_or_else(|| BTreeSet::from(HandshakeKeyCommitmentFormDescriptor::ALL)),
        supported_pq_anchor_forms: overrides
            .supported_pq_anchor_forms
            .unwrap_or_else(|| BTreeSet::from(PqKeyCommitmentFormDescriptor::ALL)),
        supported_recipient_envelope_algebras: overrides
            .supported_recipient_envelope_algebras
            .unwrap_or_else(|| BTreeSet::from(RecipientEnvelopeAlgebra::ALL)),
        supported_erased_rz_issuance_forms: overrides
            .supported_erased_rz_issuance_forms
            .unwrap_or_else(|| BTreeSet::from(IssuanceSecretFormDescriptor::ALL)),
        supported_upgrade_verification_suites: overrides
            .supported_upgrade_verification_suites
            .unwrap_or_else(|| BTreeSet::from(CredentialForm::ALL)),
        supported_recovery_modes: overrides
            .supported_recovery_modes
            .unwrap_or_else(|| BTreeSet::from(CustodyRecoveryMode::ALL)),
        supports_root_publisher_seed: overrides.supports_root_publisher_seed.unwrap_or(true),
        crash_repetition_behavior: overrides
            .crash_repetition_behavior
            .unwrap_or(CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| BTreeSet::from(CustodyOperationKind::ALL)),
    }
}

/// Builds a valid [`CustodyMemberDeclaration`] via [`CustodyMemberDeclaration::try_new`].
#[must_use]
pub fn build_custody_member_declaration(
    overrides: CustodyMemberDeclarationOverrides,
) -> CustodyMemberDeclaration {
    CustodyMemberDeclaration::try_new(build_custody_member_declaration_constructor_params(
        overrides,
    ))
    .expect("built CustodyMemberDeclarationConstructorParams satisfy member capability invariants")
}

/// Optional field overrides for [`build_custody_blob_header_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyBlobHeaderRegressionCaseOverrides {
    /// Optional replacement `check`.
    pub check: Option<CustodyDeclarationConformanceCheck>,
    /// Optional replacement `header_bytes`.
    pub header_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`CustodyBlobHeaderRegressionCase`] defaulting to `BlobHeaderValidRoundTrip`.
#[must_use]
pub fn build_custody_blob_header_regression_case(
    overrides: CustodyBlobHeaderRegressionCaseOverrides,
) -> CustodyBlobHeaderRegressionCase {
    CustodyBlobHeaderRegressionCase {
        check: overrides
            .check
            .unwrap_or(CustodyDeclarationConformanceCheck::BlobHeaderValidRoundTrip),
        header_bytes: overrides.header_bytes.unwrap_or_else(|| {
            build_custody_blob_header(CustodyBlobHeaderOverrides::default())
                .encode_wire()
                .to_vec()
        }),
    }
}

/// Optional field overrides for [`build_custody_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyDeclarationConformanceDepsOverrides;

/// Builds [`CustodyDeclarationConformanceDeps`].
#[must_use]
pub const fn build_custody_declaration_conformance_deps(
    _overrides: CustodyDeclarationConformanceDepsOverrides,
) -> CustodyDeclarationConformanceDeps {
    CustodyDeclarationConformanceDeps
}

/// Optional field overrides for [`build_custody_declaration_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyDeclarationConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`CustodyDeclarationConformanceParams`] with deterministic `8`-case ChaCha defaults.
#[must_use]
pub fn build_custody_declaration_conformance_params(
    overrides: CustodyDeclarationConformanceParamsOverrides,
) -> CustodyDeclarationConformanceParams {
    CustodyDeclarationConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(8),
        seed: overrides.seed.unwrap_or([0xC5_u8; 32]),
    }
}

/// Optional field overrides for [`build_custody_declaration_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyDeclarationConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<CustodyBlobHeaderRegressionCase>>,
}

/// Builds [`CustodyDeclarationConformancePayload`].
#[must_use]
pub fn build_custody_declaration_conformance_payload(
    overrides: CustodyDeclarationConformancePayloadOverrides,
) -> CustodyDeclarationConformancePayload {
    CustodyDeclarationConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_custody_declaration_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyDeclarationConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`CustodyDeclarationConformanceSuccessReturn`].
#[must_use]
pub fn build_custody_declaration_conformance_success_return(
    overrides: CustodyDeclarationConformanceSuccessReturnOverrides,
) -> CustodyDeclarationConformanceSuccessReturn {
    CustodyDeclarationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Test-double matching [`super::CustodyDeclarationConformanceFn`] for callers injecting the conformance runner.
pub fn mock_run_custody_declaration_conformance(
    _deps: &CustodyDeclarationConformanceDeps,
    _params: CustodyDeclarationConformanceParams,
    _payload: CustodyDeclarationConformancePayload,
) -> CustodyDeclarationConformanceReturn {
    Ok(build_custody_declaration_conformance_success_return(
        CustodyDeclarationConformanceSuccessReturnOverrides::default(),
    ))
}
