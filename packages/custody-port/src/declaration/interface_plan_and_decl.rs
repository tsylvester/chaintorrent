//! Stage plan parameters, closed role-topology specification, and member capability declaration structures for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface_identifiers::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyIdentifier, CustodyKdfProfile,
    CustodyOperationKind, CustodyRecoveryMode, CustodyUserPresenceMode, DeviceAdmissionCapability,
    DeviceRole, MultiDeviceCustodyMode, RecipientEnvelopeAlgebra,
    RoleAndFinalityScopedOperationPlan, SharedCompensableOperation, SharedResumableOperation,
    WrappingKeyProtectionKind,
};

/// Infallible typed-state constructor input for [`CustodyStagePlanParams::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyStagePlanParamsInfallibleParams {
    /// Role- and finality-scoped operation plan.
    pub operation_plan: RoleAndFinalityScopedOperationPlan,
    /// Expected custody-blob format version.
    pub expected_blob_version: CustodyBlobVersion,
    /// Required wrapping-key protection class.
    pub wrapping_key_protection: WrappingKeyProtectionKind,
    /// Required KDF profile.
    pub kdf_profile: CustodyKdfProfile,
    /// Required user-presence confirmation mode.
    pub user_presence_mode: CustodyUserPresenceMode,
    /// Whether the enclosing plan explicitly admits crash repetition.
    pub admits_crash_repetition: bool,
}

/// Boundary constructor input validated by [`CustodyStagePlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyStagePlanParamsConstructorParams {
    /// Target device custody role.
    pub device_role: DeviceRole,
    /// Target custody operation kind.
    pub operation_kind: CustodyOperationKind,
    /// Expected custody-blob format version.
    pub expected_blob_version: CustodyBlobVersion,
    /// Required wrapping-key protection class.
    pub wrapping_key_protection: WrappingKeyProtectionKind,
    /// Required KDF profile.
    pub kdf_profile: CustodyKdfProfile,
    /// Required user-presence confirmation mode.
    pub user_presence_mode: CustodyUserPresenceMode,
    /// Execution idempotency scope (`None` on read-only, `Some` on irreversible operations).
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Whether an idempotent saga finalizer is wired (`true` iff `Compensable`).
    pub has_wired_finalizer: bool,
    /// Whether an idempotent saga compensation is wired (`true` iff `Compensable`).
    pub has_wired_compensation: bool,
    /// Whether the enclosing plan explicitly admits crash repetition.
    pub admits_crash_repetition: bool,
}

/// Validated custody stage plan parameters governing role confinement, version, protection, presence, and finality wiring (`IW-02`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyStagePlanParams {
    pub(super) device_role: DeviceRole,
    pub(super) operation_kind: CustodyOperationKind,
    pub(super) expected_blob_version: CustodyBlobVersion,
    pub(super) wrapping_key_protection: WrappingKeyProtectionKind,
    pub(super) kdf_profile: CustodyKdfProfile,
    pub(super) user_presence_mode: CustodyUserPresenceMode,
    pub(super) execution_scope: Option<ExecutionIdempotencyScopeKind>,
    pub(super) has_wired_finalizer: bool,
    pub(super) has_wired_compensation: bool,
    pub(super) admits_crash_repetition: bool,
}

/// Closed role-topology specification for infallible [`CustodyMemberDeclaration::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyRoleTopologySpec {
    /// Single `Root`-only device topology (`SingleRootOnly`).
    RootSingleDevice {
        /// Account device admission capability.
        device_admission: DeviceAdmissionCapability,
        /// Primary supported `R_Z`-erased issuance-secret form.
        primary_issuance_form: IssuanceSecretFormDescriptor,
        /// Additional supported `R_Z`-erased issuance-secret forms.
        additional_issuance_forms: BTreeSet<IssuanceSecretFormDescriptor>,
        /// Primary supported `Root` PQ anchor commitment form.
        primary_pq_anchor_form: PqKeyCommitmentFormDescriptor,
        /// Additional supported `Root` PQ anchor commitment forms.
        additional_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
        /// Primary supported `Root` recovery mode.
        primary_recovery_mode: CustodyRecoveryMode,
        /// Additional supported `Root` recovery modes.
        additional_recovery_modes: BTreeSet<CustodyRecoveryMode>,
        /// Whether `Root` publisher derivation seed custody is supported.
        supports_root_publisher_seed: bool,
        /// Mandatory primary supported operation.
        primary_operation: CustodyOperationKind,
        /// Additional supported operations.
        additional_operations: BTreeSet<CustodyOperationKind>,
    },
    /// `Root` plus paired `Reader` devices (`AccountRegistryPairedReaders`).
    RootAndPairedReaders {
        /// Primary supported `R_Z`-erased issuance-secret form.
        primary_issuance_form: IssuanceSecretFormDescriptor,
        /// Additional supported `R_Z`-erased issuance-secret forms.
        additional_issuance_forms: BTreeSet<IssuanceSecretFormDescriptor>,
        /// Primary supported `Root` PQ anchor commitment form.
        primary_pq_anchor_form: PqKeyCommitmentFormDescriptor,
        /// Additional supported `Root` PQ anchor commitment forms.
        additional_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
        /// Primary supported `Root` recovery mode.
        primary_recovery_mode: CustodyRecoveryMode,
        /// Additional supported `Root` recovery modes.
        additional_recovery_modes: BTreeSet<CustodyRecoveryMode>,
        /// Whether `Root` publisher derivation seed custody is supported.
        supports_root_publisher_seed: bool,
        /// Mandatory primary supported operation.
        primary_operation: CustodyOperationKind,
        /// Additional supported operations.
        additional_operations: BTreeSet<CustodyOperationKind>,
    },
    /// `Reader`-only paired device topology carrying zero `Root`-confined capabilities or operations.
    ReaderOnly {
        /// Mandatory primary reader-admitted compensable operation.
        primary_shared_compensable: SharedCompensableOperation,
        /// Additional reader-admitted compensable operations.
        additional_shared_compensable: BTreeSet<SharedCompensableOperation>,
        /// Reader-admitted resumable operations.
        shared_resumable_operations: BTreeSet<SharedResumableOperation>,
        /// Whether [`CustodyOperationKind::ReadCustodiedMaterial`] is supported.
        supports_read_operation: bool,
    },
}

/// Infallible typed-state constructor input for [`CustodyMemberDeclaration::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyMemberDeclarationInfallibleParams {
    /// Owning custody member identifier.
    pub identifier: CustodyIdentifier,
    /// Emitted custody-blob format version (automatically included in `readable_blob_versions`).
    pub emitted_blob_version: CustodyBlobVersion,
    /// Additional retained readable custody-blob versions.
    pub additional_readable_blob_versions: BTreeSet<CustodyBlobVersion>,
    /// Mandatory primary supported durable settlement outcome-record version.
    pub primary_outcome_record_version: SettlementOutcomeRecordVersion,
    /// Additional supported durable settlement outcome-record versions.
    pub additional_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    /// Closed role topology guaranteeing consistent roles, admission, issuance, anchor, recovery, and operations.
    pub role_topology: CustodyRoleTopologySpec,
    /// Mandatory primary supported wrapping-key protection.
    pub primary_wrapping_protection: WrappingKeyProtectionKind,
    /// Additional supported wrapping-key protections.
    pub additional_wrapping_protections: BTreeSet<WrappingKeyProtectionKind>,
    /// Mandatory primary supported KDF profile.
    pub primary_kdf_profile: CustodyKdfProfile,
    /// Additional supported KDF profiles.
    pub additional_kdf_profiles: BTreeSet<CustodyKdfProfile>,
    /// Mandatory primary supported user-presence mode.
    pub primary_user_presence_mode: CustodyUserPresenceMode,
    /// Additional supported user-presence modes.
    pub additional_user_presence_modes: BTreeSet<CustodyUserPresenceMode>,
    /// Mandatory primary supported signing scheme.
    pub primary_signing_scheme: SignatureSchemeId,
    /// Additional supported signing schemes.
    pub additional_signing_schemes: BTreeSet<SignatureSchemeId>,
    /// Mandatory primary supported principal ID form.
    pub primary_principal_id_form: PrincipalIdFormDescriptor,
    /// Additional supported principal ID forms.
    pub additional_principal_id_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Mandatory primary supported handshake commitment form.
    pub primary_handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Additional supported handshake commitment forms.
    pub additional_handshake_commitment_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    /// Mandatory primary supported recipient envelope algebra.
    pub primary_recipient_envelope_algebra: RecipientEnvelopeAlgebra,
    /// Additional supported recipient envelope algebras.
    pub additional_recipient_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
    /// Mandatory primary supported held-envelope upgrade verification suite.
    pub primary_upgrade_verification_suite: CredentialForm,
    /// Additional supported held-envelope upgrade verification suites.
    pub additional_upgrade_verification_suites: BTreeSet<CredentialForm>,
    /// Declared crash-repetition deduplication behavior.
    pub crash_repetition_behavior: CustodyCrashRepetitionBehavior,
}

/// Boundary constructor input validated by [`CustodyMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyMemberDeclarationConstructorParams {
    /// Owning custody member identifier.
    pub identifier: CustodyIdentifier,
    /// Custody-blob version emitted by this member.
    pub emitted_blob_version: CustodyBlobVersion,
    /// Non-empty set of readable custody-blob versions containing `emitted_blob_version`.
    pub readable_blob_versions: BTreeSet<CustodyBlobVersion>,
    /// Non-empty set of supported durable settlement outcome-record versions.
    pub outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    /// Non-empty set of supported device roles.
    pub supported_device_roles: BTreeSet<DeviceRole>,
    /// Multi-device custody mode consistent with `supported_device_roles`.
    pub multi_device_mode: MultiDeviceCustodyMode,
    /// Device admission capability consistent with `multi_device_mode`.
    pub device_admission: DeviceAdmissionCapability,
    /// Non-empty set of supported wrapping-key protections.
    pub supported_wrapping_protections: BTreeSet<WrappingKeyProtectionKind>,
    /// Non-empty set of supported KDF profiles.
    pub supported_kdf_profiles: BTreeSet<CustodyKdfProfile>,
    /// Non-empty set of supported user-presence confirmation modes.
    pub supported_user_presence_modes: BTreeSet<CustodyUserPresenceMode>,
    /// Non-empty set of supported signing schemes.
    pub supported_signing_schemes: BTreeSet<SignatureSchemeId>,
    /// Non-empty set of supported principal ID forms.
    pub supported_principal_id_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Non-empty set of supported handshake commitment forms.
    pub supported_handshake_commitment_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    /// Supported `Root` PQ anchor commitment forms (non-empty iff `Root` supported).
    pub supported_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    /// Non-empty set of supported recipient envelope algebras.
    pub supported_recipient_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
    /// Supported `R_Z`-erased issuance-secret forms (non-empty iff `Root` supported).
    pub supported_erased_rz_issuance_forms: BTreeSet<IssuanceSecretFormDescriptor>,
    /// Non-empty set of supported held-envelope upgrade verification suites.
    pub supported_upgrade_verification_suites: BTreeSet<CredentialForm>,
    /// Supported `Root` recovery modes (non-empty iff `Root` supported).
    pub supported_recovery_modes: BTreeSet<CustodyRecoveryMode>,
    /// Whether `Root` publisher derivation seed custody is supported (must be `false` on `Reader`-only).
    pub supports_root_publisher_seed: bool,
    /// Declared crash-repetition deduplication behavior.
    pub crash_repetition_behavior: CustodyCrashRepetitionBehavior,
    /// Non-empty set of supported custody operations (zero `Root`-only operations on `Reader`-only).
    pub supported_operations: BTreeSet<CustodyOperationKind>,
}

/// Validated pre-fold static custody member capability declaration (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyMemberDeclaration {
    pub(super) identifier: CustodyIdentifier,
    pub(super) emitted_blob_version: CustodyBlobVersion,
    pub(super) readable_blob_versions: BTreeSet<CustodyBlobVersion>,
    pub(super) outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
    pub(super) supported_device_roles: BTreeSet<DeviceRole>,
    pub(super) multi_device_mode: MultiDeviceCustodyMode,
    pub(super) device_admission: DeviceAdmissionCapability,
    pub(super) supported_wrapping_protections: BTreeSet<WrappingKeyProtectionKind>,
    pub(super) supported_kdf_profiles: BTreeSet<CustodyKdfProfile>,
    pub(super) supported_user_presence_modes: BTreeSet<CustodyUserPresenceMode>,
    pub(super) supported_signing_schemes: BTreeSet<SignatureSchemeId>,
    pub(super) supported_principal_id_forms: BTreeSet<PrincipalIdFormDescriptor>,
    pub(super) supported_handshake_commitment_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    pub(super) supported_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    pub(super) supported_recipient_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
    pub(super) supported_erased_rz_issuance_forms: BTreeSet<IssuanceSecretFormDescriptor>,
    pub(super) supported_upgrade_verification_suites: BTreeSet<CredentialForm>,
    pub(super) supported_recovery_modes: BTreeSet<CustodyRecoveryMode>,
    pub(super) supports_root_publisher_seed: bool,
    pub(super) crash_repetition_behavior: CustodyCrashRepetitionBehavior,
    pub(super) supported_operations: BTreeSet<CustodyOperationKind>,
}
