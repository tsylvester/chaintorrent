//! `CustodyMemberDeclaration` constructors, validation, and capability getters for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyDeclarationDomain,
    CustodyDeclarationError, CustodyIdentifier, CustodyKdfProfile, CustodyMemberDeclaration,
    CustodyMemberDeclarationConstructorParams, CustodyMemberDeclarationInfallibleParams,
    CustodyMemberDeclarationTryNewReturn, CustodyOperationKind, CustodyRecoveryMode,
    CustodyRoleTopologySpec, CustodyUserPresenceMode, DeviceAdmissionCapability, DeviceRole,
    MultiDeviceCustodyMode, RecipientEnvelopeAlgebra, WrappingKeyProtectionKind,
};

impl CustodyMemberDeclaration {
    /// Constructs [`CustodyMemberDeclaration`] infallibly from [`CustodyRoleTopologySpec`] and primary capability entries.
    #[must_use]
    pub fn new(params: CustodyMemberDeclarationInfallibleParams) -> Self {
        let mut readable_blob_versions = params.additional_readable_blob_versions;
        readable_blob_versions.insert(params.emitted_blob_version);

        let mut outcome_record_versions = params.additional_outcome_record_versions;
        outcome_record_versions.insert(params.primary_outcome_record_version);

        let mut supported_wrapping_protections = params.additional_wrapping_protections;
        supported_wrapping_protections.insert(params.primary_wrapping_protection);

        let mut supported_kdf_profiles = params.additional_kdf_profiles;
        supported_kdf_profiles.insert(params.primary_kdf_profile);

        let mut supported_user_presence_modes = params.additional_user_presence_modes;
        supported_user_presence_modes.insert(params.primary_user_presence_mode);

        let mut supported_signing_schemes = params.additional_signing_schemes;
        supported_signing_schemes.insert(params.primary_signing_scheme);

        let mut supported_principal_id_forms = params.additional_principal_id_forms;
        supported_principal_id_forms.insert(params.primary_principal_id_form);

        let mut supported_handshake_commitment_forms = params.additional_handshake_commitment_forms;
        supported_handshake_commitment_forms.insert(params.primary_handshake_commitment_form);

        let mut supported_upgrade_verification_suites =
            params.additional_upgrade_verification_suites;
        supported_upgrade_verification_suites.insert(params.primary_upgrade_verification_suite);

        let mut supported_recipient_envelope_algebras =
            params.additional_recipient_envelope_algebras;
        supported_recipient_envelope_algebras.insert(params.primary_recipient_envelope_algebra);
        for &suite in &supported_upgrade_verification_suites {
            supported_recipient_envelope_algebras
                .insert(RecipientEnvelopeAlgebra::for_credential_form(suite));
        }

        let (
            supported_device_roles,
            multi_device_mode,
            device_admission,
            mut supported_pq_anchor_forms,
            supported_erased_rz_issuance_forms,
            supported_recovery_modes,
            supports_root_publisher_seed,
            supported_operations,
        ) = match params.role_topology {
            CustodyRoleTopologySpec::RootSingleDevice {
                device_admission,
                primary_issuance_form,
                mut additional_issuance_forms,
                primary_pq_anchor_form,
                mut additional_pq_anchor_forms,
                primary_recovery_mode,
                mut additional_recovery_modes,
                supports_root_publisher_seed,
                primary_operation,
                mut additional_operations,
            } => {
                additional_issuance_forms.insert(primary_issuance_form);
                additional_pq_anchor_forms.insert(primary_pq_anchor_form);
                additional_recovery_modes.insert(primary_recovery_mode);
                additional_operations.insert(primary_operation);
                (
                    BTreeSet::from([DeviceRole::Root]),
                    MultiDeviceCustodyMode::SingleRootOnly,
                    device_admission,
                    additional_pq_anchor_forms,
                    additional_issuance_forms,
                    additional_recovery_modes,
                    supports_root_publisher_seed,
                    additional_operations,
                )
            }
            CustodyRoleTopologySpec::RootAndPairedReaders {
                primary_issuance_form,
                mut additional_issuance_forms,
                primary_pq_anchor_form,
                mut additional_pq_anchor_forms,
                primary_recovery_mode,
                mut additional_recovery_modes,
                supports_root_publisher_seed,
                primary_operation,
                mut additional_operations,
            } => {
                additional_issuance_forms.insert(primary_issuance_form);
                additional_pq_anchor_forms.insert(primary_pq_anchor_form);
                additional_recovery_modes.insert(primary_recovery_mode);
                additional_operations.insert(primary_operation);
                supported_signing_schemes.insert(SignatureSchemeId::MlDsa87);
                (
                    BTreeSet::from([DeviceRole::Root, DeviceRole::Reader]),
                    MultiDeviceCustodyMode::AccountRegistryPairedReaders,
                    DeviceAdmissionCapability::AccountSignerAndRoleDelegation,
                    additional_pq_anchor_forms,
                    additional_issuance_forms,
                    additional_recovery_modes,
                    supports_root_publisher_seed,
                    additional_operations,
                )
            }
            CustodyRoleTopologySpec::ReaderOnly {
                primary_shared_compensable,
                additional_shared_compensable,
                shared_resumable_operations,
                supports_read_operation,
            } => {
                supported_signing_schemes.insert(SignatureSchemeId::MlDsa87);
                let mut ops = BTreeSet::from([primary_shared_compensable.into_operation_kind()]);
                for op in additional_shared_compensable {
                    ops.insert(op.into_operation_kind());
                }
                for op in shared_resumable_operations {
                    ops.insert(op.into_operation_kind());
                }
                if supports_read_operation {
                    ops.insert(CustodyOperationKind::ReadCustodiedMaterial);
                }
                (
                    BTreeSet::from([DeviceRole::Reader]),
                    MultiDeviceCustodyMode::AccountRegistryPairedReaders,
                    DeviceAdmissionCapability::AccountSignerAndRoleDelegation,
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    false,
                    ops,
                )
            }
        };

        if supported_recovery_modes.contains(&CustodyRecoveryMode::ExplicitRotation) {
            supported_pq_anchor_forms.insert(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87);
            supported_signing_schemes.insert(SignatureSchemeId::MlDsa87);
        }

        Self {
            identifier: params.identifier,
            emitted_blob_version: params.emitted_blob_version,
            readable_blob_versions,
            outcome_record_versions,
            supported_device_roles,
            multi_device_mode,
            device_admission,
            supported_wrapping_protections,
            supported_kdf_profiles,
            supported_user_presence_modes,
            supported_signing_schemes,
            supported_principal_id_forms,
            supported_handshake_commitment_forms,
            supported_pq_anchor_forms,
            supported_recipient_envelope_algebras,
            supported_erased_rz_issuance_forms,
            supported_upgrade_verification_suites,
            supported_recovery_modes,
            supports_root_publisher_seed,
            crash_repetition_behavior: params.crash_repetition_behavior,
            supported_operations,
        }
    }

    /// Validates all `IW-02`, `IW-04`, `IW-05`, and `CR-07` capability, topology, and role-confinement invariants on a custody member declaration.
    pub fn try_new(
        params: CustodyMemberDeclarationConstructorParams,
    ) -> CustodyMemberDeclarationTryNewReturn {
        if params.readable_blob_versions.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::BlobVersion,
            });
        }
        if params.outcome_record_versions.is_empty() {
            return Err(CustodyDeclarationError::EmptySupportedOutcomeRecordVersions);
        }
        if params.supported_device_roles.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::DeviceRole,
            });
        }
        if params.supported_wrapping_protections.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::WrappingKeyProtection,
            });
        }
        if params.supported_kdf_profiles.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::KdfProfile,
            });
        }
        if params.supported_user_presence_modes.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::UserPresence,
            });
        }
        if params.supported_signing_schemes.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::SigningScheme,
            });
        }
        if params.supported_principal_id_forms.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::PrincipalIdForm,
            });
        }
        if params.supported_handshake_commitment_forms.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::HandshakeCommitmentForm,
            });
        }
        if params.supported_recipient_envelope_algebras.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::RecipientAlgebra,
            });
        }
        if params.supported_upgrade_verification_suites.is_empty() {
            return Err(CustodyDeclarationError::EmptyDeclarationCapabilitySet {
                domain: CustodyDeclarationDomain::UpgradeVerificationSuite,
            });
        }
        if params.supported_operations.is_empty() {
            return Err(CustodyDeclarationError::EmptySupportedOperations);
        }
        let has_root = params.supported_device_roles.contains(&DeviceRole::Root);
        let has_reader = params.supported_device_roles.contains(&DeviceRole::Reader);
        match params.multi_device_mode {
            MultiDeviceCustodyMode::SingleRootOnly => {
                if has_reader {
                    return Err(
                        CustodyDeclarationError::MultiDeviceModeInconsistentWithRoles {
                            multi_device_mode: params.multi_device_mode,
                        },
                    );
                }
            }
            MultiDeviceCustodyMode::AccountRegistryPairedReaders => {
                if !has_reader {
                    return Err(
                        CustodyDeclarationError::MultiDeviceModeInconsistentWithRoles {
                            multi_device_mode: params.multi_device_mode,
                        },
                    );
                }
                if params.device_admission
                    != DeviceAdmissionCapability::AccountSignerAndRoleDelegation
                {
                    return Err(
                        CustodyDeclarationError::PairedReadersRequireAccountDeviceAdmission,
                    );
                }
                if !params
                    .supported_signing_schemes
                    .contains(&SignatureSchemeId::MlDsa87)
                {
                    return Err(CustodyDeclarationError::PairedReadersRequireMlDsa87SigningSupport);
                }
            }
        }
        if has_root {
            if params.supported_erased_rz_issuance_forms.is_empty() {
                return Err(CustodyDeclarationError::RootDeclarationMissingIssuanceForms);
            }
            if params.supported_pq_anchor_forms.is_empty() {
                return Err(CustodyDeclarationError::RootDeclarationMissingPqAnchorForms);
            }
            if params.supported_recovery_modes.is_empty() {
                return Err(CustodyDeclarationError::RootDeclarationMissingRecoveryModes);
            }
        } else {
            if !params.supported_erased_rz_issuance_forms.is_empty() {
                return Err(CustodyDeclarationError::ReaderOnlyDeclarationForbidsIssuanceForms);
            }
            if !params.supported_pq_anchor_forms.is_empty() {
                return Err(CustodyDeclarationError::ReaderOnlyDeclarationForbidsPqAnchorForms);
            }
            if !params.supported_recovery_modes.is_empty() {
                return Err(CustodyDeclarationError::ReaderOnlyDeclarationForbidsRecoveryModes);
            }
            if params.supports_root_publisher_seed {
                return Err(CustodyDeclarationError::ReaderOnlyDeclarationForbidsPublisherSeed);
            }
            for &operation in &params.supported_operations {
                if operation.requires_root_role() {
                    return Err(CustodyDeclarationError::RootOnlyOperationRefusedOnReader {
                        operation,
                    });
                }
            }
        }
        for &credential_form in &params.supported_upgrade_verification_suites {
            let required_algebra = RecipientEnvelopeAlgebra::for_credential_form(credential_form);
            if !params
                .supported_recipient_envelope_algebras
                .contains(&required_algebra)
            {
                return Err(
                    CustodyDeclarationError::HeldEnvelopeSuiteNotCoveredByEnvelopeAlgebras {
                        credential_form,
                        required_algebra,
                    },
                );
            }
        }
        if params
            .supported_recovery_modes
            .contains(&CustodyRecoveryMode::ExplicitRotation)
            && (!params
                .supported_pq_anchor_forms
                .contains(&PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
                || !params
                    .supported_signing_schemes
                    .contains(&SignatureSchemeId::MlDsa87))
        {
            return Err(
                CustodyDeclarationError::ExplicitRotationCapabilityRequiresRotationGuardedAnchorSupport,
            );
        }
        Ok(Self {
            identifier: params.identifier,
            emitted_blob_version: params.emitted_blob_version,
            readable_blob_versions: params.readable_blob_versions,
            outcome_record_versions: params.outcome_record_versions,
            supported_device_roles: params.supported_device_roles,
            multi_device_mode: params.multi_device_mode,
            device_admission: params.device_admission,
            supported_wrapping_protections: params.supported_wrapping_protections,
            supported_kdf_profiles: params.supported_kdf_profiles,
            supported_user_presence_modes: params.supported_user_presence_modes,
            supported_signing_schemes: params.supported_signing_schemes,
            supported_principal_id_forms: params.supported_principal_id_forms,
            supported_handshake_commitment_forms: params.supported_handshake_commitment_forms,
            supported_pq_anchor_forms: params.supported_pq_anchor_forms,
            supported_recipient_envelope_algebras: params.supported_recipient_envelope_algebras,
            supported_erased_rz_issuance_forms: params.supported_erased_rz_issuance_forms,
            supported_upgrade_verification_suites: params.supported_upgrade_verification_suites,
            supported_recovery_modes: params.supported_recovery_modes,
            supports_root_publisher_seed: params.supports_root_publisher_seed,
            crash_repetition_behavior: params.crash_repetition_behavior,
            supported_operations: params.supported_operations,
        })
    }

    /// Custody members declare plan-selected collaborator capabilities rather than fixed inner family member selections (`false`).
    #[must_use]
    pub const fn has_fixed_inner_family_selections(&self) -> bool {
        false
    }

    /// Returns the owning [`CustodyIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> CustodyIdentifier {
        self.identifier
    }

    /// Returns the emitted [`CustodyBlobVersion`].
    #[must_use]
    pub const fn emitted_blob_version(&self) -> CustodyBlobVersion {
        self.emitted_blob_version
    }

    /// Borrows the supported readable [`CustodyBlobVersion`] set.
    #[must_use]
    pub const fn readable_blob_versions(&self) -> &BTreeSet<CustodyBlobVersion> {
        &self.readable_blob_versions
    }

    /// Borrows the supported durable [`SettlementOutcomeRecordVersion`] set.
    #[must_use]
    pub const fn outcome_record_versions(&self) -> &BTreeSet<SettlementOutcomeRecordVersion> {
        &self.outcome_record_versions
    }

    /// Borrows the supported [`DeviceRole`] set.
    #[must_use]
    pub const fn supported_device_roles(&self) -> &BTreeSet<DeviceRole> {
        &self.supported_device_roles
    }

    /// Returns the declared [`MultiDeviceCustodyMode`].
    #[must_use]
    pub const fn multi_device_mode(&self) -> MultiDeviceCustodyMode {
        self.multi_device_mode
    }

    /// Returns the declared [`DeviceAdmissionCapability`].
    #[must_use]
    pub const fn device_admission(&self) -> DeviceAdmissionCapability {
        self.device_admission
    }

    /// Borrows the supported [`WrappingKeyProtectionKind`] set.
    #[must_use]
    pub const fn supported_wrapping_protections(&self) -> &BTreeSet<WrappingKeyProtectionKind> {
        &self.supported_wrapping_protections
    }

    /// Borrows the supported [`CustodyKdfProfile`] set.
    #[must_use]
    pub const fn supported_kdf_profiles(&self) -> &BTreeSet<CustodyKdfProfile> {
        &self.supported_kdf_profiles
    }

    /// Borrows the supported [`CustodyUserPresenceMode`] set.
    #[must_use]
    pub const fn supported_user_presence_modes(&self) -> &BTreeSet<CustodyUserPresenceMode> {
        &self.supported_user_presence_modes
    }

    /// Borrows the supported [`SignatureSchemeId`] set.
    #[must_use]
    pub const fn supported_signing_schemes(&self) -> &BTreeSet<SignatureSchemeId> {
        &self.supported_signing_schemes
    }

    /// Borrows the supported [`PrincipalIdFormDescriptor`] set.
    #[must_use]
    pub const fn supported_principal_id_forms(&self) -> &BTreeSet<PrincipalIdFormDescriptor> {
        &self.supported_principal_id_forms
    }

    /// Borrows the supported [`HandshakeKeyCommitmentFormDescriptor`] set.
    #[must_use]
    pub const fn supported_handshake_commitment_forms(
        &self,
    ) -> &BTreeSet<HandshakeKeyCommitmentFormDescriptor> {
        &self.supported_handshake_commitment_forms
    }

    /// Borrows the supported [`PqKeyCommitmentFormDescriptor`] set.
    #[must_use]
    pub const fn supported_pq_anchor_forms(&self) -> &BTreeSet<PqKeyCommitmentFormDescriptor> {
        &self.supported_pq_anchor_forms
    }

    /// Borrows the supported [`RecipientEnvelopeAlgebra`] set.
    #[must_use]
    pub const fn supported_recipient_envelope_algebras(
        &self,
    ) -> &BTreeSet<RecipientEnvelopeAlgebra> {
        &self.supported_recipient_envelope_algebras
    }

    /// Borrows the supported [`IssuanceSecretFormDescriptor`] set.
    #[must_use]
    pub const fn supported_erased_rz_issuance_forms(
        &self,
    ) -> &BTreeSet<IssuanceSecretFormDescriptor> {
        &self.supported_erased_rz_issuance_forms
    }

    /// Borrows the supported held-envelope upgrade verification [`CredentialForm`] set.
    #[must_use]
    pub const fn supported_upgrade_verification_suites(&self) -> &BTreeSet<CredentialForm> {
        &self.supported_upgrade_verification_suites
    }

    /// Borrows the supported [`CustodyRecoveryMode`] set.
    #[must_use]
    pub const fn supported_recovery_modes(&self) -> &BTreeSet<CustodyRecoveryMode> {
        &self.supported_recovery_modes
    }

    /// Returns whether `Root` publisher derivation seed custody is supported.
    #[must_use]
    pub const fn supports_root_publisher_seed(&self) -> bool {
        self.supports_root_publisher_seed
    }

    /// Returns the declared [`CustodyCrashRepetitionBehavior`].
    #[must_use]
    pub const fn crash_repetition_behavior(&self) -> CustodyCrashRepetitionBehavior {
        self.crash_repetition_behavior
    }

    /// Borrows the supported [`CustodyOperationKind`] set.
    #[must_use]
    pub const fn supported_operations(&self) -> &BTreeSet<CustodyOperationKind> {
        &self.supported_operations
    }
}
