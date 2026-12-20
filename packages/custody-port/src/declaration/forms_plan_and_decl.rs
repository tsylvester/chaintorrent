//! Input/output form descriptors and `CustodyStagePlanParams` constructors and validators for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use super::interface::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyInputFormDescriptor,
    CustodyInputFormValidationReturn, CustodyKdfProfile, CustodyOperationEffectProfile,
    CustodyOperationKind, CustodyOutputFormDescriptor, CustodyOutputInheritanceRule,
    CustodyRecoveryMode, CustodyStagePlanParams, CustodyStagePlanParamsConstructorParams,
    CustodyStagePlanParamsInfallibleParams, CustodyStagePlanParamsTryNewReturn,
    CustodyUserPresenceMode, DeviceRole, RecipientEnvelopeAlgebra,
    RoleAndFinalityScopedOperationPlan, WrappingKeyProtectionKind,
};

impl CustodyInputFormDescriptor {
    /// Projects the owning [`CustodyOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> CustodyOperationKind {
        match self {
            Self::ProvisionRootAuthority { .. } => CustodyOperationKind::ProvisionRootAuthority,
            Self::ProvisionDeviceAndEnvelopeSecrets { .. } => {
                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
            }
            Self::StoreErasedRzIssuanceSecret { .. } => {
                CustodyOperationKind::StoreErasedRzIssuanceSecret
            }
            Self::PersistEntitlementEnvelope { .. } => {
                CustodyOperationKind::PersistEntitlementEnvelope
            }
            Self::VerifyAndStageInPlaceUpgrade(_) => {
                CustodyOperationKind::VerifyAndStageInPlaceUpgrade
            }
            Self::FinalizeVerifiedUpgrade { .. } => CustodyOperationKind::FinalizeVerifiedUpgrade,
            Self::RecoverRootFromHolderSeed { .. } => {
                CustodyOperationKind::RecoverRootFromHolderSeed
            }
            Self::PurgeRevokedDeviceCustody { .. } => {
                CustodyOperationKind::PurgeRevokedDeviceCustody
            }
            Self::ReadCustodiedMaterial { .. } => CustodyOperationKind::ReadCustodiedMaterial,
        }
    }

    /// Projects the required [`DeviceRole`] for this input form.
    #[must_use]
    pub const fn required_device_role(&self) -> DeviceRole {
        match self {
            Self::ProvisionRootAuthority { .. }
            | Self::StoreErasedRzIssuanceSecret { .. }
            | Self::RecoverRootFromHolderSeed { .. } => DeviceRole::Root,
            Self::ProvisionDeviceAndEnvelopeSecrets { device_role, .. }
            | Self::PersistEntitlementEnvelope { device_role, .. }
            | Self::FinalizeVerifiedUpgrade { device_role, .. }
            | Self::PurgeRevokedDeviceCustody { device_role, .. }
            | Self::ReadCustodiedMaterial { device_role, .. } => *device_role,
            Self::VerifyAndStageInPlaceUpgrade(upgrade) => upgrade.device_role(),
        }
    }

    /// Validates intra-form and cross-slot relations on `self`.
    pub fn validate_slot_relations(&self) -> CustodyInputFormValidationReturn {
        match self {
            Self::ProvisionRootAuthority {
                handshake_commitment_form,
                signing_scheme,
                ..
            } => {
                if !handshake_commitment_form.admits_scheme(*signing_scheme) {
                    return Err(
                        CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
                            handshake_form: *handshake_commitment_form,
                            scheme_id: *signing_scheme,
                        },
                    );
                }
            }
            Self::ProvisionDeviceAndEnvelopeSecrets {
                handshake_commitment_form,
                ..
            } => {
                if !handshake_commitment_form.admits_scheme(SignatureSchemeId::MlDsa87) {
                    return Err(
                        CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
                            handshake_form: *handshake_commitment_form,
                            scheme_id: SignatureSchemeId::MlDsa87,
                        },
                    );
                }
            }
            Self::StoreErasedRzIssuanceSecret { .. }
            | Self::VerifyAndStageInPlaceUpgrade(_)
            | Self::PurgeRevokedDeviceCustody { .. } => {}
            Self::PersistEntitlementEnvelope { envelope_form, .. } => {
                let _suite =
                    RecipientEnvelopeAlgebra::admit_entitlement_envelope_form(*envelope_form)?;
            }
            Self::FinalizeVerifiedUpgrade { .. } => {}
            Self::RecoverRootFromHolderSeed {
                recovery_mode,
                handshake_commitment_form,
                signing_scheme,
                pq_anchor_form,
                ..
            } => {
                if !handshake_commitment_form.admits_scheme(*signing_scheme) {
                    return Err(
                        CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
                            handshake_form: *handshake_commitment_form,
                            scheme_id: *signing_scheme,
                        },
                    );
                }
                if *recovery_mode == CustodyRecoveryMode::ExplicitRotation {
                    if !signing_scheme.has_pq_rotation_and_migration_authority() {
                        return Err(CustodyDeclarationError::NonMlDsa87ExplicitRotationScheme {
                            actual_scheme: *signing_scheme,
                        });
                    }
                    if *pq_anchor_form != PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 {
                        return Err(
                            CustodyDeclarationError::ExplicitRotationRecoveryRequiresRotationGuardedAnchor {
                                actual_anchor_form: *pq_anchor_form,
                            },
                        );
                    }
                }
            }
            Self::ReadCustodiedMaterial {
                device_role,
                record_kind,
                ..
            } => {
                if !device_role.admits_record_kind(*record_kind) {
                    return Err(CustodyDeclarationError::RootOnlyRecordRefusedOnReader {
                        record_kind: *record_kind,
                    });
                }
            }
        }
        Ok(self.operation_kind())
    }
}

impl CustodyOutputFormDescriptor {
    /// Projects the owning [`CustodyOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> CustodyOperationKind {
        match self {
            Self::ProvisionRootAuthority { .. } => CustodyOperationKind::ProvisionRootAuthority,
            Self::ProvisionDeviceAndEnvelopeSecrets { .. } => {
                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
            }
            Self::StoreErasedRzIssuanceSecret { .. } => {
                CustodyOperationKind::StoreErasedRzIssuanceSecret
            }
            Self::PersistEntitlementEnvelope { .. } => {
                CustodyOperationKind::PersistEntitlementEnvelope
            }
            Self::VerifyAndStageInPlaceUpgrade { .. } => {
                CustodyOperationKind::VerifyAndStageInPlaceUpgrade
            }
            Self::FinalizeVerifiedUpgrade { .. } => CustodyOperationKind::FinalizeVerifiedUpgrade,
            Self::RecoverRootFromHolderSeed { .. } => {
                CustodyOperationKind::RecoverRootFromHolderSeed
            }
            Self::PurgeRevokedDeviceCustody { .. } => {
                CustodyOperationKind::PurgeRevokedDeviceCustody
            }
            Self::ReadCustodiedMaterial { .. } => CustodyOperationKind::ReadCustodiedMaterial,
        }
    }

    /// Projects the emitted [`CustodyBlobVersion`], or `None` on purge/read operations that emit no new blob.
    #[must_use]
    pub const fn emitted_blob_version(&self) -> Option<CustodyBlobVersion> {
        match self {
            Self::ProvisionRootAuthority { blob_version, .. }
            | Self::ProvisionDeviceAndEnvelopeSecrets { blob_version, .. }
            | Self::StoreErasedRzIssuanceSecret { blob_version, .. }
            | Self::PersistEntitlementEnvelope { blob_version, .. }
            | Self::RecoverRootFromHolderSeed { blob_version, .. } => Some(*blob_version),
            Self::VerifyAndStageInPlaceUpgrade {
                target_blob_version,
                ..
            }
            | Self::FinalizeVerifiedUpgrade {
                target_blob_version,
                ..
            } => Some(*target_blob_version),
            Self::PurgeRevokedDeviceCustody { .. } | Self::ReadCustodiedMaterial { .. } => None,
        }
    }

    /// Projects the static slice of [`CustodyOutputInheritanceRule`]s for this output form.
    #[must_use]
    pub const fn inherited_properties(&self) -> &'static [CustodyOutputInheritanceRule] {
        self.operation_kind().output_inheritance_rules()
    }
}

impl CustodyStagePlanParams {
    /// Constructs [`CustodyStagePlanParams`] infallibly from [`RoleAndFinalityScopedOperationPlan`].
    #[must_use]
    pub const fn new(params: CustodyStagePlanParamsInfallibleParams) -> Self {
        let (
            device_role,
            operation_kind,
            execution_scope,
            has_wired_finalizer,
            has_wired_compensation,
        ) = match params.operation_plan {
            RoleAndFinalityScopedOperationPlan::ReadOnly { device_role } => (
                device_role,
                CustodyOperationKind::ReadCustodiedMaterial,
                None,
                false,
                false,
            ),
            RoleAndFinalityScopedOperationPlan::RootCompensable {
                operation,
                execution_scope,
            } => (
                DeviceRole::Root,
                operation.into_operation_kind(),
                Some(execution_scope),
                true,
                true,
            ),
            RoleAndFinalityScopedOperationPlan::SharedCompensable {
                device_role,
                operation,
                execution_scope,
            } => (
                device_role,
                operation.into_operation_kind(),
                Some(execution_scope),
                true,
                true,
            ),
            RoleAndFinalityScopedOperationPlan::SharedResumable {
                device_role,
                operation,
                execution_scope,
            } => (
                device_role,
                operation.into_operation_kind(),
                Some(execution_scope),
                false,
                false,
            ),
        };
        Self {
            device_role,
            operation_kind,
            expected_blob_version: params.expected_blob_version,
            wrapping_key_protection: params.wrapping_key_protection,
            kdf_profile: params.kdf_profile,
            user_presence_mode: params.user_presence_mode,
            execution_scope,
            has_wired_finalizer,
            has_wired_compensation,
            admits_crash_repetition: params.admits_crash_repetition,
        }
    }

    /// Validates boundary stage plan parameters for role confinement, execution scope, and finality wiring.
    pub fn try_new(
        params: CustodyStagePlanParamsConstructorParams,
    ) -> CustodyStagePlanParamsTryNewReturn {
        if params.device_role == DeviceRole::Reader && params.operation_kind.requires_root_role() {
            return Err(CustodyDeclarationError::RootOnlyOperationRefusedOnReader {
                operation: params.operation_kind,
            });
        }
        match params.operation_kind.effect_profile() {
            CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect => {
                if params.execution_scope.is_some() {
                    return Err(
                        CustodyDeclarationError::ReadOnlyOperationForbidsExecutionIdempotencyScope,
                    );
                }
                if params.has_wired_finalizer || params.has_wired_compensation {
                    return Err(
                        CustodyDeclarationError::NonCompensableOperationForbidsFinalizerOrCompensation {
                            operation: params.operation_kind,
                            has_wired_finalizer: params.has_wired_finalizer,
                            has_wired_compensation: params.has_wired_compensation,
                        },
                    );
                }
            }
            CustodyOperationEffectProfile::IrreversibleCompensable { .. } => {
                if params.execution_scope.is_none() {
                    return Err(
                        CustodyDeclarationError::IrreversibleOperationRequiresExecutionIdempotencyScope {
                            operation: params.operation_kind,
                        },
                    );
                }
                if !(params.has_wired_finalizer && params.has_wired_compensation) {
                    return Err(
                        CustodyDeclarationError::CompensableOperationRequiresFinalizerAndCompensation {
                            operation: params.operation_kind,
                            has_wired_finalizer: params.has_wired_finalizer,
                            has_wired_compensation: params.has_wired_compensation,
                        },
                    );
                }
            }
            CustodyOperationEffectProfile::IrreversibleResumable => {
                if params.execution_scope.is_none() {
                    return Err(
                        CustodyDeclarationError::IrreversibleOperationRequiresExecutionIdempotencyScope {
                            operation: params.operation_kind,
                        },
                    );
                }
                if params.has_wired_finalizer || params.has_wired_compensation {
                    return Err(
                        CustodyDeclarationError::NonCompensableOperationForbidsFinalizerOrCompensation {
                            operation: params.operation_kind,
                            has_wired_finalizer: params.has_wired_finalizer,
                            has_wired_compensation: params.has_wired_compensation,
                        },
                    );
                }
            }
        }
        Ok(Self {
            device_role: params.device_role,
            operation_kind: params.operation_kind,
            expected_blob_version: params.expected_blob_version,
            wrapping_key_protection: params.wrapping_key_protection,
            kdf_profile: params.kdf_profile,
            user_presence_mode: params.user_presence_mode,
            execution_scope: params.execution_scope,
            has_wired_finalizer: params.has_wired_finalizer,
            has_wired_compensation: params.has_wired_compensation,
            admits_crash_repetition: params.admits_crash_repetition,
        })
    }

    /// Returns the target [`DeviceRole`].
    #[must_use]
    pub const fn device_role(&self) -> DeviceRole {
        self.device_role
    }

    /// Returns the planned [`CustodyOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> CustodyOperationKind {
        self.operation_kind
    }

    /// Returns the expected [`CustodyBlobVersion`].
    #[must_use]
    pub const fn expected_blob_version(&self) -> CustodyBlobVersion {
        self.expected_blob_version
    }

    /// Returns the [`WrappingKeyProtectionKind`].
    #[must_use]
    pub const fn wrapping_key_protection(&self) -> WrappingKeyProtectionKind {
        self.wrapping_key_protection
    }

    /// Returns the [`CustodyKdfProfile`].
    #[must_use]
    pub const fn kdf_profile(&self) -> CustodyKdfProfile {
        self.kdf_profile
    }

    /// Returns the [`CustodyUserPresenceMode`].
    #[must_use]
    pub const fn user_presence_mode(&self) -> CustodyUserPresenceMode {
        self.user_presence_mode
    }

    /// Returns the optional [`ExecutionIdempotencyScopeKind`].
    #[must_use]
    pub const fn execution_scope(&self) -> Option<ExecutionIdempotencyScopeKind> {
        self.execution_scope
    }

    /// Returns whether an idempotent finalizer is wired.
    #[must_use]
    pub const fn has_wired_finalizer(&self) -> bool {
        self.has_wired_finalizer
    }

    /// Returns whether an idempotent compensation is wired.
    #[must_use]
    pub const fn has_wired_compensation(&self) -> bool {
        self.has_wired_compensation
    }

    /// Returns whether the enclosing plan explicitly admits crash repetition.
    #[must_use]
    pub const fn admits_crash_repetition(&self) -> bool {
        self.admits_crash_repetition
    }
}
