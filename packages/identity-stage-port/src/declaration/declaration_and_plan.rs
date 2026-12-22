//! Invariant-guarded constructors, getters, and projections for [`IdentityStagePlanParameters`], [`IdentityStageInputFormBundle`], and [`IdentityStageOutputFormBundle`] in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::{
    IdentityCustodyCapability, IdentityDevicePermission, IdentityDeviceRole,
    IdentityLocalPurgeTarget, IdentitySigningOrigin, IdentityStageDeclarationError,
    IdentityStageFieldInheritance, IdentityStageInputFormBundle, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStageOutputFormBundle,
    IdentityStageOutputFormBundleConstructorParams, IdentityStageOutputFormBundleTryNewReturn,
    IdentityStageOutputFormDescriptor, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParams, IdentityStagePlanParametersTryNewReturn,
    MAX_REVOCATION_VIEW_AGE_SECONDS, MIN_CUSTODY_ADAPTER_VERSION,
};

fn validate_device_scheme_for_chain_forms(
    chain_forms: SuiteChainFormsIdentifier,
    scheme_id: SignatureSchemeId,
) -> Result<(), IdentityStageDeclarationError> {
    let admitted = match chain_forms {
        SuiteChainFormsIdentifier::Evm => {
            scheme_id.is_admitted_for_handshake_binding()
                || scheme_id == SignatureSchemeId::Secp256k1
        }
        SuiteChainFormsIdentifier::ChainPq => scheme_id.is_post_quantum_or_hybrid(),
    };
    if !admitted {
        return Err(IdentityStageDeclarationError::DeviceSchemeDisallowed {
            chain_forms,
            scheme_id,
        });
    }
    Ok(())
}

fn validate_device_permissions(
    role: IdentityDeviceRole,
    permissions: &BTreeSet<IdentityDevicePermission>,
) -> Result<(), IdentityStageDeclarationError> {
    if permissions.is_empty() {
        return Err(IdentityStageDeclarationError::EmptyDevicePermissionSet);
    }
    for &permission in permissions {
        if !permission.is_admitted_for_role(role) {
            return Err(
                IdentityStageDeclarationError::PermissionDisallowedForDeviceRole {
                    role,
                    permission,
                },
            );
        }
    }
    Ok(())
}

impl IdentityStageOperationPlanParams {
    /// Projects the closed [`IdentityStageOperationKind`] for `self`.
    #[must_use]
    pub const fn operation_kind(&self) -> IdentityStageOperationKind {
        match self {
            Self::BindIdentity(_) => IdentityStageOperationKind::BindIdentity,
            Self::RegisterEnvelopeKeys(_) => IdentityStageOperationKind::RegisterEnvelopeKeys,
            Self::RotatePqKeyCommitment(_) => IdentityStageOperationKind::RotatePqKeyCommitment,
            Self::CoordinateQ17gPairing(_) => IdentityStageOperationKind::CoordinateQ17gPairing,
            Self::AdmitDevice(_) => IdentityStageOperationKind::AdmitDevice,
            Self::RescopeDevice(_) => IdentityStageOperationKind::RescopeDevice,
            Self::RevokeDevice(_) => IdentityStageOperationKind::RevokeDevice,
            Self::PurgeRevokedDeviceLocalState(_) => {
                IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            }
            Self::UpgradeCustodyInPlace(_) => IdentityStageOperationKind::UpgradeCustodyInPlace,
            Self::RecoverIdentity(_) => IdentityStageOperationKind::RecoverIdentity,
            Self::RotateAuthority(_) => IdentityStageOperationKind::RotateAuthority,
        }
    }
}

impl IdentityStagePlanParameters {
    /// Validates cross-cutting chain, `CAIP-2`, signing-origin, custody-capability, device-role, and operation-specific invariants (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
    pub fn try_new(
        params: IdentityStagePlanParametersConstructorParams,
    ) -> IdentityStagePlanParametersTryNewReturn {
        let actual_namespace = params.caip2_chain_id.namespace();
        let namespace_matches = match params.chain_forms {
            SuiteChainFormsIdentifier::Evm => actual_namespace == Caip2ChainNamespace::Eip155,
            SuiteChainFormsIdentifier::ChainPq => actual_namespace == Caip2ChainNamespace::ChainPq,
        };
        if !namespace_matches {
            return Err(
                IdentityStageDeclarationError::Caip2NamespaceMismatchForChainForms {
                    chain_forms: params.chain_forms,
                    actual_namespace,
                },
            );
        }

        let operation = params.operation_params.operation_kind();
        if operation.expected_intent_action().is_some() {
            let expected_intent_form = match params.chain_forms {
                SuiteChainFormsIdentifier::Evm => SignedIntentFormDescriptor::EvmEip712,
                SuiteChainFormsIdentifier::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
            };
            if !params
                .signing_origin
                .admits_signed_intent_form(expected_intent_form)
            {
                return Err(
                    IdentityStageDeclarationError::SigningOriginDisallowsIntentForm {
                        signing_origin: params.signing_origin,
                        intent_form: expected_intent_form,
                    },
                );
            }
        }

        if params.required_custody_capabilities.is_empty() {
            return Err(IdentityStageDeclarationError::EmptyRequiredCustodyCapabilities);
        }

        let requires_root = match &params.operation_params {
            IdentityStageOperationPlanParams::RecoverIdentity(recover) => {
                recover.recovery_mode.requires_root_device_role()
            }
            IdentityStageOperationPlanParams::BindIdentity(_)
            | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
            | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
            | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
            | IdentityStageOperationPlanParams::AdmitDevice(_)
            | IdentityStageOperationPlanParams::RescopeDevice(_)
            | IdentityStageOperationPlanParams::RevokeDevice(_)
            | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
            | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
            | IdentityStageOperationPlanParams::RotateAuthority(_) => {
                operation.requires_root_authority()
            }
        };
        if requires_root && params.acting_device_role != IdentityDeviceRole::Root {
            return Err(IdentityStageDeclarationError::RootDeviceRoleRequired { operation });
        }

        match &params.operation_params {
            IdentityStageOperationPlanParams::BindIdentity(bind) => {
                let allowed = match bind.handshake_form {
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake => true,
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake => {
                        match params.chain_forms {
                            SuiteChainFormsIdentifier::Evm => true,
                            SuiteChainFormsIdentifier::ChainPq => false,
                        }
                    }
                    HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => false,
                };
                if !allowed {
                    return Err(
                        IdentityStageDeclarationError::HandshakeFormDisallowedForBinding {
                            chain_forms: params.chain_forms,
                            handshake_form: bind.handshake_form,
                        },
                    );
                }
            }
            IdentityStageOperationPlanParams::RegisterEnvelopeKeys(reg) => {
                if !reg.envelope_algebra.is_recipient_delivery_algebra() {
                    return Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
                        envelope_algebra: reg.envelope_algebra,
                    });
                }
                if !reg
                    .envelope_algebra
                    .admits_credential_form(reg.credential_form)
                {
                    return Err(
                        IdentityStageDeclarationError::IncompatibleCredentialFormForEnvelopeAlgebra {
                            envelope_algebra: reg.envelope_algebra,
                            credential_form: reg.credential_form,
                        },
                    );
                }
                let capability_choice = reg.credential_form.capability_choice();
                if !params
                    .chain_forms
                    .admits_capability_choice(capability_choice)
                {
                    return Err(
                        IdentityStageDeclarationError::CapabilityChoiceDisallowedForChainForms {
                            chain_forms: params.chain_forms,
                            capability_choice,
                        },
                    );
                }
            }
            IdentityStageOperationPlanParams::RotatePqKeyCommitment(_) => {}
            IdentityStageOperationPlanParams::CoordinateQ17gPairing(pair) => {
                if !pair.pairwise_algebra.is_pairwise_device_pairing_algebra() {
                    return Err(IdentityStageDeclarationError::NonPairwisePairingAlgebra {
                        envelope_algebra: pair.pairwise_algebra,
                    });
                }
                if !pair
                    .recipient_envelope_algebra
                    .is_recipient_delivery_algebra()
                {
                    return Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
                        envelope_algebra: pair.recipient_envelope_algebra,
                    });
                }
                if pair.target_device_role != IdentityDeviceRole::Reader {
                    return Err(IdentityStageDeclarationError::PairingTargetMustBeReader {
                        target_device_role: pair.target_device_role,
                    });
                }
            }
            IdentityStageOperationPlanParams::AdmitDevice(admit) => {
                validate_device_scheme_for_chain_forms(
                    params.chain_forms,
                    admit.target_device_scheme,
                )?;
                validate_device_permissions(admit.target_device_role, &admit.granted_permissions)?;
            }
            IdentityStageOperationPlanParams::RescopeDevice(rescope) => {
                validate_device_scheme_for_chain_forms(
                    params.chain_forms,
                    rescope.target_device_scheme,
                )?;
                validate_device_permissions(
                    rescope.target_device_role,
                    &rescope.updated_permissions,
                )?;
            }
            IdentityStageOperationPlanParams::RevokeDevice(revoke) => {
                validate_device_scheme_for_chain_forms(
                    params.chain_forms,
                    revoke.target_device_scheme,
                )?;
            }
            IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(purge) => {
                if purge.max_view_age_seconds == 0
                    || purge.max_view_age_seconds > MAX_REVOCATION_VIEW_AGE_SECONDS
                {
                    return Err(
                        IdentityStageDeclarationError::InvalidRevocationViewAgeBound {
                            actual_seconds: purge.max_view_age_seconds,
                            max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS,
                        },
                    );
                }
                if !purge
                    .purge_targets
                    .contains(&IdentityLocalPurgeTarget::PersistedEnvelopes)
                    || !purge
                        .purge_targets
                        .contains(&IdentityLocalPurgeTarget::RecipientEnvelopeSecrets)
                {
                    return Err(IdentityStageDeclarationError::IncompleteRevokedDevicePurgeTargets);
                }
            }
            IdentityStageOperationPlanParams::UpgradeCustodyInPlace(upgrade) => {
                if upgrade.target_adapter_version < MIN_CUSTODY_ADAPTER_VERSION {
                    return Err(IdentityStageDeclarationError::ZeroCustodyAdapterVersion);
                }
                if !upgrade
                    .recipient_envelope_algebra
                    .is_recipient_delivery_algebra()
                {
                    return Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
                        envelope_algebra: upgrade.recipient_envelope_algebra,
                    });
                }
                if upgrade.protected_secret_kinds.is_empty() {
                    return Err(IdentityStageDeclarationError::EmptyProtectedSecretKinds);
                }
                for &material_kind in &upgrade.protected_secret_kinds {
                    if material_kind.custody_class() == SecretCustodyClass::MemoryOnly {
                        return Err(
                            IdentityStageDeclarationError::MemoryOnlySecretKindForbiddenInCustody {
                                material_kind,
                            },
                        );
                    }
                }
            }
            IdentityStageOperationPlanParams::RecoverIdentity(recover) => {
                if !recover
                    .recipient_envelope_algebra
                    .is_recipient_delivery_algebra()
                {
                    return Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
                        envelope_algebra: recover.recipient_envelope_algebra,
                    });
                }
            }
            IdentityStageOperationPlanParams::RotateAuthority(rotate) => {
                if rotate.authority_posture != DeploymentAuthorityPosture::ExplicitPublisher {
                    return Err(
                        IdentityStageDeclarationError::AuthorityRotationRequiresExplicitPublisher {
                            actual_posture: rotate.authority_posture,
                        },
                    );
                }
            }
        }

        Ok(Self {
            chain_forms: params.chain_forms,
            caip2_chain_id: params.caip2_chain_id,
            signing_origin: params.signing_origin,
            acting_device_role: params.acting_device_role,
            required_custody_capabilities: params.required_custody_capabilities,
            admit_crash_repetition: params.admit_crash_repetition,
            operation_params: params.operation_params,
        })
    }

    /// Returns the validated [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Borrows the validated [`Caip2ChainId`].
    #[must_use]
    pub fn caip2_chain_id(&self) -> &Caip2ChainId {
        &self.caip2_chain_id
    }

    /// Returns the validated [`IdentitySigningOrigin`].
    #[must_use]
    pub const fn signing_origin(&self) -> IdentitySigningOrigin {
        self.signing_origin
    }

    /// Returns the validated acting [`IdentityDeviceRole`].
    #[must_use]
    pub const fn acting_device_role(&self) -> IdentityDeviceRole {
        self.acting_device_role
    }

    /// Borrows the non-empty required [`IdentityCustodyCapability`] set.
    #[must_use]
    pub fn required_custody_capabilities(&self) -> &BTreeSet<IdentityCustodyCapability> {
        &self.required_custody_capabilities
    }

    /// Reports whether crash repetition is explicitly admitted by this plan.
    #[must_use]
    pub const fn admit_crash_repetition(&self) -> bool {
        self.admit_crash_repetition
    }

    /// Borrows the validated [`IdentityStageOperationPlanParams`].
    #[must_use]
    pub fn operation_params(&self) -> &IdentityStageOperationPlanParams {
        &self.operation_params
    }

    /// Projects the closed [`IdentityStageOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> IdentityStageOperationKind {
        self.operation_params.operation_kind()
    }

    /// Projects the expected [`PrincipalIdFormDescriptor`] from `chain_forms`.
    #[must_use]
    pub const fn expected_principal_form(&self) -> PrincipalIdFormDescriptor {
        self.chain_forms.principal_form()
    }

    /// Projects the expected [`SignedIntentFormDescriptor`] for intent-bearing operations, or `None` for local/custody operations.
    #[must_use]
    pub const fn expected_signed_intent_form(&self) -> Option<SignedIntentFormDescriptor> {
        match self.operation_kind().expected_intent_action() {
            Some(_) => match self.chain_forms {
                SuiteChainFormsIdentifier::Evm => Some(SignedIntentFormDescriptor::EvmEip712),
                SuiteChainFormsIdentifier::ChainPq => {
                    Some(SignedIntentFormDescriptor::PqNativeMlDsa87)
                }
            },
            None => None,
        }
    }

    /// Projects the expected [`ReplayKeyingModeIdentifier`] (`RotationCounter` on `RotatePqKeyCommitment`, `IntentCounter` on other intent-bearing operations, `None` otherwise, `X33`).
    #[must_use]
    pub const fn expected_replay_keying_mode(&self) -> Option<ReplayKeyingModeIdentifier> {
        match self.operation_kind() {
            IdentityStageOperationKind::RotatePqKeyCommitment => {
                Some(ReplayKeyingModeIdentifier::RotationCounter)
            }
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::RotateAuthority => {
                Some(ReplayKeyingModeIdentifier::IntentCounter)
            }
            IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity => None,
        }
    }
}

impl IdentityStageInputFormBundle {
    /// Projects the closed [`IdentityStageOperationKind`] for `self`.
    #[must_use]
    pub const fn operation_kind(&self) -> IdentityStageOperationKind {
        match self {
            Self::BindIdentity(_) => IdentityStageOperationKind::BindIdentity,
            Self::RegisterEnvelopeKeys(_) => IdentityStageOperationKind::RegisterEnvelopeKeys,
            Self::RotatePqKeyCommitment(_) => IdentityStageOperationKind::RotatePqKeyCommitment,
            Self::CoordinateQ17gPairing(_) => IdentityStageOperationKind::CoordinateQ17gPairing,
            Self::AdmitDevice(_) => IdentityStageOperationKind::AdmitDevice,
            Self::RescopeDevice(_) => IdentityStageOperationKind::RescopeDevice,
            Self::RevokeDevice(_) => IdentityStageOperationKind::RevokeDevice,
            Self::PurgeRevokedDeviceLocalState(_) => {
                IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            }
            Self::UpgradeCustodyInPlace(_) => IdentityStageOperationKind::UpgradeCustodyInPlace,
            Self::RecoverIdentity(_) => IdentityStageOperationKind::RecoverIdentity,
            Self::RotateAuthority(_) => IdentityStageOperationKind::RotateAuthority,
        }
    }
}

impl IdentityStageOutputFormBundle {
    /// Validates `output_form` bijection with `operation_kind` and non-empty DAG input-slot provenance inheritance.
    pub fn try_new(
        params: IdentityStageOutputFormBundleConstructorParams,
    ) -> IdentityStageOutputFormBundleTryNewReturn {
        if params.output_form.operation_kind() != params.operation_kind {
            return Err(IdentityStageDeclarationError::OutputFormOperationMismatch {
                expected_operation: params.operation_kind,
                actual_output_form: params.output_form,
            });
        }
        if params.inherited_fields.is_empty() {
            return Err(IdentityStageDeclarationError::EmptyOutputFieldInheritance);
        }
        Ok(Self {
            operation_kind: params.operation_kind,
            output_form: params.output_form,
            principal_form: params.principal_form,
            inherited_fields: params.inherited_fields,
        })
    }

    /// Returns the validated [`IdentityStageOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> IdentityStageOperationKind {
        self.operation_kind
    }

    /// Returns the validated [`IdentityStageOutputFormDescriptor`].
    #[must_use]
    pub const fn output_form(&self) -> IdentityStageOutputFormDescriptor {
        self.output_form
    }

    /// Returns the validated [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        self.principal_form
    }

    /// Borrows the non-empty [`IdentityStageFieldInheritance`] provenance set.
    #[must_use]
    pub fn inherited_fields(&self) -> &BTreeSet<IdentityStageFieldInheritance> {
        &self.inherited_fields
    }
}
