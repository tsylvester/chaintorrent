//! Operation, member-declaration, device-role, custody-capability, finality, crash-repetition, inner-family, and cross-slot-relation policy checks for [`super`].

use crate::declaration::{
    IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
    IdentityStageCrashRepetitionBehavior, IdentityStageCrossSlotRelation,
    IdentityStageInnerFamilySelection, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStagePlanParameters,
    IdentityStageSideEffectDeclaration,
};

use super::interface::{
    IdentityStageAcceptanceParams, IdentityStageCompositionRefusal, InternalAcceptanceCheckReturn,
};

fn target_device_role(
    operation_params: &IdentityStageOperationPlanParams,
) -> Option<IdentityDeviceRole> {
    match operation_params {
        IdentityStageOperationPlanParams::CoordinateQ17gPairing(p) => Some(p.target_device_role),
        IdentityStageOperationPlanParams::AdmitDevice(p) => Some(p.target_device_role),
        IdentityStageOperationPlanParams::RescopeDevice(p) => Some(p.target_device_role),
        IdentityStageOperationPlanParams::RevokeDevice(p) => Some(p.target_device_role),
        IdentityStageOperationPlanParams::BindIdentity(_)
        | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
        | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
        | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
        | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
        | IdentityStageOperationPlanParams::RecoverIdentity(_)
        | IdentityStageOperationPlanParams::RotateAuthority(_) => None,
    }
}

fn is_custody_capability_required(
    capability: IdentityCustodyCapability,
    plan_params: &IdentityStagePlanParameters,
) -> bool {
    let operation = plan_params.operation_kind();
    let signing_origin = plan_params.signing_origin();
    let is_intent_bearing = operation.expected_intent_action().is_some();

    match capability {
        IdentityCustodyCapability::Signing => {
            let always_local_signing = match operation {
                IdentityStageOperationKind::BindIdentity
                | IdentityStageOperationKind::RotatePqKeyCommitment => true,
                IdentityStageOperationKind::RegisterEnvelopeKeys
                | IdentityStageOperationKind::CoordinateQ17gPairing
                | IdentityStageOperationKind::AdmitDevice
                | IdentityStageOperationKind::RescopeDevice
                | IdentityStageOperationKind::RevokeDevice
                | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
                | IdentityStageOperationKind::UpgradeCustodyInPlace
                | IdentityStageOperationKind::RecoverIdentity
                | IdentityStageOperationKind::RotateAuthority => false,
            };
            let local_intent_signing = match signing_origin {
                IdentitySigningOrigin::LocalCustodyKey => is_intent_bearing,
                IdentitySigningOrigin::ExternalWalletEip1193
                | IdentitySigningOrigin::ExternalWalletWalletConnect => false,
            };
            always_local_signing || local_intent_signing
        }
        IdentityCustodyCapability::EnvelopeKey => match operation {
            IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::RotateAuthority => false,
        },
        IdentityCustodyCapability::IssuanceMaterial | IdentityCustodyCapability::PublisherSeed => {
            false
        }
        IdentityCustodyCapability::ExternalKeyProtection => {
            is_intent_bearing && signing_origin.is_external_wallet()
        }
        IdentityCustodyCapability::MultiDevice => match operation {
            IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity
            | IdentityStageOperationKind::RotateAuthority => false,
        },
        IdentityCustodyCapability::DeviceRole => match plan_params.operation_params() {
            IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
            | IdentityStageOperationPlanParams::AdmitDevice(_)
            | IdentityStageOperationPlanParams::RescopeDevice(_)
            | IdentityStageOperationPlanParams::RevokeDevice(_)
            | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_) => true,
            IdentityStageOperationPlanParams::RecoverIdentity(recover) => {
                recover.recovery_mode.requires_root_device_role()
            }
            IdentityStageOperationPlanParams::BindIdentity(_)
            | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
            | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
            | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
            | IdentityStageOperationPlanParams::RotateAuthority(_) => false,
        },
        IdentityCustodyCapability::DeviceAdmission => match operation {
            IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity
            | IdentityStageOperationKind::RotateAuthority => false,
        },
        IdentityCustodyCapability::Recovery => match operation {
            IdentityStageOperationKind::RecoverIdentity => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RotateAuthority => false,
        },
        IdentityCustodyCapability::InPlaceUpgrade => match operation {
            IdentityStageOperationKind::UpgradeCustodyInPlace => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::RecoverIdentity
            | IdentityStageOperationKind::RotateAuthority => false,
        },
        IdentityCustodyCapability::UserPresence => match operation {
            IdentityStageOperationKind::CoordinateQ17gPairing => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity
            | IdentityStageOperationKind::RotateAuthority => false,
        },
    }
}

const fn is_state_mutating_operation(operation: IdentityStageOperationKind) -> bool {
    match operation {
        IdentityStageOperationKind::BindIdentity
        | IdentityStageOperationKind::RegisterEnvelopeKeys
        | IdentityStageOperationKind::RotatePqKeyCommitment
        | IdentityStageOperationKind::AdmitDevice
        | IdentityStageOperationKind::RescopeDevice
        | IdentityStageOperationKind::RevokeDevice
        | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
        | IdentityStageOperationKind::UpgradeCustodyInPlace
        | IdentityStageOperationKind::RotateAuthority => true,
        IdentityStageOperationKind::CoordinateQ17gPairing
        | IdentityStageOperationKind::RecoverIdentity => false,
    }
}

const fn is_inner_family_required(
    inner_family: IdentityStageInnerFamilySelection,
    operation: IdentityStageOperationKind,
    signing_origin: IdentitySigningOrigin,
    side_effect: IdentityStageSideEffectDeclaration,
) -> bool {
    match inner_family {
        IdentityStageInnerFamilySelection::Custody => true,
        IdentityStageInnerFamilySelection::PairingStage => match operation {
            IdentityStageOperationKind::CoordinateQ17gPairing => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity
            | IdentityStageOperationKind::RotateAuthority => false,
        },
        IdentityStageInnerFamilySelection::Wallet => signing_origin.is_external_wallet(),
        IdentityStageInnerFamilySelection::Identity => match operation {
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RotateAuthority => true,
            IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity => false,
        },
        IdentityStageInnerFamilySelection::Chain => match operation {
            IdentityStageOperationKind::CoordinateQ17gPairing => false,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity
            | IdentityStageOperationKind::RotateAuthority => true,
        },
        IdentityStageInnerFamilySelection::Submission => {
            operation.expected_intent_action().is_some()
        }
        IdentityStageInnerFamilySelection::IdempotencyStore => {
            side_effect.performs_irreversible_effect()
        }
        IdentityStageInnerFamilySelection::AtRestCipher => match operation {
            IdentityStageOperationKind::UpgradeCustodyInPlace => true,
            IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::RecoverIdentity => {
                side_effect.performs_irreversible_effect()
            }
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::RotateAuthority => false,
        },
    }
}

const fn is_cross_slot_relation_required(
    relation: IdentityStageCrossSlotRelation,
    plan_params: &IdentityStagePlanParameters,
) -> bool {
    let operation = plan_params.operation_kind();
    match relation {
        IdentityStageCrossSlotRelation::PrincipalMatchesChainForms => true,
        IdentityStageCrossSlotRelation::SignedIntentMatchesChainAndAction => {
            plan_params.expected_signed_intent_form().is_some()
        }
        IdentityStageCrossSlotRelation::EnvelopeKeyDisjointFromWalletKey => match operation {
            IdentityStageOperationKind::RegisterEnvelopeKeys => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity
            | IdentityStageOperationKind::RotateAuthority => false,
        },
        IdentityStageCrossSlotRelation::PopMatchesEnvelopePublicKeyAndPrincipal => {
            match operation {
                IdentityStageOperationKind::RegisterEnvelopeKeys
                | IdentityStageOperationKind::CoordinateQ17gPairing => true,
                IdentityStageOperationKind::BindIdentity
                | IdentityStageOperationKind::RotatePqKeyCommitment
                | IdentityStageOperationKind::AdmitDevice
                | IdentityStageOperationKind::RescopeDevice
                | IdentityStageOperationKind::RevokeDevice
                | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
                | IdentityStageOperationKind::UpgradeCustodyInPlace
                | IdentityStageOperationKind::RecoverIdentity
                | IdentityStageOperationKind::RotateAuthority => false,
            }
        }
        IdentityStageCrossSlotRelation::PqRotationSignedByExistingMlDsa87Anchor => {
            match operation {
                IdentityStageOperationKind::RotatePqKeyCommitment => true,
                IdentityStageOperationKind::BindIdentity
                | IdentityStageOperationKind::RegisterEnvelopeKeys
                | IdentityStageOperationKind::CoordinateQ17gPairing
                | IdentityStageOperationKind::AdmitDevice
                | IdentityStageOperationKind::RescopeDevice
                | IdentityStageOperationKind::RevokeDevice
                | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
                | IdentityStageOperationKind::UpgradeCustodyInPlace
                | IdentityStageOperationKind::RecoverIdentity
                | IdentityStageOperationKind::RotateAuthority => false,
            }
        }
        IdentityStageCrossSlotRelation::PairwiseWrapCoinsMatchPairwiseEnvelopeForm => {
            match operation {
                IdentityStageOperationKind::CoordinateQ17gPairing => true,
                IdentityStageOperationKind::BindIdentity
                | IdentityStageOperationKind::RegisterEnvelopeKeys
                | IdentityStageOperationKind::RotatePqKeyCommitment
                | IdentityStageOperationKind::AdmitDevice
                | IdentityStageOperationKind::RescopeDevice
                | IdentityStageOperationKind::RevokeDevice
                | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
                | IdentityStageOperationKind::UpgradeCustodyInPlace
                | IdentityStageOperationKind::RecoverIdentity
                | IdentityStageOperationKind::RotateAuthority => false,
            }
        }
        IdentityStageCrossSlotRelation::AuthorityRotationPreservesParameterSetAndAssetBinding => {
            match operation {
                IdentityStageOperationKind::RotateAuthority => true,
                IdentityStageOperationKind::BindIdentity
                | IdentityStageOperationKind::RegisterEnvelopeKeys
                | IdentityStageOperationKind::RotatePqKeyCommitment
                | IdentityStageOperationKind::CoordinateQ17gPairing
                | IdentityStageOperationKind::AdmitDevice
                | IdentityStageOperationKind::RescopeDevice
                | IdentityStageOperationKind::RevokeDevice
                | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
                | IdentityStageOperationKind::UpgradeCustodyInPlace
                | IdentityStageOperationKind::RecoverIdentity => false,
            }
        }
        IdentityStageCrossSlotRelation::RevokedDevicePurgeMatchesStateViewDevice => match operation
        {
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState => true,
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity
            | IdentityStageOperationKind::RotateAuthority => false,
        },
    }
}

pub(super) fn check_member_and_policy(
    params: IdentityStageAcceptanceParams<'_>,
) -> InternalAcceptanceCheckReturn {
    let plan_operation = params.plan_params.operation_kind();
    let input_operation = params.input_forms.operation_kind();
    if input_operation != plan_operation {
        return Err(
            IdentityStageCompositionRefusal::OperationInputFormMismatch {
                plan_operation,
                input_operation,
            },
        );
    }

    let operation = plan_operation;
    let decl = params.declaration;
    let plan = params.plan_params;

    let Some(side_effect) = decl.side_effect_declaration_for(operation) else {
        return Err(IdentityStageCompositionRefusal::OperationNotAccepted { operation });
    };
    if !decl.accepted_operations().contains(&operation) {
        return Err(IdentityStageCompositionRefusal::OperationNotAccepted { operation });
    }

    let chain_forms = plan.chain_forms();
    if !decl.accepted_chain_forms().contains(&chain_forms) {
        return Err(IdentityStageCompositionRefusal::ChainFormsNotAccepted { chain_forms });
    }

    let signing_origin = plan.signing_origin();
    if !decl.accepted_signing_origins().contains(&signing_origin) {
        return Err(IdentityStageCompositionRefusal::SigningOriginNotAccepted { signing_origin });
    }

    let acting_role = plan.acting_device_role();
    if !decl.accepted_device_roles().contains(&acting_role) {
        return Err(IdentityStageCompositionRefusal::DeviceRoleNotAccepted { role: acting_role });
    }
    if let Some(target_role) = target_device_role(plan.operation_params())
        && !decl.accepted_device_roles().contains(&target_role)
    {
        return Err(IdentityStageCompositionRefusal::DeviceRoleNotAccepted { role: target_role });
    }

    for capability in IdentityCustodyCapability::ALL {
        if is_custody_capability_required(capability, plan)
            && !plan.required_custody_capabilities().contains(&capability)
        {
            return Err(
                IdentityStageCompositionRefusal::RequiredCustodyCapabilityOmitted {
                    operation,
                    capability,
                },
            );
        }
    }

    for &capability in plan.required_custody_capabilities() {
        if !decl.accepted_custody_capabilities().contains(&capability) {
            return Err(
                IdentityStageCompositionRefusal::CustodyCapabilityNotAccepted { capability },
            );
        }
    }

    if is_state_mutating_operation(operation) && !side_effect.performs_irreversible_effect() {
        return Err(IdentityStageCompositionRefusal::IrreversibleSideEffectRequired { operation });
    }

    if operation == IdentityStageOperationKind::UpgradeCustodyInPlace
        && let Some(finality) = side_effect.finality_declaration()
        && !finality.requires_finalizer_and_compensation()
    {
        return Err(
            IdentityStageCompositionRefusal::CompensableFinalityRequired {
                operation,
                actual_finality_mode: finality.finality_mode(),
            },
        );
    }

    match side_effect.crash_repetition() {
        Some(IdentityStageCrashRepetitionBehavior::MayRepeatAfterCrash)
            if !plan.admit_crash_repetition() =>
        {
            return Err(IdentityStageCompositionRefusal::CrashRepetitionNotAdmitted { operation });
        }
        Some(
            IdentityStageCrashRepetitionBehavior::MayRepeatAfterCrash
            | IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
        )
        | None => {}
    }

    for inner_family in IdentityStageInnerFamilySelection::ALL {
        if is_inner_family_required(inner_family, operation, signing_origin, side_effect)
            && !decl.inner_family_selections().contains(&inner_family)
        {
            return Err(
                IdentityStageCompositionRefusal::MissingInnerFamilySelection {
                    operation,
                    inner_family,
                },
            );
        }
    }

    for relation in IdentityStageCrossSlotRelation::ALL {
        if is_cross_slot_relation_required(relation, plan)
            && !decl.required_cross_slot_relations().contains(&relation)
        {
            return Err(IdentityStageCompositionRefusal::MissingCrossSlotRelation {
                operation,
                relation,
            });
        }
    }

    Ok(())
}
