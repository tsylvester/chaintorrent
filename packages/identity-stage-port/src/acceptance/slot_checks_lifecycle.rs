//! Device-mutation, revoked-device local purge, custody-upgrade, recovery, and authority-rotation slot checks and output emission for [`super`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, DeploymentIdFormDescriptor,
    ParameterSetDigestFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    CoordinateQ17gPairingInputForms, CoordinateQ17gPairingPlanParams, DeviceMutationInputForms,
    IdentityStageInputSlot, IdentityStageMemberDeclaration, IdentityStageOperationKind,
    IdentityStageOutputField, IdentityStagePlanParameters, IdentitySubmissionMode,
    PurgeRevokedDeviceInputForms, PurgeRevokedDevicePlanParams, RecoverIdentityInputForms,
    RecoverIdentityPlanParams, RotateAuthorityInputForms, RotateAuthorityPlanParams,
    UpgradeCustodyInPlaceInputForms, UpgradeCustodyInPlacePlanParams,
};

use super::interface::{
    IdentityStageAcceptanceReturn, IdentityStageCompositionRefusal, InternalAcceptanceCheckReturn,
};
use super::slot_checks::{
    build_output_bundle, check_handshake_form_accepted, check_pq_commitment_form_accepted,
    check_principal_form, check_signed_intent_form, check_submission_mode,
};

const fn is_valid_presence_confirmation_form(form: SingleUseFormDescriptor) -> bool {
    match form {
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length,
        } => match material_kind {
            PublicSingleUseMaterialKind::PresenceConfirmationNonce => {
                declared_byte_length >= MIN_SINGLE_USE_BYTE_LENGTH
                    && declared_byte_length <= MAX_SINGLE_USE_BYTE_LENGTH
            }
            PublicSingleUseMaterialKind::DeploymentId
            | PublicSingleUseMaterialKind::PayloadCipherIv
            | PublicSingleUseMaterialKind::SignedIntent
            | PublicSingleUseMaterialKind::ClaimVoucher => false,
        },
        SingleUseFormDescriptor::Unscoped { .. }
        | SingleUseFormDescriptor::AssetScoped { .. }
        | SingleUseFormDescriptor::EntitlementScoped { .. } => false,
    }
}

const fn expected_pairwise_wrap_coins_form(
    pairwise_algebra: EnvelopeAlgebraIdentifier,
) -> WrapCoinsFormDescriptor {
    match pairwise_algebra {
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise => {
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
        }
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync
        }
        EnvelopeAlgebraIdentifier::ModuleLweCat5
        | EnvelopeAlgebraIdentifier::ElGamalBls12_381
        | EnvelopeAlgebraIdentifier::ElGamalBn254
        | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
        | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
        }
    }
}

pub(super) fn admit_coordinate_q17g_pairing(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    pairing: &CoordinateQ17gPairingPlanParams,
    input: CoordinateQ17gPairingInputForms,
) -> IdentityStageAcceptanceReturn {
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.principal_form,
    )?;

    let expected_pk = EnvelopePublicKeyFormDescriptor::from_algebra(pairing.pairwise_algebra);
    if input.pairwise_public_key_form != expected_pk {
        return Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormMismatch {
                expected_form: expected_pk,
                actual_form: input.pairwise_public_key_form,
            },
        );
    }
    if !decl
        .accepted_pairwise_public_key_forms()
        .contains(&input.pairwise_public_key_form)
    {
        return Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormNotAccepted {
                form: input.pairwise_public_key_form,
            },
        );
    }

    let expected_pop = PopStatementFormDescriptor::from_algebra(pairing.pairwise_algebra);
    if input.pairwise_pop_form != expected_pop {
        return Err(IdentityStageCompositionRefusal::PopStatementFormMismatch {
            expected_form: expected_pop,
            actual_form: input.pairwise_pop_form,
        });
    }
    if !decl
        .accepted_pairwise_pop_forms()
        .contains(&input.pairwise_pop_form)
    {
        return Err(
            IdentityStageCompositionRefusal::PopStatementFormNotAccepted {
                form: input.pairwise_pop_form,
            },
        );
    }

    let expected_secret =
        EnvelopeSecretKeyFormDescriptor::from_algebra(pairing.recipient_envelope_algebra);
    if input.recipient_envelope_secret_form != expected_secret {
        return Err(
            IdentityStageCompositionRefusal::RecipientEnvelopeSecretFormMismatch {
                expected_form: expected_secret,
                actual_form: input.recipient_envelope_secret_form,
            },
        );
    }

    let expected_coins = expected_pairwise_wrap_coins_form(pairing.pairwise_algebra);
    if input.pairwise_wrap_coins_form != expected_coins {
        return Err(
            IdentityStageCompositionRefusal::PairwiseWrapCoinsFormMismatch {
                expected_form: expected_coins,
                actual_form: input.pairwise_wrap_coins_form,
            },
        );
    }
    if !decl
        .accepted_pairwise_wrap_coins_forms()
        .contains(&input.pairwise_wrap_coins_form)
    {
        return Err(
            IdentityStageCompositionRefusal::PairwiseWrapCoinsFormNotAccepted {
                form: input.pairwise_wrap_coins_form,
            },
        );
    }

    if !is_valid_presence_confirmation_form(input.presence_confirmation_form) {
        return Err(
            IdentityStageCompositionRefusal::PresenceConfirmationFormInvalid {
                actual_form: input.presence_confirmation_form,
            },
        );
    }

    build_output_bundle(
        IdentityStageOperationKind::CoordinateQ17gPairing,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                IdentityStageInputSlot::EnvelopePublicKey,
            ),
            (
                IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                IdentityStageInputSlot::RecipientEnvelopeSecret,
            ),
            (
                IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                IdentityStageInputSlot::PairwiseWrapCoins,
            ),
        ],
    )
}

fn check_device_key_for_chain_pq(
    chain_forms: SuiteChainFormsIdentifier,
    device_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    match chain_forms {
        SuiteChainFormsIdentifier::ChainPq => {
            if device_key_commitment_form
                != HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            {
                return Err(
                    IdentityStageCompositionRefusal::HandshakeFormDisallowedForChainForms {
                        slot: IdentityStageInputSlot::DeviceKeyCommitment,
                        chain_forms,
                        form: device_key_commitment_form,
                    },
                );
            }
            Ok(())
        }
        SuiteChainFormsIdentifier::Evm => Ok(()),
    }
}

pub(super) fn admit_device_mutation(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    operation: IdentityStageOperationKind,
    submission_mode: IdentitySubmissionMode,
    target_device_scheme: SignatureSchemeId,
    input: DeviceMutationInputForms,
) -> IdentityStageAcceptanceReturn {
    check_submission_mode(decl, submission_mode)?;
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.principal_form,
    )?;
    check_signed_intent_form(decl, plan, input.signed_intent_form)?;
    check_device_key_for_chain_pq(plan.chain_forms(), input.device_key_commitment_form)?;

    if !input
        .device_key_commitment_form
        .admits_scheme(target_device_scheme)
    {
        return Err(
            IdentityStageCompositionRefusal::DeviceKeyFormDisallowsTargetScheme {
                form: input.device_key_commitment_form,
                target_scheme: target_device_scheme,
            },
        );
    }
    check_handshake_form_accepted(
        decl,
        IdentityStageInputSlot::DeviceKeyCommitment,
        input.device_key_commitment_form,
    )?;

    build_output_bundle(
        operation,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::DeviceKeyCommitmentForm,
                IdentityStageInputSlot::DeviceKeyCommitment,
            ),
        ],
    )
}

pub(super) fn admit_purge_revoked_device(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    purge: &PurgeRevokedDevicePlanParams,
    input: PurgeRevokedDeviceInputForms,
) -> IdentityStageAcceptanceReturn {
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.principal_form,
    )?;
    check_device_key_for_chain_pq(plan.chain_forms(), input.device_key_commitment_form)?;
    check_handshake_form_accepted(
        decl,
        IdentityStageInputSlot::DeviceKeyCommitment,
        input.device_key_commitment_form,
    )?;

    if !input
        .revocation_tier
        .satisfies_minimum(purge.minimum_revocation_tier)
    {
        return Err(
            IdentityStageCompositionRefusal::RevocationStateViewTierInsufficient {
                minimum_tier: purge.minimum_revocation_tier,
                actual_tier: input.revocation_tier,
            },
        );
    }

    build_output_bundle(
        IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::DeviceKeyCommitmentForm,
                IdentityStageInputSlot::DeviceKeyCommitment,
            ),
            (
                IdentityStageOutputField::PurgedLocalStateForm,
                IdentityStageInputSlot::RevocationStateView,
            ),
        ],
    )
}

pub(super) fn admit_upgrade_custody_in_place(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    upgrade: &UpgradeCustodyInPlacePlanParams,
    input: UpgradeCustodyInPlaceInputForms,
) -> IdentityStageAcceptanceReturn {
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.principal_form,
    )?;

    let planned_pk_form =
        EnvelopePublicKeyFormDescriptor::from_algebra(upgrade.recipient_envelope_algebra);
    if !decl
        .accepted_recipient_envelope_public_key_forms()
        .contains(&planned_pk_form)
    {
        return Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormNotAccepted {
                form: planned_pk_form,
            },
        );
    }

    let material_kind = input.custody_secret_form.material_kind();
    match input.custody_secret_form.custody_class() {
        SecretCustodyClass::MemoryOnly => {
            return Err(
                IdentityStageCompositionRefusal::MemoryOnlySecretForbiddenInCustodyUpgrade {
                    material_kind,
                },
            );
        }
        SecretCustodyClass::CustodyProtected => {
            if !upgrade.protected_secret_kinds.contains(&material_kind) {
                return Err(
                    IdentityStageCompositionRefusal::CustodySecretKindNotDeclaredForUpgrade {
                        material_kind,
                    },
                );
            }
        }
    }

    build_output_bundle(
        IdentityStageOperationKind::UpgradeCustodyInPlace,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::CustodyUpgradeReceiptForm,
                IdentityStageInputSlot::CustodySecret,
            ),
        ],
    )
}

pub(super) fn admit_recover_identity(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    recover: &RecoverIdentityPlanParams,
    input: RecoverIdentityInputForms,
) -> IdentityStageAcceptanceReturn {
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.principal_form,
    )?;
    check_pq_commitment_form_accepted(decl, input.pq_key_commitment_form)?;

    let expected_pk =
        EnvelopePublicKeyFormDescriptor::from_algebra(recover.recipient_envelope_algebra);
    if input.recipient_envelope_public_key_form != expected_pk {
        return Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormMismatch {
                expected_form: expected_pk,
                actual_form: input.recipient_envelope_public_key_form,
            },
        );
    }
    if !decl
        .accepted_recipient_envelope_public_key_forms()
        .contains(&input.recipient_envelope_public_key_form)
    {
        return Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormNotAccepted {
                form: input.recipient_envelope_public_key_form,
            },
        );
    }

    build_output_bundle(
        IdentityStageOperationKind::RecoverIdentity,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
            (
                IdentityStageOutputField::EnvelopePublicKeyForm,
                IdentityStageInputSlot::EnvelopePublicKey,
            ),
        ],
    )
}

pub(super) fn admit_rotate_authority(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    rotate: &RotateAuthorityPlanParams,
    input: RotateAuthorityInputForms,
) -> IdentityStageAcceptanceReturn {
    check_submission_mode(decl, rotate.submission_mode)?;
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.current_authority_form,
    )?;
    check_principal_form(
        plan,
        IdentityStageInputSlot::SuccessorPrincipal,
        input.successor_authority_form,
    )?;
    check_signed_intent_form(decl, plan, input.signed_intent_form)?;

    if input.successor_pq_key_commitment_form != rotate.successor_pq_form {
        return Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormMismatch {
                expected_form: rotate.successor_pq_form,
                actual_form: input.successor_pq_key_commitment_form,
            },
        );
    }
    check_pq_commitment_form_accepted(decl, input.successor_pq_key_commitment_form)?;

    let ParameterSetDigestFormDescriptor::CanonicalBytes64 = input.preserved_parameter_set_form;
    let CompatibilitySuiteIdFormDescriptor::CanonicalBytes64 = input.preserved_suite_form;
    let DeploymentIdFormDescriptor::CanonicalBytes64 = input.preserved_deployment_form;

    build_output_bundle(
        IdentityStageOperationKind::RotateAuthority,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::SuccessorPrincipal,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
            (
                IdentityStageOutputField::PreservedParameterSetForm,
                IdentityStageInputSlot::PreservedParameterSet,
            ),
            (
                IdentityStageOutputField::PreservedSuiteForm,
                IdentityStageInputSlot::PreservedSuite,
            ),
            (
                IdentityStageOutputField::PreservedDeploymentForm,
                IdentityStageInputSlot::PreservedDeployment,
            ),
        ],
    )
}
