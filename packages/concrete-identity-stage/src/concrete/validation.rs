//! Pre-decode family acceptance, settings policy admission, owning-product `decode_receipt` conformance, and cross-slot runtime invariant validation for [`super`].

use identity_stage_port::acceptance::{
    IdentityStageAcceptanceParams, admit_identity_stage_composition,
};
use identity_stage_port::declaration::{
    IdentityStageFreshInput, IdentityStageInputSlot, IdentityStageMemberDeclaration,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, IdentityStageOutputFormBundle,
    IdentityStagePlanParameters,
};
use identity_stage_port::error::{
    IdentityStageError, IdentityStagePreEffectRefusalDetail, IdentityStagePreEffectRefusalParams,
};
use protocol_products::compatibility_suite::CompatibilityStatementReceiptParams;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdReceiptParams, DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
    PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
    EnvelopeSecretKeyProductReceiptParams, PopStatementProductReceiptParams,
    WrapCoinsProductReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{SignedIntentReceiptParams, SignedIntentView};
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParams, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};
use subtle::ConstantTimeEq;

use crate::declaration::{AccountLifecyclePlanAdmissionParams, admit_plan_parameters_for_settings};
use crate::error::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
};
use crate::settings::{CustodyUpgradeVersionCheckParams, IdentityStageSettings};

fn receipt_form_refusal(
    operation: IdentityStageOperationKind,
    expected_slot: IdentityStageInputSlot,
    input: IdentityStageFreshInput,
) -> IdentityStageError {
    IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
        detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation,
            expected_slot,
        },
        unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
    })
}

fn lifecycle_pre_effect_refusal(
    operation: IdentityStageOperationKind,
    err: IdentityLifecycleError,
    input: IdentityStageFreshInput,
) -> IdentityStageError {
    err.into_identity_stage_error(IdentityLifecycleProjectionParams {
        operation,
        unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
    })
}

fn decode_fresh_receipts_and_invariants(
    settings: &IdentityStageSettings,
    plan_params: &IdentityStagePlanParameters,
    input: &IdentityStageFreshInput,
) -> Result<(), PreEffectValidationFailure> {
    match input {
        IdentityStageFreshInput::BindIdentity(bind) => {
            bind.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: bind.principal.form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            bind.signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: bind.signed_intent.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::SignedIntent)
                })?;
            bind.handshake_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: bind.handshake_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::HandshakeKeyCommitment)
                })?;
            bind.pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: bind.pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PqKeyCommitment)
                })?;
            bind.did_document_anchor
                .decode_receipt(DidDocumentAnchorReceiptParams {
                    accepted_form: bind.did_document_anchor.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::DidDocumentAnchor)
                })?;
            Ok(())
        }
        IdentityStageFreshInput::RegisterEnvelopeKeys(reg) => {
            reg.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: reg.principal.form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            let intent_view = reg
                .signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: reg.signed_intent.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::SignedIntent)
                })?;
            let pk_view = reg
                .envelope_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: reg.envelope_public_key.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::EnvelopePublicKey)
                })?;
            reg.pop_statement
                .decode_receipt(PopStatementProductReceiptParams {
                    accepted_form: reg.pop_statement.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PopStatement)
                })?;
            reg.compatibility_statement
                .decode_receipt(CompatibilityStatementReceiptParams {
                    accepted_form: reg.compatibility_statement.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::CompatibilityStatement)
                })?;
            let wallet_signer_commitment = match &intent_view {
                SignedIntentView::EvmEip712(v) => &v.signer_key_commitment,
                SignedIntentView::PqNativeMlDsa87(v) => &v.signer_key_commitment,
            };
            let overlaps_wallet_key = match &pk_view {
                EnvelopePublicKeyView::ModuleLweCat5Recipient(v)
                | EnvelopePublicKeyView::ModuleLweCat3Recipient(v) => {
                    bool::from(wallet_signer_commitment[..32].ct_eq(&v.matrix_seed_b))
                        || v.public_vector_t_b.get(..64).is_some_and(|prefix| {
                            bool::from(wallet_signer_commitment.ct_eq(prefix))
                        })
                }
                EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => {
                    bool::from(wallet_signer_commitment.ct_eq(&v.pk1_g1[..64]))
                }
                EnvelopePublicKeyView::ElGamalBn254Recipient(v) => {
                    bool::from(wallet_signer_commitment.ct_eq(&v.pk1_g1))
                }
                EnvelopePublicKeyView::AlternativeDDualRecipient(v) => {
                    bool::from(wallet_signer_commitment[..32].ct_eq(&v.matrix_seed_b))
                        || v.public_vector_t_b.get(..64).is_some_and(|prefix| {
                            bool::from(wallet_signer_commitment.ct_eq(prefix))
                        })
                        || bool::from(wallet_signer_commitment.ct_eq(&v.pk1_g1[..64]))
                }
                EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(v) => v
                    .encapsulation_key_ek
                    .get(..64)
                    .is_some_and(|prefix| bool::from(wallet_signer_commitment.ct_eq(prefix))),
                EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(v) => v
                    .encapsulation_key_ek
                    .get(..64)
                    .is_some_and(|prefix| bool::from(wallet_signer_commitment.ct_eq(prefix))),
            };
            if overlaps_wallet_key {
                return Err(PreEffectValidationFailure::Lifecycle(
                    IdentityLifecycleError::LifecycleStage(
                        LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey,
                    ),
                ));
            }
            Ok(())
        }
        IdentityStageFreshInput::RotatePqKeyCommitment(rot) => {
            rot.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: rot.principal.form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            rot.signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: rot.signed_intent.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::SignedIntent)
                })?;
            let current_view = rot
                .current_pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: rot.current_pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PqKeyCommitment)
                })?;
            let next_view = rot
                .next_pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: rot.next_pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PqKeyCommitment)
                })?;
            let current_anchor = match current_view {
                PqKeyCommitmentView::InitialAnchor(v) => v.commitment,
                PqKeyCommitmentView::RotationGuarded(v) => v.new_commitment,
            };
            match next_view {
                PqKeyCommitmentView::RotationGuarded(next_rot) => {
                    if next_rot.explicit_rotation_nonce < 1_u64
                        || !bool::from(next_rot.previous_commitment.ct_eq(&current_anchor))
                    {
                        return Err(PreEffectValidationFailure::Lifecycle(
                            IdentityLifecycleError::LifecycleStage(
                                LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
                            ),
                        ));
                    }
                }
                PqKeyCommitmentView::InitialAnchor(_) => {
                    return Err(PreEffectValidationFailure::Lifecycle(
                        IdentityLifecycleError::LifecycleStage(
                            LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
                        ),
                    ));
                }
            }
            Ok(())
        }
        IdentityStageFreshInput::CoordinateQ17gPairing(pairing) => {
            pairing
                .principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: pairing.principal().form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            pairing
                .pairwise_public_key()
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: pairing.pairwise_public_key().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::EnvelopePublicKey)
                })?;
            pairing
                .pairwise_pop()
                .decode_receipt(PopStatementProductReceiptParams {
                    accepted_form: pairing.pairwise_pop().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PopStatement)
                })?;
            pairing
                .recipient_envelope_secret()
                .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                    accepted_form: pairing.recipient_envelope_secret().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(
                        IdentityStageInputSlot::RecipientEnvelopeSecret,
                    )
                })?;
            pairing
                .pairwise_wrap_coins()
                .decode_receipt(WrapCoinsProductReceiptParams {
                    accepted_form: pairing.pairwise_wrap_coins().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PairwiseWrapCoins)
                })?;
            Ok(())
        }
        IdentityStageFreshInput::AdmitDevice(dev)
        | IdentityStageFreshInput::RescopeDevice(dev)
        | IdentityStageFreshInput::RevokeDevice(dev) => {
            dev.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: dev.principal.form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            dev.signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: dev.signed_intent.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::SignedIntent)
                })?;
            dev.device_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: dev.device_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::DeviceKeyCommitment)
                })?;
            Ok(())
        }
        IdentityStageFreshInput::PurgeRevokedDeviceLocalState(purge) => {
            purge
                .principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: purge.principal().form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            purge
                .device_key_commitment()
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: purge.device_key_commitment().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::DeviceKeyCommitment)
                })?;
            if let IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(plan) =
                plan_params.operation_params()
            {
                let effective_max = plan
                    .max_view_age_seconds
                    .min(settings.max_revocation_view_age_seconds());
                if purge.revocation_view_age_seconds() > effective_max {
                    return Err(PreEffectValidationFailure::Lifecycle(
                        IdentityLifecycleError::LifecycleStage(
                            LifecycleStageRefusal::RevocationViewStale {
                                observed_age_seconds: purge.revocation_view_age_seconds(),
                                max_age_seconds: effective_max,
                            },
                        ),
                    ));
                }
            }
            Ok(())
        }
        IdentityStageFreshInput::UpgradeCustodyInPlace(upgrade) => {
            upgrade
                .principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: upgrade.principal().form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            if let IdentityStageOperationPlanParams::UpgradeCustodyInPlace(plan) =
                plan_params.operation_params()
            {
                if upgrade.previous_adapter_version() >= plan.target_adapter_version {
                    return Err(PreEffectValidationFailure::Slot(
                        IdentityStageInputSlot::CustodySecret,
                    ));
                }
                settings
                    .validate_custody_upgrade_versions(CustodyUpgradeVersionCheckParams {
                        previous_version: upgrade.previous_adapter_version(),
                        target_version: plan.target_adapter_version,
                    })
                    .map_err(|_| {
                        PreEffectValidationFailure::Slot(IdentityStageInputSlot::CustodySecret)
                    })?;
            }
            Ok(())
        }
        IdentityStageFreshInput::RecoverIdentity(rec) => {
            rec.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: rec.principal.form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            rec.pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: rec.pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PqKeyCommitment)
                })?;
            rec.recipient_envelope_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: rec.recipient_envelope_public_key.form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::EnvelopePublicKey)
                })?;
            Ok(())
        }
        IdentityStageFreshInput::RotateAuthority(rot) => {
            rot.current_authority()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: rot.current_authority().form_descriptor(),
                })
                .map_err(|_| PreEffectValidationFailure::Slot(IdentityStageInputSlot::Principal))?;
            rot.successor_authority()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: rot.successor_authority().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::SuccessorPrincipal)
                })?;
            rot.signed_intent()
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: rot.signed_intent().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::SignedIntent)
                })?;
            rot.successor_pq_key_commitment()
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: rot.successor_pq_key_commitment().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PqKeyCommitment)
                })?;
            rot.preserved_parameter_set()
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: rot.preserved_parameter_set().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PreservedParameterSet)
                })?;
            rot.preserved_suite()
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: rot.preserved_suite().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PreservedSuite)
                })?;
            rot.preserved_deployment()
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: rot.preserved_deployment().form_descriptor(),
                })
                .map_err(|_| {
                    PreEffectValidationFailure::Slot(IdentityStageInputSlot::PreservedDeployment)
                })?;
            if rot.current_authority() == rot.successor_authority() {
                return Err(PreEffectValidationFailure::Lifecycle(
                    IdentityLifecycleError::LifecycleStage(
                        LifecycleStageRefusal::AuthorityRotationBindingDrift,
                    ),
                ));
            }
            Ok(())
        }
    }
}

enum PreEffectValidationFailure {
    Slot(IdentityStageInputSlot),
    Lifecycle(IdentityLifecycleError),
}

pub(super) fn validate_fresh_input_pre_custody(
    declaration: &IdentityStageMemberDeclaration,
    settings: &IdentityStageSettings,
    plan_params: &IdentityStagePlanParameters,
    input: IdentityStageFreshInput,
) -> Result<(IdentityStageFreshInput, IdentityStageOutputFormBundle), IdentityStageError> {
    let op = plan_params.operation_kind();
    if input.operation_kind() != op {
        return Err(receipt_form_refusal(
            op,
            IdentityStageInputSlot::Principal,
            input,
        ));
    }

    let output_bundle = match admit_identity_stage_composition(IdentityStageAcceptanceParams {
        declaration,
        plan_params,
        input_forms: input.input_form_bundle(),
    }) {
        Ok(bundle) => bundle,
        Err(refusal) => {
            return Err(lifecycle_pre_effect_refusal(
                op,
                IdentityLifecycleError::CompositionRefusal(Box::new(refusal)),
                input,
            ));
        }
    };

    if let Err(decl_err) = admit_plan_parameters_for_settings(AccountLifecyclePlanAdmissionParams {
        settings,
        plan_params,
    }) {
        return Err(lifecycle_pre_effect_refusal(
            op,
            IdentityLifecycleError::DeclarationPolicy(decl_err),
            input,
        ));
    }

    if let Err(failure) = decode_fresh_receipts_and_invariants(settings, plan_params, &input) {
        return Err(match failure {
            PreEffectValidationFailure::Slot(slot) => receipt_form_refusal(op, slot, input),
            PreEffectValidationFailure::Lifecycle(err) => {
                lifecycle_pre_effect_refusal(op, err, input)
            }
        });
    }

    Ok((input, output_bundle))
}
