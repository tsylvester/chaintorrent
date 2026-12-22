//! Internal `#[cfg(any(test, feature = "test-support"))]` unaccepted-variant refusal checks for [`super::run_identity_stage_consumer_contract`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};

use crate::acceptance::{
    IdentityStageAcceptanceParams, IdentityStageAcceptanceParamsOverrides,
    admit_identity_stage_composition, build_identity_stage_acceptance_params,
};
use crate::declaration::{
    BindIdentityFreshInput, BindIdentityInputFormsOverrides, BindIdentityPlanParamsOverrides,
    CoordinateQ17gPairingInputFormsOverrides, CoordinateQ17gPairingPlanParamsOverrides,
    IdentityStageCallParams, IdentityStageFreshInput, IdentityStageIdentifier,
    IdentityStageInputFormBundle, IdentityStageInputSlot, IdentityStageInvocationEnvelope,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, IdentityStagePayload,
    IdentityStagePlanParameters, IdentityStagePlanParametersConstructorParamsOverrides,
    PurgeRevokedDevicePlanParamsOverrides, RegisterEnvelopeKeysInputFormsOverrides,
    RegisterEnvelopeKeysPlanParamsOverrides, UpgradeCustodyInPlacePlanParamsOverrides,
    build_bind_identity_input_forms, build_bind_identity_plan_params,
    build_coordinate_q17g_pairing_input_forms, build_coordinate_q17g_pairing_plan_params,
    build_identity_stage_plan_parameters, build_purge_revoked_device_plan_params,
    build_register_envelope_keys_input_forms, build_register_envelope_keys_plan_params,
    build_upgrade_custody_in_place_plan_params,
};
use crate::error::IdentityStageDisposition;

use super::call_identity_stage;
use super::consumer_unaccepted_policy::verify_unaccepted_policy_and_secret_variants;
use super::interface_contract::{
    IdentityStageConsumerBaselines, IdentityStageContractCheck, IdentityStageContractDeps,
    IdentityStageContractError,
};

const UNACCEPTED_PROBE_CORRELATION_BYTE: u8 = 0xC1;

fn default_plan_for_operation_kind(
    op: IdentityStageOperationKind,
    chain_forms: SuiteChainFormsIdentifier,
) -> IdentityStagePlanParameters {
    let op_params = match op {
        IdentityStageOperationKind::BindIdentity => IdentityStageOperationPlanParams::BindIdentity(
            build_bind_identity_plan_params(BindIdentityPlanParamsOverrides::default()),
        ),
        IdentityStageOperationKind::RegisterEnvelopeKeys => {
            IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(
                    RegisterEnvelopeKeysPlanParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::RotatePqKeyCommitment => {
            IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                crate::declaration::build_rotate_pq_key_commitment_plan_params(
                    crate::declaration::RotatePqKeyCommitmentPlanParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::CoordinateQ17gPairing => {
            IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::AdmitDevice => IdentityStageOperationPlanParams::AdmitDevice(
            crate::declaration::build_admit_device_plan_params(
                crate::declaration::AdmitDevicePlanParamsOverrides::default(),
            ),
        ),
        IdentityStageOperationKind::RescopeDevice => {
            IdentityStageOperationPlanParams::RescopeDevice(
                crate::declaration::build_rescope_device_plan_params(
                    crate::declaration::RescopeDevicePlanParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::RevokeDevice => IdentityStageOperationPlanParams::RevokeDevice(
            crate::declaration::build_revoke_device_plan_params(
                crate::declaration::RevokeDevicePlanParamsOverrides::default(),
            ),
        ),
        IdentityStageOperationKind::PurgeRevokedDeviceLocalState => {
            IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_plan_params(
                    PurgeRevokedDevicePlanParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::UpgradeCustodyInPlace => {
            IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::RecoverIdentity => {
            IdentityStageOperationPlanParams::RecoverIdentity(
                crate::declaration::build_recover_identity_plan_params(
                    crate::declaration::RecoverIdentityPlanParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::RotateAuthority => {
            IdentityStageOperationPlanParams::RotateAuthority(
                crate::declaration::build_rotate_authority_plan_params(
                    crate::declaration::RotateAuthorityPlanParamsOverrides::default(),
                ),
            )
        }
    };
    build_identity_stage_plan_parameters(IdentityStagePlanParametersConstructorParamsOverrides {
        chain_forms: Some(chain_forms),
        operation_params: Some(op_params),
        ..IdentityStagePlanParametersConstructorParamsOverrides::default()
    })
}

pub(super) fn assert_refused(
    params: IdentityStageAcceptanceParams<'_>,
    slot: IdentityStageInputSlot,
    count: &mut usize,
) -> Result<(), IdentityStageContractError> {
    if admit_identity_stage_composition(params).is_ok() {
        return Err(IdentityStageContractError::UnacceptedVariantAdmitted {
            check: IdentityStageContractCheck::ConsumerUnacceptedVariantRefusal,
            slot,
        });
    }
    *count = count.saturating_add(1);
    Ok(())
}

fn verify_static_unaccepted_variants(
    deps: &IdentityStageContractDeps<'_>,
) -> Result<usize, IdentityStageContractError> {
    let decl = deps.declaration;
    let mut refused: usize = 0;

    let base_chain = decl
        .accepted_chain_forms()
        .first()
        .copied()
        .unwrap_or(SuiteChainFormsIdentifier::Evm);
    let base_bind_plan =
        default_plan_for_operation_kind(IdentityStageOperationKind::BindIdentity, base_chain);
    let base_reg_plan = default_plan_for_operation_kind(
        IdentityStageOperationKind::RegisterEnvelopeKeys,
        base_chain,
    );
    let base_pair_plan = default_plan_for_operation_kind(
        IdentityStageOperationKind::CoordinateQ17gPairing,
        base_chain,
    );
    let base_upgrade_plan = default_plan_for_operation_kind(
        IdentityStageOperationKind::UpgradeCustodyInPlace,
        base_chain,
    );

    for &op in &IdentityStageOperationKind::ALL {
        if !decl.accepted_operations().contains(&op) {
            let plan = default_plan_for_operation_kind(op, base_chain);
            let acc = build_identity_stage_acceptance_params(
                decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            );
            assert_refused(acc, IdentityStageInputSlot::Principal, &mut refused)?;
        }
    }
    for &chain in &SuiteChainFormsIdentifier::ALL {
        if !decl.accepted_chain_forms().contains(&chain) {
            let plan =
                default_plan_for_operation_kind(IdentityStageOperationKind::BindIdentity, chain);
            let acc = build_identity_stage_acceptance_params(
                decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            );
            assert_refused(acc, IdentityStageInputSlot::Principal, &mut refused)?;
        }
    }
    for &intent_form in &SignedIntentFormDescriptor::ALL {
        if !decl.accepted_intent_forms().contains(&intent_form) {
            let bundle = IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    signed_intent_form: Some(intent_form),
                    ..BindIdentityInputFormsOverrides::default()
                }),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_bind_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::SignedIntent,
                &mut refused,
            )?;
        }
    }
    for &handshake_form in &HandshakeKeyCommitmentFormDescriptor::ALL {
        if !decl.accepted_handshake_forms().contains(&handshake_form) {
            let bundle = IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    handshake_form: Some(handshake_form),
                    ..BindIdentityInputFormsOverrides::default()
                }),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_bind_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::HandshakeKeyCommitment,
                &mut refused,
            )?;
        }
    }
    for &pq_form in &PqKeyCommitmentFormDescriptor::ALL {
        if !decl.accepted_pq_commitment_forms().contains(&pq_form) {
            let bundle = IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    pq_key_commitment_form: Some(pq_form),
                    ..BindIdentityInputFormsOverrides::default()
                }),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_bind_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::PqKeyCommitment,
                &mut refused,
            )?;
        }
    }
    for &did_form in &DidDocumentAnchorFormDescriptor::ALL {
        if !decl.accepted_did_anchor_forms().contains(&did_form) {
            let bundle = IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    did_anchor_form: Some(did_form),
                    ..BindIdentityInputFormsOverrides::default()
                }),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_bind_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::DidDocumentAnchor,
                &mut refused,
            )?;
        }
    }
    for &pk_form in &EnvelopePublicKeyFormDescriptor::ALL {
        if !decl
            .accepted_recipient_envelope_public_key_forms()
            .contains(&pk_form)
        {
            let bundle = IdentityStageInputFormBundle::RegisterEnvelopeKeys(
                build_register_envelope_keys_input_forms(RegisterEnvelopeKeysInputFormsOverrides {
                    envelope_public_key_form: Some(pk_form),
                    ..RegisterEnvelopeKeysInputFormsOverrides::default()
                }),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_reg_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::EnvelopePublicKey,
                &mut refused,
            )?;
        }
        if !decl.accepted_pairwise_public_key_forms().contains(&pk_form) {
            let bundle = IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        pairwise_public_key_form: Some(pk_form),
                        ..CoordinateQ17gPairingInputFormsOverrides::default()
                    },
                ),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_pair_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::EnvelopePublicKey,
                &mut refused,
            )?;
        }
    }
    for &pop_form in &PopStatementFormDescriptor::ALL {
        if !decl.accepted_recipient_pop_forms().contains(&pop_form) {
            let bundle = IdentityStageInputFormBundle::RegisterEnvelopeKeys(
                build_register_envelope_keys_input_forms(RegisterEnvelopeKeysInputFormsOverrides {
                    pop_statement_form: Some(pop_form),
                    ..RegisterEnvelopeKeysInputFormsOverrides::default()
                }),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_reg_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::PopStatement,
                &mut refused,
            )?;
        }
        if !decl.accepted_pairwise_pop_forms().contains(&pop_form) {
            let bundle = IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        pairwise_pop_form: Some(pop_form),
                        ..CoordinateQ17gPairingInputFormsOverrides::default()
                    },
                ),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_pair_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::PopStatement,
                &mut refused,
            )?;
        }
    }
    for &coins_form in &WrapCoinsFormDescriptor::ALL {
        if !decl
            .accepted_pairwise_wrap_coins_forms()
            .contains(&coins_form)
        {
            let bundle = IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        pairwise_wrap_coins_form: Some(coins_form),
                        ..CoordinateQ17gPairingInputFormsOverrides::default()
                    },
                ),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: &base_pair_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::PairwiseWrapCoins,
                &mut refused,
            )?;
        }
    }
    verify_unaccepted_policy_and_secret_variants(
        decl,
        base_chain,
        &base_pair_plan,
        &base_upgrade_plan,
        &mut refused,
    )?;

    Ok(refused)
}

pub(super) async fn verify_unaccepted_variants(
    deps: &IdentityStageContractDeps<'_>,
    identifier: IdentityStageIdentifier,
    baselines: &IdentityStageConsumerBaselines,
) -> Result<usize, IdentityStageContractError> {
    let mut refused = verify_static_unaccepted_variants(deps)?;

    // Also probe the live member with an unaccepted HandshakeKeyCommitment form when BindIdentity is accepted
    if let Some(bind_base) = &baselines.bind_identity {
        for &handshake_form in &HandshakeKeyCommitmentFormDescriptor::ALL {
            if !deps
                .declaration
                .accepted_handshake_forms()
                .contains(&handshake_form)
            {
                let key = build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        correlation_id: Some([UNACCEPTED_PROBE_CORRELATION_BYTE; 32]),
                        ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                );
                let signed_intent_form = bind_base
                    .plan_params
                    .expected_signed_intent_form()
                    .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
                let fresh = IdentityStageFreshInput::BindIdentity(BindIdentityFreshInput {
                    principal: bind_base.principal.clone(),
                    signed_intent: build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(signed_intent_form),
                            view: None,
                        },
                    ),
                    handshake_key_commitment: build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(handshake_form),
                            view: None,
                        },
                    ),
                    pq_key_commitment: bind_base.pq_key_commitment.clone(),
                    did_document_anchor: bind_base.did_document_anchor.clone(),
                });
                let outcome = call_identity_stage(
                    deps.call_deps,
                    IdentityStageCallParams {
                        identifier,
                        plan_params: bind_base.plan_params.clone(),
                    },
                    IdentityStagePayload {
                        idempotency_key: key,
                        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(fresh)),
                    },
                )
                .await;
                match outcome {
                    Ok(_) => {
                        return Err(IdentityStageContractError::UnacceptedVariantAdmitted {
                            check: IdentityStageContractCheck::ConsumerUnacceptedVariantRefusal,
                            slot: IdentityStageInputSlot::HandshakeKeyCommitment,
                        });
                    }
                    Err(err) if err.disposition() == IdentityStageDisposition::ValueRefusal => {
                        refused = refused.saturating_add(1);
                    }
                    Err(_) => {
                        return Err(IdentityStageContractError::UnacceptedVariantAdmitted {
                            check: IdentityStageContractCheck::ConsumerUnacceptedVariantRefusal,
                            slot: IdentityStageInputSlot::HandshakeKeyCommitment,
                        });
                    }
                }
            }
        }
    }

    Ok(refused)
}
