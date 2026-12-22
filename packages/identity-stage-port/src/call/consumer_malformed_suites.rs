//! Internal `#[cfg(any(test, feature = "test-support"))]` seeded `proptest` malformed-encoding probe suites across all 13 `protocol-products` generators and operation-mismatch probes for [`super::run_identity_stage_consumer_contract`].

use protocol_products::compatibility_suite::arb_malformed_compatibility_statement_product;
use protocol_products::deployment_identity::{
    arb_malformed_compatibility_suite_id, arb_malformed_deployment_id,
    arb_malformed_parameter_set_digest, arb_malformed_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, WrapCoinsFormDescriptor, arb_malformed_envelope_public_key_product,
    arb_malformed_envelope_secret_key_product, arb_malformed_pop_statement_product,
    arb_malformed_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, arb_malformed_signed_intent_product,
};
use protocol_products::key_commitment::{
    arb_malformed_did_document_anchor, arb_malformed_handshake_key_commitment,
    arb_malformed_pq_key_commitment,
};

use crate::declaration::{
    BindIdentityFreshInput, CoordinateQ17gPairingFreshInput,
    CoordinateQ17gPairingFreshInputConstructorParams, IdentityStageCallParams,
    IdentityStageFreshInput, IdentityStageIdentifier, IdentityStageInputSlot,
    IdentityStageInvocationEnvelope, IdentityStageOperationKind, IdentityStageOperationPlanParams,
    IdentityStagePayload, IdentityStagePlanParametersConstructorParamsOverrides,
    RecoverIdentityPlanParamsOverrides, RegisterEnvelopeKeysFreshInput, RotateAuthorityFreshInput,
    RotateAuthorityFreshInputConstructorParams, build_identity_stage_plan_parameters,
    build_recover_identity_plan_params,
};

use super::call_identity_stage;
use super::consumer_probes::{
    MalformedProbeCounters, PairingMalformedProbe, SignedIntentMalformedProbe,
    SignedIntentSlotContext, draw_samples, execute_pairing_malformed_probe,
    execute_signed_intent_malformed_probe, fresh_pairing_single_use_pair, fresh_signed_intent_pair,
    run_signed_intent_slot_probes, verify_operation_mismatch_probe_outcome,
    verify_signed_intent_recovery,
};
use super::contract_checks::{collect_secret_samples_from_fresh, error_diagnostics_leak_secrets};
use super::interface_contract::{
    IdentityStageConsumerBaselines, IdentityStageContractCheck, IdentityStageContractDeps,
    IdentityStageContractError,
};

fn pairwise_coins_form(plan_params: &IdentityStageOperationPlanParams) -> WrapCoinsFormDescriptor {
    match plan_params {
        IdentityStageOperationPlanParams::CoordinateQ17gPairing(p) => match p.pairwise_algebra {
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync
            }
            EnvelopeAlgebraIdentifier::MlKem1024Pairwise
            | EnvelopeAlgebraIdentifier::ModuleLweCat5
            | EnvelopeAlgebraIdentifier::ElGamalBls12_381
            | EnvelopeAlgebraIdentifier::ElGamalBn254
            | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
            | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
            }
        },
        IdentityStageOperationPlanParams::BindIdentity(_)
        | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
        | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
        | IdentityStageOperationPlanParams::AdmitDevice(_)
        | IdentityStageOperationPlanParams::RescopeDevice(_)
        | IdentityStageOperationPlanParams::RevokeDevice(_)
        | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
        | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
        | IdentityStageOperationPlanParams::RecoverIdentity(_)
        | IdentityStageOperationPlanParams::RotateAuthority(_) => {
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
        }
    }
}

pub(super) async fn run_malformed_and_mismatch_probes(
    deps: &IdentityStageContractDeps<'_>,
    identifier: IdentityStageIdentifier,
    seed: u64,
    samples_per_slot: u16,
    baselines: &IdentityStageConsumerBaselines,
) -> Result<(usize, usize), IdentityStageContractError> {
    let mut counters = MalformedProbeCounters {
        malformed_samples_refused: 0,
        single_use_recoveries_verified: 0,
    };

    if let Some(bind) = &baselines.bind_identity {
        let intent_form = bind
            .plan_params
            .expected_signed_intent_form()
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
        let ctx = |slot| SignedIntentSlotContext {
            identifier,
            plan_params: &bind.plan_params,
            idempotency_key: bind.idempotency_key,
            intent_form,
            slot,
        };

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::Principal),
            draw_samples(
                arb_malformed_principal_id(bind.principal.form_descriptor()),
                seed,
                1,
                samples_per_slot,
            ),
            |bad_principal, signed_intent| {
                Some(IdentityStageFreshInput::BindIdentity(
                    BindIdentityFreshInput {
                        principal: bad_principal,
                        signed_intent,
                        handshake_key_commitment: bind.handshake_key_commitment.clone(),
                        pq_key_commitment: bind.pq_key_commitment.clone(),
                        did_document_anchor: bind.did_document_anchor.clone(),
                    },
                ))
            },
            &mut counters,
        )
        .await?;

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::HandshakeKeyCommitment),
            draw_samples(
                arb_malformed_handshake_key_commitment(
                    bind.handshake_key_commitment.form_descriptor(),
                ),
                seed,
                2,
                samples_per_slot,
            ),
            |bad_hs, signed_intent| {
                Some(IdentityStageFreshInput::BindIdentity(
                    BindIdentityFreshInput {
                        principal: bind.principal.clone(),
                        signed_intent,
                        handshake_key_commitment: bad_hs,
                        pq_key_commitment: bind.pq_key_commitment.clone(),
                        did_document_anchor: bind.did_document_anchor.clone(),
                    },
                ))
            },
            &mut counters,
        )
        .await?;

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::PqKeyCommitment),
            draw_samples(
                arb_malformed_pq_key_commitment(bind.pq_key_commitment.form_descriptor()),
                seed,
                3,
                samples_per_slot,
            ),
            |bad_pq, signed_intent| {
                Some(IdentityStageFreshInput::BindIdentity(
                    BindIdentityFreshInput {
                        principal: bind.principal.clone(),
                        signed_intent,
                        handshake_key_commitment: bind.handshake_key_commitment.clone(),
                        pq_key_commitment: bad_pq,
                        did_document_anchor: bind.did_document_anchor.clone(),
                    },
                ))
            },
            &mut counters,
        )
        .await?;

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::DidDocumentAnchor),
            draw_samples(
                arb_malformed_did_document_anchor(bind.did_document_anchor.form_descriptor()),
                seed,
                4,
                samples_per_slot,
            ),
            |bad_did, signed_intent| {
                Some(IdentityStageFreshInput::BindIdentity(
                    BindIdentityFreshInput {
                        principal: bind.principal.clone(),
                        signed_intent,
                        handshake_key_commitment: bind.handshake_key_commitment.clone(),
                        pq_key_commitment: bind.pq_key_commitment.clone(),
                        did_document_anchor: bad_did,
                    },
                ))
            },
            &mut counters,
        )
        .await?;

        let probe_intents = draw_samples(
            arb_malformed_signed_intent_product(intent_form),
            seed,
            5,
            samples_per_slot,
        );
        let control_intents = draw_samples(
            arb_malformed_signed_intent_product(intent_form),
            seed,
            5,
            samples_per_slot,
        );
        for (idx, (bad_intent, control_intent)) in
            probe_intents.into_iter().zip(control_intents).enumerate()
        {
            execute_signed_intent_malformed_probe(
                deps,
                SignedIntentMalformedProbe {
                    identifier,
                    plan_params: bind.plan_params.clone(),
                    payload: IdentityStagePayload {
                        idempotency_key: bind.idempotency_key,
                        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                            IdentityStageFreshInput::BindIdentity(BindIdentityFreshInput {
                                principal: bind.principal.clone(),
                                signed_intent: bad_intent,
                                handshake_key_commitment: bind.handshake_key_commitment.clone(),
                                pq_key_commitment: bind.pq_key_commitment.clone(),
                                did_document_anchor: bind.did_document_anchor.clone(),
                            }),
                        )),
                    },
                    slot: IdentityStageInputSlot::SignedIntent,
                    sample_index: u16::try_from(idx).unwrap_or(u16::MAX),
                    expected_intent: control_intent,
                },
                &mut counters,
            )
            .await?;
        }

        let mismatched_plan = build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                chain_forms: Some(bind.plan_params.chain_forms()),
                operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                    build_recover_identity_plan_params(
                        RecoverIdentityPlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        );
        let (probe_intent, control_intent) = fresh_signed_intent_pair(intent_form);
        let mismatch_payload = IdentityStagePayload {
            idempotency_key: bind.idempotency_key,
            envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                IdentityStageFreshInput::BindIdentity(BindIdentityFreshInput {
                    principal: bind.principal.clone(),
                    signed_intent: probe_intent,
                    handshake_key_commitment: bind.handshake_key_commitment.clone(),
                    pq_key_commitment: bind.pq_key_commitment.clone(),
                    did_document_anchor: bind.did_document_anchor.clone(),
                }),
            )),
        };
        let mismatch_secrets = match &mismatch_payload.envelope {
            IdentityStageInvocationEnvelope::Fresh(input) => {
                collect_secret_samples_from_fresh(input)
            }
            IdentityStageInvocationEnvelope::ResumeByKey => Vec::new(),
        };
        let mismatch_outcome = call_identity_stage(
            deps.call_deps,
            IdentityStageCallParams {
                identifier,
                plan_params: mismatched_plan,
            },
            mismatch_payload,
        )
        .await;
        let mismatch_err = verify_operation_mismatch_probe_outcome(
            IdentityStageOperationKind::RecoverIdentity,
            mismatch_outcome,
        )?;
        if error_diagnostics_leak_secrets(&mismatch_err, &mismatch_secrets) {
            return Err(IdentityStageContractError::DiagnosticSecretLeakDetected {
                check: IdentityStageContractCheck::ConsumerMalformedEncodingAndSingleUseRecovery,
            });
        }
        verify_signed_intent_recovery(
            IdentityStageInputSlot::SignedIntent,
            mismatch_err,
            control_intent,
        )?;
        counters.single_use_recoveries_verified =
            counters.single_use_recoveries_verified.saturating_add(1);
    }

    if let Some(reg) = &baselines.register_envelope_keys {
        let intent_form = reg
            .plan_params
            .expected_signed_intent_form()
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
        let ctx = |slot| SignedIntentSlotContext {
            identifier,
            plan_params: &reg.plan_params,
            idempotency_key: reg.idempotency_key,
            intent_form,
            slot,
        };

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::EnvelopePublicKey),
            draw_samples(
                arb_malformed_envelope_public_key_product(
                    reg.envelope_public_key.form_descriptor(),
                ),
                seed,
                6,
                samples_per_slot,
            ),
            |bad_pk, signed_intent| {
                Some(IdentityStageFreshInput::RegisterEnvelopeKeys(
                    RegisterEnvelopeKeysFreshInput {
                        principal: reg.principal.clone(),
                        signed_intent,
                        envelope_public_key: bad_pk,
                        pop_statement: reg.pop_statement.clone(),
                        compatibility_statement: reg.compatibility_statement.clone(),
                    },
                ))
            },
            &mut counters,
        )
        .await?;

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::PopStatement),
            draw_samples(
                arb_malformed_pop_statement_product(reg.pop_statement.form_descriptor()),
                seed,
                7,
                samples_per_slot,
            ),
            |bad_pop, signed_intent| {
                Some(IdentityStageFreshInput::RegisterEnvelopeKeys(
                    RegisterEnvelopeKeysFreshInput {
                        principal: reg.principal.clone(),
                        signed_intent,
                        envelope_public_key: reg.envelope_public_key.clone(),
                        pop_statement: bad_pop,
                        compatibility_statement: reg.compatibility_statement.clone(),
                    },
                ))
            },
            &mut counters,
        )
        .await?;

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::CompatibilityStatement),
            draw_samples(
                arb_malformed_compatibility_statement_product(
                    reg.compatibility_statement.form_descriptor(),
                ),
                seed,
                8,
                samples_per_slot,
            ),
            |bad_stmt, signed_intent| {
                Some(IdentityStageFreshInput::RegisterEnvelopeKeys(
                    RegisterEnvelopeKeysFreshInput {
                        principal: reg.principal.clone(),
                        signed_intent,
                        envelope_public_key: reg.envelope_public_key.clone(),
                        pop_statement: reg.pop_statement.clone(),
                        compatibility_statement: bad_stmt,
                    },
                ))
            },
            &mut counters,
        )
        .await?;
    }

    if let Some(pair) = &baselines.coordinate_q17g_pairing {
        let coins_form = pairwise_coins_form(pair.plan_params.operation_params());

        for (idx, bad_secret) in draw_samples(
            arb_malformed_envelope_secret_key_product(
                pair.recipient_envelope_secret.form_descriptor(),
            ),
            seed,
            9,
            samples_per_slot,
        )
        .into_iter()
        .enumerate()
        {
            let ((probe_coins, probe_pres), (ctrl_coins, ctrl_pres)) =
                fresh_pairing_single_use_pair(coins_form);
            if let Ok(fresh_input) = CoordinateQ17gPairingFreshInput::try_new(
                CoordinateQ17gPairingFreshInputConstructorParams {
                    principal: pair.principal.clone(),
                    pairwise_public_key: pair.pairwise_public_key.clone(),
                    pairwise_pop: pair.pairwise_pop.clone(),
                    recipient_envelope_secret: bad_secret,
                    pairwise_wrap_coins: probe_coins,
                    presence_confirmation: probe_pres,
                },
            ) {
                execute_pairing_malformed_probe(
                    deps,
                    PairingMalformedProbe {
                        identifier,
                        plan_params: pair.plan_params.clone(),
                        payload: IdentityStagePayload {
                            idempotency_key: pair.idempotency_key,
                            envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                                IdentityStageFreshInput::CoordinateQ17gPairing(fresh_input),
                            )),
                        },
                        slot: IdentityStageInputSlot::RecipientEnvelopeSecret,
                        sample_index: u16::try_from(idx).unwrap_or(u16::MAX),
                        expected_coins: ctrl_coins,
                        expected_presence: ctrl_pres,
                    },
                    &mut counters,
                )
                .await?;
            }
        }

        let probe_coins_vec = draw_samples(
            arb_malformed_wrap_coins_product(coins_form),
            seed,
            10,
            samples_per_slot,
        );
        let ctrl_coins_vec = draw_samples(
            arb_malformed_wrap_coins_product(coins_form),
            seed,
            10,
            samples_per_slot,
        );
        for (idx, (bad_coins, ctrl_coins)) in
            probe_coins_vec.into_iter().zip(ctrl_coins_vec).enumerate()
        {
            let ((_, probe_pres), (_, ctrl_pres)) = fresh_pairing_single_use_pair(coins_form);
            if let Ok(fresh_input) = CoordinateQ17gPairingFreshInput::try_new(
                CoordinateQ17gPairingFreshInputConstructorParams {
                    principal: pair.principal.clone(),
                    pairwise_public_key: pair.pairwise_public_key.clone(),
                    pairwise_pop: pair.pairwise_pop.clone(),
                    recipient_envelope_secret: pair.recipient_envelope_secret.clone(),
                    pairwise_wrap_coins: bad_coins,
                    presence_confirmation: probe_pres,
                },
            ) {
                execute_pairing_malformed_probe(
                    deps,
                    PairingMalformedProbe {
                        identifier,
                        plan_params: pair.plan_params.clone(),
                        payload: IdentityStagePayload {
                            idempotency_key: pair.idempotency_key,
                            envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                                IdentityStageFreshInput::CoordinateQ17gPairing(fresh_input),
                            )),
                        },
                        slot: IdentityStageInputSlot::PairwiseWrapCoins,
                        sample_index: u16::try_from(idx).unwrap_or(u16::MAX),
                        expected_coins: ctrl_coins,
                        expected_presence: ctrl_pres,
                    },
                    &mut counters,
                )
                .await?;
            }
        }
    }

    if let Some(rot) = &baselines.rotate_authority {
        let intent_form = rot
            .plan_params
            .expected_signed_intent_form()
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
        let ctx = |slot| SignedIntentSlotContext {
            identifier,
            plan_params: &rot.plan_params,
            idempotency_key: rot.idempotency_key,
            intent_form,
            slot,
        };

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::PreservedParameterSet),
            draw_samples(
                arb_malformed_parameter_set_digest(rot.preserved_parameter_set.form_descriptor()),
                seed,
                11,
                samples_per_slot,
            ),
            |bad_param, signed_intent| {
                RotateAuthorityFreshInput::try_new(RotateAuthorityFreshInputConstructorParams {
                    current_authority: rot.current_authority.clone(),
                    successor_authority: rot.successor_authority.clone(),
                    signed_intent,
                    successor_pq_key_commitment: rot.successor_pq_key_commitment.clone(),
                    preserved_parameter_set: bad_param,
                    preserved_suite: rot.preserved_suite.clone(),
                    preserved_deployment: rot.preserved_deployment.clone(),
                })
                .ok()
                .map(IdentityStageFreshInput::RotateAuthority)
            },
            &mut counters,
        )
        .await?;

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::PreservedSuite),
            draw_samples(
                arb_malformed_compatibility_suite_id(rot.preserved_suite.form_descriptor()),
                seed,
                12,
                samples_per_slot,
            ),
            |bad_suite, signed_intent| {
                RotateAuthorityFreshInput::try_new(RotateAuthorityFreshInputConstructorParams {
                    current_authority: rot.current_authority.clone(),
                    successor_authority: rot.successor_authority.clone(),
                    signed_intent,
                    successor_pq_key_commitment: rot.successor_pq_key_commitment.clone(),
                    preserved_parameter_set: rot.preserved_parameter_set.clone(),
                    preserved_suite: bad_suite,
                    preserved_deployment: rot.preserved_deployment.clone(),
                })
                .ok()
                .map(IdentityStageFreshInput::RotateAuthority)
            },
            &mut counters,
        )
        .await?;

        run_signed_intent_slot_probes(
            deps,
            ctx(IdentityStageInputSlot::PreservedDeployment),
            draw_samples(
                arb_malformed_deployment_id(rot.preserved_deployment.form_descriptor()),
                seed,
                13,
                samples_per_slot,
            ),
            |bad_deploy, signed_intent| {
                RotateAuthorityFreshInput::try_new(RotateAuthorityFreshInputConstructorParams {
                    current_authority: rot.current_authority.clone(),
                    successor_authority: rot.successor_authority.clone(),
                    signed_intent,
                    successor_pq_key_commitment: rot.successor_pq_key_commitment.clone(),
                    preserved_parameter_set: rot.preserved_parameter_set.clone(),
                    preserved_suite: rot.preserved_suite.clone(),
                    preserved_deployment: bad_deploy,
                })
                .ok()
                .map(IdentityStageFreshInput::RotateAuthority)
            },
            &mut counters,
        )
        .await?;
    }

    Ok((
        counters.malformed_samples_refused,
        counters.single_use_recoveries_verified,
    ))
}
