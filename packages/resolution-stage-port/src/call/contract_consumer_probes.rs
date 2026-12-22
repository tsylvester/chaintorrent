//! Unaccepted-form, `SI-20` isolation, envelope-alignment, fencing-conflict, and `ReplayedFailure` probes for [`super::contract_consumer`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_fencing_token,
    build_observed_service_settlement, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, ResolutionOperatingMode, ResolutionStageCallParams,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFinalityMode,
    ResolutionStageFreshInput, ResolutionStageInputForm, ResolutionStageInvocationEnvelope,
    ResolutionStageOperationKind, ResolutionStageOutputForm, ResolutionStagePayloadOverrides,
    ResolutionStagePortParams, build_enqueue_grant_request_batch_input,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
};
use crate::error::{ResolutionStageDisposition, ResolutionStageRefusalDetailKind};
use crate::port::IResolutionStagePort;

use super::contract_consumer_bounds::{
    AdmittedSample, ContractCounters, DirectAndCallRefusalProbe, RefusalExpectation,
    check_direct_and_call_refusal,
};
use super::contract_helpers::{
    BoundProfile, build_aligned_fresh_payload, build_aligned_plan_parameters,
    build_aligned_resume_payload, checked_increment, default_signed_intent_form_for_namespace,
    expected_signed_intent_count_from_payload,
};
use super::interface::{
    ResolutionStageConsumerContractParams, ResolutionStageContractCheckKind,
    ResolutionStageContractFailure,
};

pub(super) async fn check_unaccepted_and_isolation_probes(
    params: &ResolutionStageConsumerContractParams<'_>,
    member: &dyn IResolutionStagePort,
    grant_sample: Option<&AdmittedSample>,
    counters: &mut ContractCounters,
) -> Result<(), ResolutionStageContractFailure> {
    if let Some(sample) = grant_sample {
        let unaccepted_grant_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            caip2_namespace: Caip2ChainNamespace::Eip155,
            finality_mode: ResolutionStageFinalityMode::Compensable,
        };
        let call_params = ResolutionStageCallParams {
            member_id: params.member_id,
            port_params: ResolutionStagePortParams {
                plan_parameters: sample.plan_parameters.clone(),
                accepted_input_form: unaccepted_grant_form,
                expected_output_form: sample.output_form,
            },
        };
        let make_payload = || {
            build_resolution_stage_payload(ResolutionStagePayloadOverrides {
                execution_context: Some(build_resolution_stage_execution_context(
                    ResolutionStageExecutionContextConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                        ),
                        fencing_token: Some(Some(FencingToken::initial())),
                        ..Default::default()
                    },
                )),
                envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                    ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                        build_enqueue_grant_request_batch_input(
                            EnqueueGrantRequestBatchInputOverrides {
                                input_form: Some(unaccepted_grant_form),
                                signed_intents: Some(vec![build_signed_intent_product(
                                    SignedIntentConstructorParamsOverrides::default(),
                                )]),
                                ..Default::default()
                            },
                        ),
                    ),
                ))),
            })
        };
        check_direct_and_call_refusal(
            DirectAndCallRefusalProbe {
                member,
                deps: params.deps,
                call_params: &call_params,
                direct_payload: make_payload(),
                call_payload: make_payload(),
                expectation: RefusalExpectation {
                    check_kind: ResolutionStageContractCheckKind::UnacceptedFormRefusal,
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                    operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                    expected_disposition: ResolutionStageDisposition::ValueRefusal,
                    expected_detail_kind: Some(
                        ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
                    ),
                    expected_signed_intents: 1_usize,
                },
            },
            counters,
        )
        .await?;
    } else {
        let unaccepted_cache_form = ResolutionStageInputForm::ResolvePackageCacheOnly {
            plaintext_root_form: MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        };
        let plan = build_aligned_plan_parameters(
            params.declaration,
            unaccepted_cache_form,
            BoundProfile::Default,
        );
        let call_params = ResolutionStageCallParams {
            member_id: params.member_id,
            port_params: ResolutionStagePortParams {
                plan_parameters: plan,
                accepted_input_form: unaccepted_cache_form,
                expected_output_form: ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                    plaintext_root_form: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                },
            },
        };
        check_direct_and_call_refusal(
            DirectAndCallRefusalProbe {
                member,
                deps: params.deps,
                call_params: &call_params,
                direct_payload: build_aligned_fresh_payload(unaccepted_cache_form),
                call_payload: build_aligned_fresh_payload(unaccepted_cache_form),
                expectation: RefusalExpectation {
                    check_kind: ResolutionStageContractCheckKind::UnacceptedFormRefusal,
                    operating_mode: ResolutionOperatingMode::CacheOnly,
                    operation_kind: ResolutionStageOperationKind::ResolvePackage,
                    expected_disposition: ResolutionStageDisposition::ValueRefusal,
                    expected_detail_kind: Some(
                        ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
                    ),
                    expected_signed_intents: 0_usize,
                },
            },
            counters,
        )
        .await?;
    }

    let cache_only_resolve_form = ResolutionStageInputForm::ResolvePackageCacheOnly {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let cache_only_plan = build_aligned_plan_parameters(
        params.declaration,
        cache_only_resolve_form,
        BoundProfile::Default,
    );
    let cache_only_call_params = ResolutionStageCallParams {
        member_id: params.member_id,
        port_params: ResolutionStagePortParams {
            plan_parameters: cache_only_plan,
            accepted_input_form: cache_only_resolve_form,
            expected_output_form: ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
        },
    };
    let (default_principal, default_intent) =
        default_signed_intent_form_for_namespace(Caip2ChainNamespace::Eip155);
    let forbidden_grant_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: default_principal,
        signed_intent_form: default_intent,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let make_cache_only_forbidden_payload = || {
        build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                    ..Default::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                    build_enqueue_grant_request_batch_input(
                        EnqueueGrantRequestBatchInputOverrides {
                            input_form: Some(forbidden_grant_form),
                            signed_intents: Some(vec![build_signed_intent_product(
                                SignedIntentConstructorParamsOverrides::default(),
                            )]),
                            ..Default::default()
                        },
                    ),
                ),
            ))),
        })
    };
    check_direct_and_call_refusal(
        DirectAndCallRefusalProbe {
            member,
            deps: params.deps,
            call_params: &cache_only_call_params,
            direct_payload: make_cache_only_forbidden_payload(),
            call_payload: make_cache_only_forbidden_payload(),
            expectation: RefusalExpectation {
                check_kind: ResolutionStageContractCheckKind::UnacceptedFormRefusal,
                operating_mode: ResolutionOperatingMode::CacheOnly,
                operation_kind: ResolutionStageOperationKind::ResolvePackage,
                expected_disposition: ResolutionStageDisposition::ValueRefusal,
                expected_detail_kind: Some(
                    ResolutionStageRefusalDetailKind::CacheOnlyModeViolation,
                ),
                expected_signed_intents: 1_usize,
            },
        },
        counters,
    )
    .await?;

    let cross_slot_form = ResolutionStageInputForm::EvaluateIndependenceHealth {
        operating_mode: ResolutionOperatingMode::CacheOnly,
        tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        secret_custody_class: SecretCustodyClass::CustodyProtected,
    };
    let cross_slot_plan =
        build_aligned_plan_parameters(params.declaration, cross_slot_form, BoundProfile::Default);
    let cross_slot_call_params = ResolutionStageCallParams {
        member_id: params.member_id,
        port_params: ResolutionStagePortParams {
            plan_parameters: cross_slot_plan,
            accepted_input_form: cross_slot_form,
            expected_output_form: ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                active_probe_verified: true,
            },
        },
    };
    check_direct_and_call_refusal(
        DirectAndCallRefusalProbe {
            member,
            deps: params.deps,
            call_params: &cross_slot_call_params,
            direct_payload: build_aligned_fresh_payload(cross_slot_form),
            call_payload: build_aligned_fresh_payload(cross_slot_form),
            expectation: RefusalExpectation {
                check_kind: ResolutionStageContractCheckKind::UnacceptedFormRefusal,
                operating_mode: ResolutionOperatingMode::CacheOnly,
                operation_kind: ResolutionStageOperationKind::EvaluateIndependenceHealth,
                expected_disposition: ResolutionStageDisposition::ValueRefusal,
                expected_detail_kind: Some(
                    ResolutionStageRefusalDetailKind::CrossSlotRelationViolation,
                ),
                expected_signed_intents: 0_usize,
            },
        },
        counters,
    )
    .await
}

pub(super) async fn check_envelope_and_resume_probes(
    params: &ResolutionStageConsumerContractParams<'_>,
    member: &dyn IResolutionStagePort,
    non_reconcilable_sample: Option<&AdmittedSample>,
    reconcilable_sample: Option<&AdmittedSample>,
    counters: &mut ContractCounters,
) -> Result<(), ResolutionStageContractFailure> {
    if let Some(sample) = reconcilable_sample.or(non_reconcilable_sample) {
        let wrong_ctx_op = match sample.plan_parameters.operation_kind() {
            ResolutionStageOperationKind::ResolvePackage => {
                ResolutionStageOperationKind::EvaluateIndependenceHealth
            }
            ResolutionStageOperationKind::SynthesizeOutagePackument
            | ResolutionStageOperationKind::EnqueueGrantRequestBatch
            | ResolutionStageOperationKind::PrefetchSetMatch
            | ResolutionStageOperationKind::EvaluateIndependenceHealth => {
                ResolutionStageOperationKind::ResolvePackage
            }
        };
        let call_params = ResolutionStageCallParams {
            member_id: params.member_id,
            port_params: ResolutionStagePortParams {
                plan_parameters: sample.plan_parameters.clone(),
                accepted_input_form: sample.input_form,
                expected_output_form: sample.output_form,
            },
        };
        let make_misaligned_payload = || {
            let mut payload = build_aligned_fresh_payload(sample.input_form);
            payload.execution_context = build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(wrong_ctx_op),
                    fencing_token: Some(Some(FencingToken::initial())),
                    ..Default::default()
                },
            );
            payload
        };
        let p1 = make_misaligned_payload();
        let expected_intents = expected_signed_intent_count_from_payload(&p1);
        check_direct_and_call_refusal(
            DirectAndCallRefusalProbe {
                member,
                deps: params.deps,
                call_params: &call_params,
                direct_payload: p1,
                call_payload: make_misaligned_payload(),
                expectation: RefusalExpectation {
                    check_kind: ResolutionStageContractCheckKind::EnvelopeAlignmentRefusal,
                    operating_mode: sample.plan_parameters.operating_mode(),
                    operation_kind: sample.plan_parameters.operation_kind(),
                    expected_disposition: ResolutionStageDisposition::ValueRefusal,
                    expected_detail_kind: Some(
                        ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
                    ),
                    expected_signed_intents: expected_intents,
                },
            },
            counters,
        )
        .await?;
    }

    if let Some(sample) = non_reconcilable_sample {
        let call_params = ResolutionStageCallParams {
            member_id: params.member_id,
            port_params: ResolutionStagePortParams {
                plan_parameters: sample.plan_parameters.clone(),
                accepted_input_form: sample.input_form,
                expected_output_form: sample.output_form,
            },
        };
        let token = FencingToken::initial();
        check_direct_and_call_refusal(
            DirectAndCallRefusalProbe {
                member,
                deps: params.deps,
                call_params: &call_params,
                direct_payload: build_aligned_resume_payload(
                    sample.input_form,
                    Some(token),
                    token,
                    None,
                ),
                call_payload: build_aligned_resume_payload(
                    sample.input_form,
                    Some(token),
                    token,
                    None,
                ),
                expectation: RefusalExpectation {
                    check_kind: ResolutionStageContractCheckKind::EnvelopeAlignmentRefusal,
                    operating_mode: sample.plan_parameters.operating_mode(),
                    operation_kind: sample.plan_parameters.operation_kind(),
                    expected_disposition: ResolutionStageDisposition::ValueRefusal,
                    expected_detail_kind: Some(
                        ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
                    ),
                    expected_signed_intents: 0_usize,
                },
            },
            counters,
        )
        .await?;
    }

    if let Some(sample) = reconcilable_sample {
        let call_params = ResolutionStageCallParams {
            member_id: params.member_id,
            port_params: ResolutionStagePortParams {
                plan_parameters: sample.plan_parameters.clone(),
                accepted_input_form: sample.input_form,
                expected_output_form: sample.output_form,
            },
        };
        let token_one = build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(1_u64),
        });
        let token_two = build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(2_u64),
        });
        for (ctx_tok, expected_tok) in [(token_one, token_two), (token_two, token_one)] {
            check_direct_and_call_refusal(
                DirectAndCallRefusalProbe {
                    member,
                    deps: params.deps,
                    call_params: &call_params,
                    direct_payload: build_aligned_resume_payload(
                        sample.input_form,
                        Some(ctx_tok),
                        expected_tok,
                        None,
                    ),
                    call_payload: build_aligned_resume_payload(
                        sample.input_form,
                        Some(ctx_tok),
                        expected_tok,
                        None,
                    ),
                    expectation: RefusalExpectation {
                        check_kind: ResolutionStageContractCheckKind::LeaseConflictRefusal,
                        operating_mode: sample.plan_parameters.operating_mode(),
                        operation_kind: sample.plan_parameters.operation_kind(),
                        expected_disposition: ResolutionStageDisposition::ValueRefusal,
                        expected_detail_kind: Some(
                            ResolutionStageRefusalDetailKind::LiveLeaseConflict,
                        ),
                        expected_signed_intents: 0_usize,
                    },
                },
                counters,
            )
            .await?;
        }

        for fact_kind in ObservedSettlementFactKind::ALL {
            let expected_disposition = match fact_kind {
                ObservedSettlementFactKind::NoEffectObserved => {
                    ResolutionStageDisposition::ValueRefusal
                }
                ObservedSettlementFactKind::CounterpartyStateOccupied
                | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
                | ObservedSettlementFactKind::RevertedOnServiceState => {
                    ResolutionStageDisposition::SettledPostEffectFailure
                }
            };
            let outcome = build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides {
                    fencing_token: Some(token_one),
                    observation: Some(build_observed_service_settlement(
                        ObservedServiceSettlementConstructorParamsOverrides {
                            fact_kind: Some(fact_kind),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            check_direct_and_call_refusal(
                DirectAndCallRefusalProbe {
                    member,
                    deps: params.deps,
                    call_params: &call_params,
                    direct_payload: build_aligned_resume_payload(
                        sample.input_form,
                        Some(token_one),
                        token_one,
                        Some(outcome.clone()),
                    ),
                    call_payload: build_aligned_resume_payload(
                        sample.input_form,
                        Some(token_one),
                        token_one,
                        Some(outcome),
                    ),
                    expectation: RefusalExpectation {
                        check_kind: ResolutionStageContractCheckKind::ReplayedFailureSurface,
                        operating_mode: sample.plan_parameters.operating_mode(),
                        operation_kind: sample.plan_parameters.operation_kind(),
                        expected_disposition,
                        expected_detail_kind: Some(
                            ResolutionStageRefusalDetailKind::ReplayedFailure,
                        ),
                        expected_signed_intents: 0_usize,
                    },
                },
                counters,
            )
            .await?;
            checked_increment(&mut counters.checked_resume_cases);
        }
    }
    Ok(())
}
