//! Shared `test-support` aligned fixture builders for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{FencingToken, ObservedSettlementOutcome};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_signed_intent_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, EvaluateIndependenceHealthInputOverrides,
    HealthProbeComponent, MAX_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_WAIT_BUDGET_MILLIS,
    MAX_HEALTH_PROBE_DEADLINE_MILLIS, MAX_HEDGE_DELAY_MILLIS, MAX_OUTAGE_PACKUMENT_VERSIONS,
    MAX_PREFETCH_CONCURRENCY, MIN_GRANT_REQUEST_BATCH_SIZE, MIN_GRANT_WAIT_BUDGET_MILLIS,
    MIN_HEALTH_PROBE_DEADLINE_MILLIS, MIN_HEDGE_DELAY_MILLIS, MIN_PREFETCH_CONCURRENCY,
    PrefetchSetMatchInputOverrides, ResolutionConsentStateConstructorParamsOverrides,
    ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
    ResolutionHealthProbePolicyConstructorParamsOverrides,
    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides, ResolutionOperatingMode,
    ResolutionPrefetchPolicyConstructorParamsOverrides,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFinalityMode,
    ResolutionStageFreshInput, ResolutionStageInputForm, ResolutionStageInvocationEnvelope,
    ResolutionStageMemberDeclaration, ResolutionStageOperationKind, ResolutionStagePayload,
    ResolutionStagePayloadOverrides, ResolutionStagePlanParameters,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStageResumeInputOverrides,
    ResolvePackageInputOverrides, SynthesizeOutagePackumentInputOverrides,
    build_enqueue_grant_request_batch_input, build_evaluate_independence_health_input,
    build_prefetch_set_match_input, build_resolution_consent_state,
    build_resolution_grant_request_batch_policy, build_resolution_health_probe_policy,
    build_resolution_hedge_deadline_policy, build_resolution_prefetch_policy,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
    build_resolution_stage_plan_parameters, build_resolution_stage_resume_input,
    build_resolve_package_input, build_synthesize_outage_packument_input,
};

use super::interface::{ResolutionStageContractCheckKind, ResolutionStageContractFailure};

#[derive(Clone, Copy)]
pub(super) enum BoundProfile {
    Default,
    Lower,
    Upper,
}

pub(super) fn contract_failure(
    check_kind: ResolutionStageContractCheckKind,
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
    detail: String,
) -> ResolutionStageContractFailure {
    ResolutionStageContractFailure {
        check_kind,
        operating_mode,
        operation_kind,
        detail,
    }
}

pub(super) fn checked_increment(counter: &mut usize) {
    *counter = counter.saturating_add(1_usize);
}

fn preferred_finality(
    declaration: &ResolutionStageMemberDeclaration,
    input_form: ResolutionStageInputForm,
) -> ResolutionStageFinalityMode {
    if let Some(slot_finality) = input_form.declared_finality_mode() {
        return slot_finality;
    }
    let operation_kind = input_form.operation_kind();
    if operation_kind.performs_irreversible_effect() {
        if declaration
            .supported_finality_modes()
            .contains(&ResolutionStageFinalityMode::Compensable)
        {
            ResolutionStageFinalityMode::Compensable
        } else {
            ResolutionStageFinalityMode::Resumable
        }
    } else if declaration
        .supported_finality_modes()
        .contains(&ResolutionStageFinalityMode::Resumable)
    {
        ResolutionStageFinalityMode::Resumable
    } else {
        ResolutionStageFinalityMode::Compensable
    }
}

fn aligned_caip2_namespace(input_form: ResolutionStageInputForm) -> Caip2ChainNamespace {
    match input_form {
        ResolutionStageInputForm::ResolvePackageHedged { principal_form, .. }
        | ResolutionStageInputForm::SynthesizeOutagePackument { principal_form, .. } => {
            match principal_form {
                PrincipalIdFormDescriptor::EvmBytes20 => Caip2ChainNamespace::Eip155,
                PrincipalIdFormDescriptor::ProtocolBytes64 => Caip2ChainNamespace::ChainPq,
            }
        }
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            caip2_namespace, ..
        } => caip2_namespace,
        ResolutionStageInputForm::ResolvePackageCacheOnly { .. }
        | ResolutionStageInputForm::PrefetchSetMatch { .. }
        | ResolutionStageInputForm::EvaluateIndependenceHealth { .. } => {
            Caip2ChainNamespace::Eip155
        }
    }
}

pub(super) fn build_aligned_plan_parameters(
    declaration: &ResolutionStageMemberDeclaration,
    input_form: ResolutionStageInputForm,
    bound_profile: BoundProfile,
) -> ResolutionStagePlanParameters {
    let operating_mode = input_form.required_operating_mode();
    let operation_kind = input_form.operation_kind();
    let is_default_hedged = match operating_mode {
        ResolutionOperatingMode::DefaultHedged => true,
        ResolutionOperatingMode::CacheOnly => false,
    };
    let (hedge_delay, grant_wait, batch_size, prefetch_conc, outage_max, probe_deadline) =
        match bound_profile {
            BoundProfile::Default => (None, None, None, None, None, None),
            BoundProfile::Lower => (
                Some(MIN_HEDGE_DELAY_MILLIS),
                Some(MIN_GRANT_WAIT_BUDGET_MILLIS),
                Some(MIN_GRANT_REQUEST_BATCH_SIZE),
                Some(MIN_PREFETCH_CONCURRENCY),
                Some(1_u16),
                Some(MIN_HEALTH_PROBE_DEADLINE_MILLIS),
            ),
            BoundProfile::Upper => (
                Some(MAX_HEDGE_DELAY_MILLIS),
                Some(MAX_GRANT_WAIT_BUDGET_MILLIS),
                Some(MAX_GRANT_REQUEST_BATCH_SIZE),
                Some(MAX_PREFETCH_CONCURRENCY),
                Some(MAX_OUTAGE_PACKUMENT_VERSIONS),
                Some(MAX_HEALTH_PROBE_DEADLINE_MILLIS),
            ),
        };
    let consent_state =
        build_resolution_consent_state(ResolutionConsentStateConstructorParamsOverrides {
            operating_mode: Some(operating_mode),
            automatic_grant_requests_consented: Some(is_default_hedged),
            ciphertext_prefetch_consented: Some(is_default_hedged),
            first_run_doubling_disclosed: Some(is_default_hedged),
        });
    let hedge_policy = build_resolution_hedge_deadline_policy(
        ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
            operating_mode: Some(operating_mode),
            hedge_delay_millis: hedge_delay,
            bounded_grant_wait_millis: grant_wait,
            ..Default::default()
        },
    );
    let grant_batch_policy = if is_default_hedged {
        Some(build_resolution_grant_request_batch_policy(
            ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
                max_batch_size: batch_size,
                caip2_namespace: Some(aligned_caip2_namespace(input_form)),
                ..Default::default()
            },
        ))
    } else {
        None
    };
    let prefetch_policy = if is_default_hedged {
        Some(build_resolution_prefetch_policy(
            ResolutionPrefetchPolicyConstructorParamsOverrides {
                max_concurrency: prefetch_conc,
                ..Default::default()
            },
        ))
    } else {
        None
    };
    let health_probe_policy = build_resolution_health_probe_policy(
        ResolutionHealthProbePolicyConstructorParamsOverrides {
            operating_mode: Some(operating_mode),
            probe_deadline_millis: probe_deadline,
            ..Default::default()
        },
    );
    let admitted_release_set_form = if is_default_hedged {
        Some(ReleaseCompatibilitySetFormDescriptor::DualStage)
    } else {
        None
    };
    build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(operating_mode),
            operation_kind: Some(operation_kind),
            consent_state: Some(consent_state),
            hedge_policy: Some(hedge_policy),
            grant_batch_policy: Some(grant_batch_policy),
            prefetch_policy: Some(prefetch_policy),
            health_probe_policy: Some(health_probe_policy),
            finality_mode: Some(preferred_finality(declaration, input_form)),
            outage_packument_max_versions: outage_max,
            admitted_release_set_form: Some(admitted_release_set_form),
        },
    )
}

pub(super) fn build_aligned_fresh_payload(
    input_form: ResolutionStageInputForm,
) -> ResolutionStagePayload {
    let operation_kind = input_form.operation_kind();
    let fresh = match input_form {
        ResolutionStageInputForm::ResolvePackageCacheOnly { .. } => {
            ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
                ResolvePackageInputOverrides {
                    input_form: Some(input_form),
                    hash_card: Some(None),
                    release_set: Some(None),
                    requester_principal: Some(None),
                    ..Default::default()
                },
            ))
        }
        ResolutionStageInputForm::ResolvePackageHedged { principal_form, .. } => {
            let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_form),
                ..Default::default()
            });
            ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
                ResolvePackageInputOverrides {
                    input_form: Some(input_form),
                    requester_principal: Some(Some(principal)),
                    ..Default::default()
                },
            ))
        }
        ResolutionStageInputForm::SynthesizeOutagePackument { .. } => {
            ResolutionStageFreshInput::SynthesizeOutagePackument(
                build_synthesize_outage_packument_input(SynthesizeOutagePackumentInputOverrides {
                    input_form: Some(input_form),
                    ..Default::default()
                }),
            )
        }
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form,
            signed_intent_form,
            caip2_namespace,
            ..
        } => {
            let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_form),
                ..Default::default()
            });
            let chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(caip2_namespace),
                ..Default::default()
            });
            let signed_intent =
                build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(signed_intent_form),
                    ..Default::default()
                });
            ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                build_enqueue_grant_request_batch_input(EnqueueGrantRequestBatchInputOverrides {
                    input_form: Some(input_form),
                    requester_principal: Some(principal),
                    caip2_chain_id: Some(chain_id),
                    signed_intents: Some(vec![signed_intent]),
                    ..Default::default()
                }),
            )
        }
        ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme,
            locator_kind,
            ..
        } => {
            let locator_form = match locator_kind {
                SwarmLocatorKind::BitTorrentV1 => SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: commitment_scheme,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                SwarmLocatorKind::MerkleStreamNative => SwarmLocatorForm::MerkleStreamRootOnly {
                    scheme_id: commitment_scheme,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            };
            let ciphertext_locator =
                build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(locator_form),
                    ..Default::default()
                });
            let sidecar_locator =
                build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(locator_form),
                    ..Default::default()
                });
            ResolutionStageFreshInput::PrefetchSetMatch(build_prefetch_set_match_input(
                PrefetchSetMatchInputOverrides {
                    input_form: Some(input_form),
                    ciphertext_locators: Some(vec![ciphertext_locator]),
                    sidecar_locators: Some(vec![sidecar_locator]),
                    ..Default::default()
                },
            ))
        }
        ResolutionStageInputForm::EvaluateIndependenceHealth { operating_mode, .. } => {
            let probe_components: BTreeSet<HealthProbeComponent> = HealthProbeComponent::ALL
                .into_iter()
                .filter(|component| component.is_admitted_in_mode(operating_mode))
                .collect();
            ResolutionStageFreshInput::EvaluateIndependenceHealth(
                build_evaluate_independence_health_input(
                    EvaluateIndependenceHealthInputOverrides {
                        input_form: Some(input_form),
                        probe_components: Some(probe_components),
                        ..Default::default()
                    },
                ),
            )
        }
    };
    build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(operation_kind),
                fencing_token: Some(Some(FencingToken::initial())),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(fresh))),
    })
}

pub(super) fn build_aligned_resume_payload(
    input_form: ResolutionStageInputForm,
    context_token: Option<FencingToken>,
    expected_fencing_token: FencingToken,
    recorded_settlement: Option<ObservedSettlementOutcome>,
) -> ResolutionStagePayload {
    let operation_kind = input_form.operation_kind();
    build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(operation_kind),
                fencing_token: Some(context_token),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                operation_kind: Some(operation_kind),
                input_form: Some(input_form),
                expected_fencing_token: Some(expected_fencing_token),
                recorded_settlement: Some(recorded_settlement),
            }),
        )),
    })
}

pub(super) fn expected_signed_intent_count_from_payload(payload: &ResolutionStagePayload) -> usize {
    match &payload.envelope {
        ResolutionStageInvocationEnvelope::Fresh(fresh) => match fresh.as_ref() {
            ResolutionStageFreshInput::EnqueueGrantRequestBatch(input) => {
                input.signed_intents.len()
            }
            ResolutionStageFreshInput::ResolvePackage(_)
            | ResolutionStageFreshInput::SynthesizeOutagePackument(_)
            | ResolutionStageFreshInput::PrefetchSetMatch(_)
            | ResolutionStageFreshInput::EvaluateIndependenceHealth(_) => 0_usize,
        },
        ResolutionStageInvocationEnvelope::ResumeByKey(_) => 0_usize,
    }
}

pub(super) const fn default_signed_intent_form_for_namespace(
    namespace: Caip2ChainNamespace,
) -> (PrincipalIdFormDescriptor, SignedIntentFormDescriptor) {
    match namespace {
        Caip2ChainNamespace::Eip155 => (
            PrincipalIdFormDescriptor::EvmBytes20,
            SignedIntentFormDescriptor::EvmEip712,
        ),
        Caip2ChainNamespace::ChainPq => (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
        ),
    }
}
