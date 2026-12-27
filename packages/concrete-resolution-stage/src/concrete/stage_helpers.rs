//! Config projection, namespace alignment, collaborator-borrowing, and error-projection helpers for [`super::stage`].

use std::collections::BTreeMap;

use chain_forms_port::call::ChainFormsCallParams;
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsPlanConstructorParams, ChainFormsPlanParams,
    ChainIntentTranscriptFormDescriptor, ContentTermsFormExpectation, HashCardFormExpectation,
    PaymentAssetFormExpectation,
};
use chain_forms_port::port::{ChainFormsOperationParams, ExtractSignedIntentTranscriptParams};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;
use resolution_stage_port::declaration::{
    ResolutionCrossSlotRelation, ResolutionOperatingMode, ResolutionStageInputForm,
    ResolutionStageInputSlot, ResolutionStageInvocationEnvelope, ResolutionStageOperationKind,
    ResolutionStageOutput, ResolutionStageOutputForm, ResolutionStagePlanParameters,
    ResolutionStageUnconsumedSingleUseInputs,
};
use resolution_stage_port::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageMemberErrorParams, ResolutionStageRefusalDetail,
    ResolutionStageRefusalErrorParams,
};
use seed_host_port::call::SeedHostCallParams;
use seed_host_port::declaration::{SeedHostPlanParams, SeedHostPlanParamsConstructorParams};
use submission_port::call::{SubmissionCallDeps, SubmissionCallParams};
use submission_port::declaration::{
    SponsorshipEnvelopeFormDescriptor, SubmissionIdentifier, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParams,
};
use submission_port::port::ISubmissionPort;

use crate::error::{
    HedgedResolutionError, ProjectProtocolRefusalParams, ProjectResolutionStageErrorParams,
    project_into_resolution_stage_error_with_batch_fallback,
    project_protocol_refusal_into_stage_error,
};
use crate::grant_and_prefetch::{
    CacheOnlyHealthDeps, EnqueueGrantRequestBatchError, LocalHealthCallConfig,
    RemoteGrantAndPrefetchCallConfig,
};
use crate::hedged_resolver::{
    CacheOnlyResolverDeps, LocalResolutionCallConfig, RemoteResolutionCallConfig,
};
use crate::settings::{
    GrantBatchSettingsInput, PrefetchSettingsInput, Settings, SettingsConstructorParams,
};

use super::interface::{
    HedgedResolutionLocalDeps, HedgedResolutionLocalRuntimeConfig, HedgedResolutionRemoteDeps,
    HedgedResolutionRemoteRuntimeConfig,
};
use super::resume_helpers::{BoxedStageResult, build_refusal_with_fallback};

pub(super) fn extract_unconsumed_inputs(
    envelope: ResolutionStageInvocationEnvelope,
) -> ResolutionStageUnconsumedSingleUseInputs {
    match envelope {
        ResolutionStageInvocationEnvelope::Fresh(fresh) => {
            fresh.into_unconsumed_single_use_inputs()
        }
        ResolutionStageInvocationEnvelope::ResumeByKey(_) => {
            ResolutionStageUnconsumedSingleUseInputs::empty()
        }
    }
}

pub(super) const fn envelope_operation_and_form(
    envelope: &ResolutionStageInvocationEnvelope,
) -> (ResolutionStageOperationKind, ResolutionStageInputForm) {
    match envelope {
        ResolutionStageInvocationEnvelope::Fresh(fresh) => {
            (fresh.operation_kind(), fresh.input_form())
        }
        ResolutionStageInvocationEnvelope::ResumeByKey(resume) => {
            (resume.operation_kind, resume.input_form)
        }
    }
}

pub(super) const fn capability_for_cross_slot_relation(
    relation: ResolutionCrossSlotRelation,
) -> ResolutionFailedCapability {
    match relation {
        ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic => {
            ResolutionFailedCapability::CacheOnlyIsolation
        }
        ResolutionCrossSlotRelation::StrictFiveStageSourceOrder
        | ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot
        | ResolutionCrossSlotRelation::CiphertextRequiresAuthenticatedDecryption
        | ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment
        | ResolutionCrossSlotRelation::OpenGrantRequestConfersZeroAuthorization
        | ResolutionCrossSlotRelation::PrincipalAndSignedIntentFormMatch
        | ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment
        | ResolutionCrossSlotRelation::ActiveEndToEndHealthProbeRequired
        | ResolutionCrossSlotRelation::CompensableFinalityWhenRefusalFollowsEffect => {
            ResolutionFailedCapability::ReceiptValidation
        }
    }
}

pub(super) fn effective_settings_for_plan(
    base_settings: &Settings,
    plan_parameters: &ResolutionStagePlanParameters,
    expected_slot: ResolutionStageInputSlot,
) -> BoxedStageResult<Settings> {
    let operating_mode = plan_parameters.operating_mode();
    let operation_kind = plan_parameters.operation_kind();
    let consent = plan_parameters.consent_state();
    let hedge = plan_parameters.hedge_policy();
    let probe = plan_parameters.health_probe_policy();
    let grant_batch = plan_parameters
        .grant_batch_policy()
        .map(|policy| GrantBatchSettingsInput {
            max_batch_size: policy.max_batch_size(),
            caip2_namespace: policy.caip2_namespace(),
        });
    let prefetch = plan_parameters
        .prefetch_policy()
        .map(|policy| PrefetchSettingsInput {
            max_concurrency: policy.max_concurrency(),
            defer_on_metered_network: policy.defer_on_metered_network(),
            defer_on_battery_power: policy.defer_on_battery_power(),
        });
    Settings::try_new(SettingsConstructorParams {
        schema_version: base_settings.schema_version(),
        operating_mode,
        automatic_grant_requests_consented: consent.automatic_grant_requests_consented(),
        ciphertext_prefetch_consented: consent.ciphertext_prefetch_consented(),
        first_run_doubling_disclosed: consent.first_run_doubling_disclosed(),
        hedge_delay_millis: hedge.hedge_delay_millis(),
        bounded_grant_wait_millis: hedge.bounded_grant_wait_millis(),
        health_probe_deadline_millis: probe.probe_deadline_millis(),
        required_health_probe_components: probe.required_components().clone(),
        grant_batch,
        prefetch,
        outage_packument_max_versions: plan_parameters.outage_packument_max_versions(),
    })
    .map_err(|_| {
        build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
            disposition: ResolutionStageDisposition::ValueRefusal,
            operating_mode,
            operation_kind,
            failed_capability: ResolutionFailedCapability::ReceiptValidation,
            recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
            detail: ResolutionStageRefusalDetail::ReceiptFormRefusal { expected_slot },
            unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
        })
    })
}

pub(super) fn local_resolution_config(
    cfg: &HedgedResolutionLocalRuntimeConfig,
) -> LocalResolutionCallConfig {
    LocalResolutionCallConfig {
        cas_serve_params: cfg.cas_serve_params,
        cas_commit_params: cfg.cas_commit_params,
        ingest_fetch_params: cfg.ingest_fetch_params,
        hashing_commit_params: cfg.hashing_commit_params.clone(),
        storage_dead_root_params: cfg.storage_read_params,
        clock_read_params: cfg.clock_read_params,
        clock_wait_params: cfg.clock_wait_params,
    }
}

pub(super) fn remote_resolution_config(
    cfg: &HedgedResolutionRemoteRuntimeConfig,
) -> RemoteResolutionCallConfig {
    RemoteResolutionCallConfig {
        chain_quorum_params: cfg.chain_quorum_params.clone(),
        discovery_params: cfg.discovery_params.clone(),
        transport_acquire_params: cfg.transport_acquire_params,
        custody_read_params: cfg.custody_read_params,
        consumption_authorize_params: cfg.consumption_authorize_params.clone(),
        consumption_decrypt_params: cfg.consumption_decrypt_params.clone(),
    }
}

pub(super) fn local_health_config(
    cfg: &HedgedResolutionLocalRuntimeConfig,
) -> LocalHealthCallConfig {
    LocalHealthCallConfig {
        cas_inspect_params: cfg.cas_inspect_params,
        cas_serve_params: cfg.cas_serve_params,
        ingest_probe_params: cfg.ingest_probe_params,
        storage_read_params: cfg.storage_read_params,
        storage_write_params: cfg.storage_write_params,
        clock_read_params: cfg.clock_read_params,
        clock_wait_params: cfg.clock_wait_params,
    }
}

pub(super) fn remote_grant_prefetch_config(
    local_cfg: &HedgedResolutionLocalRuntimeConfig,
    remote_cfg: &HedgedResolutionRemoteRuntimeConfig,
) -> RemoteGrantAndPrefetchCallConfig {
    RemoteGrantAndPrefetchCallConfig {
        idempotency_store_params: remote_cfg.idempotency_store_params.clone(),
        hashing_params: local_cfg.hashing_commit_params.clone(),
        chain_forms_params: remote_cfg.chain_forms_params,
        chain_quorum_params: remote_cfg.chain_quorum_params.clone(),
        discovery_params: remote_cfg.discovery_params.clone(),
        transport_acquire_params: remote_cfg.transport_acquire_params,
        seed_host_pin_params: remote_cfg.seed_host_pin_params,
        seed_host_inspect_params: remote_cfg.seed_host_inspect_params,
        custody_read_params: remote_cfg.custody_read_params,
        submission_params: remote_cfg.submission_params.clone(),
        submission_tls_profile: remote_cfg.submission_tls_profile.clone(),
    }
}

pub(super) fn align_grant_batch_remote_config(
    mut cfg: RemoteGrantAndPrefetchCallConfig,
    remote_deps: &HedgedResolutionRemoteDeps,
    signed_intent_form: SignedIntentFormDescriptor,
    caip2_chain_id: &Caip2ChainId,
) -> RemoteGrantAndPrefetchCallConfig {
    let (cf_id, transcript_form) = match signed_intent_form {
        SignedIntentFormDescriptor::EvmEip712 => (
            ChainFormsIdentifier::Evm,
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ),
        SignedIntentFormDescriptor::PqNativeMlDsa87 => (
            ChainFormsIdentifier::Pq,
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ),
    };
    if remote_deps.chain_forms.members.contains_key(&cf_id) {
        cfg.chain_forms_params = ChainFormsCallParams {
            identifier: cf_id,
            operation_params: ChainFormsOperationParams::ExtractSignedIntentTranscript(
                ExtractSignedIntentTranscriptParams {
                    plan_params: ChainFormsPlanParams::for_identifier(
                        ChainFormsPlanConstructorParams {
                            identifier: cf_id,
                            release_compatibility_form:
                                ReleaseCompatibilitySetFormDescriptor::DualStage,
                            expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
                            expected_hash_card_form: HashCardFormExpectation::Unconstrained,
                            expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
                            expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
                        },
                    ),
                    accepted_signed_intent_form: signed_intent_form,
                    expected_intent_transcript_form: transcript_form,
                },
            ),
        };
    }

    let base_plan = &cfg.submission_params.plan_params;
    if base_plan.target_chain_id() != caip2_chain_id
        || base_plan.signed_intent_form() != signed_intent_form
    {
        let sponsorship_envelope_form =
            base_plan
                .sponsorship_envelope_form()
                .map(|_| match caip2_chain_id.namespace() {
                    Caip2ChainNamespace::Eip155 => {
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster
                    }
                    Caip2ChainNamespace::ChainPq => {
                        SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87
                    }
                });
        if let Ok(aligned_plan) =
            SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
                funding_mode: base_plan.funding_mode(),
                target_chain_id: caip2_chain_id.clone(),
                signed_intent_form,
                operation_kind: base_plan.operation_kind(),
                payment_class: base_plan.payment_class(),
                sponsorship_envelope_form,
                quota_allowance_form: base_plan.quota_allowance_form(),
                tls_profile_form: base_plan.tls_profile_form(),
                minimum_confirmation_tier: base_plan.minimum_confirmation_tier(),
                finality_mode: base_plan.finality_mode(),
                replay_keying_mode: base_plan.replay_keying_mode(),
                max_call_payload_bytes: base_plan.max_call_payload_bytes(),
                deadline_millis: base_plan.deadline_millis(),
                max_sponsor_units: base_plan.max_sponsor_units(),
            })
        {
            let identifier = if caip2_chain_id.namespace() == Caip2ChainNamespace::ChainPq
                && cfg.submission_params.identifier == SubmissionIdentifier::Paymaster
                && remote_deps
                    .submission_members
                    .contains_key(&SubmissionIdentifier::Relayer)
            {
                SubmissionIdentifier::Relayer
            } else {
                cfg.submission_params.identifier
            };
            cfg.submission_params = SubmissionCallParams {
                identifier,
                plan_params: aligned_plan,
            };
        }
    }
    cfg
}

pub(super) fn align_prefetch_remote_config(
    mut cfg: RemoteGrantAndPrefetchCallConfig,
    commitment_scheme: CommitmentSchemeId,
    locator_kind: SwarmLocatorKind,
) -> RemoteGrantAndPrefetchCallConfig {
    let base_plan = cfg.seed_host_pin_params.plan_params;
    if (base_plan.commitment_scheme_id() != commitment_scheme
        || base_plan.emitted_locator_kind() != locator_kind)
        && let Ok(aligned_plan) = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
            operation: base_plan.operation(),
            object_role: base_plan.object_role(),
            commitment_scheme_id: commitment_scheme,
            merkle_codec_kind: base_plan.merkle_codec_kind(),
            swarm_codec_kind: base_plan.swarm_codec_kind(),
            emitted_locator_kind: locator_kind,
            holding_kind: base_plan.holding_kind(),
            voluntary_policy: base_plan.voluntary_policy(),
            capacity_quota: base_plan.capacity_quota(),
            eviction_policy: base_plan.eviction_policy(),
            requested_finality: base_plan.requested_finality(),
            admits_crash_repetition: base_plan.admits_crash_repetition(),
        })
    {
        cfg.seed_host_pin_params = SeedHostCallParams {
            identifier: cfg.seed_host_pin_params.identifier,
            plan_params: aligned_plan,
        };
    }
    cfg
}

pub(super) fn resolver_local_deps(local: &HedgedResolutionLocalDeps) -> CacheOnlyResolverDeps<'_> {
    CacheOnlyResolverDeps {
        cas_deps: &local.cas,
        ingest_deps: &local.ingest,
        hashing_deps: &local.hashing,
        storage_deps: &local.storage,
        clock_deps: &local.clock,
    }
}

pub(super) fn health_local_deps(local: &HedgedResolutionLocalDeps) -> CacheOnlyHealthDeps<'_> {
    CacheOnlyHealthDeps {
        cas_deps: &local.cas,
        ingest_deps: &local.ingest,
        storage_deps: &local.storage,
        clock_deps: &local.clock,
    }
}

pub(super) fn materialize_submission_deps(
    remote: &HedgedResolutionRemoteDeps,
) -> SubmissionCallDeps<'_> {
    let members: BTreeMap<SubmissionIdentifier, &dyn ISubmissionPort> = remote
        .submission_members
        .iter()
        .map(|(&id, port)| (id, port.as_ref()))
        .collect();
    SubmissionCallDeps { members }
}

pub(super) fn verify_emitted_output_form(
    output: ResolutionStageOutput,
    expected_output_form: ResolutionStageOutputForm,
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
) -> BoxedStageResult<ResolutionStageOutput> {
    if output.output_form() != expected_output_form {
        return Err(build_refusal_with_fallback(
            ResolutionStageRefusalErrorParams {
                disposition: ResolutionStageDisposition::ValueRefusal,
                operating_mode,
                operation_kind,
                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                    expected_slot: expected_output_form.inherited_input_slot(),
                },
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            },
        ));
    }
    Ok(output)
}

pub(super) fn project_grant_batch_err(
    err: EnqueueGrantRequestBatchError,
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
    expected_slot: ResolutionStageInputSlot,
) -> Box<ResolutionStageError> {
    let EnqueueGrantRequestBatchError {
        error,
        unconsumed_single_use_inputs,
    } = err;
    match error {
        HedgedResolutionError::ProtocolRefusal(refusal) => {
            let fallback_refusal = (*refusal).clone();
            match project_protocol_refusal_into_stage_error(ProjectProtocolRefusalParams {
                refusal: *refusal,
                operating_mode,
                operation_kind,
                unconsumed_single_use_inputs,
            }) {
                Ok(stage_err) => Box::new(stage_err),
                Err(_) => {
                    match project_protocol_refusal_into_stage_error(ProjectProtocolRefusalParams {
                        refusal: fallback_refusal,
                        operating_mode,
                        operation_kind,
                        unconsumed_single_use_inputs:
                            ResolutionStageUnconsumedSingleUseInputs::empty(),
                    }) {
                        Ok(stage_err) => Box::new(stage_err),
                        Err(_) => unreachable!(
                            "protocol refusal with empty single-use inputs projects cleanly"
                        ),
                    }
                }
            }
        }
        other @ HedgedResolutionError::Cas(_)
        | other @ HedgedResolutionError::Ingest(_)
        | other @ HedgedResolutionError::ConsumptionStage(_)
        | other @ HedgedResolutionError::Chain(_)
        | other @ HedgedResolutionError::QuorumView(_)
        | other @ HedgedResolutionError::Submission(_)
        | other @ HedgedResolutionError::Transport(_)
        | other @ HedgedResolutionError::Discovery(_)
        | other @ HedgedResolutionError::SeedHost(_)
        | other @ HedgedResolutionError::Custody(_)
        | other @ HedgedResolutionError::Storage(_)
        | other @ HedgedResolutionError::Clock(_)
        | other @ HedgedResolutionError::IdempotencyStore(_)
        | other @ HedgedResolutionError::Hashing(_)
        | other @ HedgedResolutionError::ChainForms(_)
        | other @ HedgedResolutionError::Declaration(_)
        | other @ HedgedResolutionError::Acceptance(_)
        | other @ HedgedResolutionError::StageDeclaration(_)
        | other @ HedgedResolutionError::StageErrorValidation(_) => {
            match project_into_resolution_stage_error_with_batch_fallback(
                ProjectResolutionStageErrorParams {
                    error: other,
                    operating_mode,
                    operation_kind,
                    unconsumed_single_use_inputs,
                },
            ) {
                Ok(bounded) => Box::new(bounded.stage_error),
                Err(build_err) => {
                    let parts = build_err.into_parts();
                    match parts.returned_source {
                        Some(source) => match ResolutionStageError::try_from_member_source(
                            ResolutionStageMemberErrorParams {
                                disposition: ResolutionStageDisposition::PreEffectFailure,
                                operating_mode,
                                operation_kind,
                                failed_capability: ResolutionFailedCapability::GrantRequestBatching,
                                recovery_action:
                                    ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
                                source,
                                unconsumed_single_use_inputs:
                                    ResolutionStageUnconsumedSingleUseInputs::empty(),
                            },
                        ) {
                            Ok(stage_err) => Box::new(stage_err),
                            Err(_) => unreachable!(
                                "pre-effect member source with empty single-use inputs projects cleanly"
                            ),
                        },
                        None => build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                            disposition: ResolutionStageDisposition::ValueRefusal,
                            operating_mode,
                            operation_kind,
                            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
                            recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                            detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            unconsumed_single_use_inputs:
                                ResolutionStageUnconsumedSingleUseInputs::empty(),
                        }),
                    }
                }
            }
        }
    }
}
