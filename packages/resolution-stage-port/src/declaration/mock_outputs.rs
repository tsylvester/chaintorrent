//! Reusable `test-support` builders for validated resolution-stage output structs and constructor parameters.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_deployment_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    build_ct_merkle_512_root,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::interface::{
    ActiveHealthProbeStatus, AssetIndependenceState, DurableGrantRequestState,
    HealthProbeComponent, IndependencePendingReason, OutageAliasEvidenceKind,
    PrefetchDeferralConstraint, ResolutionOperatingMode, ResolutionPathReason,
    ResolutionSourceStage, ResolutionStageFinalityMode, SetMatchStatus,
};
use super::interface_forms_and_policies::ResolutionStageOutputForm;
use super::interface_outputs_and_error::{
    AssetIndependenceReport, AssetIndependenceReportConstructorParams,
    EnqueuedGrantRequestBatchOutput, EnqueuedGrantRequestBatchOutputConstructorParams,
    EvaluatedIndependenceHealthOutput, EvaluatedIndependenceHealthOutputConstructorParams,
    PrefetchedSetMatchOutput, PrefetchedSetMatchOutputConstructorParams, ResolvedPackageOutput,
    ResolvedPackageOutputConstructorParams, SynthesizedOutagePackumentOutput,
    SynthesizedOutagePackumentOutputConstructorParams,
};

/// Optional field overrides for [`build_resolved_package_output_constructor_params`] and [`build_resolved_package_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedPackageOutputConstructorParamsOverrides {
    /// Optional replacement output form descriptor.
    pub output_form: Option<ResolutionStageOutputForm>,
    /// Optional replacement universal plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement chosen source stage.
    pub chosen_stage: Option<ResolutionSourceStage>,
    /// Optional replacement typed path reason.
    pub path_reason: Option<ResolutionPathReason>,
    /// Optional replacement non-blocking upstream serve indicator.
    pub served_without_blocking_background: Option<bool>,
    /// Optional replacement decryption authorization indicator.
    pub decryption_authorized: Option<bool>,
    /// Optional replacement optional dead deployment mark.
    pub marked_deployment_dead: Option<Option<DeploymentId>>,
    /// Optional replacement background grant-request queued indicator.
    pub background_grant_request_queued: Option<bool>,
    /// Optional replacement background prefetch queued indicator.
    pub background_prefetch_queued: Option<bool>,
}

/// Builds valid [`ResolvedPackageOutputConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolved_package_output_constructor_params(
    overrides: ResolvedPackageOutputConstructorParamsOverrides,
) -> ResolvedPackageOutputConstructorParams {
    ResolvedPackageOutputConstructorParams {
        output_form: overrides.output_form.unwrap_or(
            ResolutionStageOutputForm::ResolvedPackageHedged {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                non_blocking_upstream_serve: true,
            },
        ),
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        chosen_stage: overrides
            .chosen_stage
            .unwrap_or(ResolutionSourceStage::LocalPlaintextCas),
        path_reason: overrides
            .path_reason
            .unwrap_or(ResolutionPathReason::PlaintextCasHit),
        served_without_blocking_background: overrides
            .served_without_blocking_background
            .unwrap_or(true),
        decryption_authorized: overrides.decryption_authorized.unwrap_or(false),
        marked_deployment_dead: overrides.marked_deployment_dead.unwrap_or(None),
        background_grant_request_queued: overrides.background_grant_request_queued.unwrap_or(false),
        background_prefetch_queued: overrides.background_prefetch_queued.unwrap_or(false),
    }
}

/// Builds a validated [`ResolvedPackageOutput`] via [`ResolvedPackageOutput::try_new`].
#[must_use]
pub fn build_resolved_package_output(
    overrides: ResolvedPackageOutputConstructorParamsOverrides,
) -> ResolvedPackageOutput {
    ResolvedPackageOutput::try_new(build_resolved_package_output_constructor_params(overrides))
        .expect("built ResolvedPackageOutputConstructorParams satisfy resolved output invariants")
}

/// Optional field overrides for [`build_synthesized_outage_packument_output_constructor_params`] and [`build_synthesized_outage_packument_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SynthesizedOutagePackumentOutputConstructorParamsOverrides {
    /// Optional replacement output form descriptor.
    pub output_form: Option<ResolutionStageOutputForm>,
    /// Optional replacement ordered resolved asset roots.
    pub resolved_roots: Option<Vec<CtMerkle512Root>>,
    /// Optional replacement outage alias evidence kind.
    pub evidence_kind: Option<OutageAliasEvidenceKind>,
    /// Optional replacement best-effort `dist-tags` indicator.
    pub dist_tags_best_effort: Option<bool>,
    /// Optional replacement ordered competing roots list.
    pub competing_roots: Option<Vec<CtMerkle512Root>>,
}

/// Builds valid [`SynthesizedOutagePackumentOutputConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_synthesized_outage_packument_output_constructor_params(
    overrides: SynthesizedOutagePackumentOutputConstructorParamsOverrides,
) -> SynthesizedOutagePackumentOutputConstructorParams {
    SynthesizedOutagePackumentOutputConstructorParams {
        output_form: overrides.output_form.unwrap_or(
            ResolutionStageOutputForm::SynthesizedOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                dist_tags_best_effort: true,
            },
        ),
        resolved_roots: overrides.resolved_roots.unwrap_or_else(|| {
            vec![build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            )]
        }),
        evidence_kind: overrides
            .evidence_kind
            .unwrap_or(OutageAliasEvidenceKind::SignedStatementMatchingIntegrity),
        dist_tags_best_effort: overrides.dist_tags_best_effort.unwrap_or(true),
        competing_roots: overrides.competing_roots.unwrap_or_default(),
    }
}

/// Builds a validated [`SynthesizedOutagePackumentOutput`] via [`SynthesizedOutagePackumentOutput::try_new`].
#[must_use]
pub fn build_synthesized_outage_packument_output(
    overrides: SynthesizedOutagePackumentOutputConstructorParamsOverrides,
) -> SynthesizedOutagePackumentOutput {
    SynthesizedOutagePackumentOutput::try_new(
        build_synthesized_outage_packument_output_constructor_params(overrides),
    )
    .expect("built SynthesizedOutagePackumentOutputConstructorParams satisfy PR-09 invariants")
}

/// Optional field overrides for [`build_enqueued_grant_request_batch_output_constructor_params`] and [`build_enqueued_grant_request_batch_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnqueuedGrantRequestBatchOutputConstructorParamsOverrides {
    /// Optional replacement output form descriptor.
    pub output_form: Option<ResolutionStageOutputForm>,
    /// Optional replacement requester principal.
    pub requester_principal: Option<PrincipalId>,
    /// Optional replacement durable grant-request state.
    pub request_state: Option<DurableGrantRequestState>,
    /// Optional replacement submitted asset roots.
    pub submitted_asset_roots: Option<BTreeSet<CtMerkle512Root>>,
    /// Optional replacement withdrawn dead-deployment asset roots.
    pub withdrawn_asset_roots: Option<BTreeSet<CtMerkle512Root>>,
    /// Optional replacement priced notice-only asset roots.
    pub priced_notice_asset_roots: Option<BTreeSet<CtMerkle512Root>>,
    /// Optional replacement explicit publisher routed asset roots.
    pub explicit_publisher_routed_roots: Option<BTreeSet<CtMerkle512Root>>,
    /// Optional replacement single-use commit receipts.
    pub commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
}

/// Builds valid [`EnqueuedGrantRequestBatchOutputConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_enqueued_grant_request_batch_output_constructor_params(
    overrides: EnqueuedGrantRequestBatchOutputConstructorParamsOverrides,
) -> EnqueuedGrantRequestBatchOutputConstructorParams {
    EnqueuedGrantRequestBatchOutputConstructorParams {
        output_form: overrides.output_form.unwrap_or(
            ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
                open_request_authorizes_nothing: true,
            },
        ),
        requester_principal: overrides.requester_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        request_state: overrides
            .request_state
            .unwrap_or(DurableGrantRequestState::Open),
        submitted_asset_roots: overrides.submitted_asset_roots.unwrap_or_else(|| {
            BTreeSet::from([build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            )])
        }),
        withdrawn_asset_roots: overrides.withdrawn_asset_roots.unwrap_or_default(),
        priced_notice_asset_roots: overrides.priced_notice_asset_roots.unwrap_or_default(),
        explicit_publisher_routed_roots: overrides
            .explicit_publisher_routed_roots
            .unwrap_or_default(),
        commit_receipts: overrides.commit_receipts.unwrap_or_else(|| {
            vec![build_single_use_commit_receipt(
                SingleUseCommitReceiptOverrides::default(),
            )]
        }),
    }
}

/// Builds a validated [`EnqueuedGrantRequestBatchOutput`] via [`EnqueuedGrantRequestBatchOutput::try_new`].
#[must_use]
pub fn build_enqueued_grant_request_batch_output(
    overrides: EnqueuedGrantRequestBatchOutputConstructorParamsOverrides,
) -> EnqueuedGrantRequestBatchOutput {
    EnqueuedGrantRequestBatchOutput::try_new(
        build_enqueued_grant_request_batch_output_constructor_params(overrides),
    )
    .expect("built EnqueuedGrantRequestBatchOutputConstructorParams satisfy PR-10/LC-12 invariants")
}

/// Optional field overrides for [`build_prefetched_set_match_output_constructor_params`] and [`build_prefetched_set_match_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefetchedSetMatchOutputConstructorParamsOverrides {
    /// Optional replacement output form descriptor.
    pub output_form: Option<ResolutionStageOutputForm>,
    /// Optional replacement universal plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement held parameter set digest.
    pub held_parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `SET_MATCH` status.
    pub set_match_status: Option<SetMatchStatus>,
    /// Optional replacement pinned-and-seeding indicator.
    pub pinned_and_seeding: Option<bool>,
    /// Optional replacement active deferral constraints.
    pub deferred_by: Option<BTreeSet<PrefetchDeferralConstraint>>,
}

/// Builds valid [`PrefetchedSetMatchOutputConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_prefetched_set_match_output_constructor_params(
    overrides: PrefetchedSetMatchOutputConstructorParamsOverrides,
) -> PrefetchedSetMatchOutputConstructorParams {
    PrefetchedSetMatchOutputConstructorParams {
        output_form: overrides.output_form.unwrap_or(
            ResolutionStageOutputForm::PrefetchedSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                credential_form: CredentialForm::C12MpCat5Asset,
                finality_mode: ResolutionStageFinalityMode::Resumable,
            },
        ),
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        held_parameter_set_digest: overrides.held_parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        set_match_status: overrides
            .set_match_status
            .unwrap_or(SetMatchStatus::MatchedHeldDeployment),
        pinned_and_seeding: overrides.pinned_and_seeding.unwrap_or(true),
        deferred_by: overrides.deferred_by.unwrap_or_default(),
    }
}

/// Builds a validated [`PrefetchedSetMatchOutput`] via [`PrefetchedSetMatchOutput::try_new`].
#[must_use]
pub fn build_prefetched_set_match_output(
    overrides: PrefetchedSetMatchOutputConstructorParamsOverrides,
) -> PrefetchedSetMatchOutput {
    PrefetchedSetMatchOutput::try_new(build_prefetched_set_match_output_constructor_params(
        overrides,
    ))
    .expect("built PrefetchedSetMatchOutputConstructorParams satisfy PR-11 invariants")
}

/// Optional field overrides for [`build_asset_independence_report_constructor_params`] and [`build_asset_independence_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssetIndependenceReportConstructorParamsOverrides {
    /// Optional replacement universal plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement plaintext-held flag.
    pub plaintext_held: Option<bool>,
    /// Optional replacement ciphertext-and-sidecar-held flag.
    pub ciphertext_and_sidecar_held: Option<bool>,
    /// Optional replacement credential-held flag.
    pub credential_held: Option<bool>,
    /// Optional replacement `SET_MATCH` flag.
    pub set_matched: Option<bool>,
    /// Optional replacement independence state.
    pub state: Option<AssetIndependenceState>,
    /// Optional replacement typed pending reasons.
    pub pending_reasons: Option<BTreeSet<IndependencePendingReason>>,
}

/// Builds valid [`AssetIndependenceReportConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_asset_independence_report_constructor_params(
    overrides: AssetIndependenceReportConstructorParamsOverrides,
) -> AssetIndependenceReportConstructorParams {
    AssetIndependenceReportConstructorParams {
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        plaintext_held: overrides.plaintext_held.unwrap_or(true),
        ciphertext_and_sidecar_held: overrides.ciphertext_and_sidecar_held.unwrap_or(true),
        credential_held: overrides.credential_held.unwrap_or(true),
        set_matched: overrides.set_matched.unwrap_or(true),
        state: overrides
            .state
            .unwrap_or(AssetIndependenceState::Independent),
        pending_reasons: overrides.pending_reasons.unwrap_or_default(),
    }
}

/// Builds a validated [`AssetIndependenceReport`] via [`AssetIndependenceReport::try_new`].
#[must_use]
pub fn build_asset_independence_report(
    overrides: AssetIndependenceReportConstructorParamsOverrides,
) -> AssetIndependenceReport {
    AssetIndependenceReport::try_new(build_asset_independence_report_constructor_params(
        overrides,
    ))
    .expect("built AssetIndependenceReportConstructorParams satisfy PR-12 invariants")
}

/// Optional field overrides for [`build_evaluated_independence_health_output_constructor_params`] and [`build_evaluated_independence_health_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
    /// Optional replacement output form descriptor.
    pub output_form: Option<ResolutionStageOutputForm>,
    /// Optional replacement active operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement per-asset independence reports.
    pub asset_reports: Option<Vec<AssetIndependenceReport>>,
    /// Optional replacement project-level independence flag.
    pub project_independent: Option<bool>,
    /// Optional replacement active health probe table.
    pub component_probes: Option<BTreeMap<HealthProbeComponent, ActiveHealthProbeStatus>>,
    /// Optional replacement overall readiness flag.
    pub overall_ready: Option<bool>,
}

/// Builds valid [`EvaluatedIndependenceHealthOutputConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_evaluated_independence_health_output_constructor_params(
    overrides: EvaluatedIndependenceHealthOutputConstructorParamsOverrides,
) -> EvaluatedIndependenceHealthOutputConstructorParams {
    let operating_mode = overrides
        .operating_mode
        .unwrap_or(ResolutionOperatingMode::DefaultHedged);
    let is_default_hedged = match operating_mode {
        ResolutionOperatingMode::DefaultHedged => true,
        ResolutionOperatingMode::CacheOnly => false,
    };
    let component_probes = overrides.component_probes.unwrap_or_else(|| {
        HealthProbeComponent::ALL
            .into_iter()
            .map(|component| {
                let status = if component.is_admitted_in_mode(operating_mode) {
                    ActiveHealthProbeStatus::ReadyActiveProbePassed
                } else {
                    ActiveHealthProbeStatus::SkippedCacheOnlyBypass
                };
                (component, status)
            })
            .collect()
    });
    EvaluatedIndependenceHealthOutputConstructorParams {
        output_form: overrides.output_form.unwrap_or(
            ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode,
                active_probe_verified: true,
            },
        ),
        operating_mode,
        asset_reports: overrides.asset_reports.unwrap_or_else(|| {
            if is_default_hedged {
                vec![build_asset_independence_report(Default::default())]
            } else {
                vec![build_asset_independence_report(
                    AssetIndependenceReportConstructorParamsOverrides {
                        plaintext_held: Some(true),
                        ciphertext_and_sidecar_held: Some(false),
                        credential_held: Some(false),
                        set_matched: Some(false),
                        state: Some(AssetIndependenceState::CacheOnlyNotApplicable),
                        pending_reasons: Some(BTreeSet::new()),
                        ..Default::default()
                    },
                )]
            }
        }),
        project_independent: overrides.project_independent.unwrap_or(is_default_hedged),
        component_probes,
        overall_ready: overrides.overall_ready.unwrap_or(true),
    }
}

/// Builds a validated [`EvaluatedIndependenceHealthOutput`] via [`EvaluatedIndependenceHealthOutput::try_new`].
#[must_use]
pub fn build_evaluated_independence_health_output(
    overrides: EvaluatedIndependenceHealthOutputConstructorParamsOverrides,
) -> EvaluatedIndependenceHealthOutput {
    EvaluatedIndependenceHealthOutput::try_new(
        build_evaluated_independence_health_output_constructor_params(overrides),
    )
    .expect(
        "built EvaluatedIndependenceHealthOutputConstructorParams satisfy PR-12/SI-13 invariants",
    )
}
