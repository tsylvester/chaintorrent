//! `test-support` contract check-kind, failure formatting, debug helpers, structural-skip classifier, and output-invariant checks for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use crate::acceptance::ResolutionStageCompositionRefusal;
use crate::declaration::{
    ActiveHealthProbeStatus, AssetIndependenceState, MAX_COMPETING_ROOTS_REPORTED,
    MAX_GRANT_REQUEST_BATCH_SIZE, ResolutionOperatingMode, ResolutionSourceStage,
    ResolutionStageInvocationEnvelope, ResolutionStageOutput, ResolutionStageOutputForm,
};

use super::interface::{
    ResolutionStageConsumerContractParams, ResolutionStageConsumerMalformedCase,
    ResolutionStageContractCheckKind, ResolutionStageContractFailure,
    ResolutionStageProducerContractParams,
};

impl ResolutionStageContractCheckKind {
    /// All nine closed [`ResolutionStageContractCheckKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::AcceptedFormEmission,
        Self::ResumeByKeyEmission,
        Self::DeclaredBoundAdmission,
        Self::OutOfBoundRefusal,
        Self::UnacceptedFormRefusal,
        Self::EnvelopeAlignmentRefusal,
        Self::LeaseConflictRefusal,
        Self::ReplayedFailureSurface,
        Self::MalformedPayloadValueRefusal,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this contract check category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormEmission => "accepted_form_emission",
            Self::ResumeByKeyEmission => "resume_by_key_emission",
            Self::DeclaredBoundAdmission => "declared_bound_admission",
            Self::OutOfBoundRefusal => "out_of_bound_refusal",
            Self::UnacceptedFormRefusal => "unaccepted_form_refusal",
            Self::EnvelopeAlignmentRefusal => "envelope_alignment_refusal",
            Self::LeaseConflictRefusal => "lease_conflict_refusal",
            Self::ReplayedFailureSurface => "replayed_failure_surface",
            Self::MalformedPayloadValueRefusal => "malformed_payload_value_refusal",
        }
    }
}

impl Display for ResolutionStageContractFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "resolution-stage contract check {} failed (mode={}, operation={}): {}",
            self.check_kind.name(),
            self.operating_mode.name(),
            self.operation_kind.name(),
            self.detail
        )
    }
}

impl Error for ResolutionStageContractFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for ResolutionStageProducerContractParams<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolutionStageProducerContractParams")
            .field("member_id", &self.member_id.name())
            .field(
                "declaration_member_id",
                &self.declaration.member_id().name(),
            )
            .field("deps", self.deps)
            .finish()
    }
}

impl Debug for ResolutionStageConsumerMalformedCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (envelope_kind, envelope_input_form) = match &self.payload.envelope {
            ResolutionStageInvocationEnvelope::Fresh(fresh) => ("fresh", fresh.input_form()),
            ResolutionStageInvocationEnvelope::ResumeByKey(resume) => {
                ("resume_by_key", resume.input_form)
            }
        };
        f.debug_struct("ResolutionStageConsumerMalformedCase")
            .field("member_id", &self.params.member_id.name())
            .field(
                "operating_mode",
                &self
                    .params
                    .port_params
                    .plan_parameters
                    .operating_mode()
                    .name(),
            )
            .field(
                "operation_kind",
                &self
                    .params
                    .port_params
                    .plan_parameters
                    .operation_kind()
                    .name(),
            )
            .field(
                "accepted_input_form",
                &self.params.port_params.accepted_input_form,
            )
            .field(
                "expected_output_form",
                &self.params.port_params.expected_output_form,
            )
            .field("envelope_kind", &envelope_kind)
            .field("envelope_input_form", &envelope_input_form)
            .finish()
    }
}

impl Debug for ResolutionStageConsumerContractParams<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolutionStageConsumerContractParams")
            .field("member_id", &self.member_id.name())
            .field(
                "declaration_member_id",
                &self.declaration.member_id().name(),
            )
            .field("deps", self.deps)
            .field("malformed_payload_case", &self.malformed_payload_case)
            .finish()
    }
}

pub(super) fn verify_output_invariants(
    operating_mode: ResolutionOperatingMode,
    expected_output_form: ResolutionStageOutputForm,
    output: &ResolutionStageOutput,
) -> Result<(), String> {
    if output.output_form() != expected_output_form {
        return Err(String::from(
            "emitted ResolutionStageOutputForm disagreed with expected_output_form",
        ));
    }
    match output {
        ResolutionStageOutput::ResolvedPackage(resolved) => {
            if operating_mode == ResolutionOperatingMode::CacheOnly
                && (!resolved
                    .chosen_stage()
                    .is_admitted_in_mode(ResolutionOperatingMode::CacheOnly)
                    || resolved.background_grant_request_queued()
                    || resolved.background_prefetch_queued()
                    || resolved.marked_deployment_dead().is_some())
            {
                return Err(String::from(
                    "SI-20 CacheOnly ResolvedPackageOutput violated cache-only isolation",
                ));
            }
            match resolved.chosen_stage() {
                ResolutionSourceStage::LocalPlaintextCas => {
                    if resolved.decryption_authorized() {
                        return Err(String::from(
                            "PR-06 LocalPlaintextCas hit must not require decryption authorization",
                        ));
                    }
                }
                ResolutionSourceStage::LocalCiphertextHeldCredential
                | ResolutionSourceStage::SwarmCiphertextHeldCredential
                | ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant => {
                    if !resolved.decryption_authorized() {
                        return Err(String::from(
                            "PR-07 ciphertext stage must verify decryption authorization",
                        ));
                    }
                }
                ResolutionSourceStage::IngestSource => {
                    if !resolved.served_without_blocking_background() {
                        return Err(String::from(
                            "PR-08 IngestSource serve must not block on background work",
                        ));
                    }
                }
            }
        }
        ResolutionStageOutput::SynthesizedOutagePackument(outage) => {
            if !outage.dist_tags_best_effort()
                || outage.competing_roots().len() > usize::from(MAX_COMPETING_ROOTS_REPORTED)
                || outage.evidence_kind().resolves_unambiguously()
                    != outage.competing_roots().is_empty()
            {
                return Err(String::from(
                    "PR-09 SynthesizedOutagePackumentOutput violated dist-tags or competing-roots invariants",
                ));
            }
        }
        ResolutionStageOutput::EnqueuedGrantRequestBatch(batch) => {
            let open_zero_auth = match batch.output_form() {
                ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                    open_request_authorizes_nothing,
                    ..
                } => open_request_authorizes_nothing,
                ResolutionStageOutputForm::ResolvedPackageCacheOnly { .. }
                | ResolutionStageOutputForm::ResolvedPackageHedged { .. }
                | ResolutionStageOutputForm::SynthesizedOutagePackument { .. }
                | ResolutionStageOutputForm::PrefetchedSetMatch { .. }
                | ResolutionStageOutputForm::EvaluatedIndependenceHealth { .. } => false,
            };
            if batch
                .request_state()
                .confers_authorization_without_entitlement_view()
                || !open_zero_auth
                || batch.submitted_asset_roots().len() > usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)
            {
                return Err(String::from(
                    "PR-10/LC-12 EnqueuedGrantRequestBatchOutput violated zero-authorization or batch bounds",
                ));
            }
        }
        ResolutionStageOutput::PrefetchedSetMatch(prefetch) => {
            if prefetch.deferred_by().is_empty()
                && !prefetch.set_match_status().satisfies_set_match()
            {
                return Err(String::from(
                    "PR-11 undeferred PrefetchedSetMatchOutput must satisfy SET_MATCH",
                ));
            }
        }
        ResolutionStageOutput::EvaluatedIndependenceHealth(health) => {
            if health.operating_mode() != operating_mode || health.component_probes().is_empty() {
                return Err(String::from(
                    "PR-12/SI-13 EvaluatedIndependenceHealthOutput mode or probe table invalid",
                ));
            }
            if operating_mode == ResolutionOperatingMode::CacheOnly
                && (health.project_independent()
                    || health
                        .asset_reports()
                        .iter()
                        .any(|r| r.state() != AssetIndependenceState::CacheOnlyNotApplicable)
                    || health.component_probes().iter().any(|(comp, status)| {
                        !comp.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly)
                            && *status != ActiveHealthProbeStatus::SkippedCacheOnlyBypass
                    }))
            {
                return Err(String::from(
                    "SI-20 CacheOnly EvaluatedIndependenceHealthOutput violated cache-only isolation",
                ));
            }
            let expected_independent = operating_mode == ResolutionOperatingMode::DefaultHedged
                && !health.asset_reports().is_empty()
                && health
                    .asset_reports()
                    .iter()
                    .all(|r| r.state() == AssetIndependenceState::Independent);
            if health.project_independent() != expected_independent {
                return Err(String::from(
                    "PR-12 project_independent disagreed with asset reports",
                ));
            }
            let mut saw_admitted = false;
            let mut all_admitted_ready = true;
            for (&comp, &status) in health.component_probes() {
                if comp.is_admitted_in_mode(operating_mode) {
                    saw_admitted = true;
                    if !status.is_ready() {
                        all_admitted_ready = false;
                    }
                }
            }
            if health.overall_ready() != (saw_admitted && all_admitted_ready) {
                return Err(String::from(
                    "SI-13 overall_ready disagreed with active end-to-end probe statuses",
                ));
            }
        }
    }
    Ok(())
}

pub(super) const fn is_expected_structural_skip(
    refusal: &ResolutionStageCompositionRefusal,
) -> bool {
    match refusal {
        ResolutionStageCompositionRefusal::CrossSlotRelationViolation { .. }
        | ResolutionStageCompositionRefusal::CompensableFinalityRequiredAfterEffect { .. } => true,
        ResolutionStageCompositionRefusal::UnsupportedOperatingMode { .. }
        | ResolutionStageCompositionRefusal::UnsupportedOperationKind { .. }
        | ResolutionStageCompositionRefusal::InputFormOperationMismatch { .. }
        | ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch { .. }
        | ResolutionStageCompositionRefusal::UnacceptedInputForm { .. }
        | ResolutionStageCompositionRefusal::MissingRequiredInnerFamilySlot { .. }
        | ResolutionStageCompositionRefusal::MissingRequiredCrossSlotRelation { .. }
        | ResolutionStageCompositionRefusal::ConsentRequiredForOperation { .. }
        | ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible { .. }
        | ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch { .. }
        | ResolutionStageCompositionRefusal::GrantBatchNamespaceMismatch { .. }
        | ResolutionStageCompositionRefusal::UnsupportedFinalityMode { .. }
        | ResolutionStageCompositionRefusal::InputFormFinalityModeMismatch { .. }
        | ResolutionStageCompositionRefusal::IrreversibleEffectDeclarationMismatch { .. }
        | ResolutionStageCompositionRefusal::IncompatibleCrashRepetitionPolicy { .. }
        | ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm { .. } => false,
    }
}
