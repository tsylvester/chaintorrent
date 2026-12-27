//! Zero-metadata-store `PR-09` outage packument synthesis (`synthesize_outage_packument`) for [`super`].

use std::collections::BTreeSet;

use chain_port::quorum_view::read_quorum_view;
use protocol_products::compatibility_suite::DeploymentHashCardReceiptParams;
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::declaration::{
    MAX_COMPETING_ROOTS_REPORTED, OutageAliasEvidenceKind, ResolutionOperatingMode,
    ResolutionSourceStage, ResolutionStageDeclarationError, ResolutionStageOperationKind,
    SynthesizedOutagePackumentOutput, SynthesizedOutagePackumentOutputConstructorParams,
};
use resolution_stage_port::error::{
    CompetingRootsReport, CompetingRootsReportParams, DefaultHedgedOnlyOperation,
    MIN_COMPETING_ROOTS_REPORTED,
};

use crate::declaration::{DeriveOutputFormParams, derive_output_form_for_input};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::interface::{
    HedgedResolverDeps, SynthesizeOutagePackumentFuture, SynthesizeOutagePackumentParams,
    SynthesizeOutagePackumentPayload,
};
use super::remote_payloads::build_quorum_view_payload;

/// Zero-metadata-store `PR-09` outage packument synthesis failing closed on `CacheOnly` mode, out-of-bounds version limits, competing alias roots, malformed hash-card receipts, or quorum-view failures.
pub(crate) fn synthesize_outage_packument<'a>(
    deps: &'a HedgedResolverDeps<'a>,
    params: SynthesizeOutagePackumentParams<'a>,
    payload: SynthesizeOutagePackumentPayload,
) -> SynthesizeOutagePackumentFuture<'a> {
    Box::pin(async move {
        if params.settings.operating_mode() == ResolutionOperatingMode::CacheOnly
            || params.plan_parameters.operating_mode() == ResolutionOperatingMode::CacheOnly
        {
            return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
                    forbidden_operation: DefaultHedgedOnlyOperation::SynthesizeOutagePackument,
                },
            )));
        }

        if params.plan_parameters.operation_kind()
            != ResolutionStageOperationKind::SynthesizeOutagePackument
        {
            return Err(HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                    operation_kind: params.plan_parameters.operation_kind(),
                },
            )));
        }

        let output_form = derive_output_form_for_input(DeriveOutputFormParams {
            settings: params.settings,
            input_form: payload.input.input_form,
        })
        .map_err(|err| HedgedResolutionError::Declaration(Box::new(err)))?;

        let (Some(remote_deps), Some(remote_config)) = (deps.remote_deps, params.remote_config)
        else {
            return Err(HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                },
            )));
        };

        let max_limit = params.settings.outage_packument_max_versions();
        let candidate_count = payload.input.candidate_roots.len();
        if candidate_count == 0 || candidate_count > usize::from(max_limit) {
            let actual_limit = u16::try_from(candidate_count).unwrap_or(u16::MAX);
            return Err(HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds {
                    actual_limit,
                    max_limit,
                },
            )));
        }

        match payload.input.evidence_kind {
            OutageAliasEvidenceKind::CompetingRootsNoClientEvidence => {
                let cap = usize::from(MAX_COMPETING_ROOTS_REPORTED);
                let mut seen: BTreeSet<CtMerkle512Root> = BTreeSet::new();
                let mut distinct: Vec<CtMerkle512Root> = Vec::new();
                for root in payload.input.candidate_roots {
                    if seen.insert(root) {
                        distinct.push(root);
                        if distinct.len() >= cap {
                            break;
                        }
                    }
                }
                if distinct.len() < MIN_COMPETING_ROOTS_REPORTED {
                    return Err(HedgedResolutionError::StageDeclaration(Box::new(
                        ResolutionStageDeclarationError::CompetingRootsEvidenceMismatch {
                            evidence_kind: OutageAliasEvidenceKind::CompetingRootsNoClientEvidence,
                        },
                    )));
                }
                let report = CompetingRootsReport::try_new(CompetingRootsReportParams {
                    competing_roots: distinct,
                })
                .map_err(|err| HedgedResolutionError::StageErrorValidation(Box::new(err)))?;
                return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::CompetingAliasRoots(Box::new(report)),
                )));
            }
            OutageAliasEvidenceKind::SignedStatementMatchingIntegrity
            | OutageAliasEvidenceKind::DecryptedTarballIntegrityMatch => {}
        }

        let primary_root = match payload.input.candidate_roots.first().copied() {
            Some(root) => root,
            None => {
                return Err(HedgedResolutionError::StageDeclaration(Box::new(
                    ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds {
                        actual_limit: 0_u16,
                        max_limit,
                    },
                )));
            }
        };

        for card in &payload.input.decrypted_hash_cards {
            if card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: card.form_descriptor(),
                    admitted_release_set: None,
                })
                .is_err()
            {
                return Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                    HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                        asset_root: primary_root,
                        source_stage: ResolutionSourceStage::LocalPlaintextCas,
                    },
                )));
            }
        }

        let idempotency_key = payload
            .execution_context
            .idempotency_key()
            .into_stage_idempotency_key();
        let quorum_payload = build_quorum_view_payload(
            &remote_config.chain_quorum_params,
            idempotency_key,
            payload.execution_context.input_fingerprint(),
        )?;
        let _ = read_quorum_view(
            remote_deps.quorum_view_deps,
            remote_config.chain_quorum_params,
            quorum_payload,
        )
        .await
        .map_err(HedgedResolutionError::from)?;

        SynthesizedOutagePackumentOutput::try_new(
            SynthesizedOutagePackumentOutputConstructorParams {
                output_form,
                resolved_roots: payload.input.candidate_roots,
                evidence_kind: payload.input.evidence_kind,
                dist_tags_best_effort: true,
                competing_roots: Vec::new(),
            },
        )
        .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))
    })
}
