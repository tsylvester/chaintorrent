//! Private synchronous per-operation handlers (tarball fetch, release-attestation evaluation, and `PC-02` escrow provenance binding) invoked by [`super::invoke`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::DeploymentIdReceiptParams;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AdmitFetchedTarballParams, AttestationVerificationQueryView, BindEscrowProvenanceParams,
    CandidateUpstreamAttestation, DecodeReleaseAttestationParams, EscrowProvenanceInputView,
    EvaluateAttestationParams, IngestDeclarationError, ReleaseAttestationFormDescriptor,
    ReleaseAttestationView, TarballFetchRequestView,
};
use crate::error::{
    IngestError, RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParams,
};
use crate::port::{IngestOutput, IngestPortParams, IngestPortReturn};

use super::interface::{IngestSubstituteMutableState, IngestSubstituteTarballBehavior};

pub(super) fn recoverable_error(
    params: IngestPortParams,
    stage_idempotency_key: StageIdempotencyKey,
    detail: RecoverableIngestRefusalDetail,
) -> IngestError {
    IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
        source_id: params.source_id(),
        operation_kind: params.operation_kind(),
        stage_idempotency_key: Some(stage_idempotency_key),
        detail,
        unconsumed_single_use_inputs: BTreeMap::new(),
    })
}

pub(super) fn handle_tarball_fetch(
    state: &IngestSubstituteMutableState,
    params: IngestPortParams,
    stage_idempotency_key: StageIdempotencyKey,
    request_view: &TarballFetchRequestView,
) -> IngestPortReturn {
    let Some(fixture) = state.hosted_tarballs.iter().find(|entry| {
        entry.tarball.alias_key == request_view.alias_key
            && entry.tarball.canonical_tarball_url == request_view.canonical_tarball_url
    }) else {
        return Err(recoverable_error(
            params,
            stage_idempotency_key,
            RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                source_id: params.source_id(),
            },
        ));
    };

    let ceiling = params.plan_params.tarball_ceiling;
    match fixture.behavior {
        IngestSubstituteTarballBehavior::MutableHeaders => Err(recoverable_error(
            params,
            stage_idempotency_key,
            RecoverableIngestRefusalDetail::MutableUpstreamResponse {
                source_id: params.source_id(),
            },
        )),
        IngestSubstituteTarballBehavior::ZeroByteBody => Err(recoverable_error(
            params,
            stage_idempotency_key,
            RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes: 0,
                declared_content_length: Some(0),
                ceiling,
            },
        )),
        IngestSubstituteTarballBehavior::TruncatedStream {
            delivered_bytes,
            declared_content_length,
        } => Err(recoverable_error(
            params,
            stage_idempotency_key,
            RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes: u64::from(delivered_bytes),
                declared_content_length: Some(declared_content_length),
                ceiling,
            },
        )),
        IngestSubstituteTarballBehavior::OversizedPayload { declared_bytes } => {
            Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                    actual_bytes: declared_bytes,
                    declared_content_length: Some(declared_bytes),
                    ceiling,
                },
            ))
        }
        IngestSubstituteTarballBehavior::CorruptedCommitment {
            corrupted_root,
            expected_root,
        } => Err(recoverable_error(
            params,
            stage_idempotency_key,
            RecoverableIngestRefusalDetail::TarballCommitmentMismatch {
                expected_root,
                computed_root: corrupted_root,
                required_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        )),
        IngestSubstituteTarballBehavior::ServeImmutable => {
            if state
                .recorded_dead_roots
                .contains(&fixture.tarball.asset_root)
            {
                return Err(recoverable_error(
                    params,
                    stage_idempotency_key,
                    RecoverableIngestRefusalDetail::TarballCommitmentMismatch {
                        expected_root: None,
                        computed_root: fixture.tarball.asset_root,
                        required_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    },
                ));
            }
            let actual_bytes =
                u64::try_from(fixture.tarball.tarball_bytes.len()).unwrap_or(u64::MAX);
            if actual_bytes > u64::from(ceiling.max_bytes()) {
                return Err(recoverable_error(
                    params,
                    stage_idempotency_key,
                    RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                        actual_bytes,
                        declared_content_length: Some(actual_bytes),
                        ceiling,
                    },
                ));
            }
            let product = request_view
                .admit_fetched_tarball(AdmitFetchedTarballParams {
                    source_id: params.plan_params.source_id,
                    namespace: params.plan_params.namespace,
                    tarball_ceiling: ceiling,
                    declared_content_length: Some(actual_bytes),
                    raw_tarball_bytes: &fixture.tarball.tarball_bytes,
                    computed_asset_root: fixture.tarball.asset_root,
                    computed_integrity: fixture.tarball.integrity,
                })
                .map_err(|error| {
                    recoverable_error(
                        params,
                        stage_idempotency_key,
                        RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error },
                    )
                })?;
            Ok(IngestOutput::VerifiedUpstreamTarball(product))
        }
    }
}

pub(super) fn handle_attestation_query(
    state: &IngestSubstituteMutableState,
    params: IngestPortParams,
    stage_idempotency_key: StageIdempotencyKey,
    query_view: &AttestationVerificationQueryView,
) -> IngestPortReturn {
    if let CandidateUpstreamAttestation::Signed {
        scheme_id,
        signed_statement,
        signature_verified_by_cryptography,
    } = &query_view.candidate_attestation
    {
        if !params
            .plan_params
            .scheme_policy
            .admits_signature_scheme(*scheme_id)
        {
            return Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
                    policy: params.plan_params.scheme_policy,
                    scheme_id: *scheme_id,
                },
            ));
        }
        let source_key_id = *signed_statement.source_key_id();
        if signed_statement.covered_alias() != &query_view.alias_key
            || signed_statement.covered_integrity() != query_view.tarball_integrity
        {
            return Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::InvalidReleaseAttestationSignature {
                    scheme_id: *scheme_id,
                    source_key_id,
                },
            ));
        }
        if state.revoked_source_key_ids.contains(&source_key_id) {
            return Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::UntrustedOrInactiveSourceKey {
                    source_key_id,
                    observed_at_unix_millis: query_view.observed_at_unix_millis,
                },
            ));
        }
        let Some(published_key) = query_view.published_source_keys.get(&source_key_id) else {
            return Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::UntrustedOrInactiveSourceKey {
                    source_key_id,
                    observed_at_unix_millis: query_view.observed_at_unix_millis,
                },
            ));
        };
        if published_key.scheme_id() != *scheme_id
            || !published_key.is_active_at(query_view.observed_at_unix_millis)
        {
            return Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::UntrustedOrInactiveSourceKey {
                    source_key_id,
                    observed_at_unix_millis: query_view.observed_at_unix_millis,
                },
            ));
        }
        if !signature_verified_by_cryptography
            || state.forged_signature_key_ids.contains(&source_key_id)
        {
            return Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::InvalidReleaseAttestationSignature {
                    scheme_id: *scheme_id,
                    source_key_id,
                },
            ));
        }
    }

    let product = query_view
        .evaluate_attestation(EvaluateAttestationParams {
            source_id: params.plan_params.source_id,
            namespace: params.plan_params.namespace,
            scheme_policy: params.plan_params.scheme_policy,
        })
        .map_err(|error| {
            recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error },
            )
        })?;
    Ok(IngestOutput::ValidatedReleaseAttestation(product))
}

pub(super) fn handle_escrow_binding(
    state: &mut IngestSubstituteMutableState,
    params: IngestPortParams,
    stage_idempotency_key: StageIdempotencyKey,
    escrow_input: &EscrowProvenanceInputView,
) -> IngestPortReturn {
    let accepted_att_form = ReleaseAttestationFormDescriptor::ValidatedAttestation {
        source_id: params.plan_params.source_id,
        namespace: params.plan_params.namespace,
        scheme_policy: params.plan_params.scheme_policy,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let decoded_att = escrow_input
        .validated_attestation
        .decode_receipt(DecodeReleaseAttestationParams {
            accepted_form: accepted_att_form,
        })
        .map_err(|error| {
            recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error },
            )
        })?;
    let ReleaseAttestationView::ValidatedAttestation(validated_att) = decoded_att else {
        return Err(recoverable_error(
            params,
            stage_idempotency_key,
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::ViewDoesNotMatchForm,
            },
        ));
    };
    let asset_root = validated_att.asset_root;
    if escrow_input.superseded_dead_roots.contains(&asset_root)
        || state.recorded_dead_roots.contains(&asset_root)
    {
        return Err(recoverable_error(
            params,
            stage_idempotency_key,
            RecoverableIngestRefusalDetail::EscrowDeadRootConflict {
                offending_root: asset_root,
            },
        ));
    }

    let product = escrow_input
        .bind_escrow_provenance(BindEscrowProvenanceParams {
            source_id: params.plan_params.source_id,
            namespace: params.plan_params.namespace,
            scheme_policy: params.plan_params.scheme_policy,
        })
        .map_err(|error| {
            recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error },
            )
        })?;

    let deployment_id_view = escrow_input
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: params.plan_params.deployment_id_form,
        })
        .map_err(|err| {
            recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                    error: IngestDeclarationError::DeploymentIdentity(err),
                },
            )
        })?;
    state
        .recorded_dead_roots
        .extend(escrow_input.superseded_dead_roots.iter().copied());
    state
        .bound_escrow_deployments
        .insert(deployment_id_view.bytes, asset_root);
    Ok(IngestOutput::EscrowProvenanceRecord(product))
}
