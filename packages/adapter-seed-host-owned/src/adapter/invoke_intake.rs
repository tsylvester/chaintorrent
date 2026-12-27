//! Pre-decode `accept_seed_host` gating, `protocol-products` receipt decoding, and `KMAC256`
//! fingerprinting for `Fresh(SeedHostInput)` invocations in [`super`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{DeploymentId, DeploymentIdReceiptParams};
use protocol_products::merkle_commitment::{
    DecodeMerkleCustodyChallengeParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleObjectRole, MerkleRoot,
};
use seed_host_port::acceptance::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload, accept_seed_host,
};
use seed_host_port::declaration::{
    SeedHostDeclaration, SeedHostDeclarationError, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationParams, SeedHostFinalityMode, SeedHostFingerprintParams,
    SeedHostHoldingKind, SeedHostInput, SeedHostInputSlot, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutputForm, SeedHostPlanParams,
    SeedHostSingleUseTicket,
};
use seed_host_port::error::{SeedHostBoundaryError, SeedHostError};
use tracing::Span;

use super::interface::{
    OwnedPendingEvictSpec, OwnedPendingSettlementSpec, OwnedPendingStageAction,
    OwnedPendingUpdatePolicySpec,
};
use super::invoke_admissibility::{
    boundary_value_refusal, decode_merkle_root_product, derive_fingerprint_key,
    map_composition_refusal, validate_locators_against_root, validate_optional_ticket,
};
use super::invoke_intake_pin::decode_pin_custody_payload;

pub(super) struct DecodedFreshMutating {
    pub(super) action: OwnedPendingStageAction,
    pub(super) target_root: Option<MerkleRoot>,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: SeedHostDeduplicationIdentity,
    pub(super) ticket: Option<SeedHostSingleUseTicket>,
    pub(super) ticket_form: Option<SingleUseFormDescriptor>,
    pub(super) ticket_digest: Option<KeyedDigest>,
}

pub(super) enum DecodedFreshPayload {
    Mutating(Box<DecodedFreshMutating>),
    ChallengeCustody {
        object_role: SeedHostObjectRole,
        target_root: MerkleRoot,
        challenge_view: MerkleCustodyChallengeRequestView,
    },
    InspectArchive {
        object_role: Option<SeedHostObjectRole>,
        target_root: Option<MerkleRoot>,
        deployment_id: Option<DeploymentId>,
        holding_kind: Option<SeedHostHoldingKind>,
    },
}

pub(super) struct DecodedFreshStage {
    pub(super) expected_output_form: SeedHostOutputForm,
    pub(super) payload: DecodedFreshPayload,
}

pub(super) fn compute_fp_and_dedup(
    input: &SeedHostInput,
    _plan_params: SeedHostPlanParams,
    digest_secret: &SecretWrapper,
    fp_key: &[u8],
    stage_key: StageIdempotencyKey,
) -> Result<(InputFingerprint, SeedHostDeduplicationIdentity), SeedHostDeclarationError> {
    let fp = input.compute_input_fingerprint(SeedHostFingerprintParams {
        stage_key: &stage_key,
        secret: digest_secret,
        digest_key: fp_key,
    })?;
    let dedup = input.derive_deduplication_identity(SeedHostDeduplicationParams {
        stage_key: &stage_key,
    })?;
    Ok((fp, dedup))
}

pub(super) fn accept_and_decode_fresh(
    invoke_span: &Span,
    declaration: &SeedHostDeclaration,
    digest_secret: &SecretWrapper,
    plan_params: SeedHostPlanParams,
    stage_key: StageIdempotencyKey,
    input: SeedHostInput,
) -> Result<DecodedFreshStage, SeedHostError> {
    let operation = plan_params.operation();
    let input_form = input.input_form();
    let expected_output_form = match accept_seed_host(
        &SeedHostAcceptanceDeps,
        SeedHostAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        SeedHostAcceptancePayload { input_form },
    ) {
        Ok(form) => form,
        Err(refusal) => {
            return Err(map_composition_refusal(
                invoke_span,
                plan_params,
                refusal,
                input.into_single_use_ticket(),
            ));
        }
    };

    if input.operation_kind() != operation {
        return Err(boundary_value_refusal(
            operation,
            None,
            SeedHostBoundaryError::Declaration(SeedHostDeclarationError::ZeroDeduplicationIdentity),
            input.into_single_use_ticket(),
        ));
    }

    let fp_key = match derive_fingerprint_key(digest_secret) {
        Ok(k) => k,
        Err(err) => {
            return Err(boundary_value_refusal(
                operation,
                None,
                err,
                input.into_single_use_ticket(),
            ));
        }
    };

    if matches!(input.payload(), SeedHostOperationPayload::PinCustody(_)) {
        return decode_pin_custody_payload(
            digest_secret,
            &fp_key.bytes,
            plan_params,
            stage_key,
            expected_output_form,
            input,
        );
    }

    match input.payload() {
        SeedHostOperationPayload::PinCustody(_) => Err(boundary_value_refusal(
            operation,
            None,
            SeedHostBoundaryError::Declaration(SeedHostDeclarationError::ZeroDeduplicationIdentity),
            input.into_single_use_ticket(),
        )),
        SeedHostOperationPayload::Settlement(req) => {
            let is_finalize = operation == SeedHostOperationKind::FinalizeCustody;
            let root = match decode_merkle_root_product(req.target_root()) {
                Ok(r) => r,
                Err(e) => {
                    return Err(boundary_value_refusal(
                        operation,
                        Some(SeedHostInputSlot::TargetRoot),
                        e,
                        input.into_single_use_ticket(),
                    ));
                }
            };
            let (fp, dedup) = match compute_fp_and_dedup(
                &input,
                plan_params,
                digest_secret,
                &fp_key.bytes,
                stage_key,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    return Err(boundary_value_refusal(
                        operation,
                        None,
                        SeedHostBoundaryError::Declaration(e),
                        input.into_single_use_ticket(),
                    ));
                }
            };
            let spec = OwnedPendingSettlementSpec {
                object_role: req.object_role(),
                root,
                is_finalize,
            };
            Ok(DecodedFreshStage {
                expected_output_form,
                payload: DecodedFreshPayload::Mutating(Box::new(DecodedFreshMutating {
                    action: OwnedPendingStageAction::Settlement(spec),
                    target_root: Some(root),
                    input_fingerprint: fp,
                    deduplication_identity: dedup,
                    ticket: input.into_single_use_ticket(),
                    ticket_form: None,
                    ticket_digest: None,
                })),
            })
        }
        SeedHostOperationPayload::UpdateHoldingPolicy(req) => {
            let root = match decode_merkle_root_product(req.target_root()) {
                Ok(r) => r,
                Err(e) => {
                    return Err(boundary_value_refusal(
                        operation,
                        Some(SeedHostInputSlot::TargetRoot),
                        e,
                        input.into_single_use_ticket(),
                    ));
                }
            };
            if let Err(e) = validate_locators_against_root(req.locators(), root) {
                return Err(boundary_value_refusal(
                    operation,
                    Some(SeedHostInputSlot::Locator),
                    e,
                    input.into_single_use_ticket(),
                ));
            }
            let ticket_digest = match validate_optional_ticket(
                req.single_use_ticket(),
                digest_secret,
                &fp_key.bytes,
                &stage_key,
            ) {
                Ok(d) => d,
                Err(e) => {
                    return Err(boundary_value_refusal(
                        operation,
                        Some(SeedHostInputSlot::SingleUseTicket),
                        e,
                        input.into_single_use_ticket(),
                    ));
                }
            };
            let ticket_form = req
                .single_use_ticket()
                .map(SeedHostSingleUseTicket::single_use_form_descriptor);
            let (fp, dedup) = match compute_fp_and_dedup(
                &input,
                plan_params,
                digest_secret,
                &fp_key.bytes,
                stage_key,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    return Err(boundary_value_refusal(
                        operation,
                        None,
                        SeedHostBoundaryError::Declaration(e),
                        input.into_single_use_ticket(),
                    ));
                }
            };
            let spec = OwnedPendingUpdatePolicySpec {
                object_role: req.object_role(),
                root,
                holding_kind: req.holding_kind(),
                seeding_directive: req.seeding_directive(),
                additional_locators: req.locators().to_vec(),
                finality: plan_params
                    .requested_finality()
                    .unwrap_or(SeedHostFinalityMode::Resumable),
            };
            Ok(DecodedFreshStage {
                expected_output_form,
                payload: DecodedFreshPayload::Mutating(Box::new(DecodedFreshMutating {
                    action: OwnedPendingStageAction::UpdateHoldingPolicy(Box::new(spec)),
                    target_root: Some(root),
                    input_fingerprint: fp,
                    deduplication_identity: dedup,
                    ticket: input.into_single_use_ticket(),
                    ticket_form,
                    ticket_digest,
                })),
            })
        }
        SeedHostOperationPayload::EvictVoluntary(req) => {
            let mut explicit_targets = Vec::new();
            if let Some(t) = req.target_root() {
                let r = match decode_merkle_root_product(t) {
                    Ok(r) => r,
                    Err(e) => {
                        return Err(boundary_value_refusal(
                            operation,
                            Some(SeedHostInputSlot::TargetRoot),
                            e,
                            input.into_single_use_ticket(),
                        ));
                    }
                };
                let role = match t.form().role() {
                    MerkleObjectRole::Sidecar => SeedHostObjectRole::Sidecar,
                    MerkleObjectRole::Plaintext
                    | MerkleObjectRole::Ciphertext
                    | MerkleObjectRole::ClaimSet => SeedHostObjectRole::Ciphertext,
                };
                explicit_targets.push((role, r));
            }
            let ticket_digest = match validate_optional_ticket(
                req.single_use_ticket(),
                digest_secret,
                &fp_key.bytes,
                &stage_key,
            ) {
                Ok(d) => d,
                Err(e) => {
                    return Err(boundary_value_refusal(
                        operation,
                        Some(SeedHostInputSlot::SingleUseTicket),
                        e,
                        input.into_single_use_ticket(),
                    ));
                }
            };
            let ticket_form = req
                .single_use_ticket()
                .map(SeedHostSingleUseTicket::single_use_form_descriptor);
            let (fp, dedup) = match compute_fp_and_dedup(
                &input,
                plan_params,
                digest_secret,
                &fp_key.bytes,
                stage_key,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    return Err(boundary_value_refusal(
                        operation,
                        None,
                        SeedHostBoundaryError::Declaration(e),
                        input.into_single_use_ticket(),
                    ));
                }
            };
            let first_root = explicit_targets.first().map(|&(_, r)| r);
            let spec = OwnedPendingEvictSpec {
                explicit_targets,
                target_reclaim_bytes: None,
                finality: plan_params
                    .requested_finality()
                    .unwrap_or(SeedHostFinalityMode::Resumable),
            };
            Ok(DecodedFreshStage {
                expected_output_form,
                payload: DecodedFreshPayload::Mutating(Box::new(DecodedFreshMutating {
                    action: OwnedPendingStageAction::EvictVoluntary(spec),
                    target_root: first_root,
                    input_fingerprint: fp,
                    deduplication_identity: dedup,
                    ticket: input.into_single_use_ticket(),
                    ticket_form,
                    ticket_digest,
                })),
            })
        }
        SeedHostOperationPayload::ChallengeCustody(req) => {
            let root = match decode_merkle_root_product(req.target_root()) {
                Ok(r) => r,
                Err(e) => {
                    return Err(boundary_value_refusal(
                        operation,
                        Some(SeedHostInputSlot::TargetRoot),
                        e,
                        input.into_single_use_ticket(),
                    ));
                }
            };
            if let Err(e) = validate_locators_against_root(req.locators(), root) {
                return Err(boundary_value_refusal(
                    operation,
                    Some(SeedHostInputSlot::Locator),
                    e,
                    input.into_single_use_ticket(),
                ));
            }
            let decoded_ch =
                match req
                    .challenge_request()
                    .decode_receipt(DecodeMerkleCustodyChallengeParams {
                        accepted_form: req.challenge_request().form(),
                        expected_request: None,
                    }) {
                    Ok(c) => c,
                    Err(e) => {
                        return Err(boundary_value_refusal(
                            operation,
                            Some(SeedHostInputSlot::ChallengeRequest),
                            SeedHostBoundaryError::MerkleCommitment(e),
                            input.into_single_use_ticket(),
                        ));
                    }
                };
            let challenge_view = match decoded_ch.view {
                MerkleCustodyChallengeView::Request(rv) if rv.target_root == root => rv,
                MerkleCustodyChallengeView::Request(_)
                | MerkleCustodyChallengeView::AuditPacket(_) => {
                    return Err(boundary_value_refusal(
                        operation,
                        Some(SeedHostInputSlot::ChallengeRequest),
                        SeedHostBoundaryError::Declaration(
                            SeedHostDeclarationError::ZeroDeduplicationIdentity,
                        ),
                        input.into_single_use_ticket(),
                    ));
                }
            };
            Ok(DecodedFreshStage {
                expected_output_form,
                payload: DecodedFreshPayload::ChallengeCustody {
                    object_role: req.object_role(),
                    target_root: root,
                    challenge_view,
                },
            })
        }
        SeedHostOperationPayload::InspectArchive(req) => {
            let target_root = match req.target_root() {
                Some(r) => match decode_merkle_root_product(r) {
                    Ok(decoded) => Some(decoded),
                    Err(e) => {
                        return Err(boundary_value_refusal(
                            operation,
                            Some(SeedHostInputSlot::TargetRoot),
                            e,
                            input.into_single_use_ticket(),
                        ));
                    }
                },
                None => None,
            };
            if let Some(dep) = req.deployment_id()
                && let Err(e) = dep.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep.form_descriptor(),
                })
            {
                return Err(boundary_value_refusal(
                    operation,
                    Some(SeedHostInputSlot::DeploymentId),
                    SeedHostBoundaryError::DeploymentIdentity(e),
                    input.into_single_use_ticket(),
                ));
            }
            Ok(DecodedFreshStage {
                expected_output_form,
                payload: DecodedFreshPayload::InspectArchive {
                    object_role: req.object_role(),
                    target_root,
                    deployment_id: req.deployment_id().cloned(),
                    holding_kind: req.holding_kind(),
                },
            })
        }
    }
}
