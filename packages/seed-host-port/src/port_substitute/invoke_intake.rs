//! Pre-decode intake gating and borrow-only receipt decoding for `Settlement`, `UpdateHoldingPolicy`, `EvictVoluntary`, `ChallengeCustody`, and `InspectArchive` in [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleCustodyChallengeParams, MerkleCustodyChallengeView, MerkleRoot,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorProduct, SwarmLocatorTargetView,
};

use crate::acceptance::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload, accept_seed_host,
};
use crate::declaration::{
    MAX_OBJECT_SWARM_LOCATORS, SeedHostDeclaration, SeedHostDeduplicationParams,
    SeedHostFingerprintParams, SeedHostInput, SeedHostInputSlot, SeedHostOperationPayload,
    SeedHostPlanParams, SeedHostSingleUseTicket, SeedHostTicketDigestParams,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostChallengePacketShape,
    SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailParams,
    SeedHostCustodyChallengeFailureState, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
};

use super::interface_substitute::{
    AcceptAndDecodeFreshReturn, DecodedFreshStage, OptionalTicketDigestReturn,
};
use super::invoke_crypto::{decode_merkle_root_product, derive_fingerprint_key};
use super::invoke_intake_pin::{PinDecodeContext, decode_pin_custody_payload};
use super::invoke_tracing::{boundary_value_refusal, map_composition_refusal};

pub(super) fn validate_optional_ticket_receipt(
    ticket: Option<&SeedHostSingleUseTicket>,
    digest_secret: &SecretWrapper,
    digest_key: &[u8],
    stage_key: &StageIdempotencyKey,
) -> OptionalTicketDigestReturn {
    let Some(t) = ticket else {
        return Ok(None);
    };
    let desc = t.single_use_form_descriptor();
    match desc.public_material_kind() {
        Some(PublicSingleUseMaterialKind::DeploymentId) => {
            if desc.declared_byte_length() != VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES {
                return Err(SeedHostBoundaryError::Declaration(
                    crate::declaration::SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
                        material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    },
                ));
            }
        }
        Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) => {}
        Some(
            other @ (PublicSingleUseMaterialKind::PayloadCipherIv
            | PublicSingleUseMaterialKind::SignedIntent
            | PublicSingleUseMaterialKind::ClaimVoucher),
        ) => {
            return Err(SeedHostBoundaryError::Declaration(
                crate::declaration::SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
                    material_kind: other,
                },
            ));
        }
        None => {
            return Err(SeedHostBoundaryError::Declaration(
                crate::declaration::SeedHostDeclarationError::SecretSingleUseTicketForbidden,
            ));
        }
    }
    let kd = t
        .keyed_digest(SeedHostTicketDigestParams {
            secret: digest_secret,
            digest_key,
            context: stage_key.stage_identity_digest(),
        })
        .map_err(SeedHostBoundaryError::Declaration)?;
    Ok(Some(kd))
}

pub(super) fn validate_locators_against_root(
    locators: &[SwarmLocatorProduct],
    expected_root: MerkleRoot,
) -> Result<(), SeedHostBoundaryError> {
    if locators.len() > MAX_OBJECT_SWARM_LOCATORS {
        tracing::warn!(
            setting = "declaration.max_object_swarm_locators",
            max_object_swarm_locators = MAX_OBJECT_SWARM_LOCATORS,
            actual_locator_count = locators.len(),
            "locator count exceeded declaration ceiling"
        );
        return Err(SeedHostBoundaryError::Declaration(
            crate::declaration::SeedHostDeclarationError::LocatorCountExceedsMaximum {
                actual_count: locators.len(),
                max_count: MAX_OBJECT_SWARM_LOCATORS,
            },
        ));
    }
    for loc in locators {
        let decoded = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: loc.form(),
            })
            .map_err(SeedHostBoundaryError::SwarmLocators)?;
        let loc_root = match decoded.view.target {
            SwarmLocatorTargetView::RootOnly { object_root }
            | SwarmLocatorTargetView::DeploymentCiphertext { object_root, .. }
            | SwarmLocatorTargetView::DeploymentSidecar { object_root, .. } => object_root,
        };
        if loc_root != expected_root {
            return Err(SeedHostBoundaryError::Declaration(
                crate::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
            ));
        }
    }
    Ok(())
}

pub(super) fn accept_and_decode_fresh_input(
    declaration: &SeedHostDeclaration,
    digest_secret: &SecretWrapper,
    plan_params: SeedHostPlanParams,
    stage_key: &StageIdempotencyKey,
    input: &SeedHostInput,
) -> AcceptAndDecodeFreshReturn {
    let member_id = declaration.member_id();
    let operation = plan_params.operation();

    if operation.is_irreversible() && stage_key.scope_kind() == IdempotencyScopeKind::SagaRun {
        return Err(boundary_value_refusal(
            member_id,
            operation,
            None,
            SeedHostBoundaryError::Declaration(
                crate::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
            ),
            None,
        ));
    }

    if input.operation_kind() != operation {
        return Err(boundary_value_refusal(
            member_id,
            operation,
            None,
            SeedHostBoundaryError::Declaration(
                crate::declaration::SeedHostDeclarationError::InvalidSettlementOperation {
                    operation: input.operation_kind(),
                },
            ),
            None,
        ));
    }

    let expected_output_form = accept_seed_host(
        &SeedHostAcceptanceDeps,
        SeedHostAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        SeedHostAcceptancePayload {
            input_form: input.input_form(),
        },
    )
    .map_err(|refusal| map_composition_refusal(member_id, plan_params, refusal, None))?;

    let fp_key = derive_fingerprint_key(digest_secret)
        .map_err(|e| boundary_value_refusal(member_id, operation, None, e, None))?;
    let digest_key = &fp_key.bytes;

    let mut target_root = None;
    let mut pin_object_bytes = None;
    let mut pin_total_byte_length = 0_u64;
    let mut challenge_request_view = None;
    let mut ticket_keyed_digest = None;

    match input.payload() {
        SeedHostOperationPayload::PinCustody(req) => {
            let decoded_pin = decode_pin_custody_payload(
                &PinDecodeContext {
                    member_id,
                    operation,
                    digest_secret,
                    digest_key,
                    stage_key,
                },
                req,
            )?;
            target_root = Some(decoded_pin.root);
            pin_object_bytes = decoded_pin.object_bytes;
            pin_total_byte_length = decoded_pin.total_byte_length;
            ticket_keyed_digest = decoded_pin.ticket_keyed_digest;
        }
        SeedHostOperationPayload::Settlement(req) => {
            let root = decode_merkle_root_product(req.target_root()).map_err(|e| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::TargetRoot),
                    e,
                    None,
                )
            })?;
            target_root = Some(root);
        }
        SeedHostOperationPayload::UpdateHoldingPolicy(req) => {
            let root = decode_merkle_root_product(req.target_root()).map_err(|e| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::TargetRoot),
                    e,
                    None,
                )
            })?;
            target_root = Some(root);
            if let Some(dep) = req.deployment_id() {
                let _ = dep
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: dep.form_descriptor(),
                    })
                    .map_err(|e| {
                        boundary_value_refusal(
                            member_id,
                            operation,
                            Some(SeedHostInputSlot::DeploymentId),
                            SeedHostBoundaryError::DeploymentIdentity(e),
                            None,
                        )
                    })?;
            }
            if let Some(psd) = req.parameter_set_digest() {
                let _ = psd
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: psd.form_descriptor(),
                    })
                    .map_err(|e| {
                        boundary_value_refusal(
                            member_id,
                            operation,
                            Some(SeedHostInputSlot::ParameterSetDigest),
                            SeedHostBoundaryError::DeploymentIdentity(e),
                            None,
                        )
                    })?;
            }
            if let Some(geom) = req.piece_geometry() {
                let _ = geom
                    .decode_receipt(DecodePieceGeometryReceiptParams {
                        accepted_form: geom.form(),
                    })
                    .map_err(|e| {
                        boundary_value_refusal(
                            member_id,
                            operation,
                            Some(SeedHostInputSlot::PieceGeometry),
                            SeedHostBoundaryError::PieceGeometry(e),
                            None,
                        )
                    })?;
            }
            validate_locators_against_root(req.locators(), root).map_err(|e| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::Locator),
                    e,
                    None,
                )
            })?;
            ticket_keyed_digest = validate_optional_ticket_receipt(
                req.single_use_ticket(),
                digest_secret,
                digest_key,
                stage_key,
            )
            .map_err(|e| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::SingleUseTicket),
                    e,
                    None,
                )
            })?;
        }
        SeedHostOperationPayload::EvictVoluntary(req) => {
            if let Some(tr) = req.target_root() {
                let root = decode_merkle_root_product(tr).map_err(|e| {
                    boundary_value_refusal(
                        member_id,
                        operation,
                        Some(SeedHostInputSlot::TargetRoot),
                        e,
                        None,
                    )
                })?;
                target_root = Some(root);
            }
            ticket_keyed_digest = validate_optional_ticket_receipt(
                req.single_use_ticket(),
                digest_secret,
                digest_key,
                stage_key,
            )
            .map_err(|e| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::SingleUseTicket),
                    e,
                    None,
                )
            })?;
        }
        SeedHostOperationPayload::ChallengeCustody(req) => {
            let root = decode_merkle_root_product(req.target_root()).map_err(|e| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::TargetRoot),
                    e,
                    None,
                )
            })?;
            target_root = Some(root);
            let decoded_ch = req
                .challenge_request()
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: req.challenge_request().form(),
                    expected_request: None,
                })
                .map_err(|e| {
                    boundary_value_refusal(
                        member_id,
                        operation,
                        Some(SeedHostInputSlot::ChallengeRequest),
                        SeedHostBoundaryError::MerkleCommitment(e),
                        None,
                    )
                })?;
            let ch_view = match decoded_ch.view {
                MerkleCustodyChallengeView::Request(view) => view,
                MerkleCustodyChallengeView::AuditPacket(_) => {
                    return Err(boundary_value_refusal(
                        member_id,
                        operation,
                        Some(SeedHostInputSlot::ChallengeRequest),
                        SeedHostBoundaryError::Declaration(
                            crate::declaration::SeedHostDeclarationError::AuditPacketOutputCarriesRequestForm,
                        ),
                        None,
                    ));
                }
            };
            if ch_view.target_root != root {
                let detail = SeedHostCustodyChallengeFailureDetail::new(
                    SeedHostCustodyChallengeFailureDetailParams {
                        object_role: req.object_role(),
                        target_root: root,
                        challenge_shape: Some(SeedHostChallengePacketShape::Request {
                            codec_kind: plan_params.merkle_codec_kind(),
                        }),
                        challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                        failure_state:
                            SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                                observed_custody_state: None,
                            },
                    },
                );
                let err = SeedHostError::new(SeedHostErrorParams {
                    operation: Some(operation),
                    cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                        member_id: Some(member_id),
                        refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                            detail,
                        )),
                        custody: SeedHostDispositionCustody::PreEffect {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            unconsumed_single_use_ticket: None,
                        },
                    },
                });
                return Err(err);
            }
            validate_locators_against_root(req.locators(), root).map_err(|e| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::Locator),
                    e,
                    None,
                )
            })?;
            challenge_request_view = Some(ch_view);
        }
        SeedHostOperationPayload::InspectArchive(req) => {
            if let Some(tr) = req.target_root() {
                let root = decode_merkle_root_product(tr).map_err(|e| {
                    boundary_value_refusal(
                        member_id,
                        operation,
                        Some(SeedHostInputSlot::TargetRoot),
                        e,
                        None,
                    )
                })?;
                target_root = Some(root);
            }
            if let Some(dep) = req.deployment_id() {
                let _ = dep
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: dep.form_descriptor(),
                    })
                    .map_err(|e| {
                        boundary_value_refusal(
                            member_id,
                            operation,
                            Some(SeedHostInputSlot::DeploymentId),
                            SeedHostBoundaryError::DeploymentIdentity(e),
                            None,
                        )
                    })?;
            }
        }
    }

    let input_fingerprint = input
        .compute_input_fingerprint(SeedHostFingerprintParams {
            stage_key,
            secret: digest_secret,
            digest_key,
        })
        .map_err(|e| {
            boundary_value_refusal(
                member_id,
                operation,
                None,
                SeedHostBoundaryError::Declaration(e),
                None,
            )
        })?;
    let deduplication_identity = input
        .derive_deduplication_identity(SeedHostDeduplicationParams { stage_key })
        .map_err(|e| {
            boundary_value_refusal(
                member_id,
                operation,
                None,
                SeedHostBoundaryError::Declaration(e),
                None,
            )
        })?;

    Ok(DecodedFreshStage {
        expected_output_form,
        target_root,
        input_fingerprint,
        deduplication_identity,
        ticket_keyed_digest,
        pin_object_bytes,
        pin_total_byte_length,
        challenge_request_view,
    })
}
