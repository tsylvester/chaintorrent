//! Borrow-only `PinCustody` receipt decoding and cross-product byte-length/root alignment verification for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParams, DecodeMerkleVerifiedSliceParams,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    MAX_PIN_VERIFIED_SLICES, SeedHostDeclarationError, SeedHostIdentifier, SeedHostInputSlot,
    SeedHostOperationKind, SeedHostPinCustodyRequest, SeedHostPlanParams, SeedHostSingleUseTicket,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostRecoverableValueRefusal, SeedHostSlotBoundary,
};

use super::interface_substitute::{DecodePinPayloadReturn, DecodedPinPayload};
use super::invoke_crypto::decode_merkle_root_product;
use super::invoke_intake::{validate_locators_against_root, validate_optional_ticket_receipt};

pub(super) struct PinDecodeContext<'a> {
    pub(super) member_id: SeedHostIdentifier,
    pub(super) operation: SeedHostOperationKind,
    pub(super) digest_secret: &'a SecretWrapper,
    pub(super) digest_key: &'a [u8],
    pub(super) stage_key: &'a StageIdempotencyKey,
}

pub(super) fn decode_pin_custody_payload(
    ctx: &PinDecodeContext<'_>,
    req: &SeedHostPinCustodyRequest,
) -> DecodePinPayloadReturn {
    let member_id = ctx.member_id;
    let operation = ctx.operation;

    let root = decode_merkle_root_product(req.target_root()).map_err(|e| {
        boundary_value_refusal(
            member_id,
            operation,
            Some(SeedHostInputSlot::TargetRoot),
            e,
            None,
        )
    })?;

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

    let mut expected_total_len: Option<u64> = None;
    if let Some(geom) = req.piece_geometry() {
        let decoded_geom = geom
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
        let geom_u64 = u64::try_from(decoded_geom.geometry.addressable_extent().total_bytes())
            .map_err(|_| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::PieceGeometry),
                    SeedHostBoundaryError::Declaration(
                        SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                            geometry_total_bytes: decoded_geom
                                .geometry
                                .addressable_extent()
                                .total_bytes(),
                            merkle_total_bytes: u64::MAX,
                        },
                    ),
                    None,
                )
            })?;
        expected_total_len = Some(geom_u64);
    }

    if let Some(outboard) = req.outboard() {
        let decoded_ob = outboard
            .decode_receipt(DecodeMerkleOutboardParams {
                accepted_form: outboard.form(),
            })
            .map_err(|e| {
                boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::Outboard),
                    SeedHostBoundaryError::MerkleCommitment(e),
                    None,
                )
            })?;
        if decoded_ob.view.root != root {
            return Err(boundary_value_refusal(
                member_id,
                operation,
                Some(SeedHostInputSlot::Outboard),
                SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::ZeroDeduplicationIdentity,
                ),
                None,
            ));
        }
        if let Some(prev) = expected_total_len
            && prev != decoded_ob.view.total_byte_length
        {
            return Err(boundary_value_refusal(
                member_id,
                operation,
                Some(SeedHostInputSlot::PieceGeometry),
                SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                        geometry_total_bytes: u128::from(prev),
                        merkle_total_bytes: decoded_ob.view.total_byte_length,
                    },
                ),
                None,
            ));
        }
        expected_total_len = Some(decoded_ob.view.total_byte_length);
    }

    if req.verified_slices().len() > MAX_PIN_VERIFIED_SLICES {
        return Err(boundary_value_refusal(
            member_id,
            operation,
            Some(SeedHostInputSlot::VerifiedSlice),
            SeedHostBoundaryError::Declaration(
                SeedHostDeclarationError::VerifiedSliceCountExceedsMaximum {
                    actual_count: req.verified_slices().len(),
                    max_count: MAX_PIN_VERIFIED_SLICES,
                },
            ),
            None,
        ));
    }

    let mut object_bytes = None;
    if !req.verified_slices().is_empty() {
        let mut assembled = Vec::new();
        for slice in req.verified_slices() {
            let decoded_slice = slice
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: slice.form(),
                })
                .map_err(|e| {
                    boundary_value_refusal(
                        member_id,
                        operation,
                        Some(SeedHostInputSlot::VerifiedSlice),
                        SeedHostBoundaryError::MerkleCommitment(e),
                        None,
                    )
                })?;
            if decoded_slice.view.root != root {
                return Err(boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::VerifiedSlice),
                    SeedHostBoundaryError::Declaration(
                        SeedHostDeclarationError::ZeroDeduplicationIdentity,
                    ),
                    None,
                ));
            }
            if let Some(prev) = expected_total_len
                && prev != decoded_slice.view.total_byte_length
            {
                return Err(boundary_value_refusal(
                    member_id,
                    operation,
                    Some(SeedHostInputSlot::VerifiedSlice),
                    SeedHostBoundaryError::Declaration(
                        SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                            geometry_total_bytes: u128::from(prev),
                            merkle_total_bytes: decoded_slice.view.total_byte_length,
                        },
                    ),
                    None,
                ));
            }
            expected_total_len = Some(decoded_slice.view.total_byte_length);
            assembled.extend_from_slice(&decoded_slice.view.slice_bytes);
        }
        object_bytes = Some(assembled);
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
    let ticket_keyed_digest = validate_optional_ticket_receipt(
        req.single_use_ticket(),
        ctx.digest_secret,
        ctx.digest_key,
        ctx.stage_key,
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

    Ok(DecodedPinPayload {
        root,
        object_bytes,
        total_byte_length: expected_total_len.unwrap_or(0_u64),
        ticket_keyed_digest,
    })
}

pub(super) fn map_composition_refusal(
    member_id: SeedHostIdentifier,
    plan_params: SeedHostPlanParams,
    refusal: SeedHostCompositionRefusal,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    let operation = plan_params.operation();
    let cause = match refusal {
        SeedHostCompositionRefusal::OperationNotAdmittedByScope { operation: op, .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation: op,
                    object_role: plan_params.object_role(),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope { object_role, .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: Some(object_role),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope { holding_kind, .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: plan_params.object_role(),
                    holding_kind: Some(holding_kind),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope {
            commitment_scheme_id,
            ..
        } => SeedHostInfallibleCause::RecoverableValueRefusal {
            member_id: Some(member_id),
            refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                operation,
                object_role: plan_params.object_role(),
                holding_kind: plan_params.holding_kind(),
                scheme_id: commitment_scheme_id,
            },
            unconsumed_single_use_ticket: ticket,
        },
        SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: plan_params.object_role(),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedMerkleCodec { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::TargetRoot,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedSwarmCodec { .. }
        | SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::Locator,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::UnsupportedPieceGeometryForm { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::PieceGeometry,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::SingleUseTicket,
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
        SeedHostCompositionRefusal::Declaration(decl_err) => {
            SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(member_id),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(SeedHostBoundaryError::Declaration(decl_err)),
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: ticket,
                },
            }
        }
        SeedHostCompositionRefusal::FinalityModeNotAdmitted { .. }
        | SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality { .. }
        | SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember { .. }
        | SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan { .. } => {
            SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(member_id),
                refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                    operation,
                    object_role: plan_params.object_role(),
                    holding_kind: plan_params.holding_kind(),
                    scheme_id: plan_params.commitment_scheme_id(),
                },
                unconsumed_single_use_ticket: ticket,
            }
        }
    };
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause,
    })
}

pub(super) fn boundary_value_refusal(
    member_id: SeedHostIdentifier,
    operation: SeedHostOperationKind,
    slot: Option<SeedHostInputSlot>,
    source: SeedHostBoundaryError,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(member_id),
            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                slot: slot.map(SeedHostSlotBoundary::Input),
                source: Box::new(source),
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: ticket,
            },
        },
    })
}
