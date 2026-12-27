//! `PinCustody` receipt decoding and payload validation helper for [`super::invoke_intake`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParams, DecodeMerkleVerifiedSliceParams,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use seed_host_port::declaration::{
    MAX_PIN_VERIFIED_SLICES, SeedHostDeclarationError, SeedHostFinalityMode, SeedHostInput,
    SeedHostInputSlot, SeedHostOperationPayload, SeedHostOutputForm, SeedHostPlanParams,
    SeedHostSingleUseTicket,
};
use seed_host_port::error::{SeedHostBoundaryError, SeedHostError};

use super::interface::{OwnedPendingPinSpec, OwnedPendingStageAction};
use super::invoke_admissibility::{
    boundary_value_refusal, decode_merkle_root_product, validate_locators_against_root,
    validate_optional_ticket,
};
use super::invoke_intake::{
    DecodedFreshMutating, DecodedFreshPayload, DecodedFreshStage, compute_fp_and_dedup,
};

pub(super) fn decode_pin_custody_payload(
    digest_secret: &SecretWrapper,
    fp_key: &[u8],
    plan_params: SeedHostPlanParams,
    stage_key: StageIdempotencyKey,
    expected_output_form: SeedHostOutputForm,
    input: SeedHostInput,
) -> Result<DecodedFreshStage, SeedHostError> {
    let operation = plan_params.operation();
    let SeedHostOperationPayload::PinCustody(req) = input.payload() else {
        return Err(boundary_value_refusal(
            operation,
            None,
            SeedHostBoundaryError::Declaration(SeedHostDeclarationError::ZeroDeduplicationIdentity),
            input.into_single_use_ticket(),
        ));
    };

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
    if let Some(psd) = req.parameter_set_digest()
        && let Err(e) = psd.decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: psd.form_descriptor(),
        })
    {
        return Err(boundary_value_refusal(
            operation,
            Some(SeedHostInputSlot::ParameterSetDigest),
            SeedHostBoundaryError::DeploymentIdentity(e),
            input.into_single_use_ticket(),
        ));
    }
    let mut expected_total_len: Option<u64> = None;
    if let Some(geom) = req.piece_geometry() {
        let decoded_geom = match geom.decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: geom.form(),
        }) {
            Ok(g) => g,
            Err(e) => {
                return Err(boundary_value_refusal(
                    operation,
                    Some(SeedHostInputSlot::PieceGeometry),
                    SeedHostBoundaryError::PieceGeometry(e),
                    input.into_single_use_ticket(),
                ));
            }
        };
        expected_total_len =
            u64::try_from(decoded_geom.geometry.addressable_extent().total_bytes()).ok();
    }
    if let Some(outboard) = req.outboard() {
        let decoded_ob = match outboard.decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: outboard.form(),
        }) {
            Ok(o) => o,
            Err(e) => {
                return Err(boundary_value_refusal(
                    operation,
                    Some(SeedHostInputSlot::Outboard),
                    SeedHostBoundaryError::MerkleCommitment(e),
                    input.into_single_use_ticket(),
                ));
            }
        };
        if decoded_ob.view.root != root {
            return Err(boundary_value_refusal(
                operation,
                Some(SeedHostInputSlot::Outboard),
                SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::ZeroDeduplicationIdentity,
                ),
                input.into_single_use_ticket(),
            ));
        }
        if let Some(geom_len) = expected_total_len
            && decoded_ob.view.total_byte_length != geom_len
        {
            return Err(boundary_value_refusal(
                operation,
                Some(SeedHostInputSlot::Outboard),
                SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                        geometry_total_bytes: u128::from(geom_len),
                        merkle_total_bytes: decoded_ob.view.total_byte_length,
                    },
                ),
                input.into_single_use_ticket(),
            ));
        }
        expected_total_len = Some(decoded_ob.view.total_byte_length);
    }
    if req.verified_slices().len() > MAX_PIN_VERIFIED_SLICES {
        return Err(boundary_value_refusal(
            operation,
            Some(SeedHostInputSlot::VerifiedSlice),
            SeedHostBoundaryError::Declaration(
                SeedHostDeclarationError::VerifiedSliceCountExceedsMaximum {
                    actual_count: req.verified_slices().len(),
                    max_count: MAX_PIN_VERIFIED_SLICES,
                },
            ),
            input.into_single_use_ticket(),
        ));
    }
    for slice in req.verified_slices() {
        let decoded_slice = match slice.decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: slice.form(),
        }) {
            Ok(s) => s,
            Err(e) => {
                return Err(boundary_value_refusal(
                    operation,
                    Some(SeedHostInputSlot::VerifiedSlice),
                    SeedHostBoundaryError::MerkleCommitment(e),
                    input.into_single_use_ticket(),
                ));
            }
        };
        if decoded_slice.view.root != root {
            return Err(boundary_value_refusal(
                operation,
                Some(SeedHostInputSlot::VerifiedSlice),
                SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::ZeroDeduplicationIdentity,
                ),
                input.into_single_use_ticket(),
            ));
        }
        if let Some(prev_len) = expected_total_len {
            if decoded_slice.view.total_byte_length != prev_len {
                return Err(boundary_value_refusal(
                    operation,
                    Some(SeedHostInputSlot::VerifiedSlice),
                    SeedHostBoundaryError::Declaration(
                        SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                            geometry_total_bytes: u128::from(prev_len),
                            merkle_total_bytes: decoded_slice.view.total_byte_length,
                        },
                    ),
                    input.into_single_use_ticket(),
                ));
            }
        } else {
            expected_total_len = Some(decoded_slice.view.total_byte_length);
        }
    }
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
        fp_key,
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
    let (fp, dedup) =
        match compute_fp_and_dedup(&input, plan_params, digest_secret, fp_key, stage_key) {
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
    let spec = OwnedPendingPinSpec {
        object_role: req.object_role(),
        root,
        scheme_id: plan_params.commitment_scheme_id(),
        deployment_id: req.deployment_id().cloned(),
        parameter_set_digest: req.parameter_set_digest().cloned(),
        piece_geometry: req.piece_geometry().cloned(),
        total_byte_length: expected_total_len.unwrap_or(0_u64),
        holding_kind: req.holding_kind(),
        seeding_directive: req.seeding_directive(),
        locators: req.locators().to_vec(),
        outboard: req.outboard().cloned(),
        verified_slices: req.verified_slices().to_vec(),
        finality: plan_params
            .requested_finality()
            .unwrap_or(SeedHostFinalityMode::Resumable),
    };
    Ok(DecodedFreshStage {
        expected_output_form,
        payload: DecodedFreshPayload::Mutating(Box::new(DecodedFreshMutating {
            action: OwnedPendingStageAction::PinCustody(Box::new(spec)),
            target_root: Some(root),
            input_fingerprint: fp,
            deduplication_identity: dedup,
            ticket: input.into_single_use_ticket(),
            ticket_form,
            ticket_digest,
        })),
    })
}
