//! Deterministic versioned little-endian non-secret encoding and embedded product receipt verification for committed `resolution-stage-port` outputs (`XA-03`, `PR-10`, `PR-11`, `LC-12`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, MAX_OUTCOME_PAYLOAD_BYTE_LENGTH, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView,
};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{
    EnqueuedGrantRequestBatchOutput, PrefetchedSetMatchOutput, ResolutionStageOperationKind,
    ResolutionStageOutput, ResolutionStageOutputForm,
};

use super::interface::{
    EncodedSettledSlotReturn, InternalUnitEncodeReturn,
    RESOLUTION_RECONCILE_OUTCOME_ENCODING_VERSION_V1, ResolutionStageUnresolvableCause,
};

fn checked_reserve_and_push_bytes(buf: &mut Vec<u8>, extra: &[u8]) -> InternalUnitEncodeReturn {
    let next_len = buf.len().checked_add(extra.len()).ok_or(
        ResolutionStageUnresolvableCause::IdempotencyPrimitive(
            IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                actual_byte_length: usize::MAX,
                max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
            },
        ),
    )?;
    if next_len > MAX_OUTCOME_PAYLOAD_BYTE_LENGTH {
        return Err(ResolutionStageUnresolvableCause::IdempotencyPrimitive(
            IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                actual_byte_length: next_len,
                max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
            },
        ));
    }
    buf.extend_from_slice(extra);
    Ok(())
}

fn push_u32_count(buf: &mut Vec<u8>, count: usize) -> InternalUnitEncodeReturn {
    let count_u32 = u32::try_from(count).map_err(|_| {
        ResolutionStageUnresolvableCause::IdempotencyPrimitive(
            IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                actual_byte_length: count,
                max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
            },
        )
    })?;
    checked_reserve_and_push_bytes(buf, &count_u32.to_le_bytes())
}

fn encode_merkle_root_set(
    buf: &mut Vec<u8>,
    roots: &BTreeSet<CtMerkle512Root>,
) -> InternalUnitEncodeReturn {
    push_u32_count(buf, roots.len())?;
    for root in roots {
        checked_reserve_and_push_bytes(buf, root.as_bytes())?;
    }
    Ok(())
}

fn encode_commit_receipt(
    buf: &mut Vec<u8>,
    receipt: SingleUseCommitReceipt,
) -> InternalUnitEncodeReturn {
    checked_reserve_and_push_bytes(buf, &[receipt.commit_mode.tag()])?;
    match receipt.form_descriptor {
        SingleUseFormDescriptor::Unscoped { secret_form } => {
            let declared_len = u64::try_from(secret_form.declared_byte_length()).map_err(|_| {
                ResolutionStageUnresolvableCause::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                        actual_byte_length: secret_form.declared_byte_length(),
                        max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
                    },
                )
            })?;
            checked_reserve_and_push_bytes(buf, &[1_u8, secret_form.material_kind().tag()])?;
            checked_reserve_and_push_bytes(buf, &declared_len.to_le_bytes())
        }
        SingleUseFormDescriptor::AssetScoped { secret_form } => {
            let declared_len = u64::try_from(secret_form.declared_byte_length()).map_err(|_| {
                ResolutionStageUnresolvableCause::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                        actual_byte_length: secret_form.declared_byte_length(),
                        max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
                    },
                )
            })?;
            checked_reserve_and_push_bytes(buf, &[2_u8, secret_form.material_kind().tag()])?;
            checked_reserve_and_push_bytes(buf, &declared_len.to_le_bytes())
        }
        SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let declared_len = u64::try_from(secret_form.declared_byte_length()).map_err(|_| {
                ResolutionStageUnresolvableCause::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                        actual_byte_length: secret_form.declared_byte_length(),
                        max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
                    },
                )
            })?;
            checked_reserve_and_push_bytes(buf, &[3_u8, secret_form.material_kind().tag()])?;
            checked_reserve_and_push_bytes(buf, &declared_len.to_le_bytes())
        }
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length,
        } => {
            let declared_len = u64::try_from(declared_byte_length).map_err(|_| {
                ResolutionStageUnresolvableCause::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                        actual_byte_length: declared_byte_length,
                        max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
                    },
                )
            })?;
            checked_reserve_and_push_bytes(buf, &[4_u8, material_kind.tag()])?;
            checked_reserve_and_push_bytes(buf, &declared_len.to_le_bytes())
        }
    }
}

fn encode_grant_request_batch_output(
    expected_principal_form: PrincipalIdFormDescriptor,
    output: &EnqueuedGrantRequestBatchOutput,
) -> EncodedSettledSlotReturn {
    let decoded_principal = output
        .requester_principal()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_principal_form,
        })
        .map_err(ResolutionStageUnresolvableCause::DeploymentIdentity)?;

    let mut bytes = Vec::new();
    checked_reserve_and_push_bytes(
        &mut bytes,
        &[
            RESOLUTION_RECONCILE_OUTCOME_ENCODING_VERSION_V1,
            ResolutionStageOperationKind::EnqueueGrantRequestBatch.wire_code(),
            expected_principal_form.wire_code(),
        ],
    )?;
    match decoded_principal {
        PrincipalIdView::EvmBytes20(evm) => {
            checked_reserve_and_push_bytes(&mut bytes, &evm.bytes)?;
        }
        PrincipalIdView::ProtocolBytes64(proto) => {
            checked_reserve_and_push_bytes(&mut bytes, &proto.bytes)?;
        }
    }
    checked_reserve_and_push_bytes(
        &mut bytes,
        &[
            output.request_state().wire_code(),
            u8::from(
                output
                    .request_state()
                    .confers_authorization_without_entitlement_view(),
            ),
        ],
    )?;
    encode_merkle_root_set(&mut bytes, output.submitted_asset_roots())?;
    encode_merkle_root_set(&mut bytes, output.withdrawn_asset_roots())?;
    encode_merkle_root_set(&mut bytes, output.priced_notice_asset_roots())?;
    encode_merkle_root_set(&mut bytes, output.explicit_publisher_routed_roots())?;
    push_u32_count(&mut bytes, output.commit_receipts().len())?;
    for &receipt in output.commit_receipts() {
        encode_commit_receipt(&mut bytes, receipt)?;
    }
    SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0_u16,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: bytes,
    })
    .map_err(ResolutionStageUnresolvableCause::IdempotencyPrimitive)
}

fn encode_prefetch_set_match_output(output: &PrefetchedSetMatchOutput) -> EncodedSettledSlotReturn {
    let decoded_deployment = output
        .deployment_id()
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(ResolutionStageUnresolvableCause::DeploymentIdentity)?;
    let decoded_param_set = output
        .held_parameter_set_digest()
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map_err(ResolutionStageUnresolvableCause::DeploymentIdentity)?;

    let mut bytes = Vec::new();
    checked_reserve_and_push_bytes(
        &mut bytes,
        &[
            RESOLUTION_RECONCILE_OUTCOME_ENCODING_VERSION_V1,
            ResolutionStageOperationKind::PrefetchSetMatch.wire_code(),
        ],
    )?;
    checked_reserve_and_push_bytes(&mut bytes, output.asset_root().as_bytes())?;
    checked_reserve_and_push_bytes(&mut bytes, &decoded_deployment.bytes)?;
    checked_reserve_and_push_bytes(&mut bytes, &decoded_param_set.bytes)?;
    checked_reserve_and_push_bytes(
        &mut bytes,
        &[
            output.set_match_status().wire_code(),
            u8::from(output.pinned_and_seeding()),
        ],
    )?;
    push_u32_count(&mut bytes, output.deferred_by().len())?;
    for &constraint in output.deferred_by() {
        checked_reserve_and_push_bytes(&mut bytes, &[constraint.wire_code()])?;
    }
    SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0_u16,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: bytes,
    })
    .map_err(ResolutionStageUnresolvableCause::IdempotencyPrimitive)
}

pub(super) fn verify_and_encode_stage_output(
    expected_output_form: ResolutionStageOutputForm,
    stage_output: &ResolutionStageOutput,
) -> EncodedSettledSlotReturn {
    match (expected_output_form, stage_output) {
        (
            ResolutionStageOutputForm::EnqueuedGrantRequestBatch { principal_form, .. },
            ResolutionStageOutput::EnqueuedGrantRequestBatch(batch),
        ) => encode_grant_request_batch_output(principal_form, batch),
        (
            ResolutionStageOutputForm::PrefetchedSetMatch { .. },
            ResolutionStageOutput::PrefetchedSetMatch(prefetch),
        ) => encode_prefetch_set_match_output(prefetch),
        (
            ResolutionStageOutputForm::EnqueuedGrantRequestBatch { .. }
            | ResolutionStageOutputForm::PrefetchedSetMatch { .. }
            | ResolutionStageOutputForm::ResolvedPackageCacheOnly { .. }
            | ResolutionStageOutputForm::ResolvedPackageHedged { .. }
            | ResolutionStageOutputForm::SynthesizedOutagePackument { .. }
            | ResolutionStageOutputForm::EvaluatedIndependenceHealth { .. },
            ResolutionStageOutput::ResolvedPackage(_)
            | ResolutionStageOutput::SynthesizedOutagePackument(_)
            | ResolutionStageOutput::EnqueuedGrantRequestBatch(_)
            | ResolutionStageOutput::PrefetchedSetMatch(_)
            | ResolutionStageOutput::EvaluatedIndependenceHealth(_),
        ) => Err(
            ResolutionStageUnresolvableCause::UnexpectedStageOutputForm {
                expected_form: expected_output_form,
                actual_form: stage_output.output_form(),
            },
        ),
    }
}
