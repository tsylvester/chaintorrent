//! Additive-versioned, strictly data-only `V1` binary encoding and decoding for [`CasOutcomeSlotFrame`] in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettledOutputSlotReturn,
};
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleRootProduct};

use crate::declaration::{
    CasOperationKind, CasProjectPinId, CasProjectPinIdConstructorParams, CasReadOnlyOperationKind,
    CasRootFormDescriptor,
};
use crate::port::{
    CasCommitArtifactOutput, CasCompensateCommitOutput, CasCompensationOutcomeKind,
    CasEnforceQuotaEvictionOutput, CasFinalizeCommitOutput, CasOutput, CasPinProjectOutput,
    CasUnpinProjectOutput,
};

use super::interface::{
    CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1, CAS_RECONCILE_OUTCOME_SLOT_INDEX,
    CasOutcomeSlotFrame, CasOutcomeSlotFrameConstructorParams, CasOutcomeSlotFrameTryNewReturn,
    CasOutcomeSlotSource, CasReconcileOutcomeCodecError, CasReconcileOutcomeEncodingVersion,
    MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES, MAX_CAS_RECONCILE_PINNED_PROJECTS,
};
use super::interface_errors::InternalCodecReturn;
use super::outcome_codec_policy::{
    ByteCursor, build_root_product, decode_cache_policy_report, decode_committed_artifact,
    encode_cache_policy_report, encode_committed_artifact, push_u32_le, push_u64_le, read_ct_root,
    read_root_form,
};

fn encode_pin_set_fields(
    out: &mut Vec<u8>,
    root_form: CasRootFormDescriptor,
    verified_root: CtMerkle512Root,
    project_pin_id: CasProjectPinId,
    resolving_projects: &BTreeSet<CasProjectPinId>,
) -> InternalCodecReturn<()> {
    let count = resolving_projects.len();
    if count > MAX_CAS_RECONCILE_PINNED_PROJECTS {
        return Err(
            CasReconcileOutcomeCodecError::PinnedProjectCountExceedsMaximum {
                actual_count: count,
                max_count: MAX_CAS_RECONCILE_PINNED_PROJECTS,
            },
        );
    }
    out.push(root_form.codec_kind().wire_code());
    out.extend_from_slice(verified_root.as_bytes());
    out.extend_from_slice(project_pin_id.as_bytes());
    let count_u32 = u32::try_from(count).map_err(|_| {
        CasReconcileOutcomeCodecError::PinnedProjectCountExceedsMaximum {
            actual_count: count,
            max_count: MAX_CAS_RECONCILE_PINNED_PROJECTS,
        }
    })?;
    push_u32_le(out, count_u32);
    for pin in resolving_projects {
        out.extend_from_slice(pin.as_bytes());
    }
    Ok(())
}

struct DecodedPinFields {
    committed_root: MerkleRootProduct,
    verified_root: CtMerkle512Root,
    root_form: CasRootFormDescriptor,
    project_pin_id: CasProjectPinId,
    resolving_projects: BTreeSet<CasProjectPinId>,
}

fn decode_pin_set_fields(cursor: &mut ByteCursor<'_>) -> InternalCodecReturn<DecodedPinFields> {
    let root_form = read_root_form(cursor)?;
    let verified_root = read_ct_root(cursor)?;
    let committed_root = build_root_product(root_form, verified_root)?;
    let pin_bytes = cursor.read_bytes64()?;
    let project_pin_id =
        CasProjectPinId::try_new(CasProjectPinIdConstructorParams { bytes: pin_bytes })
            .map_err(|err| CasReconcileOutcomeCodecError::Declaration(Box::new(err)))?;
    let count_u32 = cursor.read_u32_le()?;
    let count = usize::try_from(count_u32).map_err(|_| {
        CasReconcileOutcomeCodecError::PinnedProjectCountExceedsMaximum {
            actual_count: usize::MAX,
            max_count: MAX_CAS_RECONCILE_PINNED_PROJECTS,
        }
    })?;
    if count > MAX_CAS_RECONCILE_PINNED_PROJECTS {
        return Err(
            CasReconcileOutcomeCodecError::PinnedProjectCountExceedsMaximum {
                actual_count: count,
                max_count: MAX_CAS_RECONCILE_PINNED_PROJECTS,
            },
        );
    }
    let mut resolving_projects = BTreeSet::new();
    let mut previous_pin: Option<CasProjectPinId> = None;
    for _ in 0..count {
        let entry_bytes = cursor.read_bytes64()?;
        let entry =
            CasProjectPinId::try_new(CasProjectPinIdConstructorParams { bytes: entry_bytes })
                .map_err(|err| CasReconcileOutcomeCodecError::Declaration(Box::new(err)))?;
        if let Some(prev) = previous_pin
            && entry <= prev
        {
            return Err(CasReconcileOutcomeCodecError::NonCanonicalPinnedProjectOrder);
        }
        previous_pin = Some(entry);
        resolving_projects.insert(entry);
    }
    Ok(DecodedPinFields {
        committed_root,
        verified_root,
        root_form,
        project_pin_id,
        resolving_projects,
    })
}

fn encode_mutating_output(cas_output: &CasOutput) -> CasOutcomeSlotFrameTryNewReturn {
    match cas_output {
        CasOutput::ServeHit(_) => {
            return Err(
                CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                    operation: CasReadOnlyOperationKind::ServeHit,
                },
            );
        }
        CasOutput::InspectCachePolicy(_) => {
            return Err(
                CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                    operation: CasReadOnlyOperationKind::InspectCachePolicy,
                },
            );
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_) => {}
    }
    cas_output
        .validate_receipt()
        .map_err(|err| CasReconcileOutcomeCodecError::PortValidation(Box::new(err)))?;

    let mut bytes = Vec::with_capacity(256);
    bytes.push(CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1);
    bytes.push(cas_output.operation_kind().wire_code());
    match cas_output {
        CasOutput::CommitArtifact(out) => {
            push_u64_le(&mut bytes, out.settled_fencing_token.sequence());
            encode_committed_artifact(&mut bytes, &out.committed_artifact);
            encode_cache_policy_report(&mut bytes, &out.cache_policy_report)?;
        }
        CasOutput::FinalizeCommit(out) => {
            push_u64_le(&mut bytes, out.settled_fencing_token.sequence());
            encode_committed_artifact(&mut bytes, &out.committed_artifact);
        }
        CasOutput::CompensateCommit(out) => {
            push_u64_le(&mut bytes, out.settled_fencing_token.sequence());
            bytes.extend_from_slice(out.compensated_root.as_bytes());
            bytes.push(out.disposition.wire_code());
        }
        CasOutput::PinProject(out) => {
            push_u64_le(&mut bytes, out.settled_fencing_token.sequence());
            encode_pin_set_fields(
                &mut bytes,
                out.root_form,
                out.verified_root,
                out.project_pin_id,
                &out.resolving_projects,
            )?;
        }
        CasOutput::UnpinProject(out) => {
            push_u64_le(&mut bytes, out.settled_fencing_token.sequence());
            encode_pin_set_fields(
                &mut bytes,
                out.root_form,
                out.verified_root,
                out.project_pin_id,
                &out.resolving_projects,
            )?;
        }
        CasOutput::EnforceQuotaEviction(out) => {
            push_u64_le(&mut bytes, out.settled_fencing_token.sequence());
            encode_cache_policy_report(&mut bytes, &out.cache_policy_report)?;
        }
        CasOutput::ServeHit(_) => {
            return Err(
                CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                    operation: CasReadOnlyOperationKind::ServeHit,
                },
            );
        }
        CasOutput::InspectCachePolicy(_) => {
            return Err(
                CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                    operation: CasReadOnlyOperationKind::InspectCachePolicy,
                },
            );
        }
    }
    if bytes.len() > MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES {
        return Err(
            CasReconcileOutcomeCodecError::OutcomeSlotPayloadExceedsMaximum {
                actual_bytes: bytes.len(),
                max_bytes: MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES,
            },
        );
    }
    Ok(CasOutcomeSlotFrame {
        cas_output: cas_output.clone(),
        encoded_bytes: bytes,
    })
}

fn decode_encoded_slot(
    expected_operation: CasOperationKind,
    encoded_bytes: &[u8],
) -> CasOutcomeSlotFrameTryNewReturn {
    if encoded_bytes.is_empty() {
        return Err(CasReconcileOutcomeCodecError::EmptyOutcomeSlotPayload);
    }
    if encoded_bytes.len() > MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES {
        return Err(
            CasReconcileOutcomeCodecError::OutcomeSlotPayloadExceedsMaximum {
                actual_bytes: encoded_bytes.len(),
                max_bytes: MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES,
            },
        );
    }
    let mut cursor = ByteCursor::new(encoded_bytes);
    let version_byte = cursor.read_u8()?;
    let _version =
        CasReconcileOutcomeEncodingVersion::try_from_wire_code(version_byte).map_err(|_| {
            CasReconcileOutcomeCodecError::UnsupportedOutcomeEncodingVersion {
                unsupported_wire_code: version_byte,
            }
        })?;
    match expected_operation {
        CasOperationKind::ServeHit => {
            return Err(
                CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                    operation: CasReadOnlyOperationKind::ServeHit,
                },
            );
        }
        CasOperationKind::InspectCachePolicy => {
            return Err(
                CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                    operation: CasReadOnlyOperationKind::InspectCachePolicy,
                },
            );
        }
        CasOperationKind::CommitArtifact
        | CasOperationKind::FinalizeCommit
        | CasOperationKind::CompensateCommit
        | CasOperationKind::PinProject
        | CasOperationKind::UnpinProject
        | CasOperationKind::EnforceQuotaEviction => {}
    }
    let op_code = cursor.read_u8()?;
    let decoded_operation = CasOperationKind::try_from_wire_code(op_code)
        .map_err(|err| CasReconcileOutcomeCodecError::Declaration(Box::new(err)))?;
    if decoded_operation != expected_operation {
        return Err(CasReconcileOutcomeCodecError::OperationMismatch {
            expected_operation,
            decoded_operation,
        });
    }
    let token_seq = cursor.read_u64_le()?;
    let settled_fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: token_seq,
    })
    .map_err(|err| CasReconcileOutcomeCodecError::IdempotencyPrimitive(Box::new(err)))?;
    let cas_output = match decoded_operation {
        CasOperationKind::CommitArtifact => {
            let committed_artifact = decode_committed_artifact(&mut cursor)?;
            let cache_policy_report = decode_cache_policy_report(&mut cursor)?;
            CasOutput::CommitArtifact(CasCommitArtifactOutput {
                committed_artifact,
                cache_policy_report,
                settled_fencing_token,
            })
        }
        CasOperationKind::FinalizeCommit => {
            let committed_artifact = decode_committed_artifact(&mut cursor)?;
            CasOutput::FinalizeCommit(CasFinalizeCommitOutput {
                committed_artifact,
                settled_fencing_token,
            })
        }
        CasOperationKind::CompensateCommit => {
            let compensated_root = read_ct_root(&mut cursor)?;
            let disp_code = cursor.read_u8()?;
            let disposition = CasCompensationOutcomeKind::try_from_wire_code(disp_code)
                .map_err(|err| CasReconcileOutcomeCodecError::PortValidation(Box::new(err)))?;
            CasOutput::CompensateCommit(CasCompensateCommitOutput {
                compensated_root,
                disposition,
                settled_fencing_token,
            })
        }
        CasOperationKind::PinProject => {
            let fields = decode_pin_set_fields(&mut cursor)?;
            CasOutput::PinProject(CasPinProjectOutput {
                committed_root: fields.committed_root,
                verified_root: fields.verified_root,
                root_form: fields.root_form,
                project_pin_id: fields.project_pin_id,
                resolving_projects: fields.resolving_projects,
                settled_fencing_token,
            })
        }
        CasOperationKind::UnpinProject => {
            let fields = decode_pin_set_fields(&mut cursor)?;
            CasOutput::UnpinProject(CasUnpinProjectOutput {
                committed_root: fields.committed_root,
                verified_root: fields.verified_root,
                root_form: fields.root_form,
                project_pin_id: fields.project_pin_id,
                resolving_projects: fields.resolving_projects,
                settled_fencing_token,
            })
        }
        CasOperationKind::EnforceQuotaEviction => {
            let cache_policy_report = decode_cache_policy_report(&mut cursor)?;
            CasOutput::EnforceQuotaEviction(CasEnforceQuotaEvictionOutput {
                cache_policy_report,
                settled_fencing_token,
            })
        }
        CasOperationKind::ServeHit => {
            return Err(
                CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                    operation: CasReadOnlyOperationKind::ServeHit,
                },
            );
        }
        CasOperationKind::InspectCachePolicy => {
            return Err(
                CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                    operation: CasReadOnlyOperationKind::InspectCachePolicy,
                },
            );
        }
    };
    let remaining_bytes = cursor.remaining();
    if remaining_bytes > 0 {
        return Err(CasReconcileOutcomeCodecError::TrailingOutcomeBytes { remaining_bytes });
    }
    cas_output
        .validate_receipt()
        .map_err(|err| CasReconcileOutcomeCodecError::PortValidation(Box::new(err)))?;
    Ok(CasOutcomeSlotFrame {
        cas_output,
        encoded_bytes: encoded_bytes.to_vec(),
    })
}

impl CasOutcomeSlotFrame {
    /// Validates and encodes a mutating [`CasOutput`], or decodes and receipt-validates persisted `V1` outcome-slot bytes (`XA-03`, `PR-04`, `PR-05`).
    pub fn try_new(
        params: CasOutcomeSlotFrameConstructorParams<'_>,
    ) -> CasOutcomeSlotFrameTryNewReturn {
        match params.source {
            CasOutcomeSlotSource::MutatingOutput(cas_output) => encode_mutating_output(cas_output),
            CasOutcomeSlotSource::EncodedSlot {
                expected_operation,
                encoded_bytes,
            } => decode_encoded_slot(expected_operation, encoded_bytes),
        }
    }

    /// Borrows the validated mutating [`CasOutput`].
    #[must_use]
    pub const fn cas_output(&self) -> &CasOutput {
        &self.cas_output
    }

    /// Consumes this frame and moves out the validated mutating [`CasOutput`].
    #[must_use]
    pub fn into_cas_output(self) -> CasOutput {
        self.cas_output
    }

    /// Borrows the canonical `V1` encoded byte slice.
    #[must_use]
    pub fn as_encoded_bytes(&self) -> &[u8] {
        &self.encoded_bytes
    }

    /// Consumes this frame into the canonical slot-`0` `PublicMultiUse` [`SettledOutputSlot`].
    pub fn into_settled_output_slot(self) -> SettledOutputSlotReturn {
        SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: CAS_RECONCILE_OUTCOME_SLOT_INDEX,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes: self.encoded_bytes,
        })
    }
}
