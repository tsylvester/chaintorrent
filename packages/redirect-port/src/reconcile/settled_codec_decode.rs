//! Fail-closed `V1` [`RedirectSettledOutput`] boundary slot decoder and frame parser for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomePayload, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams, StageIdempotencyKeyNarrowing,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCommitmentError,
    MerkleRoot, MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    RedirectBackupBaselineState, RedirectBackupPolicy, RedirectBackupSnapshot,
    RedirectBackupSnapshotConstructorParams, RedirectBackupSnapshotForm, RedirectIdentifier,
    RedirectLoopbackPort, RedirectLoopbackPortConstructorParams, RedirectOperationKind,
    RedirectOutput, RedirectPassthroughCount, RedirectPassthroughCountConstructorParams,
    RedirectPresentRootForm, RedirectPriorConfigBaseline, RedirectScope, RedirectScopeForm,
    RedirectScopedBinding, RedirectScopedBindingForm, RedirectScopedBindingFormParams,
    RedirectSnapshotLifecycleState, RedirectTargetBindingKind,
};

use super::interface_identifiers::{
    REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX, RedirectOutcomeSlotVersion,
};
use super::interface_settled::{
    RedirectSettledOutput, RedirectSettledOutputCandidate, RedirectSettledOutputConstructorParams,
    RedirectSettledOutputReturn, RedirectSettledSlotDecodeError,
};

const ORIGINATING_KEY_FRAME_BYTES: usize = 105_usize;
const EVM_PRINCIPAL_BYTES: usize = 20_usize;
const PROTOCOL_PRINCIPAL_BYTES: usize = 64_usize;
const LOOPBACK_PORT_BYTES: usize = 2_usize;
const PASSTHROUGH_COUNT_BYTES: usize = 2_usize;
const PRESENT_ROOT_TRIPLE_BYTES: usize = 3_usize;
const TIMESTAMP_BYTES: usize = 8_usize;

struct DecodedHeader {
    slot_version: RedirectOutcomeSlotVersion,
    operation: RedirectOperationKind,
    member: RedirectIdentifier,
    scoped_binding_form: RedirectScopedBindingForm,
    directory_root_form: Option<RedirectPresentRootForm>,
    backup_policy: RedirectBackupPolicy,
    principal_form: PrincipalIdFormDescriptor,
    applied_config_root_form: RedirectPresentRootForm,
    lifecycle_state: RedirectSnapshotLifecycleState,
    cursor: usize,
}

fn read_byte(bytes: &[u8], offset: usize) -> Result<u8, RedirectSettledSlotDecodeError> {
    bytes
        .get(offset)
        .copied()
        .ok_or(RedirectSettledSlotDecodeError::TruncatedOrTrailingBytes {
            expected_bytes: offset.saturating_add(1),
            actual_bytes: bytes.len(),
        })
}

fn read_fixed_array<const N: usize>(
    bytes: &[u8],
    offset: usize,
) -> Result<[u8; N], RedirectSettledSlotDecodeError> {
    let end = offset.saturating_add(N);
    let Some(slice) = bytes.get(offset..end) else {
        return Err(RedirectSettledSlotDecodeError::TruncatedOrTrailingBytes {
            expected_bytes: end,
            actual_bytes: bytes.len(),
        });
    };
    let mut out = [0_u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

fn decode_present_root_triple(
    bytes: &[u8],
    offset: usize,
) -> Result<RedirectPresentRootForm, RedirectSettledSlotDecodeError> {
    let end = offset.saturating_add(PRESENT_ROOT_TRIPLE_BYTES);
    let Some(triple) = bytes.get(offset..end) else {
        return Err(RedirectSettledSlotDecodeError::TruncatedOrTrailingBytes {
            expected_bytes: end,
            actual_bytes: bytes.len(),
        });
    };
    let disclosure = PlaintextRootDisclosureMode::try_from_wire_code(triple[0])
        .map_err(|err| RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(err)))?;
    let scheme_id = CommitmentSchemeId::try_from_wire_code(triple[1])
        .map_err(|err| RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(err)))?;
    let codec_kind = MerkleCodecKind::try_from_wire_code(triple[2])
        .map_err(|err| RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(err)))?;
    let root_form = match (disclosure, scheme_id) {
        (PlaintextRootDisclosureMode::Public, CommitmentSchemeId::CtMerkle512_4kV1) => {
            MerkleRootForm::PlaintextPublic { codec_kind }
        }
        (PlaintextRootDisclosureMode::Public, other @ CommitmentSchemeId::Blake3Bao1k) => {
            return Err(RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(
                MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
                    actual_scheme_id: other,
                },
            )));
        }
        (PlaintextRootDisclosureMode::Keyed, scheme) => MerkleRootForm::PlaintextKeyed {
            scheme_id: scheme,
            codec_kind,
        },
        (PlaintextRootDisclosureMode::Absent, _) => MerkleRootForm::PlaintextAbsent { codec_kind },
    };
    RedirectPresentRootForm::try_from_merkle_root_form(root_form)
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))
}

fn build_present_merkle_root_product(
    form: RedirectPresentRootForm,
    root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
) -> Result<MerkleRootProduct, RedirectSettledSlotDecodeError> {
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: form.scheme_id(),
        bytes: root_bytes,
    })
    .map_err(|err| RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(err)))?;
    let view = match form {
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { .. } => {
            MerkleRootView::PlaintextPublic { root }
        }
        RedirectPresentRootForm::PlaintextKeyed { scheme_id, .. } => {
            MerkleRootView::PlaintextKeyed { scheme_id, root }
        }
    };
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: form.into_merkle_root_form(),
        view,
    })
    .map_err(|err| RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(err)))
}

fn extract_slot_bytes(
    candidate: RedirectSettledOutputCandidate,
) -> Result<Vec<u8>, RedirectSettledSlotDecodeError> {
    match candidate {
        RedirectSettledOutputCandidate::SlotBytes(bytes) => Ok(bytes),
        RedirectSettledOutputCandidate::OutcomeRecord(record) => {
            let envelope = record.envelope();
            match envelope.payload() {
                SettlementOutcomePayload::ObservedSettlement(_) => {
                    Err(RedirectSettledSlotDecodeError::UnexpectedOutcomeKind {
                        actual_kind: envelope.outcome_kind(),
                    })
                }
                SettlementOutcomePayload::OutputProducts { slots } => {
                    let [slot] = slots.as_slice() else {
                        return Err(RedirectSettledSlotDecodeError::UnexpectedSlotCount {
                            actual_count: slots.len(),
                        });
                    };
                    if slot.slot_index() != REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX {
                        return Err(RedirectSettledSlotDecodeError::UnexpectedSlotIndex {
                            actual_slot_index: slot.slot_index(),
                        });
                    }
                    if slot.custody_mode() != OutputSlotCustodyMode::PublicMultiUse {
                        return Err(RedirectSettledSlotDecodeError::UnexpectedCustodyMode {
                            actual_custody_mode: slot.custody_mode(),
                        });
                    }
                    Ok(slot.encoded_bytes().to_vec())
                }
            }
        }
    }
}

fn decode_v1_header(slot_bytes: &[u8]) -> Result<DecodedHeader, RedirectSettledSlotDecodeError> {
    let Some(&version_tag) = slot_bytes.first() else {
        return Err(RedirectSettledSlotDecodeError::EmptySlotPayload);
    };
    let slot_version = RedirectOutcomeSlotVersion::from_tag(version_tag).map_err(|_| {
        RedirectSettledSlotDecodeError::UnsupportedSlotVersion {
            unsupported_tag: version_tag,
        }
    })?;
    match slot_version {
        RedirectOutcomeSlotVersion::V1 => {}
    }

    let operation = RedirectOperationKind::from_tag(read_byte(slot_bytes, 1_usize)?)
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;
    let member = RedirectIdentifier::from_tag(read_byte(slot_bytes, 2_usize)?)
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;
    let scope = RedirectScope::from_tag(read_byte(slot_bytes, 3_usize)?)
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;
    let target_binding_kind = RedirectTargetBindingKind::from_tag(read_byte(slot_bytes, 4_usize)?)
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;

    let mut cursor = 5_usize;
    let directory_root_form = match target_binding_kind {
        RedirectTargetBindingKind::UserConfig => None,
        RedirectTargetBindingKind::DirectoryRootCommitted => {
            let form = decode_present_root_triple(slot_bytes, cursor)?;
            cursor = cursor.saturating_add(PRESENT_ROOT_TRIPLE_BYTES);
            Some(form)
        }
    };
    let scoped_binding_form = RedirectScopedBindingForm::try_new(RedirectScopedBindingFormParams {
        scope,
        directory_root_form,
    })
    .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;

    let backup_policy = RedirectBackupPolicy::from_tag(read_byte(slot_bytes, cursor)?)
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;
    cursor = cursor.saturating_add(1_usize);

    let principal_form =
        PrincipalIdFormDescriptor::try_from_wire_code(read_byte(slot_bytes, cursor)?)
            .map_err(|err| RedirectSettledSlotDecodeError::DeploymentIdentity(Box::new(err)))?;
    cursor = cursor.saturating_add(1_usize);

    let applied_config_root_form = decode_present_root_triple(slot_bytes, cursor)?;
    cursor = cursor.saturating_add(PRESENT_ROOT_TRIPLE_BYTES);

    let lifecycle_state = RedirectSnapshotLifecycleState::from_tag(read_byte(slot_bytes, cursor)?)
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;
    cursor = cursor.saturating_add(1_usize);

    Ok(DecodedHeader {
        slot_version,
        operation,
        member,
        scoped_binding_form,
        directory_root_form,
        backup_policy,
        principal_form,
        applied_config_root_form,
        lifecycle_state,
        cursor,
    })
}

fn validate_frame_length(
    slot_bytes: &[u8],
    header: &DecodedHeader,
) -> Result<RedirectBackupBaselineState, RedirectSettledSlotDecodeError> {
    let principal_len = match header.principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => PROTOCOL_PRINCIPAL_BYTES,
    };
    let dir_root_len = match header.directory_root_form {
        None => 0_usize,
        Some(_) => MERKLE_ROOT_BYTE_LENGTH,
    };
    let baseline_tag_offset = header
        .cursor
        .saturating_add(ORIGINATING_KEY_FRAME_BYTES)
        .saturating_add(principal_len)
        .saturating_add(dir_root_len)
        .saturating_add(LOOPBACK_PORT_BYTES);

    let min_expected = baseline_tag_offset
        .saturating_add(1_usize)
        .saturating_add(MERKLE_ROOT_BYTE_LENGTH);
    let Some(&baseline_tag) = slot_bytes.get(baseline_tag_offset) else {
        return Err(RedirectSettledSlotDecodeError::TruncatedOrTrailingBytes {
            expected_bytes: min_expected,
            actual_bytes: slot_bytes.len(),
        });
    };
    let baseline_state = RedirectBackupBaselineState::from_tag(baseline_tag)
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;
    let expected_bytes = match baseline_state {
        RedirectBackupBaselineState::PriorAbsent => min_expected,
        RedirectBackupBaselineState::PriorPresent => min_expected
            .saturating_add(MERKLE_ROOT_BYTE_LENGTH)
            .saturating_add(PASSTHROUGH_COUNT_BYTES),
    };
    if slot_bytes.len() != expected_bytes {
        return Err(RedirectSettledSlotDecodeError::TruncatedOrTrailingBytes {
            expected_bytes,
            actual_bytes: slot_bytes.len(),
        });
    }
    Ok(baseline_state)
}

fn decode_scoped_binding(
    slot_bytes: &[u8],
    cursor: &mut usize,
    scoped_binding_form: RedirectScopedBindingForm,
) -> Result<RedirectScopedBinding, RedirectSettledSlotDecodeError> {
    let mut read_dir_root = |dir_form: RedirectPresentRootForm| {
        let root_bytes = read_fixed_array::<MERKLE_ROOT_BYTE_LENGTH>(slot_bytes, *cursor)?;
        *cursor = cursor.saturating_add(MERKLE_ROOT_BYTE_LENGTH);
        build_present_merkle_root_product(dir_form, root_bytes)
    };
    match scoped_binding_form {
        RedirectScopedBindingForm::User => Ok(RedirectScopedBinding::User),
        RedirectScopedBindingForm::ProxyUser => Ok(RedirectScopedBinding::ProxyUser),
        RedirectScopedBindingForm::CustomRegistryUser => {
            Ok(RedirectScopedBinding::CustomRegistryUser)
        }
        RedirectScopedBindingForm::Project {
            directory_root_form,
        } => Ok(RedirectScopedBinding::Project {
            directory_root: read_dir_root(directory_root_form)?,
        }),
        RedirectScopedBindingForm::Workspace {
            directory_root_form,
        } => Ok(RedirectScopedBinding::Workspace {
            directory_root: read_dir_root(directory_root_form)?,
        }),
        RedirectScopedBindingForm::ProxyDirectory {
            directory_root_form,
        } => Ok(RedirectScopedBinding::ProxyDirectory {
            directory_root: read_dir_root(directory_root_form)?,
        }),
        RedirectScopedBindingForm::CustomRegistryDirectory {
            directory_root_form,
        } => Ok(RedirectScopedBinding::CustomRegistryDirectory {
            directory_root: read_dir_root(directory_root_form)?,
        }),
    }
}

impl RedirectSettledOutput {
    /// Admits raw slot bytes or a persisted [`idempotency_store_port::declaration::IdempotencyOutcomeRecord`] at the replay boundary, verifying framing, inner boundary products, and `RedirectOutput::verify_receipt`.
    pub fn try_new(params: RedirectSettledOutputConstructorParams) -> RedirectSettledOutputReturn {
        let slot_bytes = extract_slot_bytes(params.candidate)?;
        let header = decode_v1_header(&slot_bytes)?;
        let baseline_state = validate_frame_length(&slot_bytes, &header)?;

        let mut cursor = header.cursor;
        let key_scope = IdempotencyScopeKind::from_tag(read_byte(&slot_bytes, cursor)?)
            .map_err(RedirectSettledSlotDecodeError::IdempotencyPrimitive)?;
        cursor = cursor.saturating_add(1_usize);
        let correlation_id = read_fixed_array::<CORRELATION_ID_BYTE_LENGTH>(&slot_bytes, cursor)?;
        cursor = cursor.saturating_add(CORRELATION_ID_BYTE_LENGTH);
        let stage_identity_digest =
            read_fixed_array::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(&slot_bytes, cursor)?;
        cursor = cursor.saturating_add(STAGE_IDENTITY_DIGEST_BYTE_LENGTH);
        let issued_at_bytes = read_fixed_array::<TIMESTAMP_BYTES>(&slot_bytes, cursor)?;
        cursor = cursor.saturating_add(TIMESTAMP_BYTES);
        let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: key_scope,
            correlation_id,
            stage_identity_digest,
            issued_at_unix_millis: u64::from_le_bytes(issued_at_bytes),
        })
        .map_err(RedirectSettledSlotDecodeError::IdempotencyPrimitive)?;
        let originating_key = match stage_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::SagaRun(_) => {
                return Err(RedirectSettledSlotDecodeError::SagaRunOriginatingKey);
            }
            StageIdempotencyKeyNarrowing::Execution(exec_key) => exec_key,
        };

        let principal_view = match header.principal_form {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                let bytes = read_fixed_array::<EVM_PRINCIPAL_BYTES>(&slot_bytes, cursor)?;
                cursor = cursor.saturating_add(EVM_PRINCIPAL_BYTES);
                PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes })
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                let bytes = read_fixed_array::<PROTOCOL_PRINCIPAL_BYTES>(&slot_bytes, cursor)?;
                cursor = cursor.saturating_add(PROTOCOL_PRINCIPAL_BYTES);
                PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes })
            }
        };
        let authorizing_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: header.principal_form,
            view: principal_view,
        })
        .map_err(|err| RedirectSettledSlotDecodeError::DeploymentIdentity(Box::new(err)))?;

        let scoped_binding =
            decode_scoped_binding(&slot_bytes, &mut cursor, header.scoped_binding_form)?;

        let loopback_bytes = read_fixed_array::<LOOPBACK_PORT_BYTES>(&slot_bytes, cursor)?;
        cursor = cursor.saturating_add(LOOPBACK_PORT_BYTES);
        let loopback_port = RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams {
            port: u16::from_le_bytes(loopback_bytes),
        })
        .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;

        cursor = cursor.saturating_add(1_usize);
        let prior_baseline = match baseline_state {
            RedirectBackupBaselineState::PriorAbsent => {
                let absent_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
                    form: header.applied_config_root_form.absent_merkle_root_form(),
                    view: MerkleRootView::PlaintextAbsent,
                })
                .map_err(|err| RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(err)))?;
                RedirectPriorConfigBaseline::PriorAbsent { absent_root }
            }
            RedirectBackupBaselineState::PriorPresent => {
                let prior_bytes = read_fixed_array::<MERKLE_ROOT_BYTE_LENGTH>(&slot_bytes, cursor)?;
                cursor = cursor.saturating_add(MERKLE_ROOT_BYTE_LENGTH);
                let count_bytes = read_fixed_array::<PASSTHROUGH_COUNT_BYTES>(&slot_bytes, cursor)?;
                cursor = cursor.saturating_add(PASSTHROUGH_COUNT_BYTES);
                let prior_root = build_present_merkle_root_product(
                    header.applied_config_root_form,
                    prior_bytes,
                )?;
                let preserved_passthrough_count =
                    RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams {
                        count: u16::from_le_bytes(count_bytes),
                    })
                    .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;
                RedirectPriorConfigBaseline::PriorPresent {
                    prior_root,
                    preserved_passthrough_count,
                }
            }
        };

        let applied_bytes = read_fixed_array::<MERKLE_ROOT_BYTE_LENGTH>(&slot_bytes, cursor)?;
        let applied_config_root =
            build_present_merkle_root_product(header.applied_config_root_form, applied_bytes)?;

        let active_scope_form = RedirectScopeForm {
            member: header.member,
            scoped_binding: header.scoped_binding_form,
            backup_policy: header.backup_policy,
            principal_form: header.principal_form,
            applied_config_root_form: header.applied_config_root_form,
        };
        let snapshot_form = RedirectBackupSnapshotForm {
            member: header.member,
            scoped_binding: header.scoped_binding_form,
            backup_policy: header.backup_policy,
            principal_form: header.principal_form,
            config_root_form: header.applied_config_root_form,
            lifecycle_state: header.lifecycle_state,
        };
        let backup_snapshot =
            RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
                form: snapshot_form,
                originating_key,
                authorizing_principal,
                scoped_binding,
                loopback_port,
                prior_baseline,
                applied_config_root,
            })
            .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;
        let output = RedirectOutput {
            operation: header.operation,
            active_scope_form,
            backup_snapshot,
        };
        let _ = output
            .verify_receipt(&params.expected_forms)
            .map_err(|err| RedirectSettledSlotDecodeError::Declaration(Box::new(err)))?;

        Ok(Self {
            slot_version: header.slot_version,
            output,
            slot_bytes,
        })
    }
}
