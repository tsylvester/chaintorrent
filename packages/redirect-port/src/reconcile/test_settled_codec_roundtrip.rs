//! Unit tests for canonical `V1` [`super::RedirectSettledOutput`] frame bounds, encoding, and `IdempotencyOutcomeRecord` round-tripping across all scoped binding variants.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::IdempotencyOutcomeArmForm;
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootProduct, MerkleRootProductConstructorParams,
    MerkleRootView,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
    RedirectBackupSnapshotForm, RedirectIdentifier, RedirectLoopbackPort,
    RedirectLoopbackPortConstructorParams, RedirectOperationKind, RedirectOutput,
    RedirectOutputSlotForms, RedirectOutputSlotFormsParams, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParams, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScopeForm, RedirectScopedBinding,
    RedirectScopedBindingForm, RedirectSnapshotLifecycleState,
};

use super::interface::{
    MAX_REDIRECT_SETTLED_SLOT_BYTES, MIN_REDIRECT_SETTLED_SLOT_BYTES,
    REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX, RedirectOutcomeSlotVersion, RedirectSettledOutput,
    RedirectSettledOutputCandidate, RedirectSettledOutputConstructorParams,
    ValidatedRedirectBaselineParts, ValidatedRedirectBindingParts,
    ValidatedRedirectSettledOutputParams,
};
use super::mock::{
    RedirectSettledOutcomeRecordParamsOverrides, RedirectSettledOutputOverrides,
    build_redirect_settled_outcome_record_params, build_redirect_settled_output,
};

pub(super) fn build_output_for_frame(
    scoped_binding_form: RedirectScopedBindingForm,
    principal_form: PrincipalIdFormDescriptor,
    applied_root_form: RedirectPresentRootForm,
    prior_present: bool,
) -> Result<
    (
        RedirectOutput,
        RedirectOutputSlotForms,
        ValidatedRedirectSettledOutputParams,
    ),
    String,
> {
    let scope_form = RedirectScopeForm {
        member: RedirectIdentifier::Npm,
        scoped_binding: scoped_binding_form,
        backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
        principal_form,
        applied_config_root_form: applied_root_form,
    };
    let expected_forms =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: RedirectOperationKind::BackupAndApply,
            scope_form,
        });
    let principal_view = match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x21_u8; 20],
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: [0x31_u8; 64],
            })
        }
    };
    let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: principal_form,
        view: principal_view,
    })
    .map_err(|err| format!("principal failed: {err}"))?;
    let make_root = |form: RedirectPresentRootForm,
                     fill: u8|
     -> Result<(MerkleRoot, MerkleRootProduct), String> {
        let bytes = match form.scheme_id() {
            CommitmentSchemeId::CtMerkle512_4kV1 => [fill; MERKLE_ROOT_BYTE_LENGTH],
            CommitmentSchemeId::Blake3Bao1k => {
                let mut arr = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
                arr[..32].fill(fill);
                arr
            }
        };
        let root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: form.scheme_id(),
            bytes,
        })
        .map_err(|err| format!("root failed: {err}"))?;
        let view = match form {
            RedirectPresentRootForm::PlaintextPublicCtMerkle512 { .. } => {
                MerkleRootView::PlaintextPublic { root }
            }
            RedirectPresentRootForm::PlaintextKeyed { scheme_id, .. } => {
                MerkleRootView::PlaintextKeyed { scheme_id, root }
            }
        };
        let product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: form.into_merkle_root_form(),
            view,
        })
        .map_err(|err| format!("root product failed: {err}"))?;
        Ok((root, product))
    };
    let (scoped_binding, binding_parts) = match scoped_binding_form {
        RedirectScopedBindingForm::User => (
            RedirectScopedBinding::User,
            ValidatedRedirectBindingParts::User,
        ),
        RedirectScopedBindingForm::Project {
            directory_root_form,
        } => {
            let (root, product) = make_root(directory_root_form, 0x42_u8)?;
            (
                RedirectScopedBinding::Project {
                    directory_root: product,
                },
                ValidatedRedirectBindingParts::Project {
                    directory_root: root,
                },
            )
        }
        RedirectScopedBindingForm::Workspace {
            directory_root_form,
        } => {
            let (root, product) = make_root(directory_root_form, 0x43_u8)?;
            (
                RedirectScopedBinding::Workspace {
                    directory_root: product,
                },
                ValidatedRedirectBindingParts::Workspace {
                    directory_root: root,
                },
            )
        }
        RedirectScopedBindingForm::ProxyUser => (
            RedirectScopedBinding::ProxyUser,
            ValidatedRedirectBindingParts::ProxyUser,
        ),
        RedirectScopedBindingForm::ProxyDirectory {
            directory_root_form,
        } => {
            let (root, product) = make_root(directory_root_form, 0x44_u8)?;
            (
                RedirectScopedBinding::ProxyDirectory {
                    directory_root: product,
                },
                ValidatedRedirectBindingParts::ProxyDirectory {
                    directory_root: root,
                },
            )
        }
        RedirectScopedBindingForm::CustomRegistryUser => (
            RedirectScopedBinding::CustomRegistryUser,
            ValidatedRedirectBindingParts::CustomRegistryUser,
        ),
        RedirectScopedBindingForm::CustomRegistryDirectory {
            directory_root_form,
        } => {
            let (root, product) = make_root(directory_root_form, 0x45_u8)?;
            (
                RedirectScopedBinding::CustomRegistryDirectory {
                    directory_root: product,
                },
                ValidatedRedirectBindingParts::CustomRegistryDirectory {
                    directory_root: root,
                },
            )
        }
    };
    let (prior_baseline, baseline_parts) = if prior_present {
        let (prior_root, prior_product) = make_root(applied_root_form, 0x55_u8)?;
        let passthrough =
            RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams {
                count: 17_u16,
            })
            .map_err(|err| format!("passthrough failed: {err}"))?;
        (
            RedirectPriorConfigBaseline::PriorPresent {
                prior_root: prior_product,
                preserved_passthrough_count: passthrough,
            },
            ValidatedRedirectBaselineParts::PriorPresent {
                prior_root,
                preserved_passthrough_count: passthrough,
            },
        )
    } else {
        let absent_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: applied_root_form.absent_merkle_root_form(),
            view: MerkleRootView::PlaintextAbsent,
        })
        .map_err(|err| format!("absent product failed: {err}"))?;
        (
            RedirectPriorConfigBaseline::PriorAbsent {
                absent_root: absent_product,
            },
            ValidatedRedirectBaselineParts::PriorAbsent,
        )
    };
    let (applied_root, applied_product) = make_root(applied_root_form, 0x66_u8)?;
    let key =
        ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_000,
        })
        .map_err(|err| format!("key failed: {err}"))?;
    let loopback =
        RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: 4_873 })
            .map_err(|err| format!("loopback failed: {err}"))?;
    let snapshot = RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
        form: RedirectBackupSnapshotForm {
            member: scope_form.member,
            scoped_binding: scope_form.scoped_binding,
            backup_policy: scope_form.backup_policy,
            principal_form: scope_form.principal_form,
            config_root_form: scope_form.applied_config_root_form,
            lifecycle_state: RedirectSnapshotLifecycleState::ProvisionalApplied,
        },
        originating_key: key,
        authorizing_principal: principal,
        scoped_binding,
        loopback_port: loopback,
        prior_baseline,
        applied_config_root: applied_product,
    })
    .map_err(|err| format!("snapshot failed: {err}"))?;
    let output = RedirectOutput {
        operation: RedirectOperationKind::BackupAndApply,
        active_scope_form: scope_form,
        backup_snapshot: snapshot,
    };
    let validated_params = ValidatedRedirectSettledOutputParams {
        output: output.clone(),
        principal_view,
        binding_parts,
        baseline_parts,
        applied_config_root: applied_root,
    };
    Ok((output, expected_forms, validated_params))
}

/// Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-SETTLED-OUTPUT-FROM-VALIDATED, BRANCH-SETTLED-OUTPUT-TRY-NEW-AND-RECORD-ROUND-TRIP
/// Contract: RedirectOutcomeSlotVersion::expected_outcome_record_form builds a 1-slot PublicMultiUse V1 form at slot 0, and RedirectSettledOutput::from_validated_output produces exact 203-byte minimum and 380-byte maximum V1 frames that round-trip across SlotBytes, to_settled_output_slot, to_outcome_record, and try_new across all 7 scoped binding variants.
/// Arrange: minimum frame (User + EvmBytes20 + PriorAbsent), maximum frame (CustomRegistryDirectory + ProtocolBytes64 + PriorPresent + PlaintextKeyed Blake3Bao1k), all remaining 5 scoped binding variants, and a default builder fixture.
/// Act: encode each via from_validated_output, serialize to SettledOutputSlot and IdempotencyOutcomeRecord, and decode via try_new(SlotBytes) and try_new(OutcomeRecord).
/// Assert: minimum frame is exactly 203 bytes, maximum frame is exactly 380 bytes, every variant round-trips identically, assembled IdempotencyOutcomeRecord matches expected_outcome_record_form, and the builder fixture satisfies V1 bounds.
#[test]
fn settled_output_codec_bounds_and_full_round_trip() -> Result<(), String> {
    // Arrange
    let ct_public = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let keyed_bao = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let cases = [
        (
            RedirectScopedBindingForm::User,
            PrincipalIdFormDescriptor::EvmBytes20,
            ct_public,
            false,
            Some(MIN_REDIRECT_SETTLED_SLOT_BYTES),
        ),
        (
            RedirectScopedBindingForm::CustomRegistryDirectory {
                directory_root_form: keyed_bao,
            },
            PrincipalIdFormDescriptor::ProtocolBytes64,
            keyed_bao,
            true,
            Some(MAX_REDIRECT_SETTLED_SLOT_BYTES),
        ),
        (
            RedirectScopedBindingForm::Project {
                directory_root_form: ct_public,
            },
            PrincipalIdFormDescriptor::EvmBytes20,
            ct_public,
            true,
            None,
        ),
        (
            RedirectScopedBindingForm::Workspace {
                directory_root_form: keyed_bao,
            },
            PrincipalIdFormDescriptor::ProtocolBytes64,
            ct_public,
            false,
            None,
        ),
        (
            RedirectScopedBindingForm::ProxyUser,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            keyed_bao,
            false,
            None,
        ),
        (
            RedirectScopedBindingForm::ProxyDirectory {
                directory_root_form: ct_public,
            },
            PrincipalIdFormDescriptor::EvmBytes20,
            keyed_bao,
            true,
            None,
        ),
        (
            RedirectScopedBindingForm::CustomRegistryUser,
            PrincipalIdFormDescriptor::EvmBytes20,
            ct_public,
            true,
            None,
        ),
    ];
    let expected_record_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let default_built = build_redirect_settled_output(RedirectSettledOutputOverrides::default());

    // Act
    let mut results = Vec::with_capacity(cases.len());
    for (binding_form, principal_form, root_form, prior_present, exact_len) in cases {
        let (output, expected_forms, validated_params) =
            build_output_for_frame(binding_form, principal_form, root_form, prior_present)?;
        let settled = RedirectSettledOutput::from_validated_output(validated_params);
        let slot = settled
            .to_settled_output_slot()
            .map_err(|err| format!("to_settled_output_slot failed: {err}"))?;
        let record_params = build_redirect_settled_outcome_record_params(
            RedirectSettledOutcomeRecordParamsOverrides::default(),
        );
        let record = settled
            .to_outcome_record(record_params)
            .map_err(|err| format!("to_outcome_record failed: {err}"))?;
        let decoded_from_bytes =
            RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
                expected_forms: expected_forms.clone(),
                candidate: RedirectSettledOutputCandidate::SlotBytes(settled.slot_bytes().to_vec()),
            })
            .map_err(|err| format!("decode from SlotBytes failed: {err}"))?;
        let decoded_from_record =
            RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
                expected_forms,
                candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(record.clone())),
            })
            .map_err(|err| format!("decode from OutcomeRecord failed: {err}"))?;
        results.push((
            output,
            settled,
            slot,
            record,
            decoded_from_bytes,
            decoded_from_record,
            exact_len,
        ));
    }

    // Assert
    assert_eq!(
        expected_record_form.minimum_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    match expected_record_form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
            assert_eq!(output_slots.len(), 1);
            assert_eq!(
                output_slots[0].slot_index(),
                REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX
            );
            assert_eq!(
                output_slots[0].custody_mode(),
                OutputSlotCustodyMode::PublicMultiUse
            );
        }
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {
            return Err("expected OutputProducts arm form".to_owned());
        }
    }
    assert_eq!(default_built.slot_version(), RedirectOutcomeSlotVersion::V1);
    assert!(
        (MIN_REDIRECT_SETTLED_SLOT_BYTES..=MAX_REDIRECT_SETTLED_SLOT_BYTES)
            .contains(&default_built.slot_bytes().len())
    );
    for (output, settled, slot, record, decoded_from_bytes, decoded_from_record, exact_len) in
        results
    {
        let len = settled.slot_bytes().len();
        assert!(len >= MIN_REDIRECT_SETTLED_SLOT_BYTES);
        assert!(len <= MAX_REDIRECT_SETTLED_SLOT_BYTES);
        if let Some(expected_exact) = exact_len {
            assert_eq!(len, expected_exact);
        }
        assert_eq!(settled.slot_version(), RedirectOutcomeSlotVersion::V1);
        assert_eq!(settled.output(), &output);
        assert_eq!(slot.slot_index(), REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX);
        assert_eq!(slot.custody_mode(), OutputSlotCustodyMode::PublicMultiUse);
        assert_eq!(slot.encoded_bytes(), settled.slot_bytes());
        assert!(record.matches_form(&expected_record_form));
        assert_eq!(decoded_from_bytes, settled);
        assert_eq!(decoded_from_record, settled);
        assert_eq!(decoded_from_record.into_output(), output);
    }
    Ok(())
} // settled_output_codec_bounds_and_full_round_trip
