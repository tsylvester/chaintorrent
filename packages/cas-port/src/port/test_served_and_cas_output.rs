//! Unit tests for `CasServedTarball` receipt conformance and `CasOutput` projections and validation across all eight operations in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::FencingToken;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, DecodeMerkleOutboardParams,
    DecodeMerkleVerifiedSliceParams, MerkleCodecKind, MerkleOutboardForm,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_verified_slice_product,
    build_ct_merkle_512_root, build_merkle_outboard_product, build_merkle_outboard_view,
    build_merkle_root_product, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};

use crate::declaration::{
    CasAdmittedOutputFormsParams, CasCommitOutputFormsParams, CasEvictionFormDescriptor,
    CasFinalizeOutputFormsParams, CasHitAccessBoundaryForm, CasOperationKind, CasOutputSlotForms,
    CasPinFormDescriptor, CasPinOperationKind, CasPinOutcomeFormDescriptor,
    CasPinOutputFormsParams, CasPolicyOperationKind, CasPolicyOutputFormsParams, CasQuotaMode,
    CasRootFormDescriptor, CasServeHitOutputFormsParams, CasServedArtifactFormDescriptor,
    CasSymlinkPolicyForm, MAX_CAS_TARBALL_BYTE_LENGTH, build_cas_project_pin_id,
};

use super::interface::{
    CasCommitVisibility, CasOutput, CasPortValidationError, MAX_CAS_COMMIT_SLICE_COUNT,
};
use super::mock::{
    CasCommittedArtifactOverrides, CasFinalizeCommitOutputOverrides, CasPinProjectOutputOverrides,
    CasServedTarballOverrides, CasUnpinProjectOutputOverrides, build_cas_commit_artifact_output,
    build_cas_committed_artifact, build_cas_compensate_commit_output,
    build_cas_enforce_quota_eviction_output, build_cas_finalize_commit_output,
    build_cas_inspect_cache_policy_output, build_cas_pin_project_output,
    build_cas_serve_hit_output, build_cas_served_tarball, build_cas_unpin_project_output,
};

fn sample_strategy<S: Strategy>(strategy: S) -> Result<S::Value, String> {
    let mut runner = TestRunner::deterministic();
    strategy
        .new_tree(&mut runner)
        .map(|tree| tree.current())
        .map_err(|reason| reason.to_string())
}

/// Covers: PR-04, PR-06, BRANCH-SERVED-TARBALL-REJECT-BOUNDS-OR-COMMITMENTS, BRANCH-SERVED-TARBALL-REJECT-NON-CONTIGUOUS-OR-INCOMPLETE-STREAM, BRANCH-SERVED-TARBALL-VALID
/// Contract: CasServedTarball::validate_receipt refuses oversized tarball length, empty or oversized slice vectors, outboard/slice form or length mismatches, malformed outboard/slice encodings, non-contiguous offsets, extra zero-byte slices, and incomplete coverage, while admitting contiguous non-empty and single-slice 0-byte tarballs with compliant form_descriptor.
/// Arrange: valid 4_096-byte and 0-byte CasServedTarball bundles plus fixtures covering each refusal path.
/// Act: evaluate form_descriptor and validate_receipt across all fixtures.
/// Assert: every invalid bundle returns its exact CasPortValidationError, valid bundles return Ok(()), and form_descriptor embeds LocalRetainedZeroRemoteZeroAuth and ZeroSymlinks.
#[test]
fn served_tarball_validate_receipt_enforces_bounds_commitments_and_contiguous_coverage()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let valid = build_cas_served_tarball(Default::default());
    let zero_outboard =
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: None,
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                total_byte_length: Some(0),
                ..Default::default()
            })),
        });
    let zero_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: None,
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(0),
                    slice_start: Some(0),
                    ..Default::default()
                },
            )),
        });
    let valid_zero = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_outboard: Some(zero_outboard.clone()),
        tarball_slices: Some(vec![zero_slice.clone()]),
        tarball_byte_length: Some(0),
        ..Default::default()
    });
    let extra_zero_slice = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_outboard: Some(zero_outboard),
        tarball_slices: Some(vec![zero_slice.clone(), zero_slice.clone()]),
        tarball_byte_length: Some(0),
        ..Default::default()
    });
    let oversized_len = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_byte_length: Some(MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1)),
        ..Default::default()
    });
    let empty_slices = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_slices: Some(Vec::new()),
        ..Default::default()
    });
    let oversized_slices = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_slices: Some(vec![
            zero_slice;
            MAX_CAS_COMMIT_SLICE_COUNT.saturating_add(1)
        ]),
        ..Default::default()
    });
    let wrong_outboard_form = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_outboard: Some(build_merkle_outboard_product(
            MerkleOutboardProductConstructorParamsOverrides {
                form: Some(MerkleOutboardForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            },
        )),
        ..Default::default()
    });
    let wrong_outboard_len = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_outboard: Some(build_merkle_outboard_product(
            MerkleOutboardProductConstructorParamsOverrides {
                form: None,
                view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                    total_byte_length: Some(8_192),
                    ..Default::default()
                })),
            },
        )),
        ..Default::default()
    });
    let accepted_plain_outboard_form = MerkleOutboardForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let malformed_outboard = sample_strategy(arb_malformed_merkle_outboard_product(
        accepted_plain_outboard_form,
    ))?;
    let expected_malformed_outboard_err = malformed_outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: accepted_plain_outboard_form,
        })
        .expect_err("malformed generator emits invalid outboard encoding");
    let malformed_outboard_bundle = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_outboard: Some(malformed_outboard),
        ..Default::default()
    });
    let wrong_slice_form = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_slices: Some(vec![build_merkle_verified_slice_product(
            MerkleVerifiedSliceProductConstructorParamsOverrides {
                form: Some(MerkleVerifiedSliceForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            },
        )]),
        ..Default::default()
    });
    let accepted_plain_slice_form = MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let malformed_slice = sample_strategy(arb_malformed_merkle_verified_slice_product(
        accepted_plain_slice_form,
    ))?;
    let expected_malformed_slice_err = malformed_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: accepted_plain_slice_form,
        })
        .expect_err("malformed generator emits invalid slice encoding");
    let malformed_slice_bundle = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_slices: Some(vec![malformed_slice]),
        ..Default::default()
    });
    let wrong_slice_len = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_slices: Some(vec![build_merkle_verified_slice_product(
            MerkleVerifiedSliceProductConstructorParamsOverrides {
                form: None,
                view: Some(build_merkle_verified_slice_view(
                    MerkleVerifiedSliceViewOverrides {
                        total_byte_length: Some(8_192),
                        slice_start: Some(0),
                        ..Default::default()
                    },
                )),
            },
        )]),
        ..Default::default()
    });
    let outboard_8k =
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: None,
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                total_byte_length: Some(8_192),
                ..Default::default()
            })),
        });
    let first_half =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: None,
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(8_192),
                    slice_start: Some(0),
                    slice_bytes: Some(vec![0x42_u8; 4_096]),
                    ..Default::default()
                },
            )),
        });
    let gapped_second =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: None,
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(8_192),
                    slice_start: Some(4_100),
                    slice_bytes: Some(vec![0x42_u8; 4_092]),
                    ..Default::default()
                },
            )),
        });
    let non_contiguous = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_outboard: Some(outboard_8k.clone()),
        tarball_slices: Some(vec![first_half.clone(), gapped_second]),
        tarball_byte_length: Some(8_192),
        ..Default::default()
    });
    let incomplete = build_cas_served_tarball(CasServedTarballOverrides {
        tarball_outboard: Some(outboard_8k),
        tarball_slices: Some(vec![first_half]),
        tarball_byte_length: Some(8_192),
        ..Default::default()
    });

    // Act
    let valid_res = valid.validate_receipt();
    let valid_zero_res = valid_zero.validate_receipt();
    let valid_form = valid.form_descriptor();
    let extra_zero_res = extra_zero_slice.validate_receipt();
    let oversized_len_res = oversized_len.validate_receipt();
    let empty_slices_res = empty_slices.validate_receipt();
    let oversized_slices_res = oversized_slices.validate_receipt();
    let wrong_outboard_form_res = wrong_outboard_form.validate_receipt();
    let wrong_outboard_len_res = wrong_outboard_len.validate_receipt();
    let malformed_outboard_res = malformed_outboard_bundle.validate_receipt();
    let wrong_slice_form_res = wrong_slice_form.validate_receipt();
    let malformed_slice_res = malformed_slice_bundle.validate_receipt();
    let wrong_slice_len_res = wrong_slice_len.validate_receipt();
    let non_contiguous_res = non_contiguous.validate_receipt();
    let incomplete_res = incomplete.validate_receipt();

    // Assert
    assert_eq!(valid_res, Ok(()));
    assert_eq!(valid_zero_res, Ok(()));
    assert_eq!(
        valid_form,
        CasServedArtifactFormDescriptor {
            root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
            symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        }
    );
    assert_eq!(
        extra_zero_res,
        Err(CasPortValidationError::NonContiguousSliceOffset {
            slice_index: 1,
            expected_offset: 0,
            actual_offset: 0,
        })
    );
    assert_eq!(
        oversized_len_res,
        Err(CasPortValidationError::TarballByteLengthExceedsMaximum {
            actual_bytes: MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1),
            max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
        })
    );
    assert_eq!(
        empty_slices_res,
        Err(CasPortValidationError::EmptyServedSliceStream)
    );
    assert_eq!(
        oversized_slices_res,
        Err(CasPortValidationError::SliceCountExceedsMaximum {
            actual_count: MAX_CAS_COMMIT_SLICE_COUNT.saturating_add(1),
            max_count: MAX_CAS_COMMIT_SLICE_COUNT,
        })
    );
    assert_eq!(
        wrong_outboard_form_res,
        Err(CasPortValidationError::OutboardFormMismatch {
            expected_form: MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            actual_form: MerkleOutboardForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        })
    );
    assert_eq!(
        wrong_outboard_len_res,
        Err(CasPortValidationError::OutboardTotalLengthMismatch {
            expected_total_bytes: 4_096,
            actual_total_bytes: 8_192,
        })
    );
    assert_eq!(
        malformed_outboard_res,
        Err(CasPortValidationError::MerkleCommitment(
            expected_malformed_outboard_err,
        ))
    );
    assert_eq!(
        wrong_slice_form_res,
        Err(CasPortValidationError::VerifiedSliceFormMismatch {
            slice_index: 0,
            expected_form: MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            actual_form: MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        })
    );
    assert_eq!(
        malformed_slice_res,
        Err(CasPortValidationError::MerkleCommitment(
            expected_malformed_slice_err,
        ))
    );
    assert_eq!(
        wrong_slice_len_res,
        Err(CasPortValidationError::SliceTotalLengthMismatch {
            slice_index: 0,
            expected_total_bytes: 4_096,
            actual_total_bytes: 8_192,
        })
    );
    assert_eq!(
        non_contiguous_res,
        Err(CasPortValidationError::NonContiguousSliceOffset {
            slice_index: 1,
            expected_offset: 4_096,
            actual_offset: 4_100,
        })
    );
    assert_eq!(
        incomplete_res,
        Err(CasPortValidationError::IncompleteServedSliceStream {
            declared_total_bytes: 8_192,
            covered_bytes: 4_096,
        })
    );
    Ok(())
} // served_tarball_validate_receipt_enforces_bounds_commitments_and_contiguous_coverage

/// Covers: PR-04, PR-05, PR-06, BRANCH-OUTPUT-PROJECTIONS-AND-SLOT-FORMS, BRANCH-OUTPUT-VALIDATE-FINALIZE-PROVISIONAL-REFUSED, BRANCH-OUTPUT-VALIDATE-PIN-SET-MISMATCH, BRANCH-OUTPUT-VALIDATE-VALID
/// Contract: CasOutput projects operation_kind, settled_fencing_token (Some on mutating arms, None on read-only arms), and canonical CasOutputSlotForms across all eight arms, and validate_receipt refuses provisional FinalizeCommit and pin-set contradictions while admitting all eight valid outputs.
/// Arrange: valid CasOutput values for all eight operations plus provisional FinalizeCommit, PinProject missing project_pin_id, UnpinProject retaining project_pin_id, and PinProject with wrong decoded root.
/// Act: evaluate operation_kind, settled_fencing_token, output_slot_forms, pin_outcome_form, and validate_receipt.
/// Assert: every projection matches expected values, invalid finalize/pin/unpin outcomes return exact errors, and all eight valid outputs pass validate_receipt.
#[test]
fn cas_output_projections_slot_forms_and_receipt_validation_cover_all_eight_arms() {
    // Arrange
    let root_form = CasRootFormDescriptor::CtMerkle512PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let pin_id = build_cas_project_pin_id(Default::default());
    let pin_out = build_cas_pin_project_output(Default::default());
    let unpin_out = build_cas_unpin_project_output(Default::default());
    let token = FencingToken::initial();
    let eviction_form = CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning;
    let valid_outputs: [(
        CasOutput,
        CasOperationKind,
        Option<FencingToken>,
        CasOutputSlotForms,
    ); 8] = [
        (
            CasOutput::CommitArtifact(build_cas_commit_artifact_output(Default::default())),
            CasOperationKind::CommitArtifact,
            Some(token),
            CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::Commit(
                CasCommitOutputFormsParams {
                    root_form,
                    quota_mode: CasQuotaMode::UnboundedRetention,
                    eviction_form,
                    exposes_eviction_warnings: true,
                },
            )),
        ),
        (
            CasOutput::FinalizeCommit(build_cas_finalize_commit_output(Default::default())),
            CasOperationKind::FinalizeCommit,
            Some(token),
            CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::Finalize(
                CasFinalizeOutputFormsParams { root_form },
            )),
        ),
        (
            CasOutput::CompensateCommit(build_cas_compensate_commit_output(Default::default())),
            CasOperationKind::CompensateCommit,
            Some(token),
            CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::Compensate),
        ),
        (
            CasOutput::ServeHit(build_cas_serve_hit_output(Default::default())),
            CasOperationKind::ServeHit,
            None,
            CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::ServeHit(
                CasServeHitOutputFormsParams { root_form },
            )),
        ),
        (
            CasOutput::PinProject(pin_out.clone()),
            CasOperationKind::PinProject,
            Some(token),
            CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::PinOrUnpin(
                CasPinOutputFormsParams {
                    operation: CasPinOperationKind::PinProject,
                    root_form,
                },
            )),
        ),
        (
            CasOutput::UnpinProject(unpin_out.clone()),
            CasOperationKind::UnpinProject,
            Some(token),
            CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::PinOrUnpin(
                CasPinOutputFormsParams {
                    operation: CasPinOperationKind::UnpinProject,
                    root_form,
                },
            )),
        ),
        (
            CasOutput::EnforceQuotaEviction(build_cas_enforce_quota_eviction_output(
                Default::default(),
            )),
            CasOperationKind::EnforceQuotaEviction,
            Some(token),
            CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::EvictOrInspectPolicy(
                CasPolicyOutputFormsParams {
                    operation: CasPolicyOperationKind::EnforceQuotaEviction,
                    quota_mode: CasQuotaMode::UnboundedRetention,
                    eviction_form,
                    exposes_eviction_warnings: true,
                },
            )),
        ),
        (
            CasOutput::InspectCachePolicy(
                build_cas_inspect_cache_policy_output(Default::default()),
            ),
            CasOperationKind::InspectCachePolicy,
            None,
            CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::EvictOrInspectPolicy(
                CasPolicyOutputFormsParams {
                    operation: CasPolicyOperationKind::InspectCachePolicy,
                    quota_mode: CasQuotaMode::UnboundedRetention,
                    eviction_form,
                    exposes_eviction_warnings: true,
                },
            )),
        ),
    ];
    let provisional_finalize = CasOutput::FinalizeCommit(build_cas_finalize_commit_output(
        CasFinalizeCommitOutputOverrides {
            committed_artifact: Some(build_cas_committed_artifact(
                CasCommittedArtifactOverrides {
                    commit_visibility: Some(CasCommitVisibility::ProvisionalAwaitingFinalizer),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    ));
    let pin_missing_self =
        CasOutput::PinProject(build_cas_pin_project_output(CasPinProjectOutputOverrides {
            project_pin_id: Some(pin_id),
            resolving_projects: Some(BTreeSet::new()),
            ..Default::default()
        }));
    let unpin_retaining_self = CasOutput::UnpinProject(build_cas_unpin_project_output(
        CasUnpinProjectOutputOverrides {
            project_pin_id: Some(pin_id),
            resolving_projects: Some(BTreeSet::from([pin_id])),
            ..Default::default()
        },
    ));
    let wrong_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x7E_u8; 64]),
    })
    .into_merkle_root();
    let pin_wrong_root =
        CasOutput::PinProject(build_cas_pin_project_output(CasPinProjectOutputOverrides {
            committed_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: Some(MerkleRootView::PlaintextPublic { root: wrong_root }),
                },
            )),
            ..Default::default()
        }));

    // Act
    let pin_outcome_form = pin_out.pin_outcome_form();
    let unpin_outcome_form = unpin_out.pin_outcome_form();
    let valid_observations: Vec<_> = valid_outputs
        .into_iter()
        .map(|(output, expected_kind, expected_token, expected_slots)| {
            (
                output.operation_kind(),
                output.settled_fencing_token(),
                output.output_slot_forms(),
                output.validate_receipt(),
                expected_kind,
                expected_token,
                expected_slots,
            )
        })
        .collect();
    let provisional_res = provisional_finalize.validate_receipt();
    let pin_missing_res = pin_missing_self.validate_receipt();
    let unpin_retaining_res = unpin_retaining_self.validate_receipt();
    let pin_wrong_root_res = pin_wrong_root.validate_receipt();

    // Assert
    assert_eq!(
        pin_outcome_form,
        CasPinOutcomeFormDescriptor {
            root_form,
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
        }
    );
    assert_eq!(
        unpin_outcome_form,
        CasPinOutcomeFormDescriptor {
            root_form,
            pin_form: CasPinFormDescriptor::LiveProjectUnpin,
        }
    );
    for (
        actual_kind,
        actual_token,
        actual_slots,
        validated,
        expected_kind,
        expected_token,
        expected_slots,
    ) in valid_observations
    {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(actual_token, expected_token);
        assert_eq!(actual_slots, expected_slots);
        assert_eq!(validated, Ok(()));
    }
    assert_eq!(
        provisional_res,
        Err(CasPortValidationError::FinalizedCommitRemainsProvisional)
    );
    assert_eq!(
        pin_missing_res,
        Err(
            CasPortValidationError::PinnedProjectMissingFromResolvingSet {
                project_pin_id: pin_id,
            }
        )
    );
    assert_eq!(
        unpin_retaining_res,
        Err(
            CasPortValidationError::UnpinnedProjectStillPresentInResolvingSet {
                project_pin_id: pin_id,
            }
        )
    );
    assert_eq!(
        pin_wrong_root_res,
        Err(
            CasPortValidationError::DecodedRootDoesNotMatchVerifiedRoot {
                expected_root: Box::new(build_ct_merkle_512_root(Default::default())),
                actual_root: Box::new(wrong_root),
            }
        )
    );
} // cas_output_projections_slot_forms_and_receipt_validation_cover_all_eight_arms
