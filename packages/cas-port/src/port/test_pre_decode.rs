//! Unit tests for `CasCommitArtifactInput::projected_verified_slice_form`, `CasInput` slot-form projections, and `CasInput::verify_pre_decode_receipt` in [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProductConstructorParamsOverrides,
    MerkleVerifiedSliceViewOverrides, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};

use crate::declaration::{
    CasCommitProvenanceForm, CasInputSlotForms, CasInputSlotName, CasOperationKind,
    CasPinFormDescriptor, build_cas_project_pin_id,
};
use crate::error::CasTicketEligibleRefusalDetail;

use super::interface::{CasOperationInput, MAX_CAS_COMMIT_SLICE_COUNT};
use super::mock::{
    CasCommitArtifactInputOverrides, CasInputOverrides, CasPinProjectInputOverrides,
    CasProjectPinSlotOverrides, CasUnpinProjectInputOverrides,
    CasVerifyPreDecodeReceiptParamsOverrides, build_cas_commit_artifact_input,
    build_cas_compensate_commit_input, build_cas_enforce_quota_eviction_input,
    build_cas_finalize_commit_input, build_cas_input, build_cas_inspect_cache_policy_input,
    build_cas_pin_project_input, build_cas_project_pin_slot, build_cas_serve_hit_input,
    build_cas_unpin_project_input, build_cas_verify_pre_decode_receipt_params,
};

/// Covers: PR-04, PR-05, PR-06, BRANCH-COMMIT-SLICE-FORM-EMPTY, BRANCH-COMMIT-SLICE-FORM-UNIFORM, BRANCH-COMMIT-SLICE-FORM-HETEROGENEOUS-SURFACES-OFFENDING, BRANCH-INPUT-SLOT-FORMS-PROJECTION
/// Contract: CasCommitArtifactInput::projected_verified_slice_form returns None when empty, uniform PlaintextPublic when all slices align, and the first offending slice form on heterogeneity; CasInput projects operation_kind, single_use_ticket_form, and all six CasInputSlotForms across all eight operations.
/// Arrange: empty, uniform, and heterogeneous CasCommitArtifactInput vectors, plus CasInput fixtures covering all eight CasOperationInput variants with and without a PublicUnscoped SingleUseWrapper.
/// Act: evaluate projected_verified_slice_form, operation_kind, single_use_ticket_form, and input_slot_forms.
/// Assert: slice-form projections handle empty/uniform/heterogeneous cases accurately and every CasOperationInput arm populates its exact active slots.
#[test]
fn commit_slice_form_and_input_slot_form_projections_cover_all_eight_operations() {
    // Arrange
    let empty_commit = build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
        tarball_slices: Some(Vec::new()),
        ..Default::default()
    });
    let uniform_commit = build_cas_commit_artifact_input(Default::default());
    let leading_valid = build_merkle_verified_slice_product(Default::default());
    let offending_form = MerkleVerifiedSliceForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let offending_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(offending_form),
            view: None,
        });
    let heterogeneous_commit = build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
        tarball_slices: Some(vec![leading_valid, offending_slice]),
        ..Default::default()
    });
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let public_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: None,
        });
    let commit_with_ticket = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(uniform_commit.clone())),
        single_use_ticket: Some(Some(public_ticket)),
    });
    let ops: [(CasOperationInput, CasOperationKind, bool, bool, bool); 8] = [
        (
            CasOperationInput::CommitArtifact(uniform_commit.clone()),
            CasOperationKind::CommitArtifact,
            true,
            true,
            true,
        ),
        (
            CasOperationInput::FinalizeCommit(build_cas_finalize_commit_input(Default::default())),
            CasOperationKind::FinalizeCommit,
            true,
            false,
            false,
        ),
        (
            CasOperationInput::CompensateCommit(build_cas_compensate_commit_input(
                Default::default(),
            )),
            CasOperationKind::CompensateCommit,
            true,
            false,
            false,
        ),
        (
            CasOperationInput::ServeHit(build_cas_serve_hit_input(Default::default())),
            CasOperationKind::ServeHit,
            true,
            false,
            false,
        ),
        (
            CasOperationInput::PinProject(build_cas_pin_project_input(Default::default())),
            CasOperationKind::PinProject,
            true,
            false,
            true,
        ),
        (
            CasOperationInput::UnpinProject(build_cas_unpin_project_input(Default::default())),
            CasOperationKind::UnpinProject,
            true,
            false,
            true,
        ),
        (
            CasOperationInput::EnforceQuotaEviction(build_cas_enforce_quota_eviction_input(
                Default::default(),
            )),
            CasOperationKind::EnforceQuotaEviction,
            false,
            false,
            false,
        ),
        (
            CasOperationInput::InspectCachePolicy(build_cas_inspect_cache_policy_input(
                Default::default(),
            )),
            CasOperationKind::InspectCachePolicy,
            false,
            false,
            false,
        ),
    ];

    // Act
    let empty_form = empty_commit.projected_verified_slice_form();
    let uniform_form = uniform_commit.projected_verified_slice_form();
    let heterogeneous_form = heterogeneous_commit.projected_verified_slice_form();
    let commit_kind = commit_with_ticket.operation_kind();
    let commit_ticket_form = commit_with_ticket.single_use_ticket_form();
    let ticket_slots = commit_with_ticket.input_slot_forms();
    let projected_ops: Vec<_> = ops
        .into_iter()
        .map(
            |(op_input, expected_kind, has_root, has_commit_slots, has_pin)| {
                let input = build_cas_input(CasInputOverrides {
                    operation_input: Some(op_input),
                    single_use_ticket: Some(None),
                });
                (
                    input.operation_kind(),
                    input.single_use_ticket_form(),
                    input.input_slot_forms(),
                    expected_kind,
                    has_root,
                    has_commit_slots,
                    has_pin,
                )
            },
        )
        .collect();

    // Assert
    assert_eq!(empty_form, None);
    assert_eq!(
        uniform_form,
        Some(MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
    );
    assert_eq!(heterogeneous_form, Some(offending_form));
    assert_eq!(commit_kind, CasOperationKind::CommitArtifact);
    assert_eq!(commit_ticket_form, Some(ticket_form));
    assert_eq!(ticket_slots.single_use_ticket_form, Some(ticket_form));
    assert_eq!(
        ticket_slots.target_root_form,
        Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
    );
    assert_eq!(
        ticket_slots.tarball_outboard_form,
        Some(MerkleOutboardForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
    );
    for (actual_kind, actual_ticket, slots, expected_kind, has_root, has_commit_slots, has_pin) in
        projected_ops
    {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(actual_ticket, None);
        assert_eq!(slots.target_root_form.is_some(), has_root);
        assert_eq!(slots.tarball_outboard_form.is_some(), has_commit_slots);
        assert_eq!(
            slots.tarball_verified_slice_form.is_some(),
            has_commit_slots
        );
        assert_eq!(slots.commit_provenance_form.is_some(), has_commit_slots);
        assert_eq!(slots.project_pin_form.is_some(), has_pin);
        assert_eq!(slots.single_use_ticket_form, None);
    }
} // commit_slice_form_and_input_slot_form_projections_cover_all_eight_operations

/// Covers: PR-04, PR-05, PR-06, BRANCH-PRE-DECODE-OPERATION-MISMATCH, BRANCH-PRE-DECODE-SECRET-SINGLE-USE-FORBIDDEN, BRANCH-PRE-DECODE-COMMIT-SLICE-COUNT-OUT-OF-BOUNDS, BRANCH-PRE-DECODE-PIN-SLOT-INVALID, BRANCH-PRE-DECODE-VALID
/// Contract: CasInput::verify_pre_decode_receipt refuses operation mismatches with discriminating expected_slot, refuses all three secret SingleUseWrapper scopes, refuses empty and over-MAX_CAS_COMMIT_SLICE_COUNT commit slices, refuses malformed or wrong-operation pin slots, and admits valid inputs without consuming self.
/// Arrange: invalid inputs for every refusal branch plus valid CommitArtifact, PinProject, and UnpinProject inputs.
/// Act: evaluate verify_pre_decode_receipt across every fixture.
/// Assert: each refusal returns its exact CasTicketEligibleRefusalDetail and every valid input returns Ok with its independently stated CasInputSlotForms.
#[test]
fn verify_pre_decode_receipt_enforces_operation_secret_slice_bounds_and_pin_invariants() {
    // Arrange
    let mismatch_expectations: [(CasOperationKind, CasInputSlotName); 8] = [
        (
            CasOperationKind::CommitArtifact,
            CasInputSlotName::TargetRoot,
        ),
        (
            CasOperationKind::FinalizeCommit,
            CasInputSlotName::TargetRoot,
        ),
        (
            CasOperationKind::CompensateCommit,
            CasInputSlotName::TargetRoot,
        ),
        (CasOperationKind::ServeHit, CasInputSlotName::TargetRoot),
        (CasOperationKind::PinProject, CasInputSlotName::ProjectPin),
        (CasOperationKind::UnpinProject, CasInputSlotName::ProjectPin),
        (
            CasOperationKind::EnforceQuotaEviction,
            CasInputSlotName::SingleUseTicket,
        ),
        (
            CasOperationKind::InspectCachePolicy,
            CasInputSlotName::SingleUseTicket,
        ),
    ];
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 16,
    };
    let secret_descriptors = [
        SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseFormDescriptor::EntitlementScoped { secret_form },
    ];
    let empty_slices_input = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                tarball_slices: Some(Vec::new()),
                ..Default::default()
            }),
        )),
        single_use_ticket: Some(None),
    });
    let tiny_zero_slice =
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
    let oversized_slices_input = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                tarball_slices: Some(vec![
                    tiny_zero_slice;
                    MAX_CAS_COMMIT_SLICE_COUNT.saturating_add(1)
                ]),
                ..Default::default()
            }),
        )),
        single_use_ticket: Some(None),
    });
    let pin_id = build_cas_project_pin_id(Default::default());
    let commit_unpin_slot = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                pin_slot: Some(build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                    pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
                    project_pin_id: Some(Some(pin_id)),
                })),
                ..Default::default()
            }),
        )),
        single_use_ticket: Some(None),
    });
    let pin_with_unpinned = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::PinProject(build_cas_pin_project_input(
            CasPinProjectInputOverrides {
                pin_slot: Some(build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                    pin_form: Some(CasPinFormDescriptor::Unpinned),
                    project_pin_id: Some(None),
                })),
                ..Default::default()
            },
        ))),
        single_use_ticket: Some(None),
    });
    let unpin_missing_id = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::UnpinProject(
            build_cas_unpin_project_input(CasUnpinProjectInputOverrides {
                pin_slot: Some(build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                    pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
                    project_pin_id: Some(None),
                })),
                ..Default::default()
            }),
        )),
        single_use_ticket: Some(None),
    });
    let valid_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let valid_commit = build_cas_input(CasInputOverrides {
        operation_input: None,
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(valid_ticket_form),
                material: None,
            },
        ))),
    });
    let valid_pin = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::PinProject(build_cas_pin_project_input(
            Default::default(),
        ))),
        single_use_ticket: Some(None),
    });
    let valid_unpin = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::UnpinProject(
            build_cas_unpin_project_input(Default::default()),
        )),
        single_use_ticket: Some(None),
    });

    // Act
    let mismatch_results: Vec<_> = mismatch_expectations
        .into_iter()
        .map(|(expected_operation, expected_slot)| {
            let wrong_input = if expected_operation == CasOperationKind::InspectCachePolicy {
                build_cas_input(CasInputOverrides {
                    operation_input: Some(CasOperationInput::ServeHit(build_cas_serve_hit_input(
                        Default::default(),
                    ))),
                    single_use_ticket: Some(None),
                })
            } else {
                build_cas_input(CasInputOverrides {
                    operation_input: Some(CasOperationInput::InspectCachePolicy(
                        build_cas_inspect_cache_policy_input(Default::default()),
                    )),
                    single_use_ticket: Some(None),
                })
            };
            let result =
                wrong_input.verify_pre_decode_receipt(build_cas_verify_pre_decode_receipt_params(
                    CasVerifyPreDecodeReceiptParamsOverrides {
                        expected_operation: Some(expected_operation),
                    },
                ));
            (result, expected_slot)
        })
        .collect();
    let secret_results: Vec<_> = secret_descriptors
        .into_iter()
        .map(|desc| {
            let secret_ticket =
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(desc),
                    material: None,
                });
            let secret_input = build_cas_input(CasInputOverrides {
                operation_input: Some(CasOperationInput::InspectCachePolicy(
                    build_cas_inspect_cache_policy_input(Default::default()),
                )),
                single_use_ticket: Some(Some(secret_ticket)),
            });
            secret_input.verify_pre_decode_receipt(build_cas_verify_pre_decode_receipt_params(
                CasVerifyPreDecodeReceiptParamsOverrides {
                    expected_operation: Some(CasOperationKind::InspectCachePolicy),
                },
            ))
        })
        .collect();
    let commit_params = build_cas_verify_pre_decode_receipt_params(Default::default());
    let pin_params =
        build_cas_verify_pre_decode_receipt_params(CasVerifyPreDecodeReceiptParamsOverrides {
            expected_operation: Some(CasOperationKind::PinProject),
        });
    let unpin_params =
        build_cas_verify_pre_decode_receipt_params(CasVerifyPreDecodeReceiptParamsOverrides {
            expected_operation: Some(CasOperationKind::UnpinProject),
        });
    let empty_res = empty_slices_input.verify_pre_decode_receipt(commit_params);
    let oversized_res = oversized_slices_input.verify_pre_decode_receipt(commit_params);
    let commit_unpin_res = commit_unpin_slot.verify_pre_decode_receipt(commit_params);
    let pin_unpinned_res = pin_with_unpinned.verify_pre_decode_receipt(pin_params);
    let unpin_missing_res = unpin_missing_id.verify_pre_decode_receipt(unpin_params);
    let valid_commit_res = valid_commit.verify_pre_decode_receipt(commit_params);
    let valid_pin_res = valid_pin.verify_pre_decode_receipt(pin_params);
    let valid_unpin_res = valid_unpin.verify_pre_decode_receipt(unpin_params);

    // Assert
    for (result, expected_slot) in mismatch_results {
        assert_eq!(
            result,
            Err(Box::new(
                CasTicketEligibleRefusalDetail::ReceiptFormRefusal { expected_slot }
            ))
        );
    }
    for result in secret_results {
        assert_eq!(
            result,
            Err(Box::new(
                CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
                    secret_form,
                }
            ))
        );
    }
    assert_eq!(
        empty_res,
        Err(Box::new(
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TarballVerifiedSlice,
            }
        ))
    );
    assert_eq!(
        oversized_res,
        Err(Box::new(
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TarballVerifiedSlice,
            }
        ))
    );
    assert_eq!(
        commit_unpin_res,
        Err(Box::new(
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::ProjectPin,
            }
        ))
    );
    assert_eq!(
        pin_unpinned_res,
        Err(Box::new(
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::ProjectPin,
            }
        ))
    );
    assert_eq!(
        unpin_missing_res,
        Err(Box::new(
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::ProjectPin,
            }
        ))
    );
    let plain_root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    assert_eq!(
        valid_commit_res,
        Ok(CasInputSlotForms {
            target_root_form: Some(plain_root_form),
            tarball_outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            tarball_verified_slice_form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            commit_provenance_form: Some(CasCommitProvenanceForm::PublicUpstreamIngest),
            project_pin_form: Some(CasPinFormDescriptor::Unpinned),
            single_use_ticket_form: Some(valid_ticket_form),
        })
    );
    assert_eq!(
        valid_pin_res,
        Ok(CasInputSlotForms {
            target_root_form: Some(plain_root_form),
            tarball_outboard_form: None,
            tarball_verified_slice_form: None,
            commit_provenance_form: None,
            project_pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
            single_use_ticket_form: None,
        })
    );
    assert_eq!(
        valid_unpin_res,
        Ok(CasInputSlotForms {
            target_root_form: Some(plain_root_form),
            tarball_outboard_form: None,
            tarball_verified_slice_form: None,
            commit_provenance_form: None,
            project_pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
            single_use_ticket_form: None,
        })
    );
} // verify_pre_decode_receipt_enforces_operation_secret_slice_bounds_and_pin_invariants
