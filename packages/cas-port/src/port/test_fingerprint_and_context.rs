//! Unit tests for `CasInput::input_fingerprint` in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    arb_malformed_merkle_root_product, build_merkle_outboard_product, build_merkle_outboard_view,
    build_merkle_root_product, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};

use crate::declaration::{
    CasDeclarationError, CasOperationKind, CasPinFormDescriptor, CasStagePlanParamsOverrides,
    build_cas_stage_plan_params,
};

use super::interface::{
    CasCommitProvenanceInput, CasOperationInput, CasPortValidationError,
    MAX_CAS_COMMIT_SLICE_COUNT, MAX_CAS_PORT_DIGEST_CHUNK_BYTES,
    MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES,
};
use super::mock::{
    CasCommitArtifactInputOverrides, CasEnforceQuotaEvictionInputOverrides,
    CasInputFingerprintParamsOverrides, CasInputOverrides, CasProjectPinSlotOverrides,
    build_cas_commit_artifact_input, build_cas_enforce_quota_eviction_input,
    build_cas_finalize_commit_input, build_cas_input, build_cas_input_fingerprint_params,
    build_cas_inspect_cache_policy_input, build_cas_pin_project_input, build_cas_project_pin_slot,
    build_cas_serve_hit_input, build_cas_unpin_project_input,
};

fn sample_strategy<S: Strategy>(strategy: S) -> Result<S::Value, String> {
    let mut runner = TestRunner::deterministic();
    strategy
        .new_tree(&mut runner)
        .map(|tree| tree.current())
        .map_err(|reason| reason.to_string())
}

/// Covers: PR-04, PR-05, BRANCH-INPUT-FINGERPRINT-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-INPUT-FINGERPRINT-OPERATION-MISMATCH, BRANCH-INPUT-FINGERPRINT-PLAN-FINGERPRINT-ERROR, BRANCH-INPUT-FINGERPRINT-SLICE-COUNT-EXCEEDS-MAXIMUM, BRANCH-INPUT-FINGERPRINT-PRODUCT-OR-WRAPPER-ERROR
/// Contract: CasInput::input_fingerprint refuses oversized caller context, operation mismatches, plan-fingerprint errors (secret ticket or empty digest key), oversized commit slice vectors, and non-PlaintextPublic or malformed product encodings without leaking secret bytes.
/// Arrange: CommitArtifact and ServeHit inputs targeting each refusal path alongside malformed MerkleRootProduct sampled from arb_malformed_merkle_root_product.
/// Act: invoke input_fingerprint across every invalid case.
/// Assert: each case returns its exact CasPortValidationError variant and preserves upstream Declaration/SecretWrapper/MerkleCommitment errors unchanged.
#[test]
fn input_fingerprint_refuses_context_operation_plan_slice_count_and_product_errors()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let secret_key = build_secret_wrapper(Default::default());
    let commit_plan = build_cas_stage_plan_params(Default::default());
    let serve_plan = build_cas_stage_plan_params(CasStagePlanParamsOverrides {
        operation: Some(CasOperationKind::ServeHit),
        requested_finality: Some(None),
        finalizer_wired: Some(false),
        compensation_wired: Some(false),
        declared_tarball_byte_ceiling: Some(None),
        ..Default::default()
    });
    let commit_input = build_cas_input(Default::default());
    let oversized_context = vec![0xAB_u8; MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES.saturating_add(1)];
    let secret_ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 16,
        },
    };
    let secret_ticket_input = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::ServeHit(build_cas_serve_hit_input(
            Default::default(),
        ))),
        single_use_ticket: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_ticket_form),
                material: None,
            },
        ))),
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
    let oversized_slice_input = build_cas_input(CasInputOverrides {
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
    let ciphertext_root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let non_public_root_input = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::ServeHit(build_cas_serve_hit_input(
            super::mock::CasServeHitInputOverrides {
                target_root: Some(build_merkle_root_product(
                    MerkleRootProductConstructorParamsOverrides {
                        form: Some(ciphertext_root_form),
                        view: None,
                    },
                )),
            },
        ))),
        single_use_ticket: Some(None),
    });
    let accepted_plain_root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let malformed_root =
        sample_strategy(arb_malformed_merkle_root_product(accepted_plain_root_form))?;
    let expected_malformed_root_err = malformed_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: accepted_plain_root_form,
        })
        .expect_err("malformed generator emits invalid root encoding");
    let malformed_root_input = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::ServeHit(build_cas_serve_hit_input(
            super::mock::CasServeHitInputOverrides {
                target_root: Some(malformed_root),
            },
        ))),
        single_use_ticket: Some(None),
    });

    // Act
    let context_err = commit_input.input_fingerprint(build_cas_input_fingerprint_params(
        &commit_plan,
        &secret_key,
        CasInputFingerprintParamsOverrides {
            caller_context: Some(&oversized_context),
            ..Default::default()
        },
    ));
    let op_err = commit_input.input_fingerprint(build_cas_input_fingerprint_params(
        &serve_plan,
        &secret_key,
        Default::default(),
    ));
    let secret_ticket_err = secret_ticket_input.input_fingerprint(
        build_cas_input_fingerprint_params(&serve_plan, &secret_key, Default::default()),
    );
    let empty_key_err = commit_input.input_fingerprint(build_cas_input_fingerprint_params(
        &commit_plan,
        &secret_key,
        CasInputFingerprintParamsOverrides {
            digest_key: Some(b""),
            ..Default::default()
        },
    ));
    let slice_count_err = oversized_slice_input.input_fingerprint(
        build_cas_input_fingerprint_params(&commit_plan, &secret_key, Default::default()),
    );
    let non_public_err = non_public_root_input.input_fingerprint(
        build_cas_input_fingerprint_params(&serve_plan, &secret_key, Default::default()),
    );
    let malformed_err = malformed_root_input.input_fingerprint(build_cas_input_fingerprint_params(
        &serve_plan,
        &secret_key,
        Default::default(),
    ));

    // Assert
    assert_eq!(
        context_err,
        Err(CasPortValidationError::FingerprintContextExceedsMaximum {
            actual_byte_length: MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES.saturating_add(1),
            max_byte_length: MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        op_err,
        Err(CasPortValidationError::OperationKindMismatch {
            expected_operation: CasOperationKind::ServeHit,
            actual_operation: CasOperationKind::CommitArtifact,
        })
    );
    assert_eq!(
        secret_ticket_err,
        Err(CasPortValidationError::Declaration(
            CasDeclarationError::SecretSingleUseFormForbiddenInCas {
                actual_form: secret_ticket_form,
            },
        ))
    );
    assert_eq!(
        empty_key_err,
        Err(CasPortValidationError::Declaration(
            CasDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        ))
    );
    assert_eq!(
        slice_count_err,
        Err(CasPortValidationError::SliceCountExceedsMaximum {
            actual_count: MAX_CAS_COMMIT_SLICE_COUNT.saturating_add(1),
            max_count: MAX_CAS_COMMIT_SLICE_COUNT,
        })
    );
    assert_eq!(
        non_public_err,
        Err(CasPortValidationError::Declaration(
            CasDeclarationError::NonPlaintextPublicCtMerkle512RootForm {
                actual_form: ciphertext_root_form,
            },
        ))
    );
    assert_eq!(
        malformed_err,
        Err(CasPortValidationError::MerkleCommitment(
            expected_malformed_root_err,
        ))
    );
    Ok(())
} // input_fingerprint_refuses_context_operation_plan_slice_count_and_product_errors

/// Covers: PR-04, PR-05, PR-06, BRANCH-INPUT-FINGERPRINT-SUCCESS
/// Contract: CasInput::input_fingerprint computes a deterministic 64-byte KMAC256 InputFingerprint across chunked multi-chunk (>32 KiB) CommitArtifact buffers, AuthorizedCiphertextDecryption DeploymentId, optional PublicUnscoped SingleUseWrapper, and every remaining operation kind, sensitive to payload changes.
/// Arrange: valid CommitArtifact with a 40 KiB slice exercising multi-chunk sponge chaining, AuthorizedCiphertextDecryption provenance, and a PublicUnscoped ticket, plus a second CommitArtifact with mutated slice bytes and valid inputs for FinalizeCommit, PinProject, UnpinProject, EnforceQuotaEviction, and InspectCachePolicy.
/// Act: compute input_fingerprint twice on identical CommitArtifact inputs and once each on altered slice bytes, altered deployment ID, altered ticket bytes, and every other operation kind.
/// Assert: identical inputs yield identical InputFingerprint while any change to slice bytes, provenance deployment ID, ticket bytes, or headroom yields a distinct InputFingerprint.
#[test]
fn input_fingerprint_is_deterministic_and_sensitive_across_chunked_commits_and_operations()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let secret_key = build_secret_wrapper(Default::default());
    let commit_plan = build_cas_stage_plan_params(Default::default());
    let multi_chunk_len = MAX_CAS_PORT_DIGEST_CHUNK_BYTES.saturating_add(8_192);
    let multi_chunk_len_u64 = u64::try_from(multi_chunk_len)?;
    let outboard = build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
        form: None,
        view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
            total_byte_length: Some(multi_chunk_len_u64),
            ..Default::default()
        })),
    });
    let slice_a =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: None,
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(multi_chunk_len_u64),
                    slice_start: Some(0),
                    slice_bytes: Some(vec![0x41_u8; multi_chunk_len]),
                    ..Default::default()
                },
            )),
        });
    let slice_b =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: None,
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(multi_chunk_len_u64),
                    slice_start: Some(0),
                    slice_bytes: Some(vec![0x42_u8; multi_chunk_len]),
                    ..Default::default()
                },
            )),
        });
    let deployment_a = build_deployment_id(Default::default());
    let deployment_b = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x77_u8; 64]),
        })),
    });
    let ticket_a = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: None,
        material: Some(SingleUseMaterial::Public(vec![0x10_u8; 16])),
    });
    let ticket_b = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: None,
        material: Some(SingleUseMaterial::Public(vec![0x20_u8; 16])),
    });
    let commit_a = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                tarball_outboard: Some(outboard.clone()),
                tarball_slices: Some(vec![slice_a.clone()]),
                commit_provenance: Some(CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                    deployment_id: deployment_a.clone(),
                    reauthorizable_after_eviction: false,
                }),
                pin_slot: Some(build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                    pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
                    project_pin_id: None,
                })),
                ..Default::default()
            }),
        )),
        single_use_ticket: Some(Some(ticket_a)),
    });
    let commit_diff_slice = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                tarball_outboard: Some(outboard.clone()),
                tarball_slices: Some(vec![slice_b]),
                commit_provenance: Some(CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                    deployment_id: deployment_a,
                    reauthorizable_after_eviction: false,
                }),
                pin_slot: Some(build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                    pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
                    project_pin_id: None,
                })),
                ..Default::default()
            }),
        )),
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x10_u8; 16])),
            },
        ))),
    });
    let commit_diff_deployment = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                tarball_outboard: Some(outboard.clone()),
                tarball_slices: Some(vec![slice_a.clone()]),
                commit_provenance: Some(CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                    deployment_id: deployment_b,
                    reauthorizable_after_eviction: false,
                }),
                pin_slot: Some(build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                    pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
                    project_pin_id: None,
                })),
                ..Default::default()
            }),
        )),
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x10_u8; 16])),
            },
        ))),
    });
    let commit_diff_ticket = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                tarball_outboard: Some(outboard),
                tarball_slices: Some(vec![slice_a]),
                commit_provenance: Some(CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                    deployment_id: build_deployment_id(Default::default()),
                    reauthorizable_after_eviction: false,
                }),
                pin_slot: Some(build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                    pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
                    project_pin_id: None,
                })),
                ..Default::default()
            }),
        )),
        single_use_ticket: Some(Some(ticket_b)),
    });
    let evict_plan = build_cas_stage_plan_params(CasStagePlanParamsOverrides {
        operation: Some(CasOperationKind::EnforceQuotaEviction),
        ..Default::default()
    });
    let evict_a = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::EnforceQuotaEviction(
            build_cas_enforce_quota_eviction_input(CasEnforceQuotaEvictionInputOverrides {
                required_headroom_bytes: Some(4_096),
            }),
        )),
        single_use_ticket: Some(None),
    });
    let evict_b = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::EnforceQuotaEviction(
            build_cas_enforce_quota_eviction_input(CasEnforceQuotaEvictionInputOverrides {
                required_headroom_bytes: Some(8_192),
            }),
        )),
        single_use_ticket: Some(None),
    });
    let other_ops = [
        (
            CasOperationKind::FinalizeCommit,
            CasOperationInput::FinalizeCommit(build_cas_finalize_commit_input(Default::default())),
        ),
        (
            CasOperationKind::PinProject,
            CasOperationInput::PinProject(build_cas_pin_project_input(Default::default())),
        ),
        (
            CasOperationKind::UnpinProject,
            CasOperationInput::UnpinProject(build_cas_unpin_project_input(Default::default())),
        ),
        (
            CasOperationKind::InspectCachePolicy,
            CasOperationInput::InspectCachePolicy(build_cas_inspect_cache_policy_input(
                Default::default(),
            )),
        ),
    ];

    // Act
    let fp_params =
        build_cas_input_fingerprint_params(&commit_plan, &secret_key, Default::default());
    let fp_a1 = commit_a.input_fingerprint(fp_params)?;
    let fp_a2 = commit_a.input_fingerprint(fp_params)?;
    let fp_diff_slice = commit_diff_slice.input_fingerprint(fp_params)?;
    let fp_diff_dep = commit_diff_deployment.input_fingerprint(fp_params)?;
    let fp_diff_ticket = commit_diff_ticket.input_fingerprint(fp_params)?;
    let fp_evict_a = evict_a.input_fingerprint(build_cas_input_fingerprint_params(
        &evict_plan,
        &secret_key,
        Default::default(),
    ))?;
    let fp_evict_b = evict_b.input_fingerprint(build_cas_input_fingerprint_params(
        &evict_plan,
        &secret_key,
        Default::default(),
    ))?;

    // Assert
    assert_eq!(fp_a1, fp_a2);
    assert_ne!(fp_a1, fp_diff_slice);
    assert_ne!(fp_a1, fp_diff_dep);
    assert_ne!(fp_a1, fp_diff_ticket);
    assert_ne!(fp_evict_a, fp_evict_b);
    for (op_kind, op_input) in other_ops {
        let plan = build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(op_kind),
            ..Default::default()
        });
        let input = build_cas_input(CasInputOverrides {
            operation_input: Some(op_input),
            single_use_ticket: Some(None),
        });
        let fp = input.input_fingerprint(build_cas_input_fingerprint_params(
            &plan,
            &secret_key,
            Default::default(),
        ))?;
        assert_ne!(fp, fp_a1);
    }
    Ok(())
} // input_fingerprint_is_deterministic_and_sensitive_across_chunked_commits_and_operations
