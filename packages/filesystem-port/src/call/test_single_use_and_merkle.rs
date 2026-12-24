//! Unit tests for [`super::call_filesystem`] single-use token receipt/value checks and `MerkleRootProduct` receipt and content-addressed root agreement checks.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{build_fencing_token, build_stage_idempotency_key};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParamsOverrides, DeploymentIdViewOverrides, DeploymentIdentityError,
    PrincipalIdFormDescriptor, SingleUseDeploymentIdConstructorParamsOverrides,
    arb_malformed_single_use_deployment_id, build_deployment_id,
    build_deployment_id_receipt_params, build_deployment_id_view, build_principal_id,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleCommitmentError, MerkleObjectRole, MerkleRootConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, arb_malformed_merkle_root_product,
    build_decode_merkle_root_params, build_merkle_root, build_merkle_root_product,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, ContentShardingLayout,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemRecoveredInputsOverrides, FilesystemStageErrorContextOverrides,
    build_filesystem_error, build_filesystem_recovered_inputs,
    build_filesystem_stage_error_context,
};
use crate::port::{
    ContentAddressedArtifactKind, FilesystemFreshInputOverrides, FilesystemInvocationEnvelope,
    FilesystemPortCallPayloadOverrides, FilesystemSingleUseToken, FilesystemTargetPathOverrides,
    FilesystemTargetPathSpec, FilesystemWritePayloadOverrides, SharedFilesystemPortRef,
    build_filesystem_fresh_input, build_filesystem_port_call_payload, build_filesystem_target_path,
    build_filesystem_write_payload, build_scoped_relative_path,
};

use super::test::poll_ready;
use super::{
    FilesystemCallParamsOverrides, FilesystemCallValidationError, MockFilesystemPortMode,
    MockFilesystemPortOverrides, build_call_filesystem_deps, build_filesystem_call_params,
    build_mock_filesystem_port, call_filesystem,
};

/// Covers: SI-05@v2, BRANCH-CALL-SINGLE-USE-TOKEN-RECEIPT-OR-VALUE-DISAGREEMENT
/// Contract: when a SingleUseDeploymentId fails decode_receipt or disagrees in 64-byte value with the IdentityPartitioned DeploymentId, call_filesystem returns ValueRefusal preserving DeploymentIdentityError or SingleUseDeploymentValueDisagreement and recovers the unconsumed SingleUseDeploymentId by move.
/// Arrange: ConfigurationStore IdentityPartitioned stage plan carrying CanonicalBytes64 deployment partition and SingleUseDeploymentId slot, AdmitMalformedOrMismatchedValue MockFilesystemPort, one malformed SingleUseDeploymentId, and one valid SingleUseDeploymentId disagreeing with the path DeploymentId.
/// Act: invoke call_filesystem on the malformed token payload and on the mismatched 64-byte deployment value payload.
/// Assert: malformed token returns ValueRefusal matching expected outer FilesystemError, downcast DeploymentIdentityError, and recovered SingleUseDeploymentId, and divergent token returns ValueRefusal matching expected outer FilesystemError, SingleUseDeploymentValueDisagreement, and recovered SingleUseDeploymentId.
#[test]
fn call_filesystem_refuses_malformed_or_divergent_single_use_deployment_id_and_recovers_token() {
    // Arrange
    let seed = [0x42_u8; 32];
    let mut runner = TestRunner::new_with_rng(
        Config::with_cases(32),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let mut snapshot_runner = TestRunner::new_with_rng(
        Config::with_cases(32),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let su_dep_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let malformed_strat =
        arb_malformed_single_use_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64);
    let mut chosen_malformed = None;
    let mut chosen_expected_malformed = None;
    for _ in 0..32 {
        let candidate = malformed_strat
            .new_tree(&mut runner)
            .expect("malformed SingleUseDeploymentId tree")
            .current();
        let snapshot_candidate = malformed_strat
            .new_tree(&mut snapshot_runner)
            .expect("snapshot malformed SingleUseDeploymentId tree")
            .current();
        if candidate.single_use_form_descriptor() == su_dep_form {
            chosen_malformed = Some(candidate);
            chosen_expected_malformed = Some(snapshot_candidate);
            break;
        }
    }
    let malformed_su_dep =
        chosen_malformed.expect("strategy produces descriptor-matching malformed token");
    let expected_malformed_su_dep = chosen_expected_malformed
        .expect("identical seed produces matching malformed SingleUseDeploymentId");
    let expected_malformed_su_dep_for_extract = {
        let mut extract_runner = TestRunner::new_with_rng(
            Config::with_cases(32),
            TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
        );
        let mut found = None;
        for _ in 0..32 {
            let candidate = malformed_strat
                .new_tree(&mut extract_runner)
                .expect("extract malformed SingleUseDeploymentId tree")
                .current();
            if candidate.single_use_form_descriptor() == su_dep_form {
                found = Some(candidate);
                break;
            }
        }
        found.expect("identical seed produces matching malformed SingleUseDeploymentId")
    };
    let expected_malformed_identity_error = malformed_su_dep
        .decode_receipt(build_deployment_id_receipt_params(
            DeploymentIdReceiptParamsOverrides {
                accepted_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            },
        ))
        .expect_err("malformed SingleUseDeploymentId must fail decode_receipt");
    let path_form = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        optional_deployment_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        max_relative_depth: 4,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        optional_single_use_input: Some(Some(su_dep_form)),
        ..Default::default()
    });
    let plan_params = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(path_form),
                principal_permission_form: Some(write_form.target_permission()),
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_dep_form)),
                merkle_root_form: Some(None),
            },
        )),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        admitted_path_forms: Some(BTreeSet::from([path_form])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_dep_form])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        mode: Some(MockFilesystemPortMode::AdmitMalformedOrMismatchedValue),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let principal_id = build_principal_id(Default::default());
    let path_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x21_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let target_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::IdentityPartitioned {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            principal_id: principal_id.clone(),
            optional_deployment_id: Some(path_dep),
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });
    let divergent_su =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    let expected_divergent_su_outer =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    let expected_divergent_su_extract =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let malformed_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(target_path.clone()),
                    optional_write_payload: Some(Some(build_filesystem_write_payload(
                        FilesystemWritePayloadOverrides {
                            write_form: Some(write_form),
                            ..Default::default()
                        },
                    ))),
                    optional_single_use_token: Some(Some(
                        FilesystemSingleUseToken::DeploymentAllocation(malformed_su_dep),
                    )),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let divergent_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(target_path),
                    optional_write_payload: Some(Some(build_filesystem_write_payload(
                        FilesystemWritePayloadOverrides {
                            write_form: Some(write_form),
                            ..Default::default()
                        },
                    ))),
                    optional_single_use_token: Some(Some(
                        FilesystemSingleUseToken::DeploymentAllocation(divergent_su),
                    )),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let expected_stage_context =
        build_filesystem_stage_error_context(FilesystemStageErrorContextOverrides {
            holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
            operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
            optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
            optional_idempotency_key: Some(Some(key)),
            optional_fencing_token: Some(Some(token)),
            optional_principal_id: Some(Some(principal_id)),
            ..Default::default()
        });
    let expected_malformed_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(expected_stage_context.clone()),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_malformed_identity_error.clone(),
        ))),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(Vec::new()),
                single_use_deployment_ids: Some(vec![expected_malformed_su_dep]),
                ..Default::default()
            },
        ))),
    });
    let expected_divergent_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(expected_stage_context),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            FilesystemCallValidationError::SingleUseDeploymentValueDisagreement,
        ))),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(Vec::new()),
                single_use_deployment_ids: Some(vec![expected_divergent_su_outer]),
                ..Default::default()
            },
        ))),
    });

    // Act
    let malformed_outcome = poll_ready(call_filesystem(&deps, params, malformed_payload));
    let divergent_outcome = poll_ready(call_filesystem(&deps, params, divergent_payload));

    // Assert
    let malformed_err = malformed_outcome.expect_err("malformed SingleUseDeploymentId must fail");
    assert_eq!(malformed_err, expected_malformed_outer);
    assert_eq!(
        malformed_err.downcast_member_source_ref::<DeploymentIdentityError>(),
        Some(&expected_malformed_identity_error)
    );
    assert_eq!(
        malformed_err
            .into_recovered_inputs()
            .expect("malformed SingleUseDeploymentId recovered")
            .into_parts()
            .single_use_deployment_ids,
        vec![expected_malformed_su_dep_for_extract]
    );

    let divergent_err = divergent_outcome.expect_err("divergent SingleUseDeploymentId must fail");
    assert_eq!(divergent_err, expected_divergent_outer);
    assert_eq!(
        divergent_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&FilesystemCallValidationError::SingleUseDeploymentValueDisagreement)
    );
    let recovered_divergent = divergent_err
        .into_recovered_inputs()
        .expect("divergent SingleUseDeploymentId recovered")
        .into_parts();
    assert_eq!(
        recovered_divergent.single_use_deployment_ids,
        vec![expected_divergent_su_extract]
    );
} // call_filesystem_refuses_malformed_or_divergent_single_use_deployment_id_and_recovers_token

/// Covers: PR-04@v2, BRANCH-CALL-MERKLE-COMMITMENT-RECEIPT-OR-PATH-ROOT-DISAGREEMENT
/// Contract: when MerkleRootProduct fails decode_receipt or decodes to a MerkleRoot differing from a ContentAddressedMerkle target path, call_filesystem returns ValueRefusal preserving MerkleCommitmentError or ContentAddressedMerkleRootDisagreement and recovering unconsumed wrappers.
/// Arrange: PlaintextCasStore ContentAddressedMerkle write stage plan with SingleUseWrapper, AdmitMalformedOrMismatchedValue MockFilesystemPort, one malformed MerkleRootProduct, and one valid MerkleRootProduct whose 64-byte root differs from target_path.
/// Act: invoke call_filesystem on the malformed Merkle product payload and on the root-disagreeing payload.
/// Assert: malformed product returns ValueRefusal matching expected outer FilesystemError, downcast MerkleCommitmentError, and recovered SingleUseWrapper, and disagreeing product returns ValueRefusal matching expected outer FilesystemError, ContentAddressedMerkleRootDisagreement, and recovered SingleUseWrapper.
#[test]
fn call_filesystem_refuses_malformed_or_disagreeing_merkle_root_product_and_recovers_wrappers() {
    // Arrange
    let mut runner = TestRunner::new(Config::with_cases(4));
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let malformed_merkle = arb_malformed_merkle_root_product(merkle_form)
        .new_tree(&mut runner)
        .expect("malformed MerkleRootProduct tree")
        .current();
    let expected_merkle_error = malformed_merkle
        .decode_receipt(build_decode_merkle_root_params(
            DecodeMerkleRootParamsOverrides {
                accepted_form: Some(merkle_form),
            },
        ))
        .expect_err("malformed MerkleRootProduct must fail decode_receipt");
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        optional_single_use_input: Some(Some(su_form)),
        required_merkle_root_form: Some(Some(merkle_form)),
        ..Default::default()
    });
    let finality = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        crash_repetition_policy: Some(FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence),
        ..Default::default()
    });
    let plan_params = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(path_form),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                merkle_root_form: Some(Some(merkle_form)),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(finality)),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        admitted_path_forms: Some(BTreeSet::from([path_form])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        admitted_finality_declarations: Some(BTreeSet::from([finality])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        mode: Some(MockFilesystemPortMode::AdmitMalformedOrMismatchedValue),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let path_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x31_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let other_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x77_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let disagreeing_merkle =
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(merkle_form),
            view: Some(MerkleRootView::PlaintextPublic { root: other_root }),
        });
    let target_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: path_root,
        }),
    });
    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let malformed_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(target_path.clone()),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ),
                    optional_write_payload: Some(Some(build_filesystem_write_payload(
                        FilesystemWritePayloadOverrides {
                            write_form: Some(write_form),
                            ..Default::default()
                        },
                    ))),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
                        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(su_form),
                            material: Some(SingleUseMaterial::Public(vec![0xD4_u8; 16])),
                        }),
                    ))),
                    optional_merkle_root: Some(Some(malformed_merkle)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let disagreeing_payload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(target_path),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ),
                    optional_write_payload: Some(Some(build_filesystem_write_payload(
                        FilesystemWritePayloadOverrides {
                            write_form: Some(write_form),
                            ..Default::default()
                        },
                    ))),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
                        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(su_form),
                            material: Some(SingleUseMaterial::Public(vec![0xE5_u8; 16])),
                        }),
                    ))),
                    optional_merkle_root: Some(Some(disagreeing_merkle)),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let expected_stage_context =
        build_filesystem_stage_error_context(FilesystemStageErrorContextOverrides {
            holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
            operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
            optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
            optional_idempotency_key: Some(Some(key)),
            optional_fencing_token: Some(Some(token)),
            optional_merkle_root: Some(Some(path_root)),
            ..Default::default()
        });
    let expected_malformed_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(expected_stage_context.clone()),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_merkle_error.clone(),
        ))),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Public(vec![0xD4_u8; 16])),
                    },
                )]),
                ..Default::default()
            },
        ))),
    });
    let expected_disagreeing_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(expected_stage_context),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            FilesystemCallValidationError::ContentAddressedMerkleRootDisagreement,
        ))),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Public(vec![0xE5_u8; 16])),
                    },
                )]),
                ..Default::default()
            },
        ))),
    });
    let expected_malformed_wrapper_extract =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0xD4_u8; 16])),
        });
    let expected_disagreeing_wrapper_extract =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0xE5_u8; 16])),
        });

    // Act
    let malformed_outcome = poll_ready(call_filesystem(&deps, params, malformed_payload));
    let disagreeing_outcome = poll_ready(call_filesystem(&deps, params, disagreeing_payload));

    // Assert
    let malformed_err = malformed_outcome.expect_err("malformed MerkleRootProduct must fail");
    assert_eq!(malformed_err, expected_malformed_outer);
    assert_eq!(
        malformed_err.downcast_member_source_ref::<MerkleCommitmentError>(),
        Some(&expected_merkle_error)
    );
    assert_eq!(
        malformed_err
            .into_recovered_inputs()
            .expect("malformed Merkle call must recover SingleUseWrapper")
            .into_parts()
            .single_use_wrappers,
        vec![expected_malformed_wrapper_extract]
    );

    let disagreeing_err = disagreeing_outcome.expect_err("divergent CAS MerkleRoot must fail");
    assert_eq!(disagreeing_err, expected_disagreeing_outer);
    assert_eq!(
        disagreeing_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&FilesystemCallValidationError::ContentAddressedMerkleRootDisagreement)
    );
    assert_eq!(
        disagreeing_err
            .into_recovered_inputs()
            .expect("disagreeing Merkle call must recover SingleUseWrapper")
            .into_parts()
            .single_use_wrappers,
        vec![expected_disagreeing_wrapper_extract]
    );
} // call_filesystem_refuses_malformed_or_disagreeing_merkle_root_product_and_recovers_wrappers
