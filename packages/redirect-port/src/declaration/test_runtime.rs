//! Unit tests covering `RedirectScopedBinding`, `RedirectConsentInput`, `RedirectPriorConfigBaseline`, and `RedirectBackupSnapshot`.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind, MerkleCommitmentError,
    MerkleRootConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, arb_malformed_merkle_root_product,
    build_merkle_root, build_merkle_root_product,
};
use subtle::ConstantTimeEq;

use super::{
    MAX_PRESENCE_CONFIRMATION_NONCE_BYTES, MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
    RedirectBackupBaselineState, RedirectBackupSnapshot,
    RedirectBackupSnapshotConstructorParamsOverrides, RedirectBackupSnapshotFormOverrides,
    RedirectConsentInput, RedirectConsentSlotForm, RedirectDeclarationError,
    RedirectPassthroughCountConstructorParamsOverrides, RedirectPresenceNonceLengthParamsOverrides,
    RedirectPresentRootForm, RedirectPriorConfigBaseline, RedirectScopedBinding,
    RedirectScopedBindingForm, RedirectSnapshotLifecycleState, build_redirect_backup_snapshot,
    build_redirect_backup_snapshot_constructor_params, build_redirect_backup_snapshot_form,
    build_redirect_passthrough_count, build_redirect_presence_nonce_length,
};

/// Covers: SI-07, IC-06, BRANCH-SCOPED-BINDING-INVALID-ROOT-FORM, BRANCH-SCOPED-BINDING-FORM-MISMATCH, BRANCH-SCOPED-BINDING-MERKLE-REFUSAL-OR-VALID
/// Contract: RedirectScopedBinding rejects non-present Merkle root forms, rejects mismatched scoped-binding forms, propagates MerkleCommitmentError unchanged on corrupt wire data, and returns Ok(None) / Ok(Some(MerkleRoot)) on valid bindings.
/// Arrange: User binding, Project binding with Ciphertext root, Project binding with mismatched form, Project binding with seeded malformed MerkleRootProduct, and valid Project binding with an explicit MerkleRoot.
/// Act: evaluate scoped_binding_form and verify_receipt across all five bindings.
/// Assert: non-present root returns InvalidPresentMerkleRootForm, mismatched form returns ScopedBindingFormMismatch, corrupt Merkle root returns the exact MerkleCommitment(error) unchanged, User returns Ok(None), and valid Project returns Ok(Some(expected_root)).
#[test]
fn scoped_binding_validates_root_form_binding_match_and_merkle_receipt() {
    // Arrange
    let present_form = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let expected_project = RedirectScopedBindingForm::Project {
        directory_root_form: present_form,
    };
    let ciphertext_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let invalid_root_binding = RedirectScopedBinding::Project {
        directory_root: build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(ciphertext_form),
            view: None,
        }),
    };
    let expected_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x47_u8; 64]),
    });
    let valid_root_product =
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(present_form.into_merkle_root_form()),
            view: Some(MerkleRootView::PlaintextPublic {
                root: expected_root,
            }),
        });
    let valid_project_binding = RedirectScopedBinding::Project {
        directory_root: valid_root_product,
    };
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xA5_u8; 32]),
    );
    let malformed_root = arb_malformed_merkle_root_product(present_form.into_merkle_root_form())
        .new_tree(&mut runner)
        .expect("seeded malformed MerkleRootProduct strategy yields a sample")
        .current();
    let expected_merkle_error = malformed_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: present_form.into_merkle_root_form(),
        })
        .expect_err("malformed MerkleRootProduct fails receipt decode");
    let malformed_project_binding = RedirectScopedBinding::Project {
        directory_root: malformed_root,
    };

    // Act
    let invalid_form_res = invalid_root_binding.scoped_binding_form();
    let mismatch_res = valid_project_binding.verify_receipt(RedirectScopedBindingForm::Workspace {
        directory_root_form: present_form,
    });
    let malformed_res = malformed_project_binding.verify_receipt(expected_project);
    let user_res = RedirectScopedBinding::User.verify_receipt(RedirectScopedBindingForm::User);
    let valid_res = valid_project_binding.verify_receipt(expected_project);

    // Assert
    assert_eq!(
        invalid_form_res,
        Err(RedirectDeclarationError::InvalidPresentMerkleRootForm {
            actual_form: ciphertext_form,
        })
    );
    assert_eq!(
        mismatch_res,
        Err(RedirectDeclarationError::ScopedBindingFormMismatch {
            expected_form: RedirectScopedBindingForm::Workspace {
                directory_root_form: present_form,
            },
            actual_form: expected_project,
        })
    );
    assert_eq!(
        malformed_res,
        Err(RedirectDeclarationError::MerkleCommitment(
            expected_merkle_error
        ))
    );
    assert_eq!(user_res, Ok(None));
    assert_eq!(valid_res, Ok(Some(expected_root)));
} // scoped_binding_validates_root_form_binding_match_and_merkle_receipt

/// Covers: SI-07, IC-06, BRANCH-CONSENT-INPUT-INSPECT-AND-RECOVERY
/// Contract: RedirectConsentInput borrows without consuming across slot_form and inspect_for_receipt, omits raw nonce bytes in Debug, compares in constant time under test-support, and recovers any SingleUseWrapper intact by move.
/// Arrange: SagaGoverned, valid PresenceConfirmed instances carrying ASCII marker "NONCE_RAW_MARKER_32_BYTES_012345" and a differing marker, an expected recovered SingleUseWrapper, a wrong-kind wrapper, and an undersized presence nonce wrapper.
/// Act: inspect slot_form, inspect_for_receipt, Debug formatting, ConstantTimeEq/PartialEq, and into_unconsumed_single_use.
/// Assert: valid inspection borrows the exact 32 bytes without consuming, Debug omits the marker, ConstantTimeEq distinguishes equal vs differing nonces, refusals preserve the exact wrapper for constant-time-equal move recovery, and wrong-kind/length return exact errors.
#[test]
fn consent_input_inspects_without_consuming_redacts_debug_and_recovers_single_use() {
    // Arrange
    let raw_marker = b"NONCE_RAW_MARKER_32_BYTES_012345";
    let nonce_len_32 =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(32),
        });
    let nonce_len_64 =
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(64),
        });
    let valid = RedirectConsentInput::PresenceConfirmed {
        presence_nonce: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
                material: Some(SingleUseMaterial::Public(raw_marker.to_vec())),
            },
        ),
    };
    let equal_copy = RedirectConsentInput::PresenceConfirmed {
        presence_nonce: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
                material: Some(SingleUseMaterial::Public(raw_marker.to_vec())),
            },
        ),
    };
    let diff_copy = RedirectConsentInput::PresenceConfirmed {
        presence_nonce: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
                material: Some(SingleUseMaterial::Public(
                    b"DIFF__RAW_MARKER_32_BYTES_012345".to_vec(),
                )),
            },
        ),
    };
    let expected_recovered =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(nonce_len_32.into_single_use_form_descriptor()),
            material: Some(SingleUseMaterial::Public(raw_marker.to_vec())),
        });
    let wrong_kind = RedirectConsentInput::PresenceConfirmed {
        presence_nonce: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 32,
                }),
                material: Some(SingleUseMaterial::Public(vec![0x11_u8; 32])),
            },
        ),
    };
    let undersized = RedirectConsentInput::PresenceConfirmed {
        presence_nonce: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 8,
                }),
                material: Some(SingleUseMaterial::Public(vec![0x22_u8; 8])),
            },
        ),
    };

    // Act
    let expected_form = RedirectConsentSlotForm::PresenceConfirmed {
        nonce_length: nonce_len_32,
    };
    let debug_text = format!("{valid:?}");
    let saga_debug = format!("{:?}", RedirectConsentInput::SagaGoverned);
    let valid_slot = valid.slot_form();
    let valid_bytes = valid
        .inspect_for_receipt(expected_form)
        .expect("matching presence consent inspects")
        .expect("presence consent yields borrowed bytes")
        .to_vec();
    let mismatch_err = valid
        .inspect_for_receipt(RedirectConsentSlotForm::PresenceConfirmed {
            nonce_length: nonce_len_64,
        })
        .err();
    let ct_same = bool::from(valid.ct_eq(&equal_copy));
    let ct_diff = bool::from(valid.ct_eq(&diff_copy));
    let ct_saga_diff = bool::from(valid.ct_eq(&RedirectConsentInput::SagaGoverned));
    let saga_inspect = RedirectConsentInput::SagaGoverned
        .inspect_for_receipt(RedirectConsentSlotForm::SagaGoverned);
    let recovered = valid.into_unconsumed_single_use();
    let recovered_saga = RedirectConsentInput::SagaGoverned.into_unconsumed_single_use();

    // Assert
    assert!(!debug_text.contains("NONCE_RAW_MARKER"));
    assert!(debug_text.contains("PresenceConfirmed"));
    assert_eq!(saga_debug, "SagaGoverned");
    assert_eq!(valid_slot, Ok(expected_form));
    assert_eq!(valid_bytes.as_slice(), raw_marker);
    assert_eq!(
        mismatch_err,
        Some(RedirectDeclarationError::ConsentSlotFormMismatch {
            expected_form: RedirectConsentSlotForm::PresenceConfirmed {
                nonce_length: nonce_len_64,
            },
            actual_form: expected_form,
        })
    );
    assert!(ct_same);
    assert!(!ct_diff);
    assert!(!ct_saga_diff);
    assert_eq!(valid_bytes.len(), 32);
    assert_eq!(saga_inspect, Ok(None));
    assert_eq!(recovered, Some(expected_recovered));
    assert_eq!(recovered_saga, None);
    assert_eq!(
        wrong_kind.slot_form(),
        Err(RedirectDeclarationError::InvalidPresenceNonceDescriptor {
            actual_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            },
        })
    );
    assert_eq!(
        undersized.slot_form(),
        Err(RedirectDeclarationError::PresenceNonceLengthOutOfBounds {
            declared_byte_length: 8,
            min_bytes: MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
            max_bytes: MAX_PRESENCE_CONFIRMATION_NONCE_BYTES,
        })
    );
} // consent_input_inspects_without_consuming_redacts_debug_and_recovers_single_use

/// Covers: SI-07, BRANCH-PRIOR-BASELINE-VERIFY-RECEIPT
/// Contract: RedirectPriorConfigBaseline::verify_receipt returns Ok(None) on valid PriorAbsent, Ok(Some(MerkleRoot)) on valid PriorPresent, and propagates MerkleCommitmentError on mismatched or malformed roots.
/// Arrange: valid PriorAbsent, valid PriorPresent, and PriorAbsent carrying a present MerkleRootProduct.
/// Act: inspect baseline_state, merkle_root_product, and verify_receipt across all three baselines.
/// Assert: baseline_state and product references match, valid PriorAbsent yields Ok(None), valid PriorPresent yields Ok(Some(_)), and mismatched PriorAbsent returns MerkleCommitment(FormDescriptorMismatch).
#[test]
fn prior_config_baseline_verifies_absent_present_and_refuses_mismatch() {
    // Arrange
    let root_form = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let absent_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(root_form.absent_merkle_root_form()),
        view: Some(MerkleRootView::PlaintextAbsent),
    });
    let present_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(root_form.into_merkle_root_form()),
        view: None,
    });
    let absent_baseline = RedirectPriorConfigBaseline::PriorAbsent {
        absent_root: absent_product.clone(),
    };
    let present_baseline = RedirectPriorConfigBaseline::PriorPresent {
        prior_root: present_product.clone(),
        preserved_passthrough_count: build_redirect_passthrough_count(
            RedirectPassthroughCountConstructorParamsOverrides { count: Some(3) },
        ),
    };
    let bad_absent = RedirectPriorConfigBaseline::PriorAbsent {
        absent_root: present_product.clone(),
    };

    // Act
    let absent_res = absent_baseline.verify_receipt(root_form);
    let present_res = present_baseline.verify_receipt(root_form);
    let bad_absent_res = bad_absent.verify_receipt(root_form);

    // Assert
    assert_eq!(
        absent_baseline.baseline_state(),
        RedirectBackupBaselineState::PriorAbsent
    );
    assert_eq!(absent_baseline.merkle_root_product(), &absent_product);
    assert_eq!(
        present_baseline.baseline_state(),
        RedirectBackupBaselineState::PriorPresent
    );
    assert_eq!(present_baseline.merkle_root_product(), &present_product);
    assert_eq!(absent_res, Ok(None));
    assert!(
        present_res
            .expect("valid present baseline decodes")
            .is_some()
    );
    assert_eq!(
        bad_absent_res,
        Err(RedirectDeclarationError::MerkleCommitment(
            MerkleCommitmentError::FormDescriptorMismatch
        ))
    );
} // prior_config_baseline_verifies_absent_present_and_refuses_mismatch

/// Covers: SI-07, IC-06, BRANCH-BACKUP-SNAPSHOT-TRY-NEW-AND-VERIFY-RECEIPT
/// Contract: RedirectBackupSnapshot::try_new validates all constituent products and verify_receipt enforces expected_form parity while projecting RedirectBackupSnapshotReceiptView.
/// Arrange: valid snapshot constructor params, params with mismatched PrincipalId form, params with mismatched applied_config_root form, and a mismatched expected form for verify_receipt.
/// Act: invoke try_new on valid and invalid params, read getters, and invoke verify_receipt with matching and mismatched expected forms.
/// Assert: valid snapshot exposes exact getters and decodes into RedirectBackupSnapshotReceiptView, while mismatched principal, root, or expected form return DeploymentIdentity, MerkleCommitment, and BackupSnapshotFormMismatch.
#[test]
fn backup_snapshot_try_new_and_verify_receipt_enforce_all_product_forms() {
    // Arrange
    let valid_params = build_redirect_backup_snapshot_constructor_params(Default::default());
    let wrong_principal_params = build_redirect_backup_snapshot_constructor_params(
        RedirectBackupSnapshotConstructorParamsOverrides {
            authorizing_principal: Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let wrong_applied_root_params = build_redirect_backup_snapshot_constructor_params(
        RedirectBackupSnapshotConstructorParamsOverrides {
            applied_config_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let other_form = build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
        lifecycle_state: Some(RedirectSnapshotLifecycleState::FinalizedActive),
        ..Default::default()
    });

    // Act
    let snapshot = build_redirect_backup_snapshot(Default::default());
    let verified = snapshot
        .verify_receipt(snapshot.form())
        .expect("matching snapshot verifies");
    let form_mismatch = snapshot.verify_receipt(other_form);
    let bad_principal = RedirectBackupSnapshot::try_new(wrong_principal_params);
    let bad_applied = RedirectBackupSnapshot::try_new(wrong_applied_root_params);

    // Assert
    assert_eq!(snapshot.form(), valid_params.form);
    assert_eq!(snapshot.originating_key(), valid_params.originating_key);
    assert_eq!(
        snapshot.authorizing_principal(),
        &valid_params.authorizing_principal
    );
    assert_eq!(snapshot.scoped_binding(), &valid_params.scoped_binding);
    assert_eq!(snapshot.loopback_port(), valid_params.loopback_port);
    assert_eq!(snapshot.prior_baseline(), &valid_params.prior_baseline);
    assert_eq!(
        snapshot.applied_config_root(),
        &valid_params.applied_config_root
    );
    assert_eq!(verified.form, snapshot.form());
    assert_eq!(verified.loopback_port, snapshot.loopback_port());
    assert_eq!(
        verified.prior_baseline_state,
        RedirectBackupBaselineState::PriorPresent
    );
    assert!(verified.directory_root.is_some());
    assert!(verified.prior_config_root.is_some());
    assert!(verified.preserved_passthrough_count.is_some());
    assert_eq!(
        form_mismatch,
        Err(RedirectDeclarationError::BackupSnapshotFormMismatch {
            expected_form: other_form,
            actual_form: snapshot.form(),
        })
    );
    assert_eq!(
        bad_principal,
        Err(RedirectDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PrincipalIdFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        ))
    );
    assert_eq!(
        bad_applied,
        Err(RedirectDeclarationError::MerkleCommitment(
            MerkleCommitmentError::FormDescriptorMismatch
        ))
    );
} // backup_snapshot_try_new_and_verify_receipt_enforce_all_product_forms

/// Covers: SI-07, IC-06, BRANCH-CONSENT-INPUT-INSPECT-AND-RECOVERY, BRANCH-EXECUTION-PAYLOAD-SCOPE-AND-SINGLE-USE-RECOVERY, BRANCH-ERROR-DISPLAY-AND-OPAQUE-SOURCE
/// Contract: move-only carriers and RedirectDeclarationError satisfy Send + Sync + 'static with zero Arc or Rc sharing.
/// Arrange: static Send + Sync + 'static trait-bound assertion helper.
/// Act: instantiate the helper across RedirectConsentInput, RedirectInput, RedirectInvocationEnvelope, RedirectExecutionPayload, and RedirectDeclarationError.
/// Assert: all five types satisfy Send + Sync + 'static at compile time.
#[test]
fn move_only_carriers_and_declaration_error_are_send_sync_static() {
    // Arrange
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Act & Assert
    assert_send_sync_static::<RedirectConsentInput>();
    assert_send_sync_static::<super::RedirectInput>();
    assert_send_sync_static::<super::RedirectInvocationEnvelope>();
    assert_send_sync_static::<super::RedirectExecutionPayload>();
    assert_send_sync_static::<RedirectDeclarationError>();
} // move_only_carriers_and_declaration_error_are_send_sync_static
