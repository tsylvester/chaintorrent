//! Unit tests for `SeedHostSingleUseTicket`, move-recovery errors, `SeedHostHoldingRecord`, `SeedHostCapacitySnapshot`, and `SeedHostDeduplicationIdentity`.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_commit_params, build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParamsOverrides, DeploymentIdentityError,
    ParameterSetDigestConstructorParamsOverrides, arb_malformed_single_use_deployment_id,
    build_deployment_id_receipt_params, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    PieceGeometryProductOverrides, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorScope, build_swarm_locator_product,
};

use super::{
    MAX_OBJECT_SWARM_LOCATORS, SEED_HOST_DEDUPLICATION_ID_BYTES, SeedHostCapacitySnapshot,
    SeedHostCapacitySnapshotConstructorParamsOverrides, SeedHostCustodyAuditStatus,
    SeedHostCustodyState, SeedHostDeclarationError, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationIdentityConstructorParamsOverrides, SeedHostHoldingRecord,
    SeedHostHoldingRecordConstructorParamsOverrides, SeedHostInputSlot,
    SeedHostMoveRecoveryErrorOverrides, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostSingleUseTicket, SeedHostSingleUseTicketConstructorParamsOverrides,
    SeedHostSingleUseTicketErrorOverrides, SeedHostSingleUseTicketOverrides,
    SeedHostSingleUseTicketPayload, SeedHostTicketCommitErrorOverrides,
    SeedHostTicketDigestParamsOverrides, build_seed_host_capacity_snapshot_constructor_params,
    build_seed_host_deduplication_identity_constructor_params,
    build_seed_host_holding_record_constructor_params, build_seed_host_move_recovery_error,
    build_seed_host_single_use_ticket, build_seed_host_single_use_ticket_constructor_params,
    build_seed_host_single_use_ticket_error, build_seed_host_ticket_commit_error,
    build_seed_host_ticket_digest_params,
};

/// Covers: SW-03@v2, SW-07, BRANCH-TICKET-TRY-NEW-REFUSED-WRAPPER, BRANCH-TICKET-TRY-NEW-VALID, BRANCH-MOVE-RECOVERY-ERROR-EXTRACTION
/// Contract: SeedHostSingleUseTicket::try_new refuses secret-backed or unsupported SingleUseWrapper payloads while recovering the unconsumed wrapper by move, and admits DeploymentAllocation and PresenceConfirmationNonce payloads with form-descriptor-only formatting.
/// Arrange: a secret-backed SingleUseWrapper carrying ASCII secret "SECRET_TICKET_BYTES", a SignedIntent public wrapper, a valid PresenceConfirmationNonce wrapper carrying ASCII "PUBLIC_NONCE_BYTES!!", and a SeedHostMoveRecoveryError.
/// Act: attempt try_new on all three payloads, inspect reason/source/Debug/Display, and extract unconsumed wrappers and tickets.
/// Assert: refused wrappers equal their expected SeedHostSingleUseTicketError values, expose Some(&reason) via Error::source, omit raw payload bytes in Debug/Display, and recover intact unconsumed wrappers and move-recovery parts.
#[test]
fn single_use_ticket_refuses_invalid_wrappers_with_move_recovery_and_admits_public_tokens() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 19,
    };
    let secret_payload = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(b"SECRET_TICKET_BYTES".to_vec()),
    });
    let expected_secret_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(secret_payload.clone())),
        });
    let expected_secret_err =
        build_seed_host_single_use_ticket_error(SeedHostSingleUseTicketErrorOverrides {
            reason: None,
            unconsumed_wrapper: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                    material: Some(SingleUseMaterial::Secret(secret_payload.clone())),
                },
            ))),
        });
    let secret_wrapper_input =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(secret_payload)),
        });
    let signed_intent_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let expected_signed_intent =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(signed_intent_form),
            material: Some(SingleUseMaterial::Public(b"SIGNED_INTENT_16".to_vec())),
        });
    let expected_unsupported_err =
        build_seed_host_single_use_ticket_error(SeedHostSingleUseTicketErrorOverrides {
            reason: Some(
                SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                },
            ),
            unconsumed_wrapper: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(signed_intent_form),
                    material: Some(SingleUseMaterial::Public(b"SIGNED_INTENT_16".to_vec())),
                },
            ))),
        });
    let signed_intent_input =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(signed_intent_form),
            material: Some(SingleUseMaterial::Public(b"SIGNED_INTENT_16".to_vec())),
        });
    let nonce_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 20,
            }),
            material: Some(SingleUseMaterial::Public(b"PUBLIC_NONCE_BYTES!!".to_vec())),
        });
    let expected_recovery_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let move_err = build_seed_host_move_recovery_error(SeedHostMoveRecoveryErrorOverrides {
        reason: Some(SeedHostDeclarationError::MissingOutboardAndVerifiedSlices),
        unconsumed_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
    });

    // Act
    let secret_err =
        SeedHostSingleUseTicket::try_new(build_seed_host_single_use_ticket_constructor_params(
            SeedHostSingleUseTicketConstructorParamsOverrides {
                payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                    secret_wrapper_input,
                )),
            },
        ))
        .expect_err("secret-backed wrapper must be refused");
    let unsupported_err =
        SeedHostSingleUseTicket::try_new(build_seed_host_single_use_ticket_constructor_params(
            SeedHostSingleUseTicketConstructorParamsOverrides {
                payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                    signed_intent_input,
                )),
            },
        ))
        .expect_err("SignedIntent public wrapper must be refused");
    let valid_nonce_ticket =
        SeedHostSingleUseTicket::try_new(build_seed_host_single_use_ticket_constructor_params(
            SeedHostSingleUseTicketConstructorParamsOverrides {
                payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                    nonce_wrapper,
                )),
            },
        ))
        .expect("PresenceConfirmationNonce wrapper must be admitted");

    // Assert
    assert_eq!(secret_err, expected_secret_err);
    assert_eq!(
        secret_err
            .source()
            .and_then(|src| src.downcast_ref::<SeedHostDeclarationError>()),
        Some(&SeedHostDeclarationError::SecretSingleUseTicketForbidden)
    );
    assert!(!format!("{secret_err:?}").contains("SECRET_TICKET_BYTES"));
    assert!(!format!("{secret_err}").contains("SECRET_TICKET_BYTES"));
    assert_eq!(
        secret_err.into_unconsumed_wrapper(),
        Some(expected_secret_wrapper)
    );
    assert_eq!(unsupported_err, expected_unsupported_err);
    assert_eq!(
        unsupported_err
            .source()
            .and_then(|src| src.downcast_ref::<SeedHostDeclarationError>()),
        Some(
            &SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
            }
        )
    );
    assert_eq!(
        unsupported_err.into_unconsumed_wrapper(),
        Some(expected_signed_intent)
    );
    assert!(!format!("{valid_nonce_ticket:?}").contains("PUBLIC_NONCE_BYTES"));
    assert!(!format!("{valid_nonce_ticket}").contains("PUBLIC_NONCE_BYTES"));
    assert_eq!(
        move_err.reason(),
        &SeedHostDeclarationError::MissingOutboardAndVerifiedSlices
    );
    assert_eq!(
        move_err
            .source()
            .and_then(|src| src.downcast_ref::<SeedHostDeclarationError>()),
        Some(&SeedHostDeclarationError::MissingOutboardAndVerifiedSlices)
    );
    let parts = move_err.into_parts();
    assert_eq!(
        parts.reason,
        SeedHostDeclarationError::MissingOutboardAndVerifiedSlices
    );
    assert_eq!(parts.unconsumed_ticket, Some(expected_recovery_ticket));
} // single_use_ticket_refuses_invalid_wrappers_with_move_recovery_and_admits_public_tokens

/// Covers: SW-03@v2, SW-07, BRANCH-TICKET-KEYED-DIGEST, BRANCH-TICKET-COMMIT-REFUSED-MODE, BRANCH-TICKET-COMMIT-SUCCESS
/// Contract: SeedHostSingleUseTicket computes deterministic keyed digests, propagates empty-key refusals, refuses HolderAssistedGrantEmission while preserving self, commits valid allocations/nonces, and recovers self when inner SingleUseDeploymentId::commit fails.
/// Arrange: DeploymentAllocation and PresenceConfirmation tickets, valid and empty-key SeedHostTicketDigestParams, HolderAssistedGrantEmission and OutputEmission commit params, and a seeded malformed SingleUseDeploymentId ticket.
/// Act: evaluate keyed_digest and commit_for_custody_or_emission across valid and refused inputs.
/// Assert: valid digests are deterministic 64-byte values, empty digest_key returns DeploymentIdentity(SecretWrapper(EmptyDigestKey)), HolderAssistedGrantEmission and malformed allocation commits equal expected SeedHostTicketCommitError values with Error::source and unconsumed ticket recovery, and OutputEmission commits PresenceConfirmation cleanly.
#[test]
fn single_use_ticket_keyed_digest_and_commit_enforce_modes_and_recover_on_refusal() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let alloc_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let nonce_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x7C_u8; 32])),
            }),
        )),
    });
    let grant_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let expected_grant_refusal =
        build_seed_host_ticket_commit_error(SeedHostTicketCommitErrorOverrides::default());
    let expected_recovered_grant =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let valid_digest_params = build_seed_host_ticket_digest_params(
        &secret,
        SeedHostTicketDigestParamsOverrides::default(),
    );
    let empty_key_params = build_seed_host_ticket_digest_params(
        &secret,
        SeedHostTicketDigestParamsOverrides {
            digest_key: Some(b""),
            context: None,
        },
    );
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x3B_u8; 32]),
    );
    let malformed_tree =
        arb_malformed_single_use_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .expect("malformed SingleUseDeploymentId strategy builds value tree");
    let malformed_ticket =
        SeedHostSingleUseTicket::try_new(build_seed_host_single_use_ticket_constructor_params(
            SeedHostSingleUseTicketConstructorParamsOverrides {
                payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                    malformed_tree.current(),
                )),
            },
        ))
        .expect("form-descriptor-only ticket admission accepts SingleUseDeploymentId wrapper");
    let malformed_decode_receipt_params =
        build_deployment_id_receipt_params(DeploymentIdReceiptParamsOverrides {
            accepted_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        });
    let expected_malformed_reason = SeedHostDeclarationError::DeploymentIdentity(
        malformed_tree
            .current()
            .decode_receipt(malformed_decode_receipt_params)
            .expect_err("malformed SingleUseDeploymentId refuses receipt decode"),
    );
    let expected_malformed_commit_err =
        build_seed_host_ticket_commit_error(SeedHostTicketCommitErrorOverrides {
            reason: Some(expected_malformed_reason.clone()),
            unconsumed: Some(
                SeedHostSingleUseTicket::try_new(
                    build_seed_host_single_use_ticket_constructor_params(
                        SeedHostSingleUseTicketConstructorParamsOverrides {
                            payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                                malformed_tree.current(),
                            )),
                        },
                    ),
                )
                .expect("form-descriptor-only ticket admission accepts SingleUseDeploymentId"),
            ),
        });
    let recovered_expected_ticket =
        SeedHostSingleUseTicket::try_new(build_seed_host_single_use_ticket_constructor_params(
            SeedHostSingleUseTicketConstructorParamsOverrides {
                payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                    malformed_tree.current(),
                )),
            },
        ))
        .expect("form-descriptor-only ticket admission accepts SingleUseDeploymentId wrapper");

    // Act
    let d1 = alloc_ticket
        .keyed_digest(valid_digest_params)
        .expect("allocation keyed_digest succeeds");
    let d2 = alloc_ticket
        .keyed_digest(valid_digest_params)
        .expect("repeated allocation keyed_digest matches");
    let nonce_d = nonce_ticket
        .keyed_digest(valid_digest_params)
        .expect("nonce keyed_digest succeeds");
    let bad_key_err = alloc_ticket
        .keyed_digest(empty_key_params)
        .expect_err("empty digest_key must refuse");
    let grant_refusal = grant_ticket
        .commit_for_custody_or_emission(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("HolderAssistedGrantEmission must refuse before consuming ticket");
    let committed_nonce = nonce_ticket
        .commit_for_custody_or_emission(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("PresenceConfirmation ticket commits under OutputEmission");
    let malformed_commit_err = malformed_ticket
        .commit_for_custody_or_emission(build_single_use_commit_params(
            SingleUseCommitParamsOverrides::default(),
        ))
        .expect_err("malformed SingleUseDeploymentId refuses commit and recovers ticket");

    // Assert
    assert_eq!(d1, d2);
    assert_ne!(d1, nonce_d);
    assert_eq!(
        bad_key_err,
        SeedHostDeclarationError::DeploymentIdentity(DeploymentIdentityError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey,
        ))
    );
    assert_eq!(committed_nonce.emitted_deployment_id, None);
    assert_eq!(
        committed_nonce.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(grant_refusal, expected_grant_refusal);
    assert_eq!(
        grant_refusal
            .source()
            .and_then(|src| src.downcast_ref::<SeedHostDeclarationError>()),
        Some(&SeedHostDeclarationError::UnsupportedSingleUseCommitMode {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        })
    );
    assert_eq!(grant_refusal.into_unconsumed(), expected_recovered_grant);
    assert_eq!(malformed_commit_err, expected_malformed_commit_err);
    assert_eq!(
        malformed_commit_err
            .source()
            .and_then(|src| src.downcast_ref::<SeedHostDeclarationError>()),
        Some(&expected_malformed_reason)
    );
    assert_eq!(
        malformed_commit_err.into_unconsumed(),
        recovered_expected_ticket
    );
} // single_use_ticket_keyed_digest_and_commit_enforce_modes_and_recover_on_refusal

/// Covers: SW-03@v2, SW-04@v2, SW-05, SW-07, PR-05, BRANCH-HOLDING-RECORD-VALIDATION-REFUSED, BRANCH-HOLDING-RECORD-TRY-NEW-VALID, BRANCH-CAPACITY-SNAPSHOT-TRY-NEW, BRANCH-DEDUPLICATION-IDENTITY-TRY-NEW
/// Contract: SeedHostHoldingRecord::try_new, SeedHostCapacitySnapshot::try_new, and SeedHostDeduplicationIdentity::try_new enforce role, geometry parity, locator bound/scope/scheme, audit visibility, byte-sum overflow/mismatch, and non-zero 64-byte deduplication invariants.
/// Arrange: holding records with Plaintext root, role mismatch, parameter_set_digest on Ciphertext, >16 locators, scope mismatch, geometry byte mismatch, and Provisional with Some(audit_status), plus valid holding record; capacity snapshots with u64 overflow, mismatched sum, and exact sum; zero and non-zero 64-byte deduplication identities.
/// Act: invoke try_new across all configurations.
/// Assert: each invalid record, snapshot, or identity returns its exact typed SeedHostDeclarationError and valid instances expose all fields accurately.
#[test]
fn holding_record_capacity_snapshot_and_deduplication_identity_enforce_invariants() {
    // Arrange
    let plaintext_holding = build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides {
            object_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            )),
            ..SeedHostHoldingRecordConstructorParamsOverrides::default()
        },
    );
    let role_mismatch_holding = build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides {
            object_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            )),
            ..SeedHostHoldingRecordConstructorParamsOverrides::default()
        },
    );
    let psd_on_ct = build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides {
            parameter_set_digest: Some(Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ))),
            ..SeedHostHoldingRecordConstructorParamsOverrides::default()
        },
    );
    let too_many_locators = build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides {
            locators: Some(vec![
                build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides::default()
                );
                MAX_OBJECT_SWARM_LOCATORS + 1
            ]),
            ..SeedHostHoldingRecordConstructorParamsOverrides::default()
        },
    );
    let bad_scope_locator = build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides {
            locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            )]),
            ..SeedHostHoldingRecordConstructorParamsOverrides::default()
        },
    );
    let geom_mismatch = build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides {
            total_byte_length: Some(65_536),
            piece_geometry: Some(Some(build_piece_geometry_product(
                PieceGeometryProductOverrides::default(),
            ))),
            ..SeedHostHoldingRecordConstructorParamsOverrides::default()
        },
    );
    let audit_inconsistent = build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides {
            custody_state: Some(SeedHostCustodyState::Provisional),
            audit_status: Some(Some(SeedHostCustodyAuditStatus::LocalOutboard)),
            ..SeedHostHoldingRecordConstructorParamsOverrides::default()
        },
    );
    let valid_holding_params = build_seed_host_holding_record_constructor_params(
        SeedHostHoldingRecordConstructorParamsOverrides::default(),
    );
    let overflow_snap = build_seed_host_capacity_snapshot_constructor_params(
        SeedHostCapacitySnapshotConstructorParamsOverrides {
            obligated_bytes: Some(u64::MAX),
            voluntary_bytes: Some(1),
            total_held_bytes: Some(u64::MAX),
            ..SeedHostCapacitySnapshotConstructorParamsOverrides::default()
        },
    );
    let mismatch_snap = build_seed_host_capacity_snapshot_constructor_params(
        SeedHostCapacitySnapshotConstructorParamsOverrides {
            obligated_bytes: Some(100),
            voluntary_bytes: Some(200),
            total_held_bytes: Some(250),
            ..SeedHostCapacitySnapshotConstructorParamsOverrides::default()
        },
    );
    let valid_snap_params = build_seed_host_capacity_snapshot_constructor_params(
        SeedHostCapacitySnapshotConstructorParamsOverrides {
            obligated_bytes: Some(100),
            voluntary_bytes: Some(200),
            total_held_bytes: Some(300),
            ..SeedHostCapacitySnapshotConstructorParamsOverrides::default()
        },
    );
    let zero_dedup = build_seed_host_deduplication_identity_constructor_params(
        SeedHostDeduplicationIdentityConstructorParamsOverrides {
            bytes: Some([0_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]),
        },
    );
    let valid_dedup_params = build_seed_host_deduplication_identity_constructor_params(
        SeedHostDeduplicationIdentityConstructorParamsOverrides {
            bytes: Some([0xAB_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]),
        },
    );

    // Act
    let valid_holding =
        SeedHostHoldingRecord::try_new(valid_holding_params).expect("valid holding succeeds");
    let valid_snap =
        SeedHostCapacitySnapshot::try_new(valid_snap_params).expect("valid snapshot succeeds");
    let valid_dedup = SeedHostDeduplicationIdentity::try_new(valid_dedup_params)
        .expect("non-zero deduplication identity succeeds");

    // Assert
    use SeedHostDeclarationError::{
        AuditStatusInconsistentWithCustodyState, CiphertextGeometryTotalBytesMismatch,
        ForbiddenMerkleObjectRole, LocatorCountExceedsMaximum, LocatorScopeMismatch,
        ObjectRoleMismatch, UnexpectedInputSlotForOperation,
    };
    assert_eq!(
        SeedHostHoldingRecord::try_new(plaintext_holding),
        Err(ForbiddenMerkleObjectRole {
            role: MerkleObjectRole::Plaintext
        })
    );
    assert_eq!(
        SeedHostHoldingRecord::try_new(role_mismatch_holding),
        Err(ObjectRoleMismatch {
            expected_role: SeedHostObjectRole::Ciphertext,
            actual_role: SeedHostObjectRole::Sidecar,
        })
    );
    assert_eq!(
        SeedHostHoldingRecord::try_new(psd_on_ct),
        Err(UnexpectedInputSlotForOperation {
            operation: SeedHostOperationKind::PinCustody,
            slot: SeedHostInputSlot::ParameterSetDigest,
        })
    );
    assert_eq!(
        SeedHostHoldingRecord::try_new(too_many_locators),
        Err(LocatorCountExceedsMaximum {
            actual_count: MAX_OBJECT_SWARM_LOCATORS + 1,
            max_count: MAX_OBJECT_SWARM_LOCATORS,
        })
    );
    assert_eq!(
        SeedHostHoldingRecord::try_new(bad_scope_locator),
        Err(LocatorScopeMismatch {
            expected_scope: SwarmLocatorScope::RootOnly,
            actual_scope: SwarmLocatorScope::DeploymentCiphertext,
        })
    );
    assert_eq!(
        SeedHostHoldingRecord::try_new(geom_mismatch),
        Err(CiphertextGeometryTotalBytesMismatch {
            geometry_total_bytes: 131_072,
            merkle_total_bytes: 65_536,
        })
    );
    assert_eq!(
        SeedHostHoldingRecord::try_new(audit_inconsistent),
        Err(AuditStatusInconsistentWithCustodyState {
            custody_state: SeedHostCustodyState::Provisional,
            has_audit_status: true,
        })
    );
    assert_eq!(valid_holding.object_role(), SeedHostObjectRole::Ciphertext);
    assert_eq!(valid_holding.total_byte_length(), 131_072);
    assert_eq!(
        SeedHostCapacitySnapshot::try_new(overflow_snap),
        Err(SeedHostDeclarationError::CapacityByteArithmeticOverflow {
            current_total_bytes: u64::MAX,
            additional_bytes: 1,
        })
    );
    assert_eq!(
        SeedHostCapacitySnapshot::try_new(mismatch_snap),
        Err(SeedHostDeclarationError::TotalHeldBytesMismatch {
            obligated_bytes: 100,
            voluntary_bytes: 200,
            declared_total_bytes: 250,
        })
    );
    assert_eq!(valid_snap.total_held_bytes(), 300);
    assert_eq!(
        SeedHostDeduplicationIdentity::try_new(zero_dedup),
        Err(SeedHostDeclarationError::ZeroDeduplicationIdentity)
    );
    assert_eq!(
        valid_dedup.as_bytes(),
        &[0xAB_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]
    );
} // holding_record_capacity_snapshot_and_deduplication_identity_enforce_invariants
