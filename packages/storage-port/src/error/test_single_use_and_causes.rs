//! Unit tests for `StorageSingleUseInput`, `StorageErrorCause`, `StorageErrorConstructionReason`, and
//! `StorageErrorConstructionError`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_settled_output_slot, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;
use subtle::ConstantTimeEq;

use crate::declaration::{
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, STORAGE_BYTES64_WIDTH,
    STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketViewOverrides,
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageCheckpointForm,
    StorageIdentifier, StorageRootIdentifier, StorageSchemaVersion, StorageTableId,
    StorageTableSchemaForm, build_single_use_checkpoint_ticket_view,
};

use super::interface::{
    StorageDisposition, StorageErrorCause, StorageErrorConstructionReason, StorageRefusalDetail,
    StorageRefusalKind, StorageSingleUseInput, StorageSingleUseInputDescriptor,
    StorageSingleUseInputKind,
};
use super::mock::{
    StorageErrorConstructionErrorOverrides, SyntheticStorageMemberErrorOverrides,
    build_boxed_storage_member_error, build_checkpoint_ticket_single_use_input,
    build_deployment_id_single_use_input, build_secret_wrapper_single_use_input,
    build_storage_error_construction_error,
};
use super::single_use_and_causes::single_use_input_descriptors_eq;

/// Covers: XA-03, BRANCH-SINGLE-USE-INPUT-DESCRIPTOR-PROJECTIONS, BRANCH-SINGLE-USE-INPUT-DESCRIPTOR-ONLY-DEBUG-AND-DISPLAY, BRANCH-SINGLE-USE-INPUT-TEST-CT-EQ
/// Contract: StorageSingleUseInput projects closed descriptors and secret/custody classifications without consuming self, delegates Debug and Display strictly to descriptor-only wrapper formatting, and compares variant, form, and payload bytes in constant time under test-support.
/// Arrange: CheckpointTicket, DeploymentId, CustodyProtected/MemoryOnly secret BoundaryWrapper, and PublicUnscoped BoundaryWrapper inputs carrying ASCII payload sentinels alongside matching and divergent counterparts.
/// Act: evaluate kind, descriptor, single_use_form_descriptor, secret_form, custody_class, Debug, Display, ct_eq, and PartialEq across all variants and cross-variant pairs.
/// Assert: descriptor and secret/custody projections match each wrapper, Debug and Display omit every payload sentinel string, same-variant matching payloads compare equal (1_u8 / true), and divergent payloads or cross-variant pairs return 0_u8 / false.
#[test]
fn storage_single_use_input_projects_descriptors_formats_descriptor_only_and_compares_in_constant_time()
 {
    // Arrange
    let cp_form = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let ticket_view_a =
        build_single_use_checkpoint_ticket_view(SingleUseCheckpointTicketViewOverrides {
            presence_nonce: Some(*b"TICKET_NONCE_MARKER_32_BYTES!!!!"),
            migration_target_commitment: Some([0x51_u8; STORAGE_BYTES64_WIDTH]),
            issued_at_unix_millis: Some(1_700_000_000_000),
        });
    let ticket_view_b =
        build_single_use_checkpoint_ticket_view(SingleUseCheckpointTicketViewOverrides {
            presence_nonce: Some([0x22_u8; STORAGE_PRESENCE_NONCE_BYTES]),
            migration_target_commitment: Some([0x51_u8; STORAGE_BYTES64_WIDTH]),
            issued_at_unix_millis: Some(1_700_000_000_000),
        });
    let ticket_a1 = build_checkpoint_ticket_single_use_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(cp_form),
            view: Some(ticket_view_a),
        },
    );
    let ticket_a2 = build_checkpoint_ticket_single_use_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(cp_form),
            view: Some(ticket_view_a),
        },
    );
    let ticket_b = build_checkpoint_ticket_single_use_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(cp_form),
            view: Some(ticket_view_b),
        },
    );

    let deploy_bytes_a = *b"DEPLOY_ID_MARKER_64_BYTES_PAYLOAD_SENTINEL_0123456789_ABCDEFGHIJ";
    let deploy_a1 =
        build_deployment_id_single_use_input(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(deploy_bytes_a),
            })),
        });
    let deploy_a2 =
        build_deployment_id_single_use_input(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(deploy_bytes_a),
            })),
        });
    let deploy_b =
        build_deployment_id_single_use_input(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });

    let protected_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let memory_only_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let secret_a1 =
        build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(protected_secret_form),
            secret_bytes: Some(b"WRAPPING_SECRET_MARKER_32_BYTES!".to_vec()),
        });
    let secret_a2 =
        build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(protected_secret_form),
            secret_bytes: Some(b"WRAPPING_SECRET_MARKER_32_BYTES!".to_vec()),
        });
    let secret_memory_only =
        build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(memory_only_secret_form),
            secret_bytes: Some(b"MEMORY_CREDENTIAL_MARKER_32BYTES".to_vec()),
        });
    let public_wrapper = StorageSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 24,
            }),
            material: Some(SingleUseMaterial::Public(
                b"PUBLIC_INTENT_MARKER_24B".to_vec(),
            )),
        },
    ));

    // Act
    let ticket_meta = (
        ticket_a1.kind(),
        ticket_a1.descriptor(),
        ticket_a1.single_use_form_descriptor(),
        ticket_a1.secret_form(),
        ticket_a1.custody_class(),
        format!("{ticket_a1:?}"),
        ticket_a1.to_string(),
    );
    let deploy_meta = (
        deploy_a1.kind(),
        deploy_a1.descriptor(),
        deploy_a1.single_use_form_descriptor(),
        deploy_a1.secret_form(),
        deploy_a1.custody_class(),
        format!("{deploy_a1:?}"),
        deploy_a1.to_string(),
    );
    let secret_meta = (
        secret_a1.kind(),
        secret_a1.descriptor(),
        secret_a1.single_use_form_descriptor(),
        secret_a1.secret_form(),
        secret_a1.custody_class(),
        format!("{secret_a1:?}"),
        secret_a1.to_string(),
    );
    let memory_meta = (
        secret_memory_only.secret_form(),
        secret_memory_only.custody_class(),
        format!("{secret_memory_only:?}"),
        secret_memory_only.to_string(),
    );
    let public_meta = (
        public_wrapper.secret_form(),
        public_wrapper.custody_class(),
        format!("{public_wrapper:?}"),
        public_wrapper.to_string(),
    );

    // Assert
    let expected_ticket_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
    assert_eq!(ticket_meta.0, StorageSingleUseInputKind::CheckpointTicket);
    assert_eq!(
        ticket_meta.1,
        StorageSingleUseInputDescriptor::CheckpointTicket {
            checkpoint_form: cp_form,
            single_use_form: expected_ticket_su_form,
        }
    );
    assert_eq!(ticket_meta.2, expected_ticket_su_form);
    assert_eq!(ticket_meta.3, None);
    assert_eq!(ticket_meta.4, None);
    assert!(!ticket_meta.5.contains("TICKET_NONCE_MARKER"));
    assert!(!ticket_meta.6.contains("TICKET_NONCE_MARKER"));

    let expected_deploy_su_form =
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    assert_eq!(deploy_meta.0, StorageSingleUseInputKind::DeploymentId);
    assert_eq!(
        deploy_meta.1,
        StorageSingleUseInputDescriptor::DeploymentId {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            single_use_form: expected_deploy_su_form,
        }
    );
    assert_eq!(deploy_meta.2, expected_deploy_su_form);
    assert_eq!(deploy_meta.3, None);
    assert_eq!(deploy_meta.4, None);
    assert!(!deploy_meta.5.contains("DEPLOY_ID_MARKER"));
    assert!(!deploy_meta.6.contains("DEPLOY_ID_MARKER"));

    let expected_secret_su_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: protected_secret_form,
    };
    assert_eq!(secret_meta.0, StorageSingleUseInputKind::BoundaryWrapper);
    assert_eq!(
        secret_meta.1,
        StorageSingleUseInputDescriptor::BoundaryWrapper {
            single_use_form: expected_secret_su_form,
        }
    );
    assert_eq!(secret_meta.2, expected_secret_su_form);
    assert_eq!(secret_meta.3, Some(protected_secret_form));
    assert_eq!(secret_meta.4, Some(SecretCustodyClass::CustodyProtected));
    assert!(!secret_meta.5.contains("WRAPPING_SECRET_MARKER"));
    assert!(!secret_meta.6.contains("WRAPPING_SECRET_MARKER"));

    assert_eq!(memory_meta.0, Some(memory_only_secret_form));
    assert_eq!(memory_meta.1, Some(SecretCustodyClass::MemoryOnly));
    assert!(!memory_meta.2.contains("MEMORY_CREDENTIAL_MARKER"));
    assert!(!memory_meta.3.contains("MEMORY_CREDENTIAL_MARKER"));

    assert_eq!(public_meta.0, None);
    assert_eq!(public_meta.1, None);
    assert!(!public_meta.2.contains("PUBLIC_INTENT_MARKER"));
    assert!(!public_meta.3.contains("PUBLIC_INTENT_MARKER"));

    assert_eq!(ticket_a1.ct_eq(&ticket_a2).unwrap_u8(), 1_u8);
    assert_eq!(ticket_a1, ticket_a2);
    assert_eq!(ticket_a1.ct_eq(&ticket_b).unwrap_u8(), 0_u8);
    assert_ne!(ticket_a1, ticket_b);

    assert_eq!(deploy_a1.ct_eq(&deploy_a2).unwrap_u8(), 1_u8);
    assert_eq!(deploy_a1, deploy_a2);
    assert_eq!(deploy_a1.ct_eq(&deploy_b).unwrap_u8(), 0_u8);
    assert_ne!(deploy_a1, deploy_b);

    assert_eq!(secret_a1.ct_eq(&secret_a2).unwrap_u8(), 1_u8);
    assert_eq!(secret_a1, secret_a2);
    assert_eq!(secret_a1.ct_eq(&secret_memory_only).unwrap_u8(), 0_u8);
    assert_ne!(secret_a1, secret_memory_only);

    assert_eq!(ticket_a1.ct_eq(&deploy_a1).unwrap_u8(), 0_u8);
    assert_eq!(ticket_a1.ct_eq(&secret_a1).unwrap_u8(), 0_u8);
    assert_eq!(deploy_a1.ct_eq(&ticket_a1).unwrap_u8(), 0_u8);
    assert_eq!(deploy_a1.ct_eq(&secret_a1).unwrap_u8(), 0_u8);
    assert_eq!(secret_a1.ct_eq(&ticket_a1).unwrap_u8(), 0_u8);
    assert_eq!(secret_a1.ct_eq(&deploy_a1).unwrap_u8(), 0_u8);
    assert_ne!(ticket_a1, deploy_a1);
    assert_ne!(deploy_a1, secret_a1);
} // storage_single_use_input_projects_descriptors_formats_descriptor_only_and_compares_in_constant_time

/// Covers: XA-03, BRANCH-CAUSE-OUTER-EQUALITY-EXCLUDING-OPAQUE-SOURCE, BRANCH-CAUSE-SECRET-FREE-DEBUG-AND-DISPLAY
/// Contract: StorageErrorCause::eq compares member_id on MemberSource while excluding opaque BoxedStorageMemberError payloads and compares StorageRefusalDetail on RefusalDetail, while Debug and Display format member_id.name() and secret-free refusal details.
/// Arrange: two MemberSource causes carrying distinct opaque SyntheticStorageMemberError payloads, plus matching and non-matching RefusalDetail causes including ReplayedFailure with sentinel payload bytes.
/// Act: compare causes via PartialEq::eq and format each cause via Debug and Display.
/// Assert: MemberSource causes with different opaque sources compare equal, matching RefusalDetail causes compare equal, non-matching RefusalDetail and cross-arm pairs compare unequal, and Debug/Display include canonical spellings without raw outcome bytes.
#[test]
fn storage_error_cause_compares_outer_fields_excluding_opaque_source_and_formats_secret_free() {
    // Arrange
    let member_cause_a = StorageErrorCause::MemberSource {
        member_id: StorageIdentifier::Redb,
        source: build_boxed_storage_member_error(SyntheticStorageMemberErrorOverrides {
            table_id: Some(StorageTableId::Jobs),
            detail: Some(String::from("write transaction page full")),
            ..SyntheticStorageMemberErrorOverrides::default()
        }),
    };
    let member_cause_b = StorageErrorCause::MemberSource {
        member_id: StorageIdentifier::Redb,
        source: build_boxed_storage_member_error(SyntheticStorageMemberErrorOverrides {
            table_id: Some(StorageTableId::CasIndex),
            detail: Some(String::from("completely distinct inner member failure")),
            ..SyntheticStorageMemberErrorOverrides::default()
        }),
    };
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        encoded_bytes: Some(b"CAUSE_OUTCOME_RAW_SENTINEL".to_vec()),
                        ..SettledOutputSlotConstructorParamsOverrides::default()
                    },
                )],
            }),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let refusal_replayed_1 =
        StorageErrorCause::RefusalDetail(StorageRefusalDetail::ReplayedFailure {
            outcome: envelope.clone(),
        });
    let refusal_replayed_2 =
        StorageErrorCause::RefusalDetail(StorageRefusalDetail::ReplayedFailure {
            outcome: envelope,
        });
    let refusal_lease = StorageErrorCause::RefusalDetail(StorageRefusalDetail::LiveLeaseConflict);

    // Act
    let member_debug = format!("{member_cause_a:?}");
    let member_display = member_cause_a.to_string();
    let refusal_debug = format!("{refusal_replayed_1:?}");
    let refusal_display = refusal_replayed_1.to_string();

    // Assert
    assert_eq!(member_cause_a, member_cause_b);
    assert_eq!(refusal_replayed_1, refusal_replayed_2);
    assert_ne!(refusal_replayed_1, refusal_lease);
    assert_ne!(member_cause_a, refusal_lease);
    assert_ne!(refusal_lease, member_cause_a);

    assert!(member_debug.contains("redb"));
    assert!(member_debug.contains("write transaction page full"));
    assert!(member_display.contains("redb"));
    assert!(member_display.contains("write transaction page full"));
    assert!(refusal_display.contains("replayed_failure"));
    assert!(!refusal_display.contains("CAUSE_OUTCOME_RAW_SENTINEL"));
    assert!(refusal_debug.contains("RefusalDetail"));
} // storage_error_cause_compares_outer_fields_excluding_opaque_source_and_formats_secret_free

/// Covers: XA-03, BRANCH-CONSTRUCTION-REASON-DISPLAY-AND-SOURCE, BRANCH-CONSTRUCTION-ERROR-RECOVERY-DIAGNOSTICS-AND-EQ
/// Contract: all nine StorageErrorConstructionReason variants render secret-free canonical spellings with None Error::source, and StorageErrorConstructionError exposes reason, Error::source, descriptor-only Debug/Display, PartialEq, and move-only into_unconsumed_single_use_inputs recovery.
/// Arrange: all nine closed StorageErrorConstructionReason variants alongside StorageErrorConstructionError instances carrying secret-wrapped single-use inputs with sentinel bytes.
/// Act: format Display and inspect Error::source on every reason, then inspect reason(), unconsumed_single_use_inputs(), Error::source(), Debug, Display, PartialEq, descriptor-only comparison, and into_unconsumed_single_use_inputs() on StorageErrorConstructionError.
/// Assert: every reason formats canonical identifier spellings and counts with None source, ConstructionError::source downcasts to &StorageErrorConstructionReason, Debug and Display omit secret sentinel bytes, equality distinguishes reason and payload variations while descriptor-only equality matches equal descriptors, and consuming recovery extracts the intact single-use input.
#[test]
fn storage_error_construction_reason_and_error_format_secret_free_expose_source_and_recover_inputs()
{
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let reasons = [
        (
            StorageErrorConstructionReason::StoreRootDisagreesWithTableSchema {
                store_root: StorageRootIdentifier::PlaintextCas,
                schema_store_root: StorageRootIdentifier::JobStore,
            },
            vec!["plaintext_cas", "job_store"],
        ),
        (
            StorageErrorConstructionReason::OperationFormDisagreesWithTableSchema {
                operation_table_schema: cas_schema,
                context_table_schema: jobs_schema,
            },
            vec![cas_schema.name(), jobs_schema.name()],
        ),
        (
            StorageErrorConstructionReason::OperationFormDisagreesWithStoreRoot {
                operation_store_root: StorageRootIdentifier::Temporary,
                context_store_root: StorageRootIdentifier::Configuration,
            },
            vec!["temporary", "configuration"],
        ),
        (
            StorageErrorConstructionReason::ObjectRootSchemeDisagreesWithContext {
                root_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            vec!["blake3_bao_1k", "ct_merkle_512_4k_v1"],
        ),
        (
            StorageErrorConstructionReason::CommitmentSchemeDisagreesWithTableSchema {
                context_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                table_schema: cas_schema,
            },
            vec!["blake3_bao_1k", cas_schema.name()],
        ),
        (
            StorageErrorConstructionReason::LocatorKindDisagreesWithTableSchema {
                context_locator_kind: SwarmLocatorKind::MerkleStreamNative,
                table_schema: cas_schema,
            },
            vec!["merkle_stream_native", cas_schema.name()],
        ),
        (
            StorageErrorConstructionReason::UnconsumedSingleUseInputsExceedMaximum {
                actual_count: 17,
                max_count: 16,
            },
            vec!["17", "16"],
        ),
        (
            StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
                disposition: StorageDisposition::AmbiguousInFlightFailure,
                input_count: 2,
            },
            vec!["ambiguous_in_flight_failure", "2"],
        ),
        (
            StorageErrorConstructionReason::UnconsumedInputsDisallowedForRefusalKind {
                refusal_kind: StorageRefusalKind::AlreadyClaimedSingleUseOutput,
                input_count: 1,
            },
            vec!["already_claimed_single_use_output", "1"],
        ),
    ];

    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let expected_input =
        build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: Some(b"CONSTRUCTION_ERR_SECRET_SENTINEL".to_vec()),
        });
    let construction_err_a =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
                    disposition: StorageDisposition::SettledPostEffectFailure,
                    input_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"CONSTRUCTION_ERR_SECRET_SENTINEL".to_vec()),
                },
            )]),
        });
    let construction_err_b =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
                    disposition: StorageDisposition::SettledPostEffectFailure,
                    input_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"CONSTRUCTION_ERR_SECRET_SENTINEL".to_vec()),
                },
            )]),
        });
    let construction_err_diff_bytes =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
                    disposition: StorageDisposition::SettledPostEffectFailure,
                    input_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"DIFFERENT_CONSTRUCTION_SECRET_32".to_vec()),
                },
            )]),
        });
    let construction_err_diff_reason =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedInputsDisallowedForRefusalKind {
                    refusal_kind: StorageRefusalKind::ReplayedFailure,
                    input_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"CONSTRUCTION_ERR_SECRET_SENTINEL".to_vec()),
                },
            )]),
        });

    // Act
    let rendered_reasons: Vec<_> = reasons
        .into_iter()
        .map(|(r, tokens)| (r.to_string(), r.source().is_some(), tokens))
        .collect();
    let err_debug = format!("{construction_err_a:?}");
    let err_display = construction_err_a.to_string();
    let source_reason = construction_err_a
        .source()
        .and_then(|src| src.downcast_ref::<StorageErrorConstructionReason>())
        .copied();
    let borrowed_len = construction_err_a.unconsumed_single_use_inputs().len();
    let descriptor_eq_same_form = single_use_input_descriptors_eq(
        construction_err_a.unconsumed_single_use_inputs(),
        construction_err_diff_bytes.unconsumed_single_use_inputs(),
    );

    // Assert
    for (text, has_source, expected_tokens) in rendered_reasons {
        assert!(!has_source);
        for tok in expected_tokens {
            assert!(text.contains(tok), "expected '{text}' to contain '{tok}'");
        }
    }

    assert_eq!(
        construction_err_a.reason(),
        &StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
            disposition: StorageDisposition::SettledPostEffectFailure,
            input_count: 1,
        }
    );
    assert_eq!(
        source_reason,
        Some(
            StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
                disposition: StorageDisposition::SettledPostEffectFailure,
                input_count: 1,
            }
        )
    );
    assert_eq!(borrowed_len, 1);
    assert!(err_debug.contains("WrappingKey"));
    assert!(!err_debug.contains("CONSTRUCTION_ERR_SECRET_SENTINEL"));
    assert!(err_display.contains("settled_post_effect_failure"));
    assert!(!err_display.contains("CONSTRUCTION_ERR_SECRET_SENTINEL"));

    assert_eq!(construction_err_a, construction_err_b);
    assert_ne!(construction_err_a, construction_err_diff_bytes);
    assert_ne!(construction_err_a, construction_err_diff_reason);
    assert!(descriptor_eq_same_form);

    let recovered = construction_err_a.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, vec![expected_input]);
} // storage_error_construction_reason_and_error_format_secret_free_expose_source_and_recover_inputs
