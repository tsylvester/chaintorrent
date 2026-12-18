//! Seeded multi-sample `proptest` strategies (`arb_*`) for [`super`] dispositions, refusal details, validated stage error contexts, and family errors.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingTokenConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
    build_execution_stage_idempotency_key, build_fencing_token, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalViewOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdView, ProtocolBytes64PrincipalViewOverrides, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_evm_bytes20_principal_view, build_principal_id, build_protocol_bytes64_principal_view,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParamsOverrides,
    build_ct_merkle_512_root, build_merkle_root,
};

use crate::declaration::{FilesystemIdentifier, FilesystemInputSlot};

use super::interface::{
    FilesystemDisposition, FilesystemError, FilesystemErrorNewParams,
    FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemNonAmbiguousDisposition, FilesystemNonEmptyStageRecovery,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition,
    FilesystemPreCustodyRefusalDetail, FilesystemRecoveredInputs,
    FilesystemRecoveredInputsConstructorParams, FilesystemRefusalDetail,
    FilesystemSettledRefusalDetail, FilesystemStageErrorContext,
    FilesystemStageErrorContextNewParams, FilesystemStageOperationContext,
    FilesystemStageRecoveredInputsParams, FilesystemStageScopeContext, FilesystemTypedFailure,
    FilesystemUnindexedHolderScope,
};
use super::mock::{
    SyntheticFilesystemMemberErrorOverrides, build_synthetic_filesystem_member_error,
};

fn arb_from_slice<T: Copy + std::fmt::Debug + 'static>(items: &'static [T]) -> BoxedStrategy<T> {
    let strategies: Vec<BoxedStrategy<T>> = items
        .iter()
        .copied()
        .map(|item| Just(item).boxed())
        .collect();
    Union::new(strategies).boxed()
}

fn arb_observed_settlement_outcome() -> BoxedStrategy<ObservedSettlementOutcome> {
    (
        1_u64..=64_u64,
        1_700_000_000_000_u64..=1_700_000_500_000_u64,
        0_u64..=10_000_u64,
        arb_from_slice(&ObservedSettlementFactKind::ALL),
        0_usize..=16_usize,
    )
        .prop_map(|(seq, observed_at, delta_millis, fact_kind, fact_len)| {
            let observation = build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(fact_kind),
                    observed_at_unix_millis: Some(observed_at),
                    observed_fact_bytes: Some(vec![0x33_u8; fact_len]),
                },
            );
            build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
                record_version: Some(SettlementOutcomeRecordVersion::V1),
                fencing_token: Some(build_fencing_token(
                    FencingTokenConstructorParamsOverrides {
                        sequence: Some(seq),
                    },
                )),
                settled_at_unix_millis: Some(observed_at.saturating_add(delta_millis)),
                observation: Some(observation),
            })
        })
        .boxed()
}

/// Seeded multi-sample `proptest` strategy covering all four closed [`FilesystemDisposition`] variants.
pub fn arb_filesystem_disposition() -> BoxedStrategy<FilesystemDisposition> {
    arb_from_slice(&FilesystemDisposition::ALL)
}

/// Seeded multi-sample `proptest` strategy covering all six closed [`FilesystemRefusalDetail`] variants.
pub fn arb_filesystem_refusal_detail() -> BoxedStrategy<FilesystemRefusalDetail> {
    prop_oneof![
        arb_from_slice(&FilesystemInputSlot::ALL).prop_map(|expected_slot| {
            FilesystemRefusalDetail::ReceiptFormRefusal { expected_slot }
        }),
        arb_from_slice(&FilesystemIdentifier::ALL).prop_map(|identifier| {
            FilesystemRefusalDetail::UnselectedIdentifier { identifier }
        }),
        arb_observed_settlement_outcome()
            .prop_map(|outcome| FilesystemRefusalDetail::ReplayedFailure { outcome }),
        Just(FilesystemRefusalDetail::LiveLeaseConflict),
        Just(FilesystemRefusalDetail::KeyPayloadMismatch),
        Just(FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput),
    ]
    .boxed()
}

fn arb_execution_stage_key() -> BoxedStrategy<ExecutionStageIdempotencyKey> {
    (
        arb_from_slice(&ExecutionIdempotencyScopeKind::ALL),
        1_u8..=255_u8,
        1_u8..=255_u8,
        1_700_000_000_000_u64..=1_700_000_999_999_u64,
    )
        .prop_map(|(scope_kind, corr_byte, digest_byte, issued_at)| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(scope_kind),
                    correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([digest_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    issued_at_unix_millis: Some(issued_at),
                },
            )
        })
        .boxed()
}

fn arb_principal_id() -> BoxedStrategy<PrincipalId> {
    prop_oneof![
        (1_u8..=255_u8).prop_map(|fill| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some([fill; EVM_PRINCIPAL_ID_BYTES]),
                    }),
                )),
                ..Default::default()
            })
        }),
        (1_u8..=255_u8).prop_map(|fill| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                view: Some(PrincipalIdView::ProtocolBytes64(
                    build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                        bytes: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                    }),
                )),
                ..Default::default()
            })
        }),
    ]
    .boxed()
}

fn arb_ct_merkle_512_root() -> BoxedStrategy<CtMerkle512Root> {
    (1_u8..=255_u8)
        .prop_map(|fill| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([fill; MERKLE_ROOT_BYTE_LENGTH]),
            })
        })
        .boxed()
}

fn arb_merkle_root_for_scheme(scheme_id: CommitmentSchemeId) -> BoxedStrategy<MerkleRoot> {
    (1_u8..=255_u8)
        .prop_map(move |fill| {
            let bytes = match scheme_id {
                CommitmentSchemeId::CtMerkle512_4kV1 => [fill; MERKLE_ROOT_BYTE_LENGTH],
                CommitmentSchemeId::Blake3Bao1k => {
                    let mut buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
                    buf[..32].fill(fill);
                    buf
                }
            };
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(scheme_id),
                bytes: Some(bytes),
            })
        })
        .boxed()
}

fn arb_stage_scope_context() -> BoxedStrategy<FilesystemStageScopeContext> {
    prop_oneof![
        (
            arb_from_slice(&FilesystemIdentityHolderScope::ALL),
            prop_oneof![Just(None), arb_principal_id().prop_map(Some)],
        )
            .prop_map(|(holder_scope, optional_principal_id)| {
                FilesystemStageScopeContext::IdentityPartitioned {
                    holder_scope,
                    optional_principal_id,
                }
            }),
        prop_oneof![Just(None), arb_ct_merkle_512_root().prop_map(Some)].prop_map(
            |optional_merkle_root| {
                FilesystemStageScopeContext::PlaintextCas {
                    optional_merkle_root,
                }
            }
        ),
        prop_oneof![
            Just(None),
            arb_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1).prop_map(Some),
            arb_merkle_root_for_scheme(CommitmentSchemeId::Blake3Bao1k).prop_map(Some),
        ]
        .prop_map(
            |optional_merkle_root| FilesystemStageScopeContext::Ciphertext {
                optional_merkle_root,
            }
        ),
        arb_from_slice(&FilesystemUnindexedHolderScope::ALL)
            .prop_map(|holder_scope| FilesystemStageScopeContext::Unindexed { holder_scope }),
    ]
    .boxed()
}

fn arb_stage_operation_context() -> BoxedStrategy<FilesystemStageOperationContext> {
    prop_oneof![
        prop_oneof![Just(None), arb_execution_stage_key().prop_map(Some)].prop_map(
            |optional_idempotency_key| FilesystemStageOperationContext::ReadCommittedEntry {
                optional_idempotency_key,
            }
        ),
        arb_from_slice(&FilesystemMutatingOperationKind::ALL).prop_map(|operation_kind| {
            FilesystemStageOperationContext::UnkeyedMutation { operation_kind }
        }),
        (
            arb_from_slice(&FilesystemMutatingOperationKind::ALL),
            arb_execution_stage_key(),
            prop_oneof![
                Just(None),
                (1_u64..=64_u64).prop_map(|seq| {
                    Some(build_fencing_token(
                        FencingTokenConstructorParamsOverrides {
                            sequence: Some(seq),
                        },
                    ))
                }),
            ],
        )
            .prop_map(
                |(operation_kind, idempotency_key, optional_fencing_token)| {
                    FilesystemStageOperationContext::KeyedMutation {
                        operation_kind,
                        idempotency_key,
                        optional_fencing_token,
                    }
                }
            ),
    ]
    .boxed()
}

/// Seeded multi-sample `proptest` strategy covering valid [`FilesystemStageErrorContext`] instances across all holder scopes, operations, keys, fencing tokens, principals, and Merkle roots.
pub fn arb_filesystem_stage_error_context() -> BoxedStrategy<FilesystemStageErrorContext> {
    (
        arb_stage_scope_context(),
        arb_stage_operation_context(),
        prop_oneof![
            Just(None),
            arb_from_slice(&FilesystemIdentifier::ALL).prop_map(Some),
        ],
    )
        .prop_map(|(scope, operation, optional_member_identifier)| {
            FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
                scope,
                operation,
                optional_member_identifier,
            })
        })
        .boxed()
}

fn build_seeded_secret_wrapper(variant_selector: u8, fill_byte: u8) -> SecretWrapper {
    let form_descriptor = if variant_selector & 1_u8 == 0_u8 {
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 16,
        }
    } else {
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 16,
        }
    };
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        secret_bytes: Some(vec![fill_byte; 16]),
    })
}

fn build_seeded_single_use_wrapper(variant_selector: u8, fill_byte: u8) -> SingleUseWrapper {
    match variant_selector {
        0_u8 | 3_u8 | 6_u8 => {
            let secret_form = SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 16,
            };
            let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![fill_byte; 16]),
            });
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(secret)),
            })
        }
        1_u8 | 4_u8 | 7_u8 => {
            let secret_form = SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 16,
            };
            let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![fill_byte; 16]),
            });
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(secret)),
            })
        }
        _ => build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 16,
            }),
            material: Some(SingleUseMaterial::Public(vec![fill_byte; 16])),
        }),
    }
}

fn build_seeded_single_use_deployment_id(fill_byte: u8) -> SingleUseDeploymentId {
    let non_zero = if fill_byte == 0_u8 { 1_u8 } else { fill_byte };
    build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([non_zero; BYTES64_IDENTIFIER_BYTES]),
        })),
        ..Default::default()
    })
}

fn build_seeded_recovered_inputs(
    wrapper_count: usize,
    deployment_count: usize,
    include_secret: bool,
    variant_selector: u8,
    fill_byte: u8,
) -> Option<FilesystemRecoveredInputs> {
    if wrapper_count == 0 && deployment_count == 0 && !include_secret {
        return None;
    }
    let optional_custody_secret_payload = if include_secret {
        Some(build_seeded_secret_wrapper(variant_selector, fill_byte))
    } else {
        None
    };
    if wrapper_count <= 1 && deployment_count <= 1 {
        let recovery = match (wrapper_count, deployment_count) {
            (1, 0) => FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                single_use_wrapper: build_seeded_single_use_wrapper(variant_selector, fill_byte),
                optional_custody_secret_payload,
            },
            (0, 1) => FilesystemNonEmptyStageRecovery::DeploymentId {
                single_use_deployment_id: build_seeded_single_use_deployment_id(fill_byte),
                optional_custody_secret_payload,
            },
            (1, 1) => FilesystemNonEmptyStageRecovery::WrapperAndDeploymentId {
                single_use_wrapper: build_seeded_single_use_wrapper(variant_selector, fill_byte),
                single_use_deployment_id: build_seeded_single_use_deployment_id(fill_byte),
                optional_custody_secret_payload,
            },
            _ => FilesystemNonEmptyStageRecovery::CustodySecret {
                custody_secret_payload: build_seeded_secret_wrapper(variant_selector, fill_byte),
            },
        };
        return Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams { recovery },
        ));
    }
    let mut single_use_wrappers = Vec::with_capacity(wrapper_count);
    for idx in 0..wrapper_count {
        let step_byte = u8::try_from(idx).unwrap_or(0_u8);
        single_use_wrappers.push(build_seeded_single_use_wrapper(
            variant_selector.wrapping_add(step_byte),
            fill_byte.wrapping_add(step_byte),
        ));
    }
    let mut single_use_deployment_ids = Vec::with_capacity(deployment_count);
    for idx in 0..deployment_count {
        let step_byte = u8::try_from(idx).unwrap_or(1_u8);
        single_use_deployment_ids.push(build_seeded_single_use_deployment_id(
            fill_byte.saturating_add(step_byte).max(1_u8),
        ));
    }
    Some(
        FilesystemRecoveredInputs::try_new(FilesystemRecoveredInputsConstructorParams {
            single_use_wrappers,
            single_use_deployment_ids,
            optional_custody_secret_payload,
        })
        .expect("seeded non-empty bounded wrapper counts satisfy FilesystemRecoveredInputs"),
    )
}

fn arb_optional_seeded_recovered_inputs() -> BoxedStrategy<Option<FilesystemRecoveredInputs>> {
    (
        0_usize..=2_usize,
        0_usize..=2_usize,
        any::<bool>(),
        0_u8..=5_u8,
        1_u8..=250_u8,
    )
        .prop_map(
            |(wrapper_count, deployment_count, include_secret, variant_selector, fill_byte)| {
                build_seeded_recovered_inputs(
                    wrapper_count,
                    deployment_count,
                    include_secret,
                    variant_selector,
                    fill_byte,
                )
            },
        )
        .boxed()
}

fn arb_pre_custody_refusal_detail() -> BoxedStrategy<FilesystemPreCustodyRefusalDetail> {
    prop_oneof![
        arb_from_slice(&FilesystemIdentifier::ALL).prop_map(|identifier| {
            FilesystemPreCustodyRefusalDetail::UnselectedIdentifier { identifier }
        }),
        Just(FilesystemPreCustodyRefusalDetail::LiveLeaseConflict),
        Just(FilesystemPreCustodyRefusalDetail::KeyPayloadMismatch),
    ]
    .boxed()
}

fn arb_settled_refusal_detail() -> BoxedStrategy<FilesystemSettledRefusalDetail> {
    prop_oneof![
        arb_observed_settlement_outcome()
            .prop_map(|outcome| FilesystemSettledRefusalDetail::ReplayedFailure { outcome }),
        Just(FilesystemSettledRefusalDetail::AlreadyClaimedSingleUseOutput),
    ]
    .boxed()
}

fn arb_filesystem_typed_failure() -> BoxedStrategy<FilesystemTypedFailure> {
    prop_oneof![
        (
            arb_from_slice(&FilesystemInputSlot::ALL),
            arb_optional_seeded_recovered_inputs(),
        )
            .prop_map(|(expected_slot, optional_recovered_inputs)| {
                FilesystemTypedFailure::ReceiptFormRefusal {
                    expected_slot,
                    optional_recovered_inputs,
                }
            }),
        (
            arb_from_slice(&FilesystemPreCustodyDisposition::ALL),
            arb_pre_custody_refusal_detail(),
            arb_optional_seeded_recovered_inputs(),
        )
            .prop_map(|(disposition, detail, optional_recovered_inputs)| {
                FilesystemTypedFailure::PreCustodyRefusal {
                    disposition,
                    detail,
                    optional_recovered_inputs,
                }
            }),
        (
            arb_from_slice(&FilesystemNonAmbiguousDisposition::ALL),
            arb_settled_refusal_detail(),
        )
            .prop_map(|(disposition, detail)| {
                FilesystemTypedFailure::SettledRefusal {
                    disposition,
                    detail,
                }
            }),
        (
            arb_from_slice(&FilesystemPreCustodyDisposition::ALL),
            1_u32..=1_000_u32,
            arb_optional_seeded_recovered_inputs(),
        )
            .prop_map(|(disposition, code, optional_recovered_inputs)| {
                FilesystemTypedFailure::PreCustodyMember {
                    disposition,
                    source: Box::new(build_synthetic_filesystem_member_error(
                        SyntheticFilesystemMemberErrorOverrides {
                            label: Some(format!("seeded-pre-custody-member-error-{code}")),
                            code: Some(code),
                        },
                    )),
                    optional_recovered_inputs,
                }
            }),
        (
            arb_from_slice(&FilesystemPostCustodyDisposition::ALL),
            1_u32..=1_000_u32,
        )
            .prop_map(
                |(disposition, code)| FilesystemTypedFailure::PostCustodyMember {
                    disposition,
                    source: Box::new(build_synthetic_filesystem_member_error(
                        SyntheticFilesystemMemberErrorOverrides {
                            label: Some(format!("seeded-post-custody-member-error-{code}")),
                            code: Some(code),
                        },
                    )),
                }
            ),
    ]
    .boxed()
}

/// Seeded multi-sample `proptest` strategy covering valid [`FilesystemError`] instances across all dispositions, refusal details, stage contexts, opaque member sources, and pre-custody recovered wrapper combinations.
pub fn arb_filesystem_error() -> BoxedStrategy<FilesystemError> {
    (
        arb_filesystem_stage_error_context(),
        arb_filesystem_typed_failure(),
    )
        .prop_map(|(stage_context, failure)| {
            FilesystemError::new(FilesystemErrorNewParams {
                stage_context,
                failure,
            })
        })
        .boxed()
}
