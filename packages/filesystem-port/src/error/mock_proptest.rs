//! Seeded multi-sample `proptest` strategies (`arb_*`) for [`super`] dispositions, refusal details, validated stage error contexts, and family errors.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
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
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
    SingleUseDeploymentId, SingleUseDeploymentIdConstructorParamsOverrides, build_principal_id,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};

use crate::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlot, FilesystemOperationKind,
};

use super::interface::{
    FilesystemDisposition, FilesystemError, FilesystemErrorCause, FilesystemErrorConstructorParams,
    FilesystemRecoveredInputs, FilesystemRecoveredInputsConstructorParams, FilesystemRefusalDetail,
    FilesystemStageErrorContext, FilesystemStageErrorContextConstructorParams,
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

fn arb_settlement_outcome_envelope()
-> BoxedStrategy<boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope> {
    let output_products_arm = (
        1_u64..=64_u64,
        1_700_000_000_000_u64..=1_700_000_999_999_u64,
        arb_from_slice(&OutputSlotCustodyMode::ALL),
        1_u8..=255_u8,
    )
        .prop_map(|(seq, settled_at, custody_mode, fill_byte)| {
            let slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
                slot_index: Some(0_u16),
                custody_mode: Some(custody_mode),
                encoded_bytes: Some(vec![fill_byte; 8]),
            });
            build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
                record_version: Some(SettlementOutcomeRecordVersion::V1),
                fencing_token: Some(build_fencing_token(
                    FencingTokenConstructorParamsOverrides {
                        sequence: Some(seq),
                    },
                )),
                settled_at_unix_millis: Some(settled_at),
                payload: Some(SettlementOutcomePayload::OutputProducts { slots: vec![slot] }),
            })
        })
        .boxed();

    let observed_arm = (
        1_u64..=64_u64,
        1_700_000_000_000_u64..=1_700_000_500_000_u64,
        0_u64..=10_000_u64,
        arb_from_slice(&ObservedSettlementFactKind::ALL),
        0_usize..=16_usize,
    )
        .prop_map(|(seq, observed_at, delta_millis, fact_kind, fact_len)| {
            let observed = build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(fact_kind),
                    observed_at_unix_millis: Some(observed_at),
                    observed_fact_bytes: Some(vec![0x33_u8; fact_len]),
                },
            );
            build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
                record_version: Some(SettlementOutcomeRecordVersion::V1),
                fencing_token: Some(build_fencing_token(
                    FencingTokenConstructorParamsOverrides {
                        sequence: Some(seq),
                    },
                )),
                settled_at_unix_millis: Some(observed_at.saturating_add(delta_millis)),
                payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
            })
        })
        .boxed();

    prop_oneof![output_products_arm, observed_arm].boxed()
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
        arb_settlement_outcome_envelope()
            .prop_map(|outcome| FilesystemRefusalDetail::ReplayedFailure { outcome }),
        Just(FilesystemRefusalDetail::LiveLeaseConflict),
        Just(FilesystemRefusalDetail::KeyPayloadMismatch),
        Just(FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput),
    ]
    .boxed()
}

fn arb_non_saga_run_scope_kind() -> BoxedStrategy<IdempotencyScopeKind> {
    prop_oneof![
        Just(IdempotencyScopeKind::StageExecution),
        Just(IdempotencyScopeKind::InnerFamilyCall),
        Just(IdempotencyScopeKind::SagaCompensation),
        Just(IdempotencyScopeKind::SagaFinalizer),
    ]
    .boxed()
}

fn arb_non_saga_run_key()
-> BoxedStrategy<boundary_wrappers::idempotency_primitives::StageIdempotencyKey> {
    (
        arb_non_saga_run_scope_kind(),
        1_u8..=255_u8,
        1_u8..=255_u8,
        1_700_000_000_000_u64..=1_700_000_999_999_u64,
    )
        .prop_map(|(scope_kind, corr_byte, digest_byte, issued_at)| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope_kind),
                correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([digest_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(issued_at),
            })
        })
        .boxed()
}

fn arb_principal_id() -> BoxedStrategy<PrincipalId> {
    prop_oneof![
        (1_u8..=255_u8).prop_map(|fill| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
                })),
            })
        }),
        (1_u8..=255_u8).prop_map(|fill| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: Some(PrincipalIdView::ProtocolBytes64(
                    ProtocolBytes64PrincipalView {
                        bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                    },
                )),
            })
        }),
    ]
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

fn arb_stage_context_for_scope(
    holder_scope: FilesystemHolderScope,
) -> BoxedStrategy<FilesystemStageErrorContext> {
    let optional_principal_strategy: BoxedStrategy<Option<PrincipalId>> = match holder_scope {
        FilesystemHolderScope::CustodyKeyringStore
        | FilesystemHolderScope::ConfigurationStore
        | FilesystemHolderScope::JobAndIdempotencyStore => {
            prop_oneof![Just(None), arb_principal_id().prop_map(Some)].boxed()
        }
        FilesystemHolderScope::PlaintextCasStore
        | FilesystemHolderScope::CiphertextStore
        | FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::ServiceLifecycleStore
        | FilesystemHolderScope::PackageManagerConfigScope => Just(None).boxed(),
    };

    let optional_merkle_strategy: BoxedStrategy<Option<MerkleRoot>> = match holder_scope {
        FilesystemHolderScope::PlaintextCasStore => prop_oneof![
            Just(None),
            arb_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1).prop_map(Some),
        ]
        .boxed(),
        FilesystemHolderScope::CiphertextStore => prop_oneof![
            Just(None),
            arb_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1).prop_map(Some),
            arb_merkle_root_for_scheme(CommitmentSchemeId::Blake3Bao1k).prop_map(Some),
        ]
        .boxed(),
        FilesystemHolderScope::ConfigurationStore
        | FilesystemHolderScope::JobAndIdempotencyStore
        | FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::CustodyKeyringStore
        | FilesystemHolderScope::ServiceLifecycleStore
        | FilesystemHolderScope::PackageManagerConfigScope => Just(None).boxed(),
    };

    (
        arb_from_slice(&FilesystemOperationKind::ALL),
        prop_oneof![
            Just(None),
            arb_from_slice(&FilesystemIdentifier::ALL).prop_map(Some),
        ],
        prop_oneof![Just(None), arb_non_saga_run_key().prop_map(Some)],
        any::<bool>(),
        1_u64..=64_u64,
        optional_principal_strategy,
        optional_merkle_strategy,
    )
        .prop_map(
            move |(
                operation_kind,
                optional_member_identifier,
                optional_idempotency_key,
                include_token,
                token_seq,
                optional_principal_id,
                optional_merkle_root,
            )| {
                let optional_fencing_token = if include_token
                    && optional_idempotency_key.is_some()
                    && operation_kind.is_irreversible_mutation()
                {
                    Some(build_fencing_token(
                        FencingTokenConstructorParamsOverrides {
                            sequence: Some(token_seq),
                        },
                    ))
                } else {
                    None
                };
                FilesystemStageErrorContext::try_new(FilesystemStageErrorContextConstructorParams {
                    holder_scope,
                    operation_kind,
                    optional_member_identifier,
                    optional_idempotency_key,
                    optional_fencing_token,
                    optional_principal_id,
                    optional_merkle_root,
                })
                .expect("generated stage-context tuple satisfies all scope and key invariants")
            },
        )
        .boxed()
}

/// Seeded multi-sample `proptest` strategy covering valid [`FilesystemStageErrorContext`] instances across all holder scopes, operations, keys, fencing tokens, principals, and Merkle roots.
pub fn arb_filesystem_stage_error_context() -> BoxedStrategy<FilesystemStageErrorContext> {
    let arms: Vec<BoxedStrategy<FilesystemStageErrorContext>> = FilesystemHolderScope::ALL
        .into_iter()
        .map(arb_stage_context_for_scope)
        .collect();
    Union::new(arms).boxed()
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
        form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        view: Some(DeploymentIdView {
            bytes: [non_zero; BYTES64_IDENTIFIER_BYTES],
        }),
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
    let optional_custody_secret_payload = if include_secret {
        Some(build_seeded_secret_wrapper(variant_selector, fill_byte))
    } else {
        None
    };
    Some(
        FilesystemRecoveredInputs::try_new(FilesystemRecoveredInputsConstructorParams {
            single_use_wrappers,
            single_use_deployment_ids,
            optional_custody_secret_payload,
        })
        .expect("seeded non-empty bounded wrapper counts satisfy FilesystemRecoveredInputs"),
    )
}

#[derive(Clone, Debug)]
enum SeededCauseChoice {
    MemberSource { code: u32 },
    Refusal(FilesystemRefusalDetail),
}

fn arb_cause_choice_for_disposition(
    disposition: FilesystemDisposition,
) -> BoxedStrategy<SeededCauseChoice> {
    let member_arm = (1_u32..=1_000_u32)
        .prop_map(|code| SeededCauseChoice::MemberSource { code })
        .boxed();
    match disposition {
        FilesystemDisposition::ValueRefusal => prop_oneof![
            member_arm,
            arb_filesystem_refusal_detail().prop_map(SeededCauseChoice::Refusal),
        ]
        .boxed(),
        FilesystemDisposition::PreEffectFailure => {
            let pre_effect_refusals = prop_oneof![
                arb_from_slice(&FilesystemIdentifier::ALL).prop_map(|identifier| {
                    FilesystemRefusalDetail::UnselectedIdentifier { identifier }
                }),
                arb_settlement_outcome_envelope()
                    .prop_map(|outcome| FilesystemRefusalDetail::ReplayedFailure { outcome }),
                Just(FilesystemRefusalDetail::LiveLeaseConflict),
                Just(FilesystemRefusalDetail::KeyPayloadMismatch),
                Just(FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput),
            ]
            .prop_map(SeededCauseChoice::Refusal)
            .boxed();
            prop_oneof![member_arm, pre_effect_refusals].boxed()
        }
        FilesystemDisposition::SettledPostEffectFailure => {
            let settled_refusals = prop_oneof![
                arb_settlement_outcome_envelope()
                    .prop_map(|outcome| FilesystemRefusalDetail::ReplayedFailure { outcome }),
                Just(FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput),
            ]
            .prop_map(SeededCauseChoice::Refusal)
            .boxed();
            prop_oneof![member_arm, settled_refusals].boxed()
        }
        FilesystemDisposition::AmbiguousInFlightFailure => member_arm,
    }
}

/// Seeded multi-sample `proptest` strategy covering valid [`FilesystemError`] instances across all dispositions, refusal details, stage contexts, opaque member sources, and pre-custody recovered wrapper combinations.
pub fn arb_filesystem_error() -> BoxedStrategy<FilesystemError> {
    arb_filesystem_disposition()
        .prop_flat_map(|disposition| {
            (
                Just(disposition),
                arb_filesystem_stage_error_context(),
                arb_cause_choice_for_disposition(disposition),
                0_usize..=2_usize,
                0_usize..=2_usize,
                any::<bool>(),
                0_u8..=5_u8,
                1_u8..=250_u8,
            )
        })
        .prop_map(
            |(
                disposition,
                stage_context,
                cause_choice,
                wrapper_count,
                deployment_count,
                include_secret,
                variant_selector,
                fill_byte,
            )| {
                let cause_admits_recovery = match &cause_choice {
                    SeededCauseChoice::MemberSource { .. } => true,
                    SeededCauseChoice::Refusal(detail) => detail.kind().admits_recovered_inputs(),
                };
                let optional_recovered_inputs =
                    if disposition.admits_pre_custody_recovery() && cause_admits_recovery {
                        build_seeded_recovered_inputs(
                            wrapper_count,
                            deployment_count,
                            include_secret,
                            variant_selector,
                            fill_byte,
                        )
                    } else {
                        None
                    };
                let cause = match cause_choice {
                    SeededCauseChoice::MemberSource { code } => {
                        FilesystemErrorCause::MemberSource(Box::new(
                            build_synthetic_filesystem_member_error(
                                SyntheticFilesystemMemberErrorOverrides {
                                    label: Some(format!("seeded-member-error-{code}")),
                                    code: Some(code),
                                },
                            ),
                        ))
                    }
                    SeededCauseChoice::Refusal(detail) => {
                        FilesystemErrorCause::RefusalDetail(detail)
                    }
                };
                FilesystemError::try_new(FilesystemErrorConstructorParams {
                    disposition,
                    stage_context,
                    cause,
                    optional_recovered_inputs,
                })
                .expect("seeded FilesystemError parameters satisfy all disposition and recovery invariants")
            },
        )
        .boxed()
}
