//! Reusable producer-contract fixture and slot/deduplication sample builders for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides,
    OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier, build_deployment_id,
    build_entitlement_id, build_interval_index, build_principal_id, build_single_use_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product,
};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    CustodyEligibleProtocolProduct, DerivedTablePlanParams, IdempotencyNamespace,
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, InputFingerprintRecord, InputFingerprintSlotForm,
    InputFingerprintSlotOverrides, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationOverrides, ProtocolProductCustodySlotParams,
    RetentionAndLeasePolicyOverrides, ServiceDeduplicationIdentity,
    SingleSlotInputFingerprintParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, SingleUseCustodyValue, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct, build_input_fingerprint_slot,
    build_outcome_output_slot_declaration, build_retention_and_lease_policy,
    build_single_use_custody_slot,
};

use super::interface::IdempotencyCallExecutionContext;

pub(super) struct ClaimableOutputFixture {
    pub(super) declaration: OutcomeOutputSlotDeclaration,
    pub(super) custody: Option<SingleUseCustodySlot>,
}

pub(super) fn plan_params_for_member(
    declaration: &IdempotencyStoreDeclaration,
    namespace: IdempotencyNamespace,
) -> IdempotencyStorePlanParams {
    let lease_ms = declaration.lease_duration_bounds().min_millis();
    let retention_ms = declaration.retention_bounds().min_millis().max(lease_ms);
    let timing_policy = build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
        lease_duration_millis: Some(lease_ms),
        retention_duration_millis: Some(retention_ms),
    });
    let additional_tables: BTreeSet<IdempotencyRecordTableKind> =
        declaration.supported_tables().iter().copied().collect();
    let additional_operations: BTreeSet<IdempotencyStoreOperationKind> =
        declaration.supported_operations().iter().copied().collect();
    let primary_table = additional_tables
        .iter()
        .next()
        .copied()
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    let primary_operation = additional_operations
        .iter()
        .next()
        .copied()
        .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease);
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace,
        timing_policy,
        primary_table,
        additional_tables,
        primary_operation,
        additional_operations,
    })
}

pub(super) fn single_slot_fingerprint(tag_byte: u8) -> InputFingerprintRecord {
    let slot = build_input_fingerprint_slot(InputFingerprintSlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 512,
        }),
        slot_digest: None,
    });
    let composite_fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(KeyedDigest {
                bytes: [tag_byte.max(1_u8); 64],
            }),
        });
    InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint,
        slot,
    })
}

pub(super) fn execution_context_for_seed(seed_byte: u8) -> IdempotencyCallExecutionContext {
    let fill = seed_byte.max(1_u8);
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([fill; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([fill; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000_u64),
    });
    IdempotencyCallExecutionContext {
        run_key,
        call_started_at_unix_millis: 1_700_000_000_100_u64,
    }
}

pub(super) fn stage_key_for_seed(seed_byte: u8) -> StageIdempotencyKey {
    let fill = seed_byte.max(1_u8);
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([fill; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some(
            [fill.saturating_add(1).max(1_u8); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        ),
        issued_at_unix_millis: Some(1_700_000_000_000_u64),
    })
}

pub(super) fn build_all_five_custody_slots() -> Vec<SingleUseCustodySlot> {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x71_u8; 32]),
    });
    let raw_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let raw_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(raw_wrapper)),
    });
    let dep_slot = SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
        slot_index: 1_u16,
        product: CustodyEligibleProtocolProduct::DeploymentAllocation(
            build_single_use_deployment_id(Default::default()),
        ),
    });
    let iss_slot = SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
        slot_index: 2_u16,
        product: CustodyEligibleProtocolProduct::IssuanceSecret(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                view: None,
            },
        )),
    });
    let intent_slot =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 3_u16,
            product: CustodyEligibleProtocolProduct::SignedIntent(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                },
            )),
        });
    let voucher_slot =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 4_u16,
            product: CustodyEligibleProtocolProduct::ClaimVoucher(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                    view: None,
                },
            )),
        });
    vec![raw_slot, dep_slot, iss_slot, intent_slot, voucher_slot]
}

pub(super) fn build_claimable_output_slot_and_custody(kind_index: usize) -> ClaimableOutputFixture {
    match kind_index {
        0 => ClaimableOutputFixture {
            declaration: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 0_u16,
                    slot_kind: ValidOutcomeOutputSlotKind::DeploymentAllocation(
                        DeploymentIdFormDescriptor::CanonicalBytes64,
                    ),
                },
            ),
            custody: Some(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::DeploymentAllocation(
                        build_single_use_deployment_id(Default::default()),
                    ),
                },
            )),
        },
        1 => ClaimableOutputFixture {
            declaration: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 0_u16,
                    slot_kind: ValidOutcomeOutputSlotKind::IssuanceSecret(
                        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                },
            ),
            custody: Some(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::IssuanceSecret(
                        build_issuance_secret_product(
                            IssuanceSecretProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                                ),
                                view: None,
                            },
                        ),
                    ),
                },
            )),
        },
        2 => ClaimableOutputFixture {
            declaration: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 0_u16,
                    slot_kind: ValidOutcomeOutputSlotKind::SignedIntent(
                        SignedIntentFormDescriptor::EvmEip712,
                    ),
                },
            ),
            custody: Some(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::SignedIntent(
                        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                            view: None,
                        }),
                    ),
                },
            )),
        },
        3 => ClaimableOutputFixture {
            declaration: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 0_u16,
                    slot_kind: ValidOutcomeOutputSlotKind::ClaimVoucher(
                        ClaimVoucherFormDescriptor::BaseDualSigned,
                    ),
                },
            ),
            custody: Some(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::ClaimVoucher(
                        build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                            form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                            view: None,
                        }),
                    ),
                },
            )),
        },
        4 => {
            let secret_form = SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 32,
            };
            let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
            let raw_form = SingleUseCustodySlotForm::RawWrapper(su_form);
            let declaration =
                build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                    slot_index: Some(0_u16),
                    custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                    single_use_custody_form: Some(Some(raw_form)),
                });
            let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x88_u8; 32]),
            });
            let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(secret)),
            });
            let custody = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(0_u16),
                slot_form: Some(raw_form),
                value: Some(SingleUseCustodyValue::RawWrapper(wrapper)),
            });
            ClaimableOutputFixture {
                declaration,
                custody: Some(custody),
            }
        }
        _ => ClaimableOutputFixture {
            declaration: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 0_u16,
                    slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                        MultiUseOutputCustodyMode::PublicCanonical,
                    ),
                },
            ),
            custody: None,
        },
    }
}

pub(super) fn validated_deduplication_samples() -> Vec<ServiceDeduplicationIdentity> {
    let reg = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::RegistryDeployment {
                deployment_id: build_deployment_id(Default::default()),
                entitlement_id: Some(build_entitlement_id(Default::default())),
                interval_index: Some(build_interval_index(Default::default())),
                minimum_tier: SettlementTierIdentifier::Hard,
            },
        },
    );
    let merkle = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::MerkleArtifact {
                artifact_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    bytes: None,
                }),
            },
        },
    );
    let rotation_counter = NonZeroU64::new(1_u64).unwrap_or(NonZeroU64::MIN);
    let rotation = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::MlDsa87KeyRotation {
                acting_principal: build_principal_id(Default::default()),
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                rotation_counter,
            },
        },
    );
    vec![reg, merkle, rotation]
}
