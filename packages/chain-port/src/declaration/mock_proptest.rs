//! Deterministic multi-sample `proptest` strategies for all nine wire-coded closed identifiers, all seven narrowed closed-set subsets, [`ValidatedBasePricingPolicySet`], [`ChainAccessScope`], [`BaseServiceCapabilities`], [`ImportedHardBFreezeSnapshot`], [`ChainPqBFreezeContinuitySummary`], [`ChainPqServiceCapabilities`], and [`ChainServiceCapabilities`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use proptest::collection::btree_set;
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ChainPqCaip2ChainIdConstructorParamsOverrides, Eip155Caip2ChainIdConstructorParamsOverrides,
    MAX_INTENT_CALL_PAYLOAD_BYTES, build_chain_pq_caip2_chain_id, build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::ledger_views::{
    MAX_CT_PROOF_PACKET_BYTES, arb_pq_stark_verifier_posture, arb_pq_utility_precompile_posture,
};

use super::interface::{
    BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
    ChainCrashRepetitionPolicy, ChainCrossSlotRelation, ChainDeclarationDomain, ChainEffectPosture,
    ChainFinalityMode, ChainInputSlot, ChainOperation, ChainOutputSlot,
    ChainPqAdmittedVerifierForm, ChainPqPricedHashCardForm, ChainPqRecipientArchiveEnvelopeForm,
    EVM_BLOCK_HASH_BYTES, MIN_POA_VALIDATOR_OPERATOR_COUNT, MIN_QUORUM_ENDPOINT_COUNT,
    NonArchiveChainOperation, PricedSettlementTier, PureLatticePqVerifierForm,
    ValidatedBasePricingPolicySet,
};
use super::interface_capabilities::{
    BaseServiceCapabilities, BoundedChainPqMaxContractCodeBytes,
    BoundedChainPqMaxContractCodeBytesConstructorParams, BoundedChainPqTxMaxBytes,
    BoundedChainPqTxMaxBytesConstructorParams, BoundedCtJmtProofCeilingBytes,
    BoundedCtJmtProofCeilingBytesConstructorParams, BoundedPoaValidatorCount,
    BoundedPoaValidatorCountConstructorParams, BoundedQuorumEndpointCount,
    BoundedQuorumEndpointCountConstructorParams, ChainPqBFreezeContinuitySummary,
    ChainPqServiceCapabilities, ChainServiceCapabilities, DistinctBaseContractPair,
    DistinctBaseContractPairConstructorParams, DistinctChainPqContractPair,
    DistinctChainPqContractPairConstructorParams, ImportedHardBFreezeSnapshot, NonZeroEvmDigest32,
    NonZeroEvmDigest32ConstructorParams, ValidatedBaseServiceCapabilitiesParams,
    ValidatedChainPqServiceCapabilitiesParams, ValidatedChainPqVerifierPolicy,
    ValidatedImportedHardBFreezeSnapshotParams,
};
use super::interface_error::{
    BaseRecipientArchiveEnvelopeFormStrategy, BaseServiceCapabilitiesStrategy,
    BaseUnpricedHashCardFormStrategy, ChainAccessScopeStrategy, ChainCrashRepetitionPolicyStrategy,
    ChainCrossSlotRelationStrategy, ChainDeclarationDomainStrategy, ChainEffectPostureStrategy,
    ChainFinalityModeStrategy, ChainInputSlotStrategy, ChainOperationStrategy,
    ChainOutputSlotStrategy, ChainPqAdmittedVerifierFormStrategy,
    ChainPqBFreezeContinuitySummaryStrategy, ChainPqPricedHashCardFormStrategy,
    ChainPqRecipientArchiveEnvelopeFormStrategy, ChainPqServiceCapabilitiesStrategy,
    ChainServiceCapabilitiesStrategy, ImportedHardBFreezeSnapshotStrategy,
    InternalAliasNamespaceAllowlistStrategy, InternalOperationsAndNamespacesStrategy,
    NonArchiveChainOperationStrategy, PricedSettlementTierStrategy,
    PureLatticePqVerifierFormStrategy, ValidatedBasePricingPolicySetStrategy,
};
use super::interface_scope::{
    ChainAccessScope, ValidatedChainAccessScopeParams, ValidatedChainContractBinding,
    ValidatedOperationsAndNamespaces, VerifiedAliasNamespaceAllowlist,
    VerifiedAliasNamespaceAllowlistConstructorParams, VerifiedBaseContractAllowlist,
    VerifiedBaseContractAllowlistConstructorParams, VerifiedChainPqContractAllowlist,
    VerifiedChainPqContractAllowlistConstructorParams,
};
use super::mock::{build_evm_principal_with_fill, build_pq_principal_with_fill};

/// Emits every [`ChainDeclarationDomain`] variant in `ChainDeclarationDomain::ALL`.
pub fn arb_chain_declaration_domain() -> ChainDeclarationDomainStrategy {
    select(ChainDeclarationDomain::ALL.to_vec()).boxed()
}

/// Emits every [`ChainOperation`] variant in `ChainOperation::ALL`.
pub fn arb_chain_operation() -> ChainOperationStrategy {
    select(ChainOperation::ALL.to_vec()).boxed()
}

/// Emits every [`ChainInputSlot`] variant in `ChainInputSlot::ALL`.
pub fn arb_chain_input_slot() -> ChainInputSlotStrategy {
    select(ChainInputSlot::ALL.to_vec()).boxed()
}

/// Emits every [`ChainOutputSlot`] variant in `ChainOutputSlot::ALL`.
pub fn arb_chain_output_slot() -> ChainOutputSlotStrategy {
    select(ChainOutputSlot::ALL.to_vec()).boxed()
}

/// Emits every [`ChainCrossSlotRelation`] variant in `ChainCrossSlotRelation::ALL`.
pub fn arb_chain_cross_slot_relation() -> ChainCrossSlotRelationStrategy {
    select(ChainCrossSlotRelation::ALL.to_vec()).boxed()
}

/// Emits every [`ChainEffectPosture`] variant in `ChainEffectPosture::ALL`.
pub fn arb_chain_effect_posture() -> ChainEffectPostureStrategy {
    select(ChainEffectPosture::ALL.to_vec()).boxed()
}

/// Emits every [`ChainFinalityMode`] variant in `ChainFinalityMode::ALL`.
pub fn arb_chain_finality_mode() -> ChainFinalityModeStrategy {
    select(ChainFinalityMode::ALL.to_vec()).boxed()
}

/// Emits every [`ChainCrashRepetitionPolicy`] variant in `ChainCrashRepetitionPolicy::ALL`.
pub fn arb_chain_crash_repetition_policy() -> ChainCrashRepetitionPolicyStrategy {
    select(ChainCrashRepetitionPolicy::ALL.to_vec()).boxed()
}

/// Emits every [`PricedSettlementTier`] variant in `PricedSettlementTier::ALL`.
pub fn arb_priced_settlement_tier() -> PricedSettlementTierStrategy {
    select(PricedSettlementTier::ALL.to_vec()).boxed()
}

/// Emits every [`NonArchiveChainOperation`] variant in `NonArchiveChainOperation::ALL`.
pub fn arb_non_archive_chain_operation() -> NonArchiveChainOperationStrategy {
    select(NonArchiveChainOperation::ALL.to_vec()).boxed()
}

/// Emits every [`BaseUnpricedHashCardForm`] variant in `BaseUnpricedHashCardForm::ALL`.
pub fn arb_base_unpriced_hash_card_form() -> BaseUnpricedHashCardFormStrategy {
    select(BaseUnpricedHashCardForm::ALL.to_vec()).boxed()
}

/// Emits every [`ChainPqPricedHashCardForm`] variant in `ChainPqPricedHashCardForm::ALL`.
pub fn arb_chain_pq_priced_hash_card_form() -> ChainPqPricedHashCardFormStrategy {
    select(ChainPqPricedHashCardForm::ALL.to_vec()).boxed()
}

/// Emits every [`PureLatticePqVerifierForm`] variant in `PureLatticePqVerifierForm::ALL`.
pub fn arb_pure_lattice_pq_verifier_form() -> PureLatticePqVerifierFormStrategy {
    select(PureLatticePqVerifierForm::ALL.to_vec()).boxed()
}

/// Emits every [`ChainPqAdmittedVerifierForm`] variant in `ChainPqAdmittedVerifierForm::ALL`.
pub fn arb_chain_pq_admitted_verifier_form() -> ChainPqAdmittedVerifierFormStrategy {
    select(ChainPqAdmittedVerifierForm::ALL.to_vec()).boxed()
}

/// Emits every [`BaseRecipientArchiveEnvelopeForm`] variant in `BaseRecipientArchiveEnvelopeForm::ALL`.
pub fn arb_base_recipient_archive_envelope_form() -> BaseRecipientArchiveEnvelopeFormStrategy {
    select(BaseRecipientArchiveEnvelopeForm::ALL.to_vec()).boxed()
}

/// Emits every [`ChainPqRecipientArchiveEnvelopeForm`] variant in `ChainPqRecipientArchiveEnvelopeForm::ALL`.
pub fn arb_chain_pq_recipient_archive_envelope_form() -> ChainPqRecipientArchiveEnvelopeFormStrategy
{
    select(ChainPqRecipientArchiveEnvelopeForm::ALL.to_vec()).boxed()
}

/// Emits every [`ValidatedBasePricingPolicySet`] variant in `ValidatedBasePricingPolicySet::ALL`.
pub fn arb_validated_base_pricing_policy_set() -> ValidatedBasePricingPolicySetStrategy {
    select(ValidatedBasePricingPolicySet::ALL.to_vec()).boxed()
}

pub(super) fn arb_alias_namespace_allowlist() -> InternalAliasNamespaceAllowlistStrategy {
    let candidates = vec![
        "a".to_owned(),
        "crates.io".to_owned(),
        "npmjs.org".to_owned(),
        "pypi.org".to_owned(),
        "x".repeat(128),
    ];
    btree_set(select(candidates), 1..=4)
        .prop_map(|namespaces| {
            VerifiedAliasNamespaceAllowlist::try_new(
                VerifiedAliasNamespaceAllowlistConstructorParams { namespaces },
            )
            .expect("printable-ASCII 1..=128 byte namespaces satisfy allowlist bounds")
        })
        .boxed()
}

pub(super) fn arb_operations_and_namespaces() -> InternalOperationsAndNamespacesStrategy {
    prop_oneof![
        (
            arb_non_archive_chain_operation(),
            btree_set(arb_non_archive_chain_operation(), 0..=6),
        )
            .prop_map(|(primary_operation, additional_operations)| {
                ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
                    primary_operation,
                    additional_operations,
                }
            }),
        (
            arb_chain_operation(),
            btree_set(arb_chain_operation(), 0..=6)
        )
            .prop_map(|(primary_operation, additional_operations)| {
                ValidatedOperationsAndNamespaces::NoNamespacesArchivePermitted {
                    primary_operation,
                    additional_operations,
                }
            }),
        (
            arb_alias_namespace_allowlist(),
            btree_set(arb_non_archive_chain_operation(), 0..=6),
        )
            .prop_map(|(allowlisted_namespaces, additional_operations)| {
                ValidatedOperationsAndNamespaces::AllowlistedNamespacesArchiveDisallowed {
                    allowlisted_namespaces,
                    additional_operations,
                }
            }),
        (
            arb_alias_namespace_allowlist(),
            btree_set(arb_chain_operation(), 0..=6),
        )
            .prop_map(|(allowlisted_namespaces, additional_operations)| {
                ValidatedOperationsAndNamespaces::AllowlistedNamespacesArchivePermitted {
                    allowlisted_namespaces,
                    additional_operations,
                }
            }),
    ]
    .boxed()
}

/// Emits validated [`ChainAccessScope`] instances across `Base` (`20`-byte) and `Chain_PQ` (`64`-byte) boundary extremes and interior combinations.
pub fn arb_chain_access_scope() -> ChainAccessScopeStrategy {
    let base_binding = (
        1_u64..=1_000_000_u64,
        any::<bool>(),
        btree_set(1_u8..=u8::MAX, 1..=4),
    )
        .prop_map(|(chain_id, has_allowlist, fills)| {
            let caip2_chain_id =
                build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
                    chain_id: Some(chain_id),
                });
            let allowlisted_contracts = if has_allowlist {
                let principals = fills
                    .into_iter()
                    .map(build_evm_principal_with_fill)
                    .collect();
                Some(
                    VerifiedBaseContractAllowlist::try_new(
                        VerifiedBaseContractAllowlistConstructorParams { principals },
                    )
                    .expect("1..=4 20-byte principals satisfy Base contract allowlist bounds"),
                )
            } else {
                None
            };
            ValidatedChainContractBinding::Base {
                caip2_chain_id,
                allowlisted_contracts,
            }
        });
    let pq_binding = (
        1_u64..=1_000_000_u64,
        any::<bool>(),
        btree_set(1_u8..=u8::MAX, 1..=4),
    )
        .prop_map(|(chain_id, has_allowlist, fills)| {
            let caip2_chain_id =
                build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
                    chain_id: Some(chain_id),
                });
            let allowlisted_contracts = if has_allowlist {
                let principals = fills
                    .into_iter()
                    .map(build_pq_principal_with_fill)
                    .collect();
                Some(
                    VerifiedChainPqContractAllowlist::try_new(
                        VerifiedChainPqContractAllowlistConstructorParams { principals },
                    )
                    .expect("1..=4 64-byte principals satisfy Chain_PQ contract allowlist bounds"),
                )
            } else {
                None
            };
            ValidatedChainContractBinding::ChainPq {
                caip2_chain_id,
                allowlisted_contracts,
            }
        });
    (
        prop_oneof![base_binding, pq_binding],
        arb_operations_and_namespaces(),
    )
        .prop_map(|(contract_binding, operations_and_namespaces)| {
            ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
                contract_binding,
                operations_and_namespaces,
            })
        })
        .boxed()
}

/// Emits validated [`BaseServiceCapabilities`] instances across `Base` boundary extremes and interior combinations.
pub fn arb_base_service_capabilities() -> BaseServiceCapabilitiesStrategy {
    (
        1_u64..=1_000_000_u64,
        1_u8..=127_u8,
        128_u8..=u8::MAX,
        arb_validated_base_pricing_policy_set(),
        select(ContentTermsFormDescriptor::ALL.to_vec()),
        select(VerifierForm::ALL.to_vec()),
        select(PaymentAssetIdFormDescriptor::ALL.to_vec()),
        select(TlsProfileDescriptorFormDescriptor::ALL.to_vec()),
        MIN_QUORUM_ENDPOINT_COUNT..=9_u8,
    )
        .prop_map(
            |(
                chain_id,
                reg_fill,
                adapter_fill,
                pricing_policy_set,
                primary_content_terms_form,
                primary_verifier_form,
                primary_payment_asset_form,
                tls_profile_form,
                endpoint_count,
            )| {
                let caip2_chain_id =
                    build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
                        chain_id: Some(chain_id),
                    });
                let contracts =
                    DistinctBaseContractPair::try_new(DistinctBaseContractPairConstructorParams {
                        registry_contract: build_evm_principal_with_fill(reg_fill),
                        adapter_registry_contract: build_evm_principal_with_fill(adapter_fill),
                    })
                    .expect("disjoint fill ranges yield distinct Base contract principals");
                let quorum_endpoint_count = BoundedQuorumEndpointCount::try_new(
                    BoundedQuorumEndpointCountConstructorParams { endpoint_count },
                )
                .expect("endpoint_count >= MIN_QUORUM_ENDPOINT_COUNT");
                BaseServiceCapabilities::from_validated(ValidatedBaseServiceCapabilitiesParams {
                    caip2_chain_id,
                    contracts,
                    pricing_policy_set,
                    primary_content_terms_form,
                    additional_content_terms_forms: BTreeSet::new(),
                    primary_verifier_form,
                    additional_verifier_forms: BTreeSet::new(),
                    primary_payment_asset_form,
                    additional_payment_asset_forms: BTreeSet::new(),
                    tls_profile_form,
                    quorum_endpoint_count,
                })
            },
        )
        .boxed()
}

/// Emits validated [`ImportedHardBFreezeSnapshot`] instances across boundary and interior block heights and digests.
pub fn arb_imported_hard_b_freeze_snapshot() -> ImportedHardBFreezeSnapshotStrategy {
    (
        prop_oneof![Just(1_u64), 2_u64..=100_000_000_u64, Just(u64::MAX)],
        1_u8..=u8::MAX,
        1_u8..=u8::MAX,
        1_u8..=u8::MAX,
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(
            |(height, hash_fill, root_fill, genesis_fill, verified_records, refunded_locks)| {
                let base_freeze_block_height =
                    NonZeroU64::new(height).expect("generated height >= 1");
                let base_freeze_block_hash =
                    NonZeroEvmDigest32::try_new(NonZeroEvmDigest32ConstructorParams {
                        bytes: [hash_fill; EVM_BLOCK_HASH_BYTES],
                    })
                    .expect("fill >= 1 is non-zero");
                let base_freeze_state_root =
                    NonZeroEvmDigest32::try_new(NonZeroEvmDigest32ConstructorParams {
                        bytes: [root_fill; EVM_BLOCK_HASH_BYTES],
                    })
                    .expect("fill >= 1 is non-zero");
                let imported_genesis_state_root =
                    build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                        bytes: Some([genesis_fill; MERKLE_ROOT_BYTE_LENGTH]),
                    });
                ImportedHardBFreezeSnapshot::from_validated(
                    ValidatedImportedHardBFreezeSnapshotParams {
                        base_freeze_block_height,
                        base_freeze_block_hash,
                        base_freeze_state_root,
                        imported_genesis_state_root,
                        verified_mldsa87_anchor_records: verified_records,
                        auto_refunded_undelivered_locks: refunded_locks,
                    },
                )
            },
        )
        .boxed()
}

/// Emits both [`ChainPqBFreezeContinuitySummary`] postures (`PreCutoverBaseLive` and `ImportedHardSnapshot`).
pub fn arb_chain_pq_b_freeze_continuity_summary() -> ChainPqBFreezeContinuitySummaryStrategy {
    prop_oneof![
        Just(ChainPqBFreezeContinuitySummary::PreCutoverBaseLive),
        arb_imported_hard_b_freeze_snapshot()
            .prop_map(ChainPqBFreezeContinuitySummary::ImportedHardSnapshot),
    ]
    .boxed()
}

/// Emits validated [`ChainPqServiceCapabilities`] instances across `< 4 KiB` proof, `1.5 MiB` tx, `64 KiB` code, and `21+` PoA bounds.
pub fn arb_chain_pq_service_capabilities() -> ChainPqServiceCapabilitiesStrategy {
    let verifier_policy = prop_oneof![
        (
            arb_pure_lattice_pq_verifier_form(),
            btree_set(arb_pure_lattice_pq_verifier_form(), 0..=3),
        )
            .prop_map(|(primary_verifier, additional_verifiers)| {
                ValidatedChainPqVerifierPolicy::DisabledStandaloneClassical {
                    primary_verifier,
                    additional_verifiers,
                }
            }),
        (
            arb_chain_pq_admitted_verifier_form(),
            btree_set(arb_chain_pq_admitted_verifier_form(), 0..=3),
        )
            .prop_map(|(primary_verifier, additional_verifiers)| {
                ValidatedChainPqVerifierPolicy::ConjunctiveAlternativeDOnly {
                    primary_verifier,
                    additional_verifiers,
                }
            }),
    ];
    (
        (
            1_u64..=1_000_000_u64,
            1_u8..=127_u8,
            128_u8..=u8::MAX,
            verifier_policy,
            arb_pq_utility_precompile_posture(),
            arb_pq_stark_verifier_posture(),
        ),
        (
            prop_oneof![
                Just(1_usize),
                2_usize..MAX_CT_PROOF_PACKET_BYTES,
                Just(MAX_CT_PROOF_PACKET_BYTES),
            ],
            prop_oneof![
                Just(MAX_INTENT_CALL_PAYLOAD_BYTES),
                MAX_INTENT_CALL_PAYLOAD_BYTES..=2_097_152_usize,
            ],
            prop_oneof![
                Just(CHAIN_PQ_MAX_CONTRACT_CODE_BYTES),
                CHAIN_PQ_MAX_CONTRACT_CODE_BYTES..=131_072_usize,
            ],
            prop_oneof![
                Just(MIN_POA_VALIDATOR_OPERATOR_COUNT),
                MIN_POA_VALIDATOR_OPERATOR_COUNT..=100_u16,
            ],
            arb_chain_pq_b_freeze_continuity_summary(),
            select(ContentTermsFormDescriptor::ALL.to_vec()),
            select(PaymentAssetIdFormDescriptor::ALL.to_vec()),
            select(TlsProfileDescriptorFormDescriptor::ALL.to_vec()),
            MIN_QUORUM_ENDPOINT_COUNT..=9_u8,
        ),
    )
        .prop_map(
            |(
                (
                    chain_id,
                    reg_fill,
                    adapter_fill,
                    verifier_policy,
                    utility_precompile_posture,
                    stark_verifier_posture,
                ),
                (
                    proof_bytes,
                    tx_bytes,
                    code_bytes,
                    operator_count,
                    b_freeze_continuity,
                    primary_content_terms_form,
                    primary_payment_asset_form,
                    tls_profile_form,
                    endpoint_count,
                ),
            )| {
                let caip2_chain_id =
                    build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
                        chain_id: Some(chain_id),
                    });
                let contracts = DistinctChainPqContractPair::try_new(
                    DistinctChainPqContractPairConstructorParams {
                        registry_contract: build_pq_principal_with_fill(reg_fill),
                        adapter_registry_contract: build_pq_principal_with_fill(adapter_fill),
                    },
                )
                .expect("disjoint fill ranges yield distinct Chain_PQ contract principals");
                ChainPqServiceCapabilities::from_validated(
                    ValidatedChainPqServiceCapabilitiesParams {
                        caip2_chain_id,
                        contracts,
                        verifier_policy,
                        utility_precompile_posture,
                        stark_verifier_posture,
                        ct_jmt_512_proof_ceiling_bytes: BoundedCtJmtProofCeilingBytes::try_new(
                            BoundedCtJmtProofCeilingBytesConstructorParams { bytes: proof_bytes },
                        )
                        .expect("1..=4_095 proof ceiling"),
                        tx_max_size_bytes: BoundedChainPqTxMaxBytes::try_new(
                            BoundedChainPqTxMaxBytesConstructorParams { bytes: tx_bytes },
                        )
                        .expect(">= 1.5 MiB tx ceiling"),
                        max_contract_code_bytes: BoundedChainPqMaxContractCodeBytes::try_new(
                            BoundedChainPqMaxContractCodeBytesConstructorParams {
                                bytes: code_bytes,
                            },
                        )
                        .expect(">= 64 KiB code ceiling"),
                        poa_validator_operator_count: BoundedPoaValidatorCount::try_new(
                            BoundedPoaValidatorCountConstructorParams { operator_count },
                        )
                        .expect(">= 21 PoA operators"),
                        b_freeze_continuity,
                        primary_content_terms_form,
                        additional_content_terms_forms: BTreeSet::new(),
                        primary_payment_asset_form,
                        additional_payment_asset_forms: BTreeSet::new(),
                        tls_profile_form,
                        quorum_endpoint_count: BoundedQuorumEndpointCount::try_new(
                            BoundedQuorumEndpointCountConstructorParams { endpoint_count },
                        )
                        .expect(">= 3 quorum endpoints"),
                    },
                )
            },
        )
        .boxed()
}

/// Emits validated [`ChainServiceCapabilities`] instances across Stage-1 `Base` and Stage-2 `Chain_PQ`.
pub fn arb_chain_service_capabilities() -> ChainServiceCapabilitiesStrategy {
    prop_oneof![
        arb_base_service_capabilities().prop_map(ChainServiceCapabilities::Base),
        arb_chain_pq_service_capabilities().prop_map(ChainServiceCapabilities::ChainPq),
    ]
    .boxed()
}
