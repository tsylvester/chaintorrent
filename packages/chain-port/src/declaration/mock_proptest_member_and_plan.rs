//! Deterministic multi-sample `proptest` strategies for [`ChainMemberDeclaration`], [`ResourceEstimationInputForm`], and [`ChainStagePlanParams`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptor,
};
use proptest::collection::btree_set;
use proptest::prelude::{Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    ChainPqCaip2ChainIdConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    Eip155Caip2ChainIdConstructorParamsOverrides, MAX_INTENT_CALL_PAYLOAD_BYTES,
    SignedIntentFormDescriptor, build_chain_pq_caip2_chain_id, build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::ledger_views::{
    MAX_CT_PROOF_PACKET_BYTES, PqStarkVerifierPosture, PqUtilityPrecompilePosture,
};

use super::interface::{
    CHAIN_PQ_MAX_CONTRACT_CODE_BYTES, ChainPqAdmittedVerifierForm,
    MIN_POA_VALIDATOR_OPERATOR_COUNT, MIN_QUORUM_ENDPOINT_COUNT,
};
use super::interface_capabilities::{
    BoundedChainPqMaxContractCodeBytes, BoundedChainPqMaxContractCodeBytesConstructorParams,
    BoundedChainPqTxMaxBytes, BoundedChainPqTxMaxBytesConstructorParams,
    BoundedCtJmtProofCeilingBytes, BoundedCtJmtProofCeilingBytesConstructorParams,
    BoundedPoaValidatorCount, BoundedPoaValidatorCountConstructorParams,
    BoundedQuorumEndpointCount, BoundedQuorumEndpointCountConstructorParams,
    DistinctBaseContractPair, DistinctBaseContractPairConstructorParams,
    DistinctChainPqContractPair, DistinctChainPqContractPairConstructorParams,
    ValidatedChainPqVerifierPolicy,
};
use super::interface_error::{
    ChainMemberDeclarationStrategy, ChainStagePlanParamsStrategy,
    InternalOperationIncludedScopeStrategy, ResourceEstimationInputFormStrategy,
};
use super::interface_forms_and_tables::ResourceEstimationInputForm;
use super::interface_member_and_plan::{
    ChainMemberDeclaration, ValidatedBaseScopeAndCapabilitiesParams, ValidatedChainMemberBinding,
    ValidatedChainMemberDeclarationParams, ValidatedChainPqScopeAndCapabilitiesParams,
    VerifiedBaseScopeAndCapabilities, VerifiedChainPqScopeAndCapabilities,
};
use super::interface_stage_plan::{
    ChainStagePlanParams, ValidatedBaseOperationScopeParams, ValidatedBaseStagePricingAndHashCard,
    ValidatedChainPqOperationScopeParams, ValidatedChainPqStagePricingAndHashCard,
    ValidatedChainStagePlanBinding, ValidatedChainStagePlanParams, ValidatedOperationIncludedScope,
    VerifiedBaseOperationScope, VerifiedChainPqOperationScope,
};
use super::mock::{build_evm_principal_with_fill, build_pq_principal_with_fill};
use super::mock_proptest::{
    arb_alias_namespace_allowlist, arb_base_recipient_archive_envelope_form,
    arb_base_unpriced_hash_card_form, arb_chain_operation, arb_chain_pq_admitted_verifier_form,
    arb_chain_pq_b_freeze_continuity_summary, arb_chain_pq_priced_hash_card_form,
    arb_chain_pq_recipient_archive_envelope_form, arb_non_archive_chain_operation,
    arb_operations_and_namespaces, arb_priced_settlement_tier,
    arb_validated_base_pricing_policy_set,
};

/// Emits validated [`ChainMemberDeclaration`] instances across `Base` and `Chain_PQ`.
pub fn arb_chain_member_declaration() -> ChainMemberDeclarationStrategy {
    let base_member = (
        1_u64..=1_000_000_u64,
        arb_operations_and_namespaces(),
        1_u8..=127_u8,
        128_u8..=u8::MAX,
        arb_validated_base_pricing_policy_set(),
        arb_base_recipient_archive_envelope_form(),
        btree_set(arb_base_recipient_archive_envelope_form(), 0..=3),
    )
        .prop_map(
            |(
                chain_id,
                operations_and_namespaces,
                reg_fill,
                adapter_fill,
                pricing_policy_set,
                primary_archive_envelope_form,
                additional_archive_envelope_forms,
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
                    .expect("distinct Base contracts");
                let scope_and_capabilities = VerifiedBaseScopeAndCapabilities::from_validated(
                    ValidatedBaseScopeAndCapabilitiesParams {
                        caip2_chain_id,
                        allowlisted_contracts: None,
                        operations_and_namespaces,
                        contracts,
                        pricing_policy_set,
                        primary_content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                        additional_content_terms_forms: BTreeSet::new(),
                        primary_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                        additional_verifier_forms: BTreeSet::new(),
                        primary_payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                        additional_payment_asset_forms: BTreeSet::new(),
                        tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                        quorum_endpoint_count: BoundedQuorumEndpointCount::try_new(
                            BoundedQuorumEndpointCountConstructorParams {
                                endpoint_count: MIN_QUORUM_ENDPOINT_COUNT,
                            },
                        )
                        .expect(">= 3 quorum endpoints"),
                    },
                );
                ChainMemberDeclaration::from_validated(ValidatedChainMemberDeclarationParams {
                    member_binding: ValidatedChainMemberBinding::Base {
                        scope_and_capabilities,
                        primary_archive_envelope_form,
                        additional_archive_envelope_forms,
                    },
                    deployment_id_allocation_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
            },
        );
    let pq_member = (
        1_u64..=1_000_000_u64,
        arb_operations_and_namespaces(),
        1_u8..=127_u8,
        128_u8..=u8::MAX,
        arb_chain_pq_b_freeze_continuity_summary(),
        arb_chain_pq_recipient_archive_envelope_form(),
        btree_set(arb_chain_pq_recipient_archive_envelope_form(), 0..=2),
    )
        .prop_map(
            |(
                chain_id,
                operations_and_namespaces,
                reg_fill,
                adapter_fill,
                b_freeze_continuity,
                primary_archive_envelope_form,
                additional_archive_envelope_forms,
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
                .expect("distinct Chain_PQ contracts");
                let scope_and_capabilities = VerifiedChainPqScopeAndCapabilities::from_validated(
                    ValidatedChainPqScopeAndCapabilitiesParams {
                        caip2_chain_id,
                        allowlisted_contracts: None,
                        operations_and_namespaces,
                        contracts,
                        verifier_policy:
                            ValidatedChainPqVerifierPolicy::ConjunctiveAlternativeDOnly {
                                primary_verifier: ChainPqAdmittedVerifierForm::Lnp22VeCat5RegimeB,
                                additional_verifiers: BTreeSet::new(),
                            },
                        utility_precompile_posture:
                            PqUtilityPrecompilePosture::RetainedQrvm512Adapted,
                        stark_verifier_posture: PqStarkVerifierPosture::ReservedFutureSeamInactive,
                        ct_jmt_512_proof_ceiling_bytes: BoundedCtJmtProofCeilingBytes::try_new(
                            BoundedCtJmtProofCeilingBytesConstructorParams {
                                bytes: MAX_CT_PROOF_PACKET_BYTES,
                            },
                        )
                        .expect("<= 4_095 proof ceiling"),
                        tx_max_size_bytes: BoundedChainPqTxMaxBytes::try_new(
                            BoundedChainPqTxMaxBytesConstructorParams {
                                bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                            },
                        )
                        .expect(">= 1.5 MiB tx ceiling"),
                        max_contract_code_bytes: BoundedChainPqMaxContractCodeBytes::try_new(
                            BoundedChainPqMaxContractCodeBytesConstructorParams {
                                bytes: CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
                            },
                        )
                        .expect(">= 64 KiB code ceiling"),
                        poa_validator_operator_count: BoundedPoaValidatorCount::try_new(
                            BoundedPoaValidatorCountConstructorParams {
                                operator_count: MIN_POA_VALIDATOR_OPERATOR_COUNT,
                            },
                        )
                        .expect(">= 21 PoA operators"),
                        b_freeze_continuity,
                        primary_content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                        additional_content_terms_forms: BTreeSet::new(),
                        primary_payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                        additional_payment_asset_forms: BTreeSet::new(),
                        tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                        quorum_endpoint_count: BoundedQuorumEndpointCount::try_new(
                            BoundedQuorumEndpointCountConstructorParams {
                                endpoint_count: MIN_QUORUM_ENDPOINT_COUNT,
                            },
                        )
                        .expect(">= 3 quorum endpoints"),
                    },
                );
                ChainMemberDeclaration::from_validated(ValidatedChainMemberDeclarationParams {
                    member_binding: ValidatedChainMemberBinding::ChainPq {
                        scope_and_capabilities,
                        primary_archive_envelope_form,
                        additional_archive_envelope_forms,
                    },
                    deployment_id_allocation_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
            },
        );
    prop_oneof![base_member, pq_member].boxed()
}

/// Emits every [`ResourceEstimationInputForm`] arm across `Evm` and `Pq` transcript and borrow-only single-use forms.
pub fn arb_resource_estimation_input_form() -> ResourceEstimationInputFormStrategy {
    let statement_forms = ChainDeliveryTranscriptFormDescriptor::ALL
        .into_iter()
        .map(ChainStatementTranscriptFormDescriptor::Delivery)
        .chain(
            ChainPopTranscriptFormDescriptor::ALL
                .into_iter()
                .map(ChainStatementTranscriptFormDescriptor::RecipientPop),
        )
        .collect::<Vec<_>>();
    prop_oneof![
        select(ChainIntentTranscriptFormDescriptor::ALL.to_vec())
            .prop_map(ResourceEstimationInputForm::UnsignedIntentTranscript),
        select(statement_forms).prop_map(ResourceEstimationInputForm::StatementTranscript),
        select(SignedIntentFormDescriptor::ALL.to_vec())
            .prop_map(ResourceEstimationInputForm::BorrowedSignedIntent),
        select(ClaimVoucherFormDescriptor::ALL.to_vec())
            .prop_map(ResourceEstimationInputForm::BorrowedClaimVoucher),
    ]
    .boxed()
}

pub(super) fn arb_operation_included_scope() -> InternalOperationIncludedScopeStrategy {
    prop_oneof![
        (
            arb_non_archive_chain_operation(),
            btree_set(arb_non_archive_chain_operation(), 0..=4),
        )
            .prop_map(|(target_operation, additional_operations)| {
                ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
                    target_operation,
                    additional_operations,
                }
            }),
        (
            arb_chain_operation(),
            btree_set(arb_chain_operation(), 0..=4)
        )
            .prop_map(|(target_operation, additional_operations)| {
                ValidatedOperationIncludedScope::NoNamespacesArchivePermitted {
                    target_operation,
                    additional_operations,
                }
            }),
        (
            arb_non_archive_chain_operation(),
            arb_alias_namespace_allowlist(),
            btree_set(arb_non_archive_chain_operation(), 0..=4),
        )
            .prop_map(
                |(target_operation, allowlisted_namespaces, additional_operations)| {
                    ValidatedOperationIncludedScope::AllowlistedNamespacesArchiveDisallowed {
                        target_operation,
                        allowlisted_namespaces,
                        additional_operations,
                    }
                }
            ),
        (
            arb_chain_operation(),
            arb_alias_namespace_allowlist(),
            btree_set(arb_chain_operation(), 0..=4),
        )
            .prop_map(
                |(target_operation, allowlisted_namespaces, additional_operations)| {
                    ValidatedOperationIncludedScope::AllowlistedNamespacesArchivePermitted {
                        target_operation,
                        allowlisted_namespaces,
                        additional_operations,
                    }
                }
            ),
    ]
    .boxed()
}

/// Emits validated [`ChainStagePlanParams`] instances across `Base` and `Chain_PQ` unpriced and priced policies.
pub fn arb_chain_stage_plan_params() -> ChainStagePlanParamsStrategy {
    let base_pricing = prop_oneof![
        (
            select(SettlementTierIdentifier::ALL.to_vec()),
            proptest::option::of(arb_base_unpriced_hash_card_form()),
        )
            .prop_map(|(minimum_tier, expected_hash_card_form)| {
                ValidatedBaseStagePricingAndHashCard::Unpriced {
                    minimum_tier,
                    expected_hash_card_form,
                }
            }),
        (arb_priced_settlement_tier(), any::<bool>()).prop_map(
            |(minimum_tier, constrain_to_project_package_hash_card)| {
                ValidatedBaseStagePricingAndHashCard::PricedProjectDogfood {
                    minimum_tier,
                    constrain_to_project_package_hash_card,
                }
            }
        ),
    ];
    let pq_pricing = prop_oneof![
        (
            select(SettlementTierIdentifier::ALL.to_vec()),
            proptest::option::of(select(DeploymentHashCardFormDescriptor::ALL.to_vec())),
        )
            .prop_map(|(minimum_tier, expected_hash_card_form)| {
                ValidatedChainPqStagePricingAndHashCard::UnpricedCatalog {
                    minimum_tier,
                    expected_hash_card_form,
                }
            }),
        (
            arb_priced_settlement_tier(),
            proptest::option::of(arb_chain_pq_priced_hash_card_form()),
        )
            .prop_map(|(minimum_tier, expected_hash_card_form)| {
                ValidatedChainPqStagePricingAndHashCard::PricedSoftOrHigher {
                    minimum_tier,
                    expected_hash_card_form,
                }
            }),
    ];
    let base_binding = (
        1_u64..=1_000_000_u64,
        arb_operation_included_scope(),
        base_pricing,
        proptest::option::of(select(VerifierForm::ALL.to_vec())),
        proptest::option::of(arb_base_recipient_archive_envelope_form()),
    )
        .prop_map(
            |(
                chain_id,
                operation_and_scope,
                pricing_and_hash_card,
                expected_verifier_form,
                expected_archive_envelope_form,
            )| {
                let operation_scope =
                    VerifiedBaseOperationScope::from_validated(ValidatedBaseOperationScopeParams {
                        caip2_chain_id: build_eip155_caip2_chain_id(
                            Eip155Caip2ChainIdConstructorParamsOverrides {
                                chain_id: Some(chain_id),
                            },
                        ),
                        allowlisted_contracts: None,
                        operation_and_scope,
                    });
                ValidatedChainStagePlanBinding::Base {
                    operation_scope,
                    pricing_and_hash_card,
                    expected_verifier_form,
                    expected_archive_envelope_form,
                }
            },
        );
    let pq_binding = (
        1_u64..=1_000_000_u64,
        arb_operation_included_scope(),
        select(ReleaseCompatibilitySetFormDescriptor::ALL.to_vec()),
        pq_pricing,
        proptest::option::of(arb_chain_pq_admitted_verifier_form()),
        proptest::option::of(arb_chain_pq_recipient_archive_envelope_form()),
    )
        .prop_map(
            |(
                chain_id,
                operation_and_scope,
                release_compatibility_form,
                pricing_and_hash_card,
                expected_verifier_form,
                expected_archive_envelope_form,
            )| {
                let operation_scope = VerifiedChainPqOperationScope::from_validated(
                    ValidatedChainPqOperationScopeParams {
                        caip2_chain_id: build_chain_pq_caip2_chain_id(
                            ChainPqCaip2ChainIdConstructorParamsOverrides {
                                chain_id: Some(chain_id),
                            },
                        ),
                        allowlisted_contracts: None,
                        operation_and_scope,
                    },
                );
                ValidatedChainStagePlanBinding::ChainPq {
                    operation_scope,
                    release_compatibility_form,
                    pricing_and_hash_card,
                    expected_verifier_form,
                    expected_archive_envelope_form,
                }
            },
        );
    let exec_scopes = vec![
        ExecutionIdempotencyScopeKind::StageExecution,
        ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ExecutionIdempotencyScopeKind::SagaCompensation,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
    ];
    (
        prop_oneof![base_binding, pq_binding],
        proptest::option::of(select(ContentTermsFormDescriptor::ALL.to_vec())),
        proptest::option::of(select(PaymentAssetIdFormDescriptor::ALL.to_vec())),
        proptest::option::of(select(exec_scopes)),
    )
        .prop_map(
            |(
                chain_binding,
                expected_content_terms_form,
                expected_payment_asset_form,
                observation_correlation_scope,
            )| {
                ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
                    chain_binding,
                    expected_content_terms_form,
                    expected_payment_asset_form,
                    observation_correlation_scope,
                })
            },
        )
        .boxed()
}
