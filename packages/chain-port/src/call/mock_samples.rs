//! `#[cfg(any(test, feature = "test-support"))]` persisted minimal regression fixtures and multi-sample seeded `proptest` valid call-input generators for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId,
    SettlementTierIdentifier, arb_deployment_id, arb_entitlement_id_for_form,
    arb_interval_index_for_form, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootView, arb_merkle_root_product,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    ChainContractTargetScope, ChainInputForms, ChainMemberDeclaration,
    ChainMemberDeclarationOverrides, ChainNamespaceTargetScope, ChainOperation,
    ChainStagePlanParams, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, EvaluateAuthorizationBatchInputFormsOverrides,
    EvaluateAuthorizationInputFormsOverrides, InspectReferenceTierInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides, build_chain_member_declaration,
    build_chain_stage_plan_params, build_current_settlement_reference_input_forms,
    build_evaluate_authorization_batch_input_forms, build_evaluate_authorization_input_forms,
    build_inspect_reference_tier_input_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_deployment_and_locators_input_forms,
};
use crate::ledger_views::{
    AttemptContextOverrides, AuthorizationEvaluationBatchRequestConstructorParams,
    AuthorizationEvaluationBatchRequestOverrides, ChainIdentifier, ChainReadObservationContext,
    ChainReadObservationContextOverrides, MAX_ALIAS_OPAQUE_KEY_BYTES,
    MAX_AUTHORIZATION_BATCH_PAGE_ITEMS, SettlementReference, SettlementReferenceOverrides,
    arb_settlement_header_roots_for_chain, build_attempt_context,
    build_authorization_evaluation_batch_request, build_chain_read_observation_context,
    build_settlement_reference,
};
use crate::port::AssetLedgerQueryTarget;

use super::interface_contract::{
    ChainCallRegressionFixture, ChainCallSampleStrategy, ChainContractVerificationCategory,
    OwnedChainCallInput, OwnedChainCallSample,
};
use super::mock_samples_extended::arb_extended_valid_sample;

pub(super) fn default_declaration_for_chain(identifier: ChainIdentifier) -> ChainMemberDeclaration {
    build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(identifier),
        ..ChainMemberDeclarationOverrides::default()
    })
}

pub(super) fn admitted_contract_for_declaration(decl: &ChainMemberDeclaration) -> PrincipalId {
    match decl.access_scope().contract_scope() {
        ChainContractTargetScope::RegistryBoundDefaultsOnly => {
            decl.service_capabilities().registry_contract().clone()
        }
        ChainContractTargetScope::AllowlistedPrincipals(principals) => principals
            .iter()
            .next()
            .cloned()
            .unwrap_or_else(|| decl.service_capabilities().registry_contract().clone()),
    }
}

pub(super) fn admitted_namespace_for_declaration(decl: &ChainMemberDeclaration) -> Option<String> {
    match decl.access_scope().namespace_scope() {
        ChainNamespaceTargetScope::NoAliasNamespaceReads => None,
        ChainNamespaceTargetScope::AllowlistedNamespaces(namespaces) => {
            namespaces.iter().next().cloned()
        }
    }
}

pub(super) fn default_plan_for_declaration(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
) -> ChainStagePlanParams {
    let identifier = decl.identifier();
    let release_form = match identifier {
        ChainIdentifier::Base => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainIdentifier::ChainPq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let archive_form = decl
        .admitted_archive_envelope_forms()
        .iter()
        .next()
        .copied()
        .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe);
    build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(operation),
        expected_chain: Some(identifier),
        required_access_scope: Some(decl.access_scope().clone()),
        release_compatibility_form: Some(release_form),
        minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
        is_priced_deployment: Some(false),
        observation_correlation_scope: Some(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        expected_hash_card_form: Some(Some(
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
        )),
        expected_content_terms_form: Some(Some(ContentTermsFormDescriptor::RightsHolder)),
        expected_verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
        expected_payment_asset_form: Some(Some(PaymentAssetIdFormDescriptor::Caip19Native)),
        expected_archive_envelope_form: Some(Some(archive_form)),
        ..ChainStagePlanParamsOverrides::default()
    })
}

pub(super) fn observation_for_reference(
    reference: SettlementReference,
    correlation_fill: u8,
) -> ChainReadObservationContext {
    let observed_at_unix_millis = reference
        .block_timestamp_unix_seconds()
        .checked_mul(1_000)
        .and_then(|ms| ms.checked_add(5_000))
        .unwrap_or(u64::MAX);
    let fill = correlation_fill.max(1_u8);
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([fill; 32]),
        stage_identity_digest: Some([fill.wrapping_add(1_u8).max(1_u8); 64]),
        issued_at_unix_millis: Some(observed_at_unix_millis),
    });
    build_chain_read_observation_context(ChainReadObservationContextOverrides {
        settlement_reference: Some(reference),
        observed_at_unix_millis: Some(observed_at_unix_millis),
        stage_idempotency_key: Some(Some(stage_key)),
        ..ChainReadObservationContextOverrides::default()
    })
}

pub(super) fn arb_reference_for_declaration(
    decl: &ChainMemberDeclaration,
) -> proptest::prelude::BoxedStrategy<SettlementReference> {
    let identifier = decl.identifier();
    let chain_id_number = decl.service_capabilities().caip2_chain_id().chain_id();
    let tier_strategy = prop_oneof![
        Just(SettlementTierIdentifier::Soft),
        Just(SettlementTierIdentifier::Hard),
        Just(SettlementTierIdentifier::Settled),
    ];
    (
        1_u64..=100_000_u64,
        tier_strategy,
        1_700_000_000_u64..=1_750_000_000_u64,
        arb_settlement_header_roots_for_chain(identifier),
    )
        .prop_map(move |(height, tier, ts, roots)| {
            build_settlement_reference(SettlementReferenceOverrides {
                chain_identifier: Some(identifier),
                chain_id_number: Some(chain_id_number),
                block_height: Some(height),
                settlement_tier: Some(tier),
                block_timestamp_unix_seconds: Some(ts),
                header_roots: Some(roots),
            })
        })
        .boxed()
}

pub(super) fn arb_ct_merkle_root() -> proptest::prelude::BoxedStrategy<MerkleRoot> {
    (1_u8..=u8::MAX)
        .prop_map(|seed| {
            let mut bytes = [seed; BYTES64_IDENTIFIER_BYTES];
            bytes[0] = seed;
            match MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                bytes,
            }) {
                Ok(root) => root,
                Err(_) => MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    bytes: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
                })
                .unwrap_or_else(|_| unreachable_root()),
            }
        })
        .boxed()
}

fn unreachable_root() -> MerkleRoot {
    protocol_products::merkle_commitment::build_merkle_root(
        protocol_products::merkle_commitment::MerkleRootConstructorParamsOverrides::default(),
    )
}

/// Returns minimal persisted regression fixtures replayed ahead of seeded `proptest` generation in producer and consumer contract runners.
#[must_use]
pub fn persisted_chain_call_regression_fixtures() -> Vec<ChainCallRegressionFixture> {
    vec![
        ChainCallRegressionFixture {
            identifier: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
            category: ChainContractVerificationCategory::AcceptedFormExecution,
            seed: [0x11_u8; 32],
        },
        ChainCallRegressionFixture {
            identifier: ChainIdentifier::Base,
            operation: ChainOperation::EvaluateAuthorization,
            category: ChainContractVerificationCategory::AcceptedFormExecution,
            seed: [0x12_u8; 32],
        },
        ChainCallRegressionFixture {
            identifier: ChainIdentifier::Base,
            operation: ChainOperation::EstimateFeeAndResources,
            category: ChainContractVerificationCategory::AcceptedFormExecution,
            seed: [0x13_u8; 32],
        },
        ChainCallRegressionFixture {
            identifier: ChainIdentifier::Base,
            operation: ChainOperation::ReadDeploymentAndLocators,
            category: ChainContractVerificationCategory::MalformedEncodingValueRefusal,
            seed: [0x14_u8; 32],
        },
        ChainCallRegressionFixture {
            identifier: ChainIdentifier::ChainPq,
            operation: ChainOperation::VerifyStateAndEventProofs,
            category: ChainContractVerificationCategory::AcceptedFormExecution,
            seed: [0x21_u8; 32],
        },
        ChainCallRegressionFixture {
            identifier: ChainIdentifier::ChainPq,
            operation: ChainOperation::RecoverArchiveEnvelope,
            category: ChainContractVerificationCategory::AcceptedFormExecution,
            seed: [0x22_u8; 32],
        },
        ChainCallRegressionFixture {
            identifier: ChainIdentifier::ChainPq,
            operation: ChainOperation::EstimateFeeAndResources,
            category: ChainContractVerificationCategory::AcceptedFormExecution,
            seed: [0x23_u8; 32],
        },
        ChainCallRegressionFixture {
            identifier: ChainIdentifier::ChainPq,
            operation: ChainOperation::ReadAccountAndEnvelopeKeys,
            category: ChainContractVerificationCategory::MalformedEncodingValueRefusal,
            seed: [0x24_u8; 32],
        },
    ]
}

/// Multi-sample seeded `proptest` strategy emitting valid [`OwnedChainCallSample`] fixtures aligned to `decl` and `operation`.
pub(super) fn arb_valid_chain_call_sample_for_declaration(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
) -> ChainCallSampleStrategy {
    let identifier = decl.identifier();
    let decl_owned = decl.clone();
    let ref_strat = arb_reference_for_declaration(decl);
    let contract = admitted_contract_for_declaration(decl);

    match operation {
        ChainOperation::ReadServiceDeclaration | ChainOperation::CurrentSettlementReference => {
            let tier_strat = prop_oneof![
                Just(SettlementTierIdentifier::Soft),
                Just(SettlementTierIdentifier::Hard),
                Just(SettlementTierIdentifier::Settled),
            ];
            (ref_strat, tier_strat, 1_u8..=u8::MAX)
                .prop_map(move |(reference, target_tier, fill)| {
                    let plan_params = default_plan_for_declaration(
                        &decl_owned,
                        ChainOperation::CurrentSettlementReference,
                    );
                    let input_forms = ChainInputForms::CurrentSettlementReference(
                        build_current_settlement_reference_input_forms(
                            CurrentSettlementReferenceInputFormsOverrides {
                                chain_identifier: Some(identifier),
                                target_settlement_tier: Some(target_tier),
                                ..CurrentSettlementReferenceInputFormsOverrides::default()
                            },
                        ),
                    );
                    OwnedChainCallSample {
                        identifier,
                        plan_params,
                        input_forms,
                        observation_context: observation_for_reference(reference, fill),
                        input: OwnedChainCallInput::CurrentSettlementReference { target_tier },
                    }
                })
                .boxed()
        }
        ChainOperation::InspectReferenceTier => (ref_strat, 0_u64..=3_600_u64, 1_u8..=u8::MAX)
            .prop_map(move |(checkpoint, delta, fill)| {
                let observed_now = checkpoint
                    .block_timestamp_unix_seconds()
                    .saturating_add(delta);
                let plan_params =
                    default_plan_for_declaration(&decl_owned, ChainOperation::InspectReferenceTier);
                let input_forms = ChainInputForms::InspectReferenceTier(
                    build_inspect_reference_tier_input_forms(
                        InspectReferenceTierInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            required_minimum_tier: Some(SettlementTierIdentifier::Soft),
                            is_priced_deployment: Some(false),
                            requires_ct_jmt_and_receipt_proofs: Some(
                                identifier.requires_ct_jmt_and_receipt_proofs(),
                            ),
                            ..InspectReferenceTierInputFormsOverrides::default()
                        },
                    ),
                );
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(checkpoint, fill),
                    input: OwnedChainCallInput::InspectReferenceTier {
                        checkpoint,
                        observed_now_unix_seconds: observed_now,
                    },
                }
            })
            .boxed(),
        ChainOperation::EvaluateAuthorization => (
            ref_strat,
            arb_ct_merkle_root(),
            arb_deployment_id(),
            arb_entitlement_id_for_form(identifier.entitlement_form()),
            arb_principal_id_for_form(identifier.principal_form()),
            arb_interval_index_for_form(IntervalIndexFormDescriptor::UnconstrainedU64),
            1_u8..=u8::MAX,
        )
            .prop_map(
                move |(reference, asset_root, deployment_id, entitlement_id, holder, interval, fill)| {
                    let plan_params = default_plan_for_declaration(
                        &decl_owned,
                        ChainOperation::EvaluateAuthorization,
                    );
                    let input_forms = ChainInputForms::EvaluateAuthorization(
                        build_evaluate_authorization_input_forms(
                            EvaluateAuthorizationInputFormsOverrides {
                                chain_identifier: Some(identifier),
                                asset_root_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                                deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                                principal_form: Some(identifier.principal_form()),
                                entitlement_form: Some(identifier.entitlement_form()),
                                handshake_key_form: Some(
                                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                                ),
                                interval_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                            },
                        ),
                    );
                    let attempt_context = build_attempt_context(AttemptContextOverrides {
                        asset_root: Some(asset_root),
                        deployment_id: Some(deployment_id),
                        entitlement_contract: Some(contract.clone()),
                        entitlement_id: Some(entitlement_id),
                        holder_principal: Some(holder),
                        credential_interval: Some(interval),
                        settlement_reference: Some(reference),
                        ..AttemptContextOverrides::default()
                    });
                    OwnedChainCallSample {
                        identifier,
                        plan_params,
                        input_forms,
                        observation_context: observation_for_reference(reference, fill),
                        input: OwnedChainCallInput::EvaluateAuthorization {
                            reference,
                            attempt_context,
                        },
                    }
                },
            )
            .boxed(),
        ChainOperation::EvaluateAuthorizationBatch => (
            ref_strat,
            arb_ct_merkle_root(),
            arb_deployment_id(),
            arb_entitlement_id_for_form(identifier.entitlement_form()),
            arb_principal_id_for_form(identifier.principal_form()),
            arb_interval_index_for_form(IntervalIndexFormDescriptor::UnconstrainedU64),
            1_u16..=4_u16,
            1_u8..=u8::MAX,
        )
            .prop_map(
                move |(reference, asset_root, deployment_id, entitlement_id, holder, interval, count, fill)| {
                    let plan_params = default_plan_for_declaration(
                        &decl_owned,
                        ChainOperation::EvaluateAuthorizationBatch,
                    );
                    let input_forms = ChainInputForms::EvaluateAuthorizationBatch(
                        build_evaluate_authorization_batch_input_forms(
                            EvaluateAuthorizationBatchInputFormsOverrides {
                                chain_identifier: Some(identifier),
                                asset_root_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                                deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                                principal_form: Some(identifier.principal_form()),
                                entitlement_form: Some(identifier.entitlement_form()),
                                handshake_key_form: Some(
                                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                                ),
                                interval_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                            },
                        ),
                    );
                    let item = build_attempt_context(AttemptContextOverrides {
                        asset_root: Some(asset_root),
                        deployment_id: Some(deployment_id),
                        entitlement_contract: Some(contract.clone()),
                        entitlement_id: Some(entitlement_id),
                        holder_principal: Some(holder),
                        credential_interval: Some(interval),
                        settlement_reference: Some(reference),
                        ..AttemptContextOverrides::default()
                    });
                    let max_items = count.min(
                        u16::try_from(MAX_AUTHORIZATION_BATCH_PAGE_ITEMS).unwrap_or(256_u16),
                    );
                    let batch_request =
                        match crate::ledger_views::AuthorizationEvaluationBatchRequest::try_new(
                            AuthorizationEvaluationBatchRequestConstructorParams {
                                settlement_reference: reference,
                                page_offset: 0,
                                max_page_items: max_items,
                                contexts: vec![item],
                            },
                        ) {
                            Ok(req) => req,
                            Err(_) => build_authorization_evaluation_batch_request(
                                AuthorizationEvaluationBatchRequestOverrides::default(),
                            ),
                        };
                    OwnedChainCallSample {
                        identifier,
                        plan_params,
                        input_forms,
                        observation_context: observation_for_reference(reference, fill),
                        input: OwnedChainCallInput::EvaluateAuthorizationBatch { batch_request },
                    }
                },
            )
            .boxed(),
        ChainOperation::ReadDeploymentAndLocators => {
            (ref_strat, arb_deployment_id(), 1_u8..=u8::MAX)
                .prop_map(move |(reference, deployment_id, fill)| {
                    let plan_params = default_plan_for_declaration(
                        &decl_owned,
                        ChainOperation::ReadDeploymentAndLocators,
                    );
                    let input_forms = ChainInputForms::ReadDeploymentAndLocators(
                        build_read_deployment_and_locators_input_forms(
                            ReadDeploymentAndLocatorsInputFormsOverrides {
                                chain_identifier: Some(identifier),
                                ciphertext_locator_form: Some(
                                    SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                        codec_kind: SwarmCodecKind::EvmAbi,
                                    },
                                ),
                                sidecar_locator_form: Some(
                                    SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                        codec_kind: SwarmCodecKind::EvmAbi,
                                    },
                                ),
                                ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                            },
                        ),
                    );
                    OwnedChainCallSample {
                        identifier,
                        plan_params,
                        input_forms,
                        observation_context: observation_for_reference(reference, fill),
                        input: OwnedChainCallInput::ReadDeploymentAndLocators {
                            reference,
                            deployment_id,
                        },
                    }
                })
                .boxed()
        }
        ChainOperation::ReadAssetSupplyAndParameterSets => {
            let root_form = MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            };
            let allowed_ns = admitted_namespace_for_declaration(decl);
            (
                ref_strat,
                arb_ct_merkle_root(),
                arb_merkle_root_product(root_form),
                any::<bool>(),
                collection::vec(1_u8..=u8::MAX, 1..=32),
                1_u8..=u8::MAX,
            )
                .prop_map(
                    move |(reference, fallback_root, root_product, want_alias, opaque_key, fill)| {
                        let plan_params = default_plan_for_declaration(
                            &decl_owned,
                            ChainOperation::ReadAssetSupplyAndParameterSets,
                        );
                        let matched_root = root_product
                            .decode_receipt(DecodeMerkleRootParams {
                                accepted_form: root_form,
                            })
                            .ok()
                            .and_then(|decoded| match decoded.view {
                                MerkleRootView::PlaintextPublic { root }
                                | MerkleRootView::PlaintextKeyed { root, .. }
                                | MerkleRootView::Ciphertext { root, .. }
                                | MerkleRootView::Sidecar { root, .. }
                                | MerkleRootView::ClaimSet { root } => Some(root),
                                MerkleRootView::PlaintextAbsent => None,
                            })
                            .unwrap_or(fallback_root);
                        let (uses_alias_lookup, query) = match (want_alias, allowed_ns.as_ref()) {
                            (true, Some(namespace)) => (
                                true,
                                AssetLedgerQueryTarget::AliasKey {
                                    namespace: namespace.clone(),
                                    opaque_version_key: opaque_key
                                        .into_iter()
                                        .take(MAX_ALIAS_OPAQUE_KEY_BYTES)
                                        .collect(),
                                },
                            ),
                            (false, None) | (false, Some(_)) | (true, None) => (
                                false,
                                AssetLedgerQueryTarget::AssetRoot {
                                    asset_root: matched_root,
                                    root_product: Some(root_product),
                                },
                            ),
                        };
                        let input_forms = ChainInputForms::ReadAssetSupplyAndParameterSets(
                            build_read_asset_supply_and_parameter_sets_input_forms(
                                ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                                    chain_identifier: Some(identifier),
                                    asset_root_form: Some(root_form),
                                    uses_alias_lookup: Some(uses_alias_lookup),
                                    ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                                },
                            ),
                        );
                        OwnedChainCallSample {
                            identifier,
                            plan_params,
                            input_forms,
                            observation_context: observation_for_reference(reference, fill),
                            input: OwnedChainCallInput::ReadAssetSupplyAndParameterSets {
                                reference,
                                query,
                            },
                        }
                    },
                )
                .boxed()
        }
        ChainOperation::ReadEntitlementTransitionsAndLocks
        | ChainOperation::ReadGrantRequestsBatch
        | ChainOperation::ReadAccountAndEnvelopeKeys
        | ChainOperation::VerifyStateAndEventProofs
        | ChainOperation::RecoverArchiveEnvelope
        | ChainOperation::EstimateFeeAndResources => arb_extended_valid_sample(decl, operation),
    }
}

/// Multi-sample seeded `proptest` valid call-input generator covering every admitted closed descriptor variant, declared bound, and interior range for `(identifier, operation)`.
pub fn arb_valid_chain_call_sample(
    identifier: ChainIdentifier,
    operation: ChainOperation,
) -> ChainCallSampleStrategy {
    let decl = default_declaration_for_chain(identifier);
    arb_valid_chain_call_sample_for_declaration(&decl, operation)
}
