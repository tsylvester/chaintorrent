//! Unit tests for `call_publish_stage` exhaustive `PublishStageCompositionRefusal` mapping in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::acceptance::{
    AdmitPublishStageCompositionFn, PublishStageAcceptanceReturn, PublishStageCompositionRefusal,
};
use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PublishStageDeclarationError,
    PublishStageFinalityMode, PublishStageIdentifier, PublishStageInnerFamilyKind,
    PublishStageInputForms, PublishStageInputSlotRole, PublishStageMemberDeclaration,
    PublishStageOperationKind, PublishStageOutputSlotRole, PublishStagePlanParams,
};
use crate::error::{
    ContentTermsRejectionReason, KeyHierarchyRejectionReason, PreEffectRefusalErrorParams,
    PublishStageError, PublishStageFailedCapability, PublishStagePreEffectDisposition,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction,
};

use super::test_harness::{PanicOnInvokePort, poll_ready};
use super::{
    PublishStageCallDepsOverrides, PublishStageCallParamsOverrides,
    PublishStageMemberBindingOverrides, PublishStageProducerContractCaseOverrides,
    build_publish_stage_call_deps, build_publish_stage_call_params,
    build_publish_stage_member_binding, build_publish_stage_producer_contract_case,
    call_publish_stage,
};

macro_rules! refusing_admit_fns {
    ($($name:ident => $refusal:expr),+ $(,)?) => {
        $(
            fn $name(
                _: &PublishStageMemberDeclaration,
                _: &PublishStagePlanParams,
                _: &PublishStageInputForms,
            ) -> PublishStageAcceptanceReturn {
                Err($refusal)
            }
        )+
    };
}

refusing_admit_fns! {
    refuse_chain_ns => PublishStageCompositionRefusal::ChainNamespaceNotAccepted {
        chain_namespace: Caip2ChainNamespace::Eip155,
    },
    refuse_payment_asset => PublishStageCompositionRefusal::NonCaip19PaymentAssetRefused {
        pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
        actual_form: PaymentAssetIdFormDescriptor::Digest,
    },
    refuse_release_set => PublishStageCompositionRefusal::ReleaseSetDisallowsStatementForm {
        release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
    },
    refuse_disclosure => PublishStageCompositionRefusal::DisclosureModeNotAccepted {
        disclosure_mode: PlaintextRootDisclosureMode::Keyed,
    },
    refuse_content_terms => PublishStageCompositionRefusal::ContentTermsFormNotAccepted {
        content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
    },
    refuse_key_lineage => PublishStageCompositionRefusal::KeyLineageNotAccepted {
        lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
    },
    refuse_kdf_suite => PublishStageCompositionRefusal::KdfSuiteNotAccepted {
        kdf_suite: SuiteKdfIdentifier::Blake3Keyed,
    },
    refuse_missing_seed => PublishStageCompositionRefusal::PublisherSeedFormMismatch {
        expected_form: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 64,
        }),
        actual_form: None,
    },
    refuse_unexpected_seed => PublishStageCompositionRefusal::PublisherSeedFormMismatch {
        expected_form: None,
        actual_form: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 64,
        }),
    },
    refuse_seed_length => PublishStageCompositionRefusal::PublisherSeedFormMismatch {
        expected_form: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 64,
        }),
        actual_form: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        }),
    },
    refuse_missing_auth => PublishStageCompositionRefusal::MissingPublisherAuthorityProofClass {
        operation: PublishStageOperationKind::PublishDeployment,
    },
    refuse_unaccepted_auth => PublishStageCompositionRefusal::AuthorityProofClassNotAccepted {
        proof_class: ClaimProofClassIdentifier::MaintainerOauth,
    },
    refuse_non_initial_pq => PublishStageCompositionRefusal::NonInitialPqKeyCommitmentForm {
        actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
    },
    refuse_escrow_auth => PublishStageCompositionRefusal::UnexpectedPublisherAuthorityProofForEscrow {
        operation: PublishStageOperationKind::BootstrapDependencyClosure,
        proof_class: ClaimProofClassIdentifier::Provenance,
    },
    refuse_escrow_voucher => PublishStageCompositionRefusal::UnexpectedClaimVoucherForEscrow {
        operation: PublishStageOperationKind::BootstrapDependencyClosure,
        voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
    },
    refuse_delivery_mint => PublishStageCompositionRefusal::DeliveryStatementDisallowsMintIssuance {
        delivery_statement_form:
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
    },
    refuse_handshake => PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain {
        chain_namespace: Caip2ChainNamespace::ChainPq,
        actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
    },
    refuse_voucher_form => PublishStageCompositionRefusal::ClaimVoucherFormNotAccepted {
        form: ClaimVoucherFormDescriptor::BaseDualSigned,
    },
    refuse_counter_layout => PublishStageCompositionRefusal::CounterLayoutMismatch {
        expected_layout: CounterLayout::SixtyFourIvSixtyFour,
        actual_layout: CounterLayout::NinetySixIvThirtyTwo,
    },
    refuse_group_index => PublishStageCompositionRefusal::GroupIndexFormMismatch {
        expected_form: GroupIndexForm::EvmAbi,
        actual_form: GroupIndexForm::FieldFrame,
    },
    refuse_commitment_scheme => PublishStageCompositionRefusal::DisallowedCommitmentSchemeForCapability {
        capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
        actual_scheme: CommitmentSchemeId::Blake3Bao1k,
    },
    refuse_sidecar_wrap => PublishStageCompositionRefusal::SidecarWrapSuiteMismatch {
        expected_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        actual_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
    },
    refuse_credential => PublishStageCompositionRefusal::CredentialFormNotAccepted {
        credential_form: CredentialForm::C12MpCat5Asset,
    },
    refuse_closure_capacity => PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity {
        declared_count: 8,
        declaration_max_count: 4,
    },
    refuse_closure_mode => PublishStageCompositionRefusal::ClosureModeNotAccepted {
        closure_mode: DependencyClosureMode::LeafPackageZeroDependencies,
    },
    refuse_inner_family => PublishStageCompositionRefusal::RequiredInnerFamilyMissing {
        operation: PublishStageOperationKind::PublishDeployment,
        inner_family: PublishStageInnerFamilyKind::Chain,
    },
    refuse_forward_scope => PublishStageCompositionRefusal::InvalidForwardExecutionScope {
        finality_mode: PublishStageFinalityMode::Compensable,
        actual_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
    },
    refuse_emitted_locator => PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted {
        slot: PublishStageOutputSlotRole::CiphertextLocator,
        form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
    },
    refuse_signed_intent => PublishStageCompositionRefusal::SignedIntentFormNotAccepted {
        form: SignedIntentFormDescriptor::EvmEip712,
    },
    refuse_declaration_err => PublishStageCompositionRefusal::Declaration(
        PublishStageDeclarationError::MissingDayOnePqKeyCommitmentOnBase,
    ),
}

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CALL-COMPOSITION-REFUSED@v3
/// Contract: call_publish_stage exhaustively maps every PublishStageCompositionRefusal category into its concrete-independent PublishStageRefusalDetail, capability, and recovery action without invoking the port and preserves single-use inputs by move.
/// Arrange: PanicOnInvokePort deps with injected refusing acceptance stubs covering LC-03, LI-01, CR-05 (lineage, KDF, missing seed, unexpected seed, seed-length mismatch), PC-01 (missing/unaccepted authority proof, non-initial PQ anchor), PC-02 (escrow authority proof and claim voucher), and remaining receipt-form refusals.
/// Act: invoke call_publish_stage across every refusal category with a Fresh payload and poll to completion.
/// Assert: every call fails without invoking PanicOnInvokePort, maps to the exact expected refusal detail, capability, and recovery action, and recovers all single-use inputs unchanged.
#[test]
fn call_publish_stage_maps_every_composition_refusal_category_without_invoking_port() {
    // Arrange
    let policy_cases: [(
        &str,
        &str,
        AdmitPublishStageCompositionFn,
        PublishStageFailedCapability,
        PublishStageRecoveryAction,
        PublishStagePreEffectRefusalDetail,
    ); 14] = [
        (
            "chain_namespace_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_chain_ns,
            PublishStageFailedCapability::CatalogPolicyAdmission,
            PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::Eip155,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "non_caip19_payment_asset",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_payment_asset,
            PublishStageFailedCapability::CatalogPolicyAdmission,
            PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "release_set_disallows_statement",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_release_set,
            PublishStageFailedCapability::CatalogPolicyAdmission,
            PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
        ),
        (
            "disclosure_mode_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_disclosure,
            PublishStageFailedCapability::CatalogPolicyAdmission,
            PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "content_terms_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_content_terms,
            PublishStageFailedCapability::ContentTermsBinding,
            PublishStageRecoveryAction::AttachCompliantContentTermsAndRetry,
            PublishStagePreEffectRefusalDetail::ContentTermsRejected {
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
                reason: ContentTermsRejectionReason::PolicyIncompatibleWithTier,
            },
        ),
        (
            "key_lineage_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_key_lineage,
            PublishStageFailedCapability::PublisherKeyDerivation,
            PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
            PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
                kdf_suite: SuiteKdfIdentifier::Kmac256,
                reason: KeyHierarchyRejectionReason::LineagePostureConflict,
            },
        ),
        (
            "kdf_suite_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_kdf_suite,
            PublishStageFailedCapability::PublisherKeyDerivation,
            PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
            PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
                kdf_suite: SuiteKdfIdentifier::Blake3Keyed,
                reason: KeyHierarchyRejectionReason::DisallowedKdfForSuite,
            },
        ),
        (
            "missing_publisher_seed",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_missing_seed,
            PublishStageFailedCapability::PublisherKeyDerivation,
            PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
            PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
                kdf_suite: SuiteKdfIdentifier::Kmac256,
                reason: KeyHierarchyRejectionReason::MissingDerivationSeed,
            },
        ),
        (
            "unexpected_publisher_seed",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_unexpected_seed,
            PublishStageFailedCapability::PublisherKeyDerivation,
            PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
            PublishStagePreEffectRefusalDetail::KeyDerivationPolicyRefused {
                lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
                kdf_suite: SuiteKdfIdentifier::Kmac256,
                reason: KeyHierarchyRejectionReason::UnexpectedDerivationSeed,
            },
        ),
        (
            "missing_authority_proof_class",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_missing_auth,
            PublishStageFailedCapability::PublisherAuthorityVerification,
            PublishStageRecoveryAction::ObtainValidPublisherAuthorityProof,
            PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected { proof_class: None },
        ),
        (
            "unaccepted_authority_proof_class",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_unaccepted_auth,
            PublishStageFailedCapability::PublisherAuthorityVerification,
            PublishStageRecoveryAction::ObtainValidPublisherAuthorityProof,
            PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected {
                proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            },
        ),
        (
            "non_initial_pq_key_commitment",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_non_initial_pq,
            PublishStageFailedCapability::MetadataAndSidecarRegistration,
            PublishStageRecoveryAction::RegisterDayOnePqKeyCommitmentAndRetry,
            PublishStagePreEffectRefusalDetail::MissingDayOnePqKeyCommitment {
                chain_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "escrow_authority_proof_forbidden",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_escrow_auth,
            PublishStageFailedCapability::EscrowClosureBootstrap,
            PublishStageRecoveryAction::SubmitEscrowDeploymentWithoutPublisherRights,
            PublishStagePreEffectRefusalDetail::EscrowPublisherRightsForbidden {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            },
        ),
        (
            "escrow_claim_voucher_forbidden",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_escrow_voucher,
            PublishStageFailedCapability::EscrowClosureBootstrap,
            PublishStageRecoveryAction::SubmitEscrowDeploymentWithoutPublisherRights,
            PublishStagePreEffectRefusalDetail::EscrowPublisherRightsForbidden {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            },
        ),
    ];
    let receipt_cases: [(
        &str,
        &str,
        AdmitPublishStageCompositionFn,
        PublishStageInputSlotRole,
    ); 16] = [
        (
            "publisher_seed_length_mismatch",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_seed_length,
            PublishStageInputSlotRole::PublisherDerivationSecret,
        ),
        (
            "delivery_statement_disallows_mint",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_delivery_mint,
            PublishStageInputSlotRole::EnvelopeAndDelivery,
        ),
        (
            "handshake_disallowed_for_chain",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_handshake,
            PublishStageInputSlotRole::SignedIntentAndLocators,
        ),
        (
            "claim_voucher_form_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_voucher_form,
            PublishStageInputSlotRole::PublisherAuthorityProof,
        ),
        (
            "counter_layout_mismatch",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_counter_layout,
            PublishStageInputSlotRole::PieceGeometry,
        ),
        (
            "group_index_form_mismatch",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_group_index,
            PublishStageInputSlotRole::PieceGeometry,
        ),
        (
            "disallowed_commitment_scheme",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_commitment_scheme,
            PublishStageInputSlotRole::MerkleCommitments,
        ),
        (
            "sidecar_wrap_suite_mismatch",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_sidecar_wrap,
            PublishStageInputSlotRole::CredentialAndSidecar,
        ),
        (
            "credential_form_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_credential,
            PublishStageInputSlotRole::CredentialAndSidecar,
        ),
        (
            "closure_dependency_count_exceeds_capacity",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_closure_capacity,
            PublishStageInputSlotRole::DependencyClosurePlan,
        ),
        (
            "closure_mode_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_closure_mode,
            PublishStageInputSlotRole::DependencyClosurePlan,
        ),
        (
            "required_inner_family_missing",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_inner_family,
            PublishStageInputSlotRole::DeploymentAllocation,
        ),
        (
            "invalid_forward_execution_scope",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_forward_scope,
            PublishStageInputSlotRole::DeploymentAllocation,
        ),
        (
            "emitted_swarm_locator_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_emitted_locator,
            PublishStageInputSlotRole::SignedIntentAndLocators,
        ),
        (
            "signed_intent_form_not_accepted",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_signed_intent,
            PublishStageInputSlotRole::SignedIntentAndLocators,
        ),
        (
            "declaration_error_surface",
            "BRANCH-CALL-COMPOSITION-REFUSED@v3",
            refuse_declaration_err,
            PublishStageInputSlotRole::DeploymentAllocation,
        ),
    ];

    // Act
    let all_cases = policy_cases
        .into_iter()
        .chain(receipt_cases.into_iter().map(
            |(case_name, branch_tag, admit_fn, expected_slot)| {
                (
                    case_name,
                    branch_tag,
                    admit_fn,
                    PublishStageFailedCapability::ReceiptValidation,
                    PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                    PublishStagePreEffectRefusalDetail::ReceiptFormRefusal { expected_slot },
                )
            },
        ));
    let results: Vec<(&str, &str, PublishStageError, PublishStageError)> = all_cases
        .into_iter()
        .map(
            |(case_name, branch_tag, admit_fn, expected_cap, expected_action, expected_detail)| {
                let deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        PublishStageIdentifier::ExplicitPublisher,
                        build_publish_stage_member_binding(
                            Box::new(PanicOnInvokePort),
                            PublishStageMemberBindingOverrides::default(),
                        ),
                    )])),
                    admit_composition: Some(admit_fn),
                });
                let params =
                    build_publish_stage_call_params(PublishStageCallParamsOverrides::default());
                let payload = build_publish_stage_producer_contract_case(
                    PublishStageProducerContractCaseOverrides::default(),
                )
                .payload;
                let expected_inputs = build_publish_stage_producer_contract_case(
                    PublishStageProducerContractCaseOverrides::default(),
                )
                .payload
                .into_unconsumed_single_use_inputs();
                let expected_err =
                    PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PublishStagePreEffectDisposition::ValueRefusal,
                        operation: PublishStageOperationKind::PublishDeployment,
                        failed_capability: expected_cap,
                        recovery_action: expected_action,
                        detail: expected_detail,
                        unconsumed_single_use_inputs: expected_inputs,
                    });
                let actual_err = poll_ready(call_publish_stage(&deps, params, payload))
                    .expect_err("composition refusal must block port dispatch");
                (case_name, branch_tag, actual_err, expected_err)
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, actual_err, expected_err) in results {
        assert_eq!(
            actual_err, expected_err,
            "case {case_name} ({branch_tag}): outer PublishStageError mismatch"
        );
        assert_eq!(
            actual_err.into_unconsumed_single_use_inputs(),
            expected_err.into_unconsumed_single_use_inputs(),
            "case {case_name} ({branch_tag}): recovered single-use inputs must match by constant-time equality"
        );
    }
} // call_publish_stage_maps_every_composition_refusal_category_without_invoking_port
