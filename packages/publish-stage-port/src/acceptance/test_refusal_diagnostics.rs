//! Unit tests for secret-free `Display`, `std::error::Error::source` chaining, and `Send + Sync + 'static` thread-safety guarantees on [`PublishStageCompositionRefusal`].

use std::error::Error;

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

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PublishStageDeclarationError,
    PublishStageFinalityMode, PublishStageInnerFamilyKind, PublishStageInputSlotRole,
    PublishStageOperationKind, PublishStageOutputSlotRole,
};

use super::PublishStageCompositionRefusal;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, PC-01, PC-02, PC-03, LC-03, LI-01, FF-09, R10, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every PublishStageCompositionRefusal variant is Send + Sync + 'static, renders non-empty secret-free Display text containing its canonical diagnostic tokens, and returns Some(inner) from Error::source solely on Declaration(inner) and None on all 42 direct variants.
/// Arrange: all 42 direct PublishStageCompositionRefusal variants plus one Declaration(PublishStageDeclarationError::MissingIdempotencyStoreInnerFamily) variant with expected diagnostic substrings.
/// Act: verify Send + Sync + 'static on PublishStageCompositionRefusal, format each variant via Display, and inspect Error::source() with downcast_ref::<PublishStageDeclarationError>().
/// Assert: every direct variant produces non-empty Display text containing its expected token and Error::source() == None, while Declaration(inner) formats the inner error and downcasts Error::source() back to Some(&inner).
#[test]
fn formats_all_composition_refusals_without_secrets_and_chains_declaration_source() {
    // Arrange
    assert_send_sync_static::<PublishStageCompositionRefusal>();
    let locator = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let seed = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 64,
    };
    let direct_cases: [(&str, PublishStageCompositionRefusal, &str); 42] = [
        (
            "operation_not_accepted",
            PublishStageCompositionRefusal::OperationNotAccepted {
                operation: PublishStageOperationKind::PublishDeployment,
            },
            "publish_deployment",
        ),
        (
            "chain_namespace_not_accepted",
            PublishStageCompositionRefusal::ChainNamespaceNotAccepted {
                chain_namespace: Caip2ChainNamespace::ChainPq,
            },
            "chainpq",
        ),
        (
            "pricing_tier_not_accepted",
            PublishStageCompositionRefusal::PricingTierNotAccepted {
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            },
            "explicit_priced_general_catalog",
        ),
        (
            "key_lineage_not_accepted",
            PublishStageCompositionRefusal::KeyLineageNotAccepted {
                lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
            },
            "explicit_publisher_hierarchy",
        ),
        (
            "kdf_suite_not_accepted",
            PublishStageCompositionRefusal::KdfSuiteNotAccepted {
                kdf_suite: SuiteKdfIdentifier::Kmac256,
            },
            "kmac256",
        ),
        (
            "content_terms_form_not_accepted",
            PublishStageCompositionRefusal::ContentTermsFormNotAccepted {
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
            },
            ContentTermsFormDescriptor::RightsHolder.name(),
        ),
        (
            "disclosure_mode_not_accepted",
            PublishStageCompositionRefusal::DisclosureModeNotAccepted {
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            },
            PlaintextRootDisclosureMode::Keyed.name(),
        ),
        (
            "statement_form_not_accepted",
            PublishStageCompositionRefusal::StatementFormNotAccepted {
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice.name(),
        ),
        (
            "credential_form_not_accepted",
            PublishStageCompositionRefusal::CredentialFormNotAccepted {
                credential_form: CredentialForm::C12MpCat5Asset,
            },
            CredentialForm::C12MpCat5Asset.name(),
        ),
        (
            "closure_mode_not_accepted",
            PublishStageCompositionRefusal::ClosureModeNotAccepted {
                closure_mode: DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
            },
            "verify_present_and_bootstrap_absent_as_escrow",
        ),
        (
            "closure_dependency_count_exceeds_declaration_capacity",
            PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity {
                declared_count: 12,
                declaration_max_count: 8,
            },
            "12",
        ),
        (
            "finality_mode_not_declared",
            PublishStageCompositionRefusal::FinalityModeNotDeclared {
                finality_mode: PublishStageFinalityMode::Terminal,
            },
            "terminal",
        ),
        (
            "crash_repetition_not_admitted",
            PublishStageCompositionRefusal::CrashRepetitionNotAdmitted {
                operation: PublishStageOperationKind::PublishDeployment,
                finality_mode: PublishStageFinalityMode::Resumable,
            },
            "resumable",
        ),
        (
            "invalid_forward_execution_scope",
            PublishStageCompositionRefusal::InvalidForwardExecutionScope {
                finality_mode: PublishStageFinalityMode::Compensable,
                actual_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            },
            "saga_compensation",
        ),
        (
            "required_inner_family_missing",
            PublishStageCompositionRefusal::RequiredInnerFamilyMissing {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
                inner_family: PublishStageInnerFamilyKind::Ingest,
            },
            "ingest",
        ),
        (
            "compatibility_statement_form_mismatch",
            PublishStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            },
            CompatibilityStatementFormDescriptor::HybridDualCombiner.name(),
        ),
        (
            "release_set_disallows_statement_form",
            PublishStageCompositionRefusal::ReleaseSetDisallowsStatementForm {
                release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly.name(),
        ),
        (
            "counter_layout_mismatch",
            PublishStageCompositionRefusal::CounterLayoutMismatch {
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            CounterLayout::NinetySixIvThirtyTwo.name(),
        ),
        (
            "group_index_form_mismatch",
            PublishStageCompositionRefusal::GroupIndexFormMismatch {
                expected_form: GroupIndexForm::EvmAbi,
                actual_form: GroupIndexForm::FieldFrame,
            },
            GroupIndexForm::FieldFrame.name(),
        ),
        (
            "plaintext_disclosure_mode_mismatch",
            PublishStageCompositionRefusal::PlaintextDisclosureModeMismatch {
                expected_mode: PlaintextRootDisclosureMode::Public,
                actual_mode: PlaintextRootDisclosureMode::Absent,
            },
            PlaintextRootDisclosureMode::Absent.name(),
        ),
        (
            "disallowed_commitment_scheme_for_capability",
            PublishStageCompositionRefusal::DisallowedCommitmentSchemeForCapability {
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            CommitmentSchemeId::Blake3Bao1k.name(),
        ),
        (
            "commitment_scheme_slot_mismatch",
            PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch {
                slot: PublishStageInputSlotRole::MerkleCommitments,
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            "merkle_commitments",
        ),
        (
            "content_terms_form_mismatch",
            PublishStageCompositionRefusal::ContentTermsFormMismatch {
                expected_form: ContentTermsFormDescriptor::RightsHolder,
                actual_form: ContentTermsFormDescriptor::ProjectPackage,
            },
            ContentTermsFormDescriptor::ProjectPackage.name(),
        ),
        (
            "swarm_locator_form_not_accepted",
            PublishStageCompositionRefusal::SwarmLocatorFormNotAccepted {
                slot: PublishStageInputSlotRole::SignedIntentAndLocators,
                form: locator,
            },
            "signed_intent_and_locators",
        ),
        (
            "emitted_swarm_locator_form_not_accepted",
            PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted {
                slot: PublishStageOutputSlotRole::CiphertextLocator,
                form: locator,
            },
            "ciphertext_locator",
        ),
        (
            "unexpected_payment_asset_for_zero_price_tier",
            PublishStageCompositionRefusal::UnexpectedPaymentAssetForZeroPriceTier {
                pricing_tier: CatalogPricingTier::EscrowZeroPricePublic,
                actual_form: PaymentAssetIdFormDescriptor::Caip19Native,
            },
            "escrow_zero_price_public",
        ),
        (
            "missing_payment_asset_for_priced_tier",
            PublishStageCompositionRefusal::MissingPaymentAssetForPricedTier {
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            },
            "explicit_priced_general_catalog",
        ),
        (
            "non_caip19_payment_asset_refused",
            PublishStageCompositionRefusal::NonCaip19PaymentAssetRefused {
                pricing_tier: CatalogPricingTier::ExplicitPricedProjectDogfood,
                actual_form: PaymentAssetIdFormDescriptor::Digest,
            },
            PaymentAssetIdFormDescriptor::Digest.name(),
        ),
        (
            "publisher_seed_form_mismatch",
            PublishStageCompositionRefusal::PublisherSeedFormMismatch {
                expected_form: Some(seed),
                actual_form: None,
            },
            "publisher_derivation_seed",
        ),
        (
            "credential_form_mismatch",
            PublishStageCompositionRefusal::CredentialFormMismatch {
                expected_form: CredentialForm::C12MpCat5Asset,
                actual_form: CredentialForm::C12MpCat3Asset,
            },
            CredentialForm::C12MpCat3Asset.name(),
        ),
        (
            "sidecar_wrap_suite_mismatch",
            PublishStageCompositionRefusal::SidecarWrapSuiteMismatch {
                expected_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                actual_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical.name(),
        ),
        (
            "delivery_statement_disallows_mint_issuance",
            PublishStageCompositionRefusal::DeliveryStatementDisallowsMintIssuance {
                delivery_statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            },
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer.name(),
        ),
        (
            "signed_intent_form_mismatch",
            PublishStageCompositionRefusal::SignedIntentFormMismatch {
                expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                actual_form: SignedIntentFormDescriptor::EvmEip712,
            },
            SignedIntentFormDescriptor::EvmEip712.name(),
        ),
        (
            "signed_intent_form_not_accepted",
            PublishStageCompositionRefusal::SignedIntentFormNotAccepted {
                form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
            SignedIntentFormDescriptor::PqNativeMlDsa87.name(),
        ),
        (
            "missing_publisher_authority_proof_class",
            PublishStageCompositionRefusal::MissingPublisherAuthorityProofClass {
                operation: PublishStageOperationKind::PublishDeployment,
            },
            "publish_deployment",
        ),
        (
            "authority_proof_class_not_accepted",
            PublishStageCompositionRefusal::AuthorityProofClassNotAccepted {
                proof_class: ClaimProofClassIdentifier::Provenance,
            },
            ClaimProofClassIdentifier::Provenance.name(),
        ),
        (
            "unexpected_publisher_authority_proof_for_escrow",
            PublishStageCompositionRefusal::UnexpectedPublisherAuthorityProofForEscrow {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
                proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
            ClaimProofClassIdentifier::MaintainerOauth.name(),
        ),
        (
            "unexpected_claim_voucher_for_escrow",
            PublishStageCompositionRefusal::UnexpectedClaimVoucherForEscrow {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
            ClaimVoucherFormDescriptor::PqPureMlDsa87.name(),
        ),
        (
            "claim_voucher_form_mismatch",
            PublishStageCompositionRefusal::ClaimVoucherFormMismatch {
                expected_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                actual_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            },
            ClaimVoucherFormDescriptor::BaseDualSigned.name(),
        ),
        (
            "claim_voucher_form_not_accepted",
            PublishStageCompositionRefusal::ClaimVoucherFormNotAccepted {
                form: ClaimVoucherFormDescriptor::BaseDualSigned,
            },
            ClaimVoucherFormDescriptor::BaseDualSigned.name(),
        ),
        (
            "non_initial_pq_key_commitment_form",
            PublishStageCompositionRefusal::NonInitialPqKeyCommitmentForm {
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87.name(),
        ),
        (
            "handshake_key_commitment_disallowed_for_chain",
            PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake.name(),
        ),
    ];
    let inner = PublishStageDeclarationError::MissingIdempotencyStoreInnerFamily;
    let wrapped = PublishStageCompositionRefusal::Declaration(inner.clone());

    for (case_name, refusal, expected_token) in direct_cases {
        // Act
        let rendered = refusal.to_string();
        let source = refusal.source();

        // Assert
        assert!(
            !rendered.is_empty(),
            "{case_name} (BRANCH-REFUSAL-DISPLAY-AND-SOURCE)"
        );
        assert!(
            rendered.contains(expected_token),
            "{case_name} (BRANCH-REFUSAL-DISPLAY-AND-SOURCE)"
        );
        assert!(
            source.is_none(),
            "{case_name} (BRANCH-REFUSAL-DISPLAY-AND-SOURCE)"
        );
    }

    // Act
    let wrapped_rendered = wrapped.to_string();
    let wrapped_source = wrapped
        .source()
        .and_then(|source| source.downcast_ref::<PublishStageDeclarationError>());

    // Assert
    assert!(wrapped_rendered.contains(&inner.to_string()));
    assert_eq!(wrapped_source, Some(&inner));
} // formats_all_composition_refusals_without_secrets_and_chains_declaration_source
