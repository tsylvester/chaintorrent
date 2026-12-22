//! Unit tests for `PublishStageDeclarationError` `Display`, `Error::source`, and `Send + Sync + 'static` invariants in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteError, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::DeliveryProofFormDescriptor;
use protocol_products::deployment_identity::ContentTermsFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::CounterLayout;
use protocol_products::swarm_locators::SwarmLocatorScope;

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    MAX_DEPENDENCY_CLOSURE_ENTRIES, PostAdmissionRefusalProfile, PublishStageAcceptedFormSetKind,
    PublishStageDeclarationError, PublishStageDomain, PublishStageFinalityMode,
    PublishStageInputSlotRole, PublishStageOperationKind, PublishStageOutputSlotRole,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: every PublishStageDeclarationError variant renders non-empty secret-free Display text, implements Send + Sync + 'static, and chains Error::source() solely on CompatibilitySuite(inner).
/// Arrange: all 35 PublishStageDeclarationError variants covering every direct refusal and upstream CompatibilitySuite wrapper.
/// Act: verify Send + Sync + 'static, format every variant via Display, and inspect std::error::Error::source() on each variant.
/// Assert: all 35 Display messages are non-empty, UnknownIdentifierName carries domain and unrecognized_name text, CompatibilitySuite chains Some(inner) downcasting to CompatibilitySuiteError, and all 34 direct variants return source() == None.
#[test]
fn declaration_error_display_and_source_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<PublishStageDeclarationError>();
    let upstream = CompatibilitySuiteError::ContentTermsFormDisallowedForHashCardForm {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
    };
    let direct_variants = [
        PublishStageDeclarationError::UnknownIdentifierName {
            domain: PublishStageDomain::OperationKind,
            unrecognized_name: String::from("bogus_op"),
        },
        PublishStageDeclarationError::KdfWrapSuiteMismatch {
            kdf_suite: SuiteKdfIdentifier::Kmac256,
            sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        PublishStageDeclarationError::MissingPublisherDerivationSeedForm,
        PublishStageDeclarationError::UnexpectedPublisherDerivationSeedForm,
        PublishStageDeclarationError::InvalidPublisherSeedMaterialKind {
            actual_kind: SecretMaterialKind::HolderSeed,
        },
        PublishStageDeclarationError::PublisherSeedByteLengthOutOfBounds {
            declared_byte_length: 16,
            min_bytes: 32,
            max_bytes: 1_024,
        },
        PublishStageDeclarationError::PricingTierRefusedOnChainNamespace {
            pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            chain_namespace: Caip2ChainNamespace::Eip155,
        },
        PublishStageDeclarationError::DisclosureModeRefusedForPricingTier {
            pricing_tier: CatalogPricingTier::ExplicitZeroPricePublic,
            disclosure_mode: PlaintextRootDisclosureMode::Keyed,
        },
        PublishStageDeclarationError::ContentTermsRefusedForPricingTier {
            pricing_tier: CatalogPricingTier::ExplicitPricedProjectDogfood,
            content_terms_form: ContentTermsFormDescriptor::RightsHolder,
        },
        PublishStageDeclarationError::StatementFormRefusedForCatalogPolicy {
            chain_namespace: Caip2ChainNamespace::ChainPq,
            pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        },
        PublishStageDeclarationError::MissingDayOnePqKeyCommitmentOnBase,
        PublishStageDeclarationError::LineagePostureMismatch {
            lineage: KeyDerivationLineage::FirstFinderRandom,
            pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
        },
        PublishStageDeclarationError::FirstFinderEscrowRequiresAssetScope {
            credential_form: CredentialForm::AlternativeDDualEntitlement,
        },
        PublishStageDeclarationError::KdfRefusedForCapabilityChoice {
            kdf_suite: SuiteKdfIdentifier::Blake3Keyed,
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
        },
        PublishStageDeclarationError::StatementFormCredentialCapabilityMismatch {
            statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            credential_form: CredentialForm::C12MpCat5Asset,
        },
        PublishStageDeclarationError::OperationAuthorityPostureMismatch {
            operation: PublishStageOperationKind::BootstrapDependencyClosure,
            posture: DeploymentAuthorityPosture::ExplicitPublisher,
        },
        PublishStageDeclarationError::ClosureDependencyCountMismatch {
            closure_mode: DependencyClosureMode::LeafPackageZeroDependencies,
            declared_count: 2,
            max_count: MAX_DEPENDENCY_CLOSURE_ENTRIES,
        },
        PublishStageDeclarationError::InvalidMerkleRootSlotRole {
            slot: PublishStageInputSlotRole::MerkleCommitments,
            form: MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        },
        PublishStageDeclarationError::CredentialFormSlotMismatch {
            expected: CredentialForm::C12MpCat5Asset,
            actual: CredentialForm::C12MpCat3Asset,
        },
        PublishStageDeclarationError::CounterLayoutSlotMismatch {
            expected: CounterLayout::SixtyFourIvSixtyFour,
            actual: CounterLayout::NinetySixIvThirtyTwo,
        },
        PublishStageDeclarationError::WrapSuiteSlotMismatch {
            expected: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            actual: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        PublishStageDeclarationError::DeliveryProofFormSlotMismatch {
            expected: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            actual: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
        },
        PublishStageDeclarationError::EnvelopeFormSlotMismatch {
            expected: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            actual: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
        },
        PublishStageDeclarationError::EnvelopePublicKeySlotMismatch {
            expected: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            actual: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
        },
        PublishStageDeclarationError::PopAlgebraSlotMismatch {
            expected: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            actual: EnvelopeAlgebraIdentifier::ModuleLweCat3,
        },
        PublishStageDeclarationError::LocatorScopeMismatch {
            slot: PublishStageOutputSlotRole::CiphertextLocator,
            expected_scope: SwarmLocatorScope::DeploymentCiphertext,
            actual_scope: SwarmLocatorScope::RootOnly,
        },
        PublishStageDeclarationError::RefusalProfileIncompatibleWithFinality {
            refusal_profile: PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect,
            finality_mode: PublishStageFinalityMode::Terminal,
        },
        PublishStageDeclarationError::NonIrreversibleFinalityDeclarationRefused,
        PublishStageDeclarationError::EmptyAcceptedFormSet {
            set_kind: PublishStageAcceptedFormSetKind::Operations,
        },
        PublishStageDeclarationError::MissingIdempotencyStoreInnerFamily,
        PublishStageDeclarationError::FinalityMapKeyMismatch {
            map_key: PublishStageFinalityMode::Terminal,
            declaration_mode: PublishStageFinalityMode::Compensable,
        },
        PublishStageDeclarationError::ChainPqRequiredForGeneralOrConfidentialCatalog,
        PublishStageDeclarationError::ClosureCapacityRequiredForBootstrapMode {
            max_closure_dependencies: 0,
        },
        PublishStageDeclarationError::ClosureCapacityExceedsMaximum {
            max_closure_dependencies: 5_000,
            ceiling: MAX_DEPENDENCY_CLOSURE_ENTRIES,
        },
    ];
    let wrapped = PublishStageDeclarationError::CompatibilitySuite(upstream.clone());

    // Act
    let direct_messages: Vec<String> = direct_variants.iter().map(ToString::to_string).collect();
    let wrapped_message = wrapped.to_string();
    let wrapped_source = wrapped
        .source()
        .and_then(|err| err.downcast_ref::<CompatibilitySuiteError>());

    // Assert
    assert_eq!(direct_variants.len(), 34);
    for (err, msg) in direct_variants.iter().zip(direct_messages.iter()) {
        assert!(!msg.is_empty());
        assert!(err.source().is_none());
    }
    assert!(direct_messages[0].contains("operation_kind"));
    assert!(direct_messages[0].contains("bogus_op"));
    assert!(wrapped_message.contains(&upstream.to_string()));
    assert_eq!(wrapped_source, Some(&upstream));
} // declaration_error_display_and_source_cover_all_variants
