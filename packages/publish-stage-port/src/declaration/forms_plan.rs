//! Validation constructors, getters, and total projections for [`PublishKeyHierarchyForm`] and [`PublishStagePlanParams`] in [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use protocol_products::piece_geometry::GroupIndexForm;

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    MAX_DEPENDENCY_CLOSURE_ENTRIES, MAX_PUBLISHER_DERIVATION_SEED_BYTES,
    MIN_PUBLISHER_DERIVATION_SEED_BYTES, PublishKeyHierarchyForm,
    PublishKeyHierarchyFormConstructorParams, PublishKeyHierarchyFormReturn,
    PublishStageDeclarationError, PublishStageFinalityMode, PublishStageOperationKind,
    PublishStagePlanParams, PublishStagePlanParamsConstructorParams, PublishStagePlanParamsReturn,
    SupplyIssuancePolicy,
};

pub(super) fn validate_publisher_seed_form(
    seed_form: SecretFormDescriptor,
) -> Result<(), PublishStageDeclarationError> {
    if seed_form.material_kind() != SecretMaterialKind::PublisherDerivationSeed {
        return Err(
            PublishStageDeclarationError::InvalidPublisherSeedMaterialKind {
                actual_kind: seed_form.material_kind(),
            },
        );
    }
    let declared_byte_length = seed_form.declared_byte_length();
    if !(MIN_PUBLISHER_DERIVATION_SEED_BYTES..=MAX_PUBLISHER_DERIVATION_SEED_BYTES)
        .contains(&declared_byte_length)
    {
        return Err(
            PublishStageDeclarationError::PublisherSeedByteLengthOutOfBounds {
                declared_byte_length,
                min_bytes: MIN_PUBLISHER_DERIVATION_SEED_BYTES,
                max_bytes: MAX_PUBLISHER_DERIVATION_SEED_BYTES,
            },
        );
    }
    Ok(())
}

impl PublishKeyHierarchyForm {
    /// Validates KDF/wrap-suite alignment and lineage-scoped publisher seed presence, kind, and byte bounds (`CR-05`, `PC-01`, `PC-02`).
    pub fn try_new(
        params: PublishKeyHierarchyFormConstructorParams,
    ) -> PublishKeyHierarchyFormReturn {
        let suites_align = match (params.kdf_suite, params.sidecar_wrap_suite) {
            (SuiteKdfIdentifier::Kmac256, SidecarWrapSuiteIdentifier::Kmac256OptionH1)
            | (SuiteKdfIdentifier::Blake3Keyed, SidecarWrapSuiteIdentifier::Blake3KeyedClassical) => {
                true
            }
            (SuiteKdfIdentifier::Kmac256, SidecarWrapSuiteIdentifier::Blake3KeyedClassical)
            | (SuiteKdfIdentifier::Blake3Keyed, SidecarWrapSuiteIdentifier::Kmac256OptionH1) => {
                false
            }
        };
        if !suites_align {
            return Err(PublishStageDeclarationError::KdfWrapSuiteMismatch {
                kdf_suite: params.kdf_suite,
                sidecar_wrap_suite: params.sidecar_wrap_suite,
            });
        }
        match (
            params.lineage.requires_publisher_derivation_seed(),
            params.publisher_seed_form,
        ) {
            (true, None) => {
                return Err(PublishStageDeclarationError::MissingPublisherDerivationSeedForm);
            }
            (false, Some(_)) => {
                return Err(PublishStageDeclarationError::UnexpectedPublisherDerivationSeedForm);
            }
            (true, Some(seed_form)) => {
                validate_publisher_seed_form(seed_form)?;
            }
            (false, None) => {}
        }
        Ok(Self {
            lineage: params.lineage,
            kdf_suite: params.kdf_suite,
            sidecar_wrap_suite: params.sidecar_wrap_suite,
            deployment_id_form: params.deployment_id_form,
            group_index_form: params.group_index_form,
            piece_group_key_form: params.piece_group_key_form,
            publisher_seed_form: params.publisher_seed_form,
        })
    }

    /// Returns the validated [`KeyDerivationLineage`].
    #[must_use]
    pub const fn lineage(&self) -> KeyDerivationLineage {
        self.lineage
    }

    /// Returns the validated derivation [`SuiteKdfIdentifier`].
    #[must_use]
    pub const fn kdf_suite(&self) -> SuiteKdfIdentifier {
        self.kdf_suite
    }

    /// Returns the validated [`SidecarWrapSuiteIdentifier`].
    #[must_use]
    pub const fn sidecar_wrap_suite(&self) -> SidecarWrapSuiteIdentifier {
        self.sidecar_wrap_suite
    }

    /// Returns the validated [`DeploymentIdFormDescriptor`].
    #[must_use]
    pub const fn deployment_id_form(&self) -> DeploymentIdFormDescriptor {
        self.deployment_id_form
    }

    /// Returns the validated [`GroupIndexForm`].
    #[must_use]
    pub const fn group_index_form(&self) -> GroupIndexForm {
        self.group_index_form
    }

    /// Returns the validated [`PieceGroupKeyFormDescriptor`].
    #[must_use]
    pub const fn piece_group_key_form(&self) -> PieceGroupKeyFormDescriptor {
        self.piece_group_key_form
    }

    /// Returns the validated optional publisher derivation seed form descriptor.
    #[must_use]
    pub const fn publisher_seed_form(&self) -> Option<SecretFormDescriptor> {
        self.publisher_seed_form
    }

    /// Projects the single-use `PublicUnscoped` `DeploymentId` form descriptor (`FF-04`).
    #[must_use]
    pub const fn single_use_deployment_id_form(&self) -> SingleUseFormDescriptor {
        self.deployment_id_form.single_use_form_descriptor()
    }
}

impl PublishStagePlanParams {
    /// Validates `LC-03` catalog policy, `LI-01` hash-card resolution, `CR-05` lineage and KDF alignment, `PC-01` Day-1 `Base` `pq_key_commitment`, and `FF-09` closure bounds.
    pub fn try_new(
        params: PublishStagePlanParamsConstructorParams,
    ) -> PublishStagePlanParamsReturn {
        if !params
            .catalog_pricing_tier
            .admits_chain_namespace(params.chain_namespace)
        {
            return Err(
                PublishStageDeclarationError::PricingTierRefusedOnChainNamespace {
                    pricing_tier: params.catalog_pricing_tier,
                    chain_namespace: params.chain_namespace,
                },
            );
        }
        let posture = params.catalog_pricing_tier.authority_posture();
        let resolved_hash_card_form = DeploymentHashCardFormDescriptor::resolve(
            posture,
            params.plaintext_disclosure_mode,
            params.content_terms_form,
        )
        .map_err(PublishStageDeclarationError::CompatibilitySuite)?;
        if !params
            .catalog_pricing_tier
            .admits_disclosure_mode(params.plaintext_disclosure_mode)
        {
            return Err(
                PublishStageDeclarationError::DisclosureModeRefusedForPricingTier {
                    pricing_tier: params.catalog_pricing_tier,
                    disclosure_mode: params.plaintext_disclosure_mode,
                },
            );
        }
        if !params
            .catalog_pricing_tier
            .admits_content_terms_form(params.content_terms_form)
        {
            return Err(
                PublishStageDeclarationError::ContentTermsRefusedForPricingTier {
                    pricing_tier: params.catalog_pricing_tier,
                    content_terms_form: params.content_terms_form,
                },
            );
        }
        if !params
            .catalog_pricing_tier
            .admits_compatibility_statement_form(
                params.chain_namespace,
                params.compatibility_statement_form,
            )
        {
            return Err(
                PublishStageDeclarationError::StatementFormRefusedForCatalogPolicy {
                    chain_namespace: params.chain_namespace,
                    pricing_tier: params.catalog_pricing_tier,
                    statement_form: params.compatibility_statement_form,
                },
            );
        }
        if params.key_hierarchy_form.lineage().authority_posture() != posture {
            return Err(PublishStageDeclarationError::LineagePostureMismatch {
                lineage: params.key_hierarchy_form.lineage(),
                pricing_tier: params.catalog_pricing_tier,
            });
        }
        if posture == DeploymentAuthorityPosture::FirstFinderEscrow
            && params.credential_form.identity_scope() != IdentityScope::Asset
        {
            return Err(
                PublishStageDeclarationError::FirstFinderEscrowRequiresAssetScope {
                    credential_form: params.credential_form,
                },
            );
        }
        let capability_choice = params.credential_form.capability_choice();
        if !params
            .key_hierarchy_form
            .lineage()
            .admits_kdf_suite(params.key_hierarchy_form.kdf_suite(), capability_choice)
        {
            return Err(
                PublishStageDeclarationError::KdfRefusedForCapabilityChoice {
                    kdf_suite: params.key_hierarchy_form.kdf_suite(),
                    capability_choice,
                },
            );
        }
        if CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice)
            != params.compatibility_statement_form
        {
            return Err(
                PublishStageDeclarationError::StatementFormCredentialCapabilityMismatch {
                    statement_form: params.compatibility_statement_form,
                    credential_form: params.credential_form,
                },
            );
        }
        if params.operation.authority_posture() != posture {
            return Err(
                PublishStageDeclarationError::OperationAuthorityPostureMismatch {
                    operation: params.operation,
                    posture,
                },
            );
        }
        if params.chain_namespace == Caip2ChainNamespace::Eip155
            && posture == DeploymentAuthorityPosture::ExplicitPublisher
            && !params.require_day_one_pq_key_commitment
        {
            return Err(PublishStageDeclarationError::MissingDayOnePqKeyCommitmentOnBase);
        }
        let closure_count_valid = match params.dependency_closure_mode {
            DependencyClosureMode::LeafPackageZeroDependencies => {
                params.declared_closure_dependency_count == 0
            }
            DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow => (1
                ..=MAX_DEPENDENCY_CLOSURE_ENTRIES)
                .contains(&params.declared_closure_dependency_count),
        };
        if !closure_count_valid {
            return Err(
                PublishStageDeclarationError::ClosureDependencyCountMismatch {
                    closure_mode: params.dependency_closure_mode,
                    declared_count: params.declared_closure_dependency_count,
                    max_count: MAX_DEPENDENCY_CLOSURE_ENTRIES,
                },
            );
        }
        Ok(Self {
            operation: params.operation,
            chain_namespace: params.chain_namespace,
            catalog_pricing_tier: params.catalog_pricing_tier,
            supply_policy: params.supply_policy,
            key_hierarchy_form: params.key_hierarchy_form,
            content_terms_form: params.content_terms_form,
            plaintext_disclosure_mode: params.plaintext_disclosure_mode,
            compatibility_statement_form: params.compatibility_statement_form,
            credential_form: params.credential_form,
            dependency_closure_mode: params.dependency_closure_mode,
            declared_closure_dependency_count: params.declared_closure_dependency_count,
            finality_mode: params.finality_mode,
            admit_crash_repetition: params.admit_crash_repetition,
            require_day_one_pq_key_commitment: params.require_day_one_pq_key_commitment,
            resolved_hash_card_form,
        })
    }

    /// Returns the planned [`PublishStageOperationKind`].
    #[must_use]
    pub const fn operation(&self) -> PublishStageOperationKind {
        self.operation
    }

    /// Returns the planned [`Caip2ChainNamespace`].
    #[must_use]
    pub const fn chain_namespace(&self) -> Caip2ChainNamespace {
        self.chain_namespace
    }

    /// Returns the planned [`CatalogPricingTier`].
    #[must_use]
    pub const fn catalog_pricing_tier(&self) -> CatalogPricingTier {
        self.catalog_pricing_tier
    }

    /// Returns the planned [`SupplyIssuancePolicy`].
    #[must_use]
    pub const fn supply_policy(&self) -> SupplyIssuancePolicy {
        self.supply_policy
    }

    /// Returns the validated [`PublishKeyHierarchyForm`].
    #[must_use]
    pub const fn key_hierarchy_form(&self) -> PublishKeyHierarchyForm {
        self.key_hierarchy_form
    }

    /// Returns the planned [`ContentTermsFormDescriptor`].
    #[must_use]
    pub const fn content_terms_form(&self) -> ContentTermsFormDescriptor {
        self.content_terms_form
    }

    /// Returns the planned [`PlaintextRootDisclosureMode`].
    #[must_use]
    pub const fn plaintext_disclosure_mode(&self) -> PlaintextRootDisclosureMode {
        self.plaintext_disclosure_mode
    }

    /// Returns the planned [`CompatibilityStatementFormDescriptor`].
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.compatibility_statement_form
    }

    /// Returns the planned [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.credential_form
    }

    /// Returns the planned [`DependencyClosureMode`].
    #[must_use]
    pub const fn dependency_closure_mode(&self) -> DependencyClosureMode {
        self.dependency_closure_mode
    }

    /// Returns the declared transitive closure dependency count.
    #[must_use]
    pub const fn declared_closure_dependency_count(&self) -> u16 {
        self.declared_closure_dependency_count
    }

    /// Returns the planned [`PublishStageFinalityMode`].
    #[must_use]
    pub const fn finality_mode(&self) -> PublishStageFinalityMode {
        self.finality_mode
    }

    /// Returns whether crash repetition is explicitly admitted by the plan.
    #[must_use]
    pub const fn admit_crash_repetition(&self) -> bool {
        self.admit_crash_repetition
    }

    /// Returns whether Day-1 `pq_key_commitment` registration is required.
    #[must_use]
    pub const fn require_day_one_pq_key_commitment(&self) -> bool {
        self.require_day_one_pq_key_commitment
    }

    /// Projects the resolved [`DeploymentHashCardFormDescriptor`] without fallible re-validation.
    #[must_use]
    pub const fn expected_hash_card_form(&self) -> DeploymentHashCardFormDescriptor {
        self.resolved_hash_card_form
    }

    /// Projects the expected [`SuiteChainFormsIdentifier`] for `self.chain_namespace`.
    #[must_use]
    pub const fn expected_chain_forms(&self) -> SuiteChainFormsIdentifier {
        match self.chain_namespace {
            Caip2ChainNamespace::Eip155 => SuiteChainFormsIdentifier::Evm,
            Caip2ChainNamespace::ChainPq => SuiteChainFormsIdentifier::ChainPq,
        }
    }

    /// Projects the expected [`PrincipalIdFormDescriptor`] for `self.chain_namespace`.
    #[must_use]
    pub const fn expected_principal_form(&self) -> PrincipalIdFormDescriptor {
        match self.chain_namespace {
            Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
            Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the expected [`EntitlementIdFormDescriptor`] for `self.chain_namespace`.
    #[must_use]
    pub const fn expected_entitlement_form(&self) -> EntitlementIdFormDescriptor {
        match self.chain_namespace {
            Caip2ChainNamespace::Eip155 => EntitlementIdFormDescriptor::EvmUint256,
            Caip2ChainNamespace::ChainPq => EntitlementIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the expected [`SignedIntentFormDescriptor`] for `self.chain_namespace`.
    #[must_use]
    pub const fn expected_signed_intent_form(&self) -> SignedIntentFormDescriptor {
        match self.chain_namespace {
            Caip2ChainNamespace::Eip155 => SignedIntentFormDescriptor::EvmEip712,
            Caip2ChainNamespace::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
        }
    }

    /// Projects the expected [`ClaimVoucherFormDescriptor`] for `self.chain_namespace`.
    #[must_use]
    pub const fn expected_claim_voucher_form(&self) -> ClaimVoucherFormDescriptor {
        match self.chain_namespace {
            Caip2ChainNamespace::Eip155 => ClaimVoucherFormDescriptor::BaseDualSigned,
            Caip2ChainNamespace::ChainPq => ClaimVoucherFormDescriptor::PqPureMlDsa87,
        }
    }

    /// Projects the minimum [`SettlementTierIdentifier`] required by `self.catalog_pricing_tier`.
    #[must_use]
    pub const fn expected_minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        self.catalog_pricing_tier.minimum_settlement_tier()
    }
}
