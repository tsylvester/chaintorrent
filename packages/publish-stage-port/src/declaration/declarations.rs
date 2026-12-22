//! Validation constructors, getters, and lookups for [`PublishStageFinalityDeclaration`] and [`PublishStageMemberDeclaration`] in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::ContentTermsFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    MAX_DEPENDENCY_CLOSURE_ENTRIES, PostAdmissionRefusalProfile, PublishStageAcceptedFormSetKind,
    PublishStageCrashRepetitionBehavior, PublishStageDeclarationError,
    PublishStageFinalityDeclaration, PublishStageFinalityDeclarationConstructorParams,
    PublishStageFinalityDeclarationReturn, PublishStageFinalityMode, PublishStageIdentifier,
    PublishStageInnerFamilyKind, PublishStageMemberDeclaration,
    PublishStageMemberDeclarationConstructorParams, PublishStageMemberDeclarationReturn,
    PublishStageOperationKind, SupplyIssuancePolicy,
};

impl PublishStageFinalityDeclaration {
    /// Validates irreversibility and post-effect refusal ordering for a `publish-stage-port` finality entry.
    pub fn try_new(
        params: PublishStageFinalityDeclarationConstructorParams,
    ) -> PublishStageFinalityDeclarationReturn {
        if !params.performs_irreversible_side_effect {
            return Err(PublishStageDeclarationError::NonIrreversibleFinalityDeclarationRefused);
        }
        if !params
            .refusal_profile
            .is_compatible_with_finality(params.finality_mode)
        {
            return Err(
                PublishStageDeclarationError::RefusalProfileIncompatibleWithFinality {
                    refusal_profile: params.refusal_profile,
                    finality_mode: params.finality_mode,
                },
            );
        }
        Ok(Self {
            finality_mode: params.finality_mode,
            performs_irreversible_side_effect: params.performs_irreversible_side_effect,
            crash_repetition: params.crash_repetition,
            refusal_profile: params.refusal_profile,
            execution_scope_kind: params.execution_scope_kind,
        })
    }

    /// Returns the declared [`PublishStageFinalityMode`].
    #[must_use]
    pub const fn finality_mode(&self) -> PublishStageFinalityMode {
        self.finality_mode
    }

    /// Returns whether this stage performs an irreversible side effect (always `true` when constructed).
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        self.performs_irreversible_side_effect
    }

    /// Returns the declared [`PublishStageCrashRepetitionBehavior`].
    #[must_use]
    pub const fn crash_repetition(&self) -> PublishStageCrashRepetitionBehavior {
        self.crash_repetition
    }

    /// Returns the declared [`PostAdmissionRefusalProfile`].
    #[must_use]
    pub const fn refusal_profile(&self) -> PostAdmissionRefusalProfile {
        self.refusal_profile
    }

    /// Returns the declared [`ExecutionIdempotencyScopeKind`].
    #[must_use]
    pub const fn execution_scope_kind(&self) -> ExecutionIdempotencyScopeKind {
        self.execution_scope_kind
    }
}

fn require_non_empty(
    is_empty: bool,
    set_kind: PublishStageAcceptedFormSetKind,
) -> Result<(), PublishStageDeclarationError> {
    if is_empty {
        return Err(PublishStageDeclarationError::EmptyAcceptedFormSet { set_kind });
    }
    Ok(())
}

impl PublishStageMemberDeclaration {
    /// Validates non-empty accepted sets, `IdempotencyStore` custody, finality-map keys, `LC-03` `ChainPq` coverage, and `FF-09` closure capacity.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: PC-01, PC-02, PC-03, CR-05, LC-03, LI-01, FF-09, R10, BRANCH-MEMBER-DECL-VALID
    /// // Contract: PublishStageMemberDeclaration::try_new admits non-empty closed sets including PC-03 proof classes, IdempotencyStore custody, ChainPq coverage, and bounded closure capacity, and exposes finality_declaration_for.
    /// // Arrange: a valid Compensable finality declaration and PublishStageMemberDeclarationConstructorParams covering ClaimProofClassIdentifier::ALL and all closed publish-stage sets.
    /// // Act: construct PublishStageMemberDeclaration via try_new and query accepted_proof_classes() and finality_declaration_for().
    /// // Assert: accepted_proof_classes() contains Provenance, finality_declaration_for(Compensable) returns Some(&compensable), and finality_declaration_for(Terminal) returns None.
    /// use std::collections::{BTreeMap, BTreeSet};
    ///
    /// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
    /// use protocol_products::compatibility_suite::{
    ///     CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
    /// };
    /// use protocol_products::credential_forms::CredentialForm;
    /// use protocol_products::deployment_identity::ContentTermsFormDescriptor;
    /// use protocol_products::intent_and_voucher_forms::{
    ///     Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    ///     SignedIntentFormDescriptor,
    /// };
    /// use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
    /// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};
    /// use publish_stage_port::declaration::{
    ///     CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    ///     MAX_DEPENDENCY_CLOSURE_ENTRIES, PostAdmissionRefusalProfile,
    ///     PublishStageCrashRepetitionBehavior, PublishStageDeclarationError,
    ///     PublishStageFinalityDeclaration, PublishStageFinalityDeclarationConstructorParams,
    ///     PublishStageFinalityMode, PublishStageIdentifier, PublishStageInnerFamilyKind,
    ///     PublishStageMemberDeclaration, PublishStageMemberDeclarationConstructorParams,
    ///     PublishStageOperationKind, SupplyIssuancePolicy,
    /// };
    ///
    /// // Arrange
    /// let compensable = PublishStageFinalityDeclaration::try_new(
    ///     PublishStageFinalityDeclarationConstructorParams {
    ///         finality_mode: PublishStageFinalityMode::Compensable,
    ///         performs_irreversible_side_effect: true,
    ///         crash_repetition: PublishStageCrashRepetitionBehavior::DeduplicatedByIdempotencyKey,
    ///         refusal_profile: PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect,
    ///         execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
    ///     },
    /// )?;
    /// let params = PublishStageMemberDeclarationConstructorParams {
    ///     member_id: PublishStageIdentifier::ExplicitPublisher,
    ///     supported_operations: BTreeSet::from(PublishStageOperationKind::ALL),
    ///     accepted_chain_namespaces: BTreeSet::from(Caip2ChainNamespace::ALL),
    ///     accepted_pricing_tiers: BTreeSet::from(CatalogPricingTier::ALL),
    ///     accepted_key_lineages: BTreeSet::from(KeyDerivationLineage::ALL),
    ///     accepted_kdf_suites: BTreeSet::from(SuiteKdfIdentifier::ALL),
    ///     accepted_supply_policies: BTreeSet::from(SupplyIssuancePolicy::ALL),
    ///     accepted_content_terms_forms: BTreeSet::from(ContentTermsFormDescriptor::ALL),
    ///     accepted_disclosure_modes: BTreeSet::from(PlaintextRootDisclosureMode::ALL),
    ///     accepted_statement_forms: BTreeSet::from(CompatibilityStatementFormDescriptor::ALL),
    ///     accepted_credential_forms: BTreeSet::from(CredentialForm::ALL),
    ///     accepted_closure_modes: BTreeSet::from(DependencyClosureMode::ALL),
    ///     accepted_proof_classes: BTreeSet::from(ClaimProofClassIdentifier::ALL),
    ///     accepted_signed_intent_forms: BTreeSet::from(SignedIntentFormDescriptor::ALL),
    ///     accepted_claim_voucher_forms: BTreeSet::from(ClaimVoucherFormDescriptor::ALL),
    ///     accepted_swarm_locator_forms: BTreeSet::from([
    ///         SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
    ///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    ///             codec_kind: SwarmCodecKind::EvmAbi,
    ///         },
    ///     ]),
    ///     fixed_inner_families: BTreeSet::from(PublishStageInnerFamilyKind::ALL),
    ///     finality_declarations: BTreeMap::from([(
    ///         PublishStageFinalityMode::Compensable,
    ///         compensable,
    ///     )]),
    ///     max_closure_dependencies: MAX_DEPENDENCY_CLOSURE_ENTRIES,
    /// };
    ///
    /// // Act
    /// let declaration = PublishStageMemberDeclaration::try_new(params)?;
    /// let has_provenance = declaration
    ///     .accepted_proof_classes()
    ///     .contains(&ClaimProofClassIdentifier::Provenance);
    /// let found_compensable =
    ///     declaration.finality_declaration_for(PublishStageFinalityMode::Compensable);
    /// let missing_terminal =
    ///     declaration.finality_declaration_for(PublishStageFinalityMode::Terminal);
    ///
    /// // Assert
    /// assert!(has_provenance);
    /// assert_eq!(found_compensable, Some(&compensable));
    /// assert_eq!(missing_terminal, None);
    /// # Ok::<(), PublishStageDeclarationError>(())
    /// ```
    pub fn try_new(
        params: PublishStageMemberDeclarationConstructorParams,
    ) -> PublishStageMemberDeclarationReturn {
        for (is_empty, set_kind) in [
            (
                params.supported_operations.is_empty(),
                PublishStageAcceptedFormSetKind::Operations,
            ),
            (
                params.accepted_chain_namespaces.is_empty(),
                PublishStageAcceptedFormSetKind::ChainNamespaces,
            ),
            (
                params.accepted_pricing_tiers.is_empty(),
                PublishStageAcceptedFormSetKind::PricingTiers,
            ),
            (
                params.accepted_key_lineages.is_empty(),
                PublishStageAcceptedFormSetKind::KeyLineages,
            ),
            (
                params.accepted_kdf_suites.is_empty(),
                PublishStageAcceptedFormSetKind::KdfSuites,
            ),
            (
                params.accepted_supply_policies.is_empty(),
                PublishStageAcceptedFormSetKind::SupplyPolicies,
            ),
            (
                params.accepted_content_terms_forms.is_empty(),
                PublishStageAcceptedFormSetKind::ContentTermsForms,
            ),
            (
                params.accepted_disclosure_modes.is_empty(),
                PublishStageAcceptedFormSetKind::DisclosureModes,
            ),
            (
                params.accepted_statement_forms.is_empty(),
                PublishStageAcceptedFormSetKind::StatementForms,
            ),
            (
                params.accepted_credential_forms.is_empty(),
                PublishStageAcceptedFormSetKind::CredentialForms,
            ),
            (
                params.accepted_closure_modes.is_empty(),
                PublishStageAcceptedFormSetKind::ClosureModes,
            ),
            (
                params.accepted_proof_classes.is_empty(),
                PublishStageAcceptedFormSetKind::ProofClasses,
            ),
            (
                params.accepted_signed_intent_forms.is_empty(),
                PublishStageAcceptedFormSetKind::SignedIntentForms,
            ),
            (
                params.accepted_claim_voucher_forms.is_empty(),
                PublishStageAcceptedFormSetKind::ClaimVoucherForms,
            ),
            (
                params.accepted_swarm_locator_forms.is_empty(),
                PublishStageAcceptedFormSetKind::SwarmLocatorForms,
            ),
            (
                params.fixed_inner_families.is_empty(),
                PublishStageAcceptedFormSetKind::FixedInnerFamilies,
            ),
            (
                params.finality_declarations.is_empty(),
                PublishStageAcceptedFormSetKind::FinalityDeclarations,
            ),
        ] {
            require_non_empty(is_empty, set_kind)?;
        }

        if !params
            .fixed_inner_families
            .contains(&PublishStageInnerFamilyKind::IdempotencyStore)
        {
            return Err(PublishStageDeclarationError::MissingIdempotencyStoreInnerFamily);
        }
        for (&map_key, declaration) in &params.finality_declarations {
            let declaration_mode = declaration.finality_mode();
            if map_key != declaration_mode {
                return Err(PublishStageDeclarationError::FinalityMapKeyMismatch {
                    map_key,
                    declaration_mode,
                });
            }
        }
        let advertises_chain_pq_only_catalog = params
            .accepted_pricing_tiers
            .contains(&CatalogPricingTier::ExplicitPricedGeneralCatalog)
            || params
                .accepted_pricing_tiers
                .contains(&CatalogPricingTier::ExplicitConfidentialZeroPrice);
        if advertises_chain_pq_only_catalog
            && !params
                .accepted_chain_namespaces
                .contains(&Caip2ChainNamespace::ChainPq)
        {
            return Err(
                PublishStageDeclarationError::ChainPqRequiredForGeneralOrConfidentialCatalog,
            );
        }
        if params.max_closure_dependencies > MAX_DEPENDENCY_CLOSURE_ENTRIES {
            return Err(
                PublishStageDeclarationError::ClosureCapacityExceedsMaximum {
                    max_closure_dependencies: params.max_closure_dependencies,
                    ceiling: MAX_DEPENDENCY_CLOSURE_ENTRIES,
                },
            );
        }
        if params
            .accepted_closure_modes
            .contains(&DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow)
            && params.max_closure_dependencies == 0
        {
            return Err(
                PublishStageDeclarationError::ClosureCapacityRequiredForBootstrapMode {
                    max_closure_dependencies: params.max_closure_dependencies,
                },
            );
        }

        Ok(Self {
            member_id: params.member_id,
            supported_operations: params.supported_operations,
            accepted_chain_namespaces: params.accepted_chain_namespaces,
            accepted_pricing_tiers: params.accepted_pricing_tiers,
            accepted_key_lineages: params.accepted_key_lineages,
            accepted_kdf_suites: params.accepted_kdf_suites,
            accepted_supply_policies: params.accepted_supply_policies,
            accepted_content_terms_forms: params.accepted_content_terms_forms,
            accepted_disclosure_modes: params.accepted_disclosure_modes,
            accepted_statement_forms: params.accepted_statement_forms,
            accepted_credential_forms: params.accepted_credential_forms,
            accepted_closure_modes: params.accepted_closure_modes,
            accepted_proof_classes: params.accepted_proof_classes,
            accepted_signed_intent_forms: params.accepted_signed_intent_forms,
            accepted_claim_voucher_forms: params.accepted_claim_voucher_forms,
            accepted_swarm_locator_forms: params.accepted_swarm_locator_forms,
            fixed_inner_families: params.fixed_inner_families,
            finality_declarations: params.finality_declarations,
            max_closure_dependencies: params.max_closure_dependencies,
        })
    }

    /// Returns the closed [`PublishStageIdentifier`].
    #[must_use]
    pub const fn member_id(&self) -> PublishStageIdentifier {
        self.member_id
    }

    /// Borrows the set of supported [`PublishStageOperationKind`] values.
    #[must_use]
    pub const fn supported_operations(&self) -> &BTreeSet<PublishStageOperationKind> {
        &self.supported_operations
    }

    /// Borrows the set of accepted [`Caip2ChainNamespace`] values.
    #[must_use]
    pub const fn accepted_chain_namespaces(&self) -> &BTreeSet<Caip2ChainNamespace> {
        &self.accepted_chain_namespaces
    }

    /// Borrows the set of accepted [`CatalogPricingTier`] values.
    #[must_use]
    pub const fn accepted_pricing_tiers(&self) -> &BTreeSet<CatalogPricingTier> {
        &self.accepted_pricing_tiers
    }

    /// Borrows the set of accepted [`KeyDerivationLineage`] values.
    #[must_use]
    pub const fn accepted_key_lineages(&self) -> &BTreeSet<KeyDerivationLineage> {
        &self.accepted_key_lineages
    }

    /// Borrows the set of accepted [`SuiteKdfIdentifier`] values.
    #[must_use]
    pub const fn accepted_kdf_suites(&self) -> &BTreeSet<SuiteKdfIdentifier> {
        &self.accepted_kdf_suites
    }

    /// Borrows the set of accepted [`SupplyIssuancePolicy`] values.
    #[must_use]
    pub const fn accepted_supply_policies(&self) -> &BTreeSet<SupplyIssuancePolicy> {
        &self.accepted_supply_policies
    }

    /// Borrows the set of accepted [`ContentTermsFormDescriptor`] values.
    #[must_use]
    pub const fn accepted_content_terms_forms(&self) -> &BTreeSet<ContentTermsFormDescriptor> {
        &self.accepted_content_terms_forms
    }

    /// Borrows the set of accepted [`PlaintextRootDisclosureMode`] values.
    #[must_use]
    pub const fn accepted_disclosure_modes(&self) -> &BTreeSet<PlaintextRootDisclosureMode> {
        &self.accepted_disclosure_modes
    }

    /// Borrows the set of accepted [`CompatibilityStatementFormDescriptor`] values.
    #[must_use]
    pub const fn accepted_statement_forms(
        &self,
    ) -> &BTreeSet<CompatibilityStatementFormDescriptor> {
        &self.accepted_statement_forms
    }

    /// Borrows the set of accepted [`CredentialForm`] values.
    #[must_use]
    pub const fn accepted_credential_forms(&self) -> &BTreeSet<CredentialForm> {
        &self.accepted_credential_forms
    }

    /// Borrows the set of accepted [`DependencyClosureMode`] values.
    #[must_use]
    pub const fn accepted_closure_modes(&self) -> &BTreeSet<DependencyClosureMode> {
        &self.accepted_closure_modes
    }

    /// Borrows the set of accepted [`ClaimProofClassIdentifier`] values.
    #[must_use]
    pub const fn accepted_proof_classes(&self) -> &BTreeSet<ClaimProofClassIdentifier> {
        &self.accepted_proof_classes
    }

    /// Borrows the set of accepted [`SignedIntentFormDescriptor`] values.
    #[must_use]
    pub const fn accepted_signed_intent_forms(&self) -> &BTreeSet<SignedIntentFormDescriptor> {
        &self.accepted_signed_intent_forms
    }

    /// Borrows the set of accepted [`ClaimVoucherFormDescriptor`] values.
    #[must_use]
    pub const fn accepted_claim_voucher_forms(&self) -> &BTreeSet<ClaimVoucherFormDescriptor> {
        &self.accepted_claim_voucher_forms
    }

    /// Borrows the set of accepted [`SwarmLocatorForm`] values.
    #[must_use]
    pub const fn accepted_swarm_locator_forms(&self) -> &BTreeSet<SwarmLocatorForm> {
        &self.accepted_swarm_locator_forms
    }

    /// Borrows the set of declared fixed [`PublishStageInnerFamilyKind`] ports.
    #[must_use]
    pub const fn fixed_inner_families(&self) -> &BTreeSet<PublishStageInnerFamilyKind> {
        &self.fixed_inner_families
    }

    /// Borrows the map of declared [`PublishStageFinalityDeclaration`] entries.
    #[must_use]
    pub const fn finality_declarations(
        &self,
    ) -> &BTreeMap<PublishStageFinalityMode, PublishStageFinalityDeclaration> {
        &self.finality_declarations
    }

    /// Returns the bounded `FF-09` dependency-closure entry capacity.
    #[must_use]
    pub const fn max_closure_dependencies(&self) -> u16 {
        self.max_closure_dependencies
    }

    /// Looks up the static [`PublishStageFinalityDeclaration`] declared for `mode`.
    #[must_use]
    pub fn finality_declaration_for(
        &self,
        mode: PublishStageFinalityMode,
    ) -> Option<&PublishStageFinalityDeclaration> {
        self.finality_declarations.get(&mode)
    }
}
