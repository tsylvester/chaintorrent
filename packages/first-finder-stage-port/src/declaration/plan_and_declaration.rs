//! Validated constructors, accessors, and static infallible `canonical_bootstrap_declaration` for plan parameters and member declarations in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::CounterLayout;

use super::canonical_forms::{
    canonical_deployment_bootstrap_forms, canonical_emitted_output_forms,
    canonical_escrow_kem_and_delivery_forms, canonical_foreground_ingest_forms,
    canonical_registration_and_seeding_forms,
};
use super::interface_error::FirstFinderStageDeclarationError;
use super::interface_forms::{
    DeploymentBootstrapInputForm, EscrowKemAndDeliveryInputForm, FirstFinderStageMemberDeclaration,
    FirstFinderStageMemberDeclarationConstructorParams, FirstFinderStageMemberDeclarationReturn,
    FirstFinderStageOutputForm, FirstFinderStagePlanParameters,
    FirstFinderStagePlanParametersConstructorParams, FirstFinderStagePlanParametersReturn,
    ForegroundIngestInputForm, RegistrationAndSeedingInputForm,
};
use super::interface_identifiers::{
    FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderCrossSlotRelation,
    FirstFinderDeclaredSlotKind, FirstFinderInnerFamilySelection, FirstFinderOutputInheritanceRule,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageFinalityMode,
    FirstFinderStageIdentifier, MAX_DECLARED_SLOT_FORMS, MAX_FIRST_FINDER_TARBALL_BYTES,
    MIN_FIRST_FINDER_TARBALL_BYTES,
};

const REQUIRED_ESCROW_INTENT_ACTIONS: [IntentActionKind; 7] = [
    IntentActionKind::RegisterAsset,
    IntentActionKind::RegisterParameterSet,
    IntentActionKind::RegisterDeployment,
    IntentActionKind::RegisterEscrow,
    IntentActionKind::AddSidecar,
    IntentActionKind::Mint,
    IntentActionKind::Grant,
];

fn validate_declared_set_bounds(
    slot_kind: FirstFinderDeclaredSlotKind,
    actual_count: usize,
) -> Result<(), FirstFinderStageDeclarationError> {
    if actual_count == 0 {
        return Err(FirstFinderStageDeclarationError::EmptyDeclaredSlotSet { slot_kind });
    }
    if actual_count > MAX_DECLARED_SLOT_FORMS {
        return Err(
            FirstFinderStageDeclarationError::DeclaredSlotSetExceedsMaximum {
                slot_kind,
                actual_count,
                max_count: MAX_DECLARED_SLOT_FORMS,
            },
        );
    }
    Ok(())
}

impl FirstFinderStagePlanParameters {
    /// Validates and constructs [`FirstFinderStagePlanParameters`] (`FF-01` to `FF-09`, `CR-05`).
    pub fn try_new(
        params: FirstFinderStagePlanParametersConstructorParams,
    ) -> FirstFinderStagePlanParametersReturn {
        if params.max_tarball_bytes < MIN_FIRST_FINDER_TARBALL_BYTES
            || params.max_tarball_bytes > MAX_FIRST_FINDER_TARBALL_BYTES
        {
            return Err(FirstFinderStageDeclarationError::InvalidTarballByteBounds {
                min_bytes: MIN_FIRST_FINDER_TARBALL_BYTES,
                max_bytes: params.max_tarball_bytes,
                ceiling_bytes: MAX_FIRST_FINDER_TARBALL_BYTES,
            });
        }

        let expected_principal_form = params.chain_forms.principal_form();
        let actual_principal_form = params.signed_intent_form.principal_form();
        if actual_principal_form != expected_principal_form {
            return Err(
                FirstFinderStageDeclarationError::SignedIntentPrincipalFormMismatch {
                    expected_principal_form,
                    actual_principal_form,
                },
            );
        }

        if params.wrap_suite == SidecarWrapSuiteIdentifier::Blake3KeyedClassical
            && params.compatibility_statement_form.uses_lattice_algebra()
        {
            return Err(
                FirstFinderStageDeclarationError::IncompatiblePlanWrapSuite {
                    statement_form: params.compatibility_statement_form,
                    wrap_suite: params.wrap_suite,
                },
            );
        }

        if !params.require_self_grant_on_completion
            || !params.require_persistent_seeding_on_completion
        {
            return Err(FirstFinderStageDeclarationError::CompletionRequiresSelfGrantAndSeeding);
        }

        Ok(Self {
            origin: params.origin,
            compatibility_statement_form: params.compatibility_statement_form,
            commitment_scheme_id: params.commitment_scheme_id,
            counter_layout: params.counter_layout,
            wrap_suite: params.wrap_suite,
            chain_forms: params.chain_forms,
            signed_intent_form: params.signed_intent_form,
            min_settlement_tier: params.min_settlement_tier,
            require_self_grant_on_completion: params.require_self_grant_on_completion,
            require_persistent_seeding_on_completion: params
                .require_persistent_seeding_on_completion,
            max_tarball_bytes: params.max_tarball_bytes,
        })
    }

    /// Returns the bootstrap trigger origin.
    #[must_use]
    pub const fn origin(self) -> FirstFinderBootstrapOrigin {
        self.origin
    }

    /// Returns the compatibility-statement form descriptor.
    #[must_use]
    pub const fn compatibility_statement_form(self) -> CompatibilityStatementFormDescriptor {
        self.compatibility_statement_form
    }

    /// Returns the Option C1 Merkle commitment scheme identifier.
    #[must_use]
    pub const fn commitment_scheme_id(self) -> CommitmentSchemeId {
        self.commitment_scheme_id
    }

    /// Returns the `AES-256-CTR` counter layout.
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        self.counter_layout
    }

    /// Returns the sidecar wrapping suite identifier.
    #[must_use]
    pub const fn wrap_suite(self) -> SidecarWrapSuiteIdentifier {
        self.wrap_suite
    }

    /// Returns the settlement chain-forms profile identifier.
    #[must_use]
    pub const fn chain_forms(self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Returns the signed-intent form descriptor.
    #[must_use]
    pub const fn signed_intent_form(self) -> SignedIntentFormDescriptor {
        self.signed_intent_form
    }

    /// Returns the minimum settlement finality tier.
    #[must_use]
    pub const fn min_settlement_tier(self) -> SettlementTierIdentifier {
        self.min_settlement_tier
    }

    /// Returns whether completion requires the finder's self-grant mint (`true`).
    #[must_use]
    pub const fn require_self_grant_on_completion(self) -> bool {
        self.require_self_grant_on_completion
    }

    /// Returns whether completion requires persistent seeding (`true`).
    #[must_use]
    pub const fn require_persistent_seeding_on_completion(self) -> bool {
        self.require_persistent_seeding_on_completion
    }

    /// Returns the bounded upstream tarball byte ceiling.
    #[must_use]
    pub const fn max_tarball_bytes(self) -> u64 {
        self.max_tarball_bytes
    }
}

impl FirstFinderStageMemberDeclaration {
    /// Validates and constructs a [`FirstFinderStageMemberDeclaration`].
    pub fn try_new(
        params: FirstFinderStageMemberDeclarationConstructorParams,
    ) -> FirstFinderStageMemberDeclarationReturn {
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::ForegroundIngest,
            params.accepted_foreground_ingest_forms.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::DeploymentBootstrap,
            params.accepted_deployment_bootstrap_forms.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
            params.accepted_escrow_kem_and_delivery_forms.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::RegistrationAndSeeding,
            params.accepted_registration_and_seeding_forms.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::EmittedOutput,
            params.emitted_output_forms.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::AdmittedOrigins,
            params.admitted_origins.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::AdmittedIntentActions,
            params.admitted_intent_actions.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::CrossSlotRelations,
            params.cross_slot_relations.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::OutputInheritance,
            params.output_inheritance.len(),
        )?;
        validate_declared_set_bounds(
            FirstFinderDeclaredSlotKind::InnerFamilySelections,
            params.inner_family_selections.len(),
        )?;

        if params.min_tarball_bytes < MIN_FIRST_FINDER_TARBALL_BYTES
            || params.max_tarball_bytes > MAX_FIRST_FINDER_TARBALL_BYTES
            || params.min_tarball_bytes > params.max_tarball_bytes
        {
            return Err(FirstFinderStageDeclarationError::InvalidTarballByteBounds {
                min_bytes: params.min_tarball_bytes,
                max_bytes: params.max_tarball_bytes,
                ceiling_bytes: MAX_FIRST_FINDER_TARBALL_BYTES,
            });
        }

        if !params.performs_irreversible_side_effect {
            return Err(
                FirstFinderStageDeclarationError::IrreversibleStageMustDeclareIrreversibleEffect,
            );
        }

        for phase in FirstFinderBootstrapPhase::ALL {
            let expected_mode = phase.finality_mode();
            match params.phase_finality_modes.get(&phase) {
                None => {
                    return Err(
                        FirstFinderStageDeclarationError::IncompletePhaseFinalityMap {
                            missing_phase: phase,
                        },
                    );
                }
                Some(&actual_mode) if actual_mode != expected_mode => {
                    return Err(
                        FirstFinderStageDeclarationError::DisallowedPhaseFinalityMode {
                            phase,
                            expected_mode,
                            actual_mode,
                        },
                    );
                }
                Some(_) => {}
            }
        }

        if params.refusal_can_follow_own_effect && !params.can_raise_post_admission_refusal {
            return Err(
                FirstFinderStageDeclarationError::PostEffectRefusalRequiresPostAdmissionRefusal,
            );
        }

        for missing_action in REQUIRED_ESCROW_INTENT_ACTIONS {
            if !params.admitted_intent_actions.contains(&missing_action) {
                return Err(
                    FirstFinderStageDeclarationError::MissingRequiredIntentAction {
                        missing_action,
                    },
                );
            }
        }

        for missing_relation in FirstFinderCrossSlotRelation::ALL {
            if !params.cross_slot_relations.contains(&missing_relation) {
                return Err(
                    FirstFinderStageDeclarationError::MissingRequiredCrossSlotRelation {
                        missing_relation,
                    },
                );
            }
        }

        for missing_rule in FirstFinderOutputInheritanceRule::ALL {
            if !params.output_inheritance.contains(&missing_rule) {
                return Err(
                    FirstFinderStageDeclarationError::MissingRequiredOutputInheritance {
                        missing_rule,
                    },
                );
            }
        }

        for missing_family in FirstFinderInnerFamilySelection::ALL {
            if !params.inner_family_selections.contains(&missing_family) {
                return Err(
                    FirstFinderStageDeclarationError::MissingRequiredInnerFamily { missing_family },
                );
            }
        }

        Ok(Self {
            member: params.member,
            accepted_foreground_ingest_forms: params.accepted_foreground_ingest_forms,
            accepted_deployment_bootstrap_forms: params.accepted_deployment_bootstrap_forms,
            accepted_escrow_kem_and_delivery_forms: params.accepted_escrow_kem_and_delivery_forms,
            accepted_registration_and_seeding_forms: params.accepted_registration_and_seeding_forms,
            emitted_output_forms: params.emitted_output_forms,
            min_tarball_bytes: params.min_tarball_bytes,
            max_tarball_bytes: params.max_tarball_bytes,
            admitted_origins: params.admitted_origins,
            admitted_intent_actions: params.admitted_intent_actions,
            cross_slot_relations: params.cross_slot_relations,
            output_inheritance: params.output_inheritance,
            inner_family_selections: params.inner_family_selections,
            performs_irreversible_side_effect: params.performs_irreversible_side_effect,
            phase_finality_modes: params.phase_finality_modes,
            crash_repetition_policy: params.crash_repetition_policy,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Returns the static canonical bounded member declaration for [`FirstFinderStageIdentifier::Bootstrap`] without fallible panics.
    #[must_use]
    pub fn canonical_bootstrap_declaration() -> Self {
        let mut phase_finality_modes = BTreeMap::new();
        for phase in FirstFinderBootstrapPhase::ALL {
            phase_finality_modes.insert(phase, phase.finality_mode());
        }

        Self {
            member: FirstFinderStageIdentifier::Bootstrap,
            accepted_foreground_ingest_forms: canonical_foreground_ingest_forms(),
            accepted_deployment_bootstrap_forms: canonical_deployment_bootstrap_forms(),
            accepted_escrow_kem_and_delivery_forms: canonical_escrow_kem_and_delivery_forms(),
            accepted_registration_and_seeding_forms: canonical_registration_and_seeding_forms(),
            emitted_output_forms: canonical_emitted_output_forms(),
            min_tarball_bytes: MIN_FIRST_FINDER_TARBALL_BYTES,
            max_tarball_bytes: MAX_FIRST_FINDER_TARBALL_BYTES,
            admitted_origins: BTreeSet::from(FirstFinderBootstrapOrigin::ALL),
            admitted_intent_actions: BTreeSet::from(REQUIRED_ESCROW_INTENT_ACTIONS),
            cross_slot_relations: BTreeSet::from(FirstFinderCrossSlotRelation::ALL),
            output_inheritance: BTreeSet::from(FirstFinderOutputInheritanceRule::ALL),
            inner_family_selections: BTreeSet::from(FirstFinderInnerFamilySelection::ALL),
            performs_irreversible_side_effect: true,
            phase_finality_modes,
            crash_repetition_policy:
                FirstFinderStageCrashRepetitionPolicy::LeaseFencedReconcileByKey,
            can_raise_post_admission_refusal: true,
            refusal_can_follow_own_effect: true,
        }
    }

    /// Returns the declared family member identifier.
    #[must_use]
    pub const fn member(&self) -> FirstFinderStageIdentifier {
        self.member
    }

    /// Returns the accepted foreground ingest input slot forms.
    #[must_use]
    pub const fn accepted_foreground_ingest_forms(&self) -> &BTreeSet<ForegroundIngestInputForm> {
        &self.accepted_foreground_ingest_forms
    }

    /// Returns the accepted deployment bootstrap input slot forms.
    #[must_use]
    pub const fn accepted_deployment_bootstrap_forms(
        &self,
    ) -> &BTreeSet<DeploymentBootstrapInputForm> {
        &self.accepted_deployment_bootstrap_forms
    }

    /// Returns the accepted escrow KEM and delivery input slot forms.
    #[must_use]
    pub const fn accepted_escrow_kem_and_delivery_forms(
        &self,
    ) -> &BTreeSet<EscrowKemAndDeliveryInputForm> {
        &self.accepted_escrow_kem_and_delivery_forms
    }

    /// Returns the accepted registration and seeding input slot forms.
    #[must_use]
    pub const fn accepted_registration_and_seeding_forms(
        &self,
    ) -> &BTreeSet<RegistrationAndSeedingInputForm> {
        &self.accepted_registration_and_seeding_forms
    }

    /// Returns the emitted output slot forms.
    #[must_use]
    pub const fn emitted_output_forms(&self) -> &BTreeSet<FirstFinderStageOutputForm> {
        &self.emitted_output_forms
    }

    /// Returns the inclusive minimum tarball byte length.
    #[must_use]
    pub const fn min_tarball_bytes(&self) -> u64 {
        self.min_tarball_bytes
    }

    /// Returns the inclusive maximum tarball byte length.
    #[must_use]
    pub const fn max_tarball_bytes(&self) -> u64 {
        self.max_tarball_bytes
    }

    /// Returns the admitted bootstrap trigger origins.
    #[must_use]
    pub const fn admitted_origins(&self) -> &BTreeSet<FirstFinderBootstrapOrigin> {
        &self.admitted_origins
    }

    /// Returns the admitted escrow intent actions.
    #[must_use]
    pub const fn admitted_intent_actions(&self) -> &BTreeSet<IntentActionKind> {
        &self.admitted_intent_actions
    }

    /// Returns the declared cross-slot relations.
    #[must_use]
    pub const fn cross_slot_relations(&self) -> &BTreeSet<FirstFinderCrossSlotRelation> {
        &self.cross_slot_relations
    }

    /// Returns the declared output-inheritance rules.
    #[must_use]
    pub const fn output_inheritance(&self) -> &BTreeSet<FirstFinderOutputInheritanceRule> {
        &self.output_inheritance
    }

    /// Returns the declared fixed inner family selections.
    #[must_use]
    pub const fn inner_family_selections(&self) -> &BTreeSet<FirstFinderInnerFamilySelection> {
        &self.inner_family_selections
    }

    /// Returns whether the member performs an irreversible side effect (`true`).
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        self.performs_irreversible_side_effect
    }

    /// Returns the per-phase finality mode map.
    #[must_use]
    pub const fn phase_finality_modes(
        &self,
    ) -> &BTreeMap<FirstFinderBootstrapPhase, FirstFinderStageFinalityMode> {
        &self.phase_finality_modes
    }

    /// Returns the declared crash-repetition recovery policy.
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> FirstFinderStageCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Returns whether the member can raise a post-admission refusal.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether a post-admission refusal can follow a provisional pre-registration effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}
