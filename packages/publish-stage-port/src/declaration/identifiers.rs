//! `ALL` slices, canonical snake-case spellings, boundary name admissions, and semantic projections for domain, member, operation, lineage, supply, closure, finality, crash-repetition, and refusal-profile identifiers in [`super`].

use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, SuiteKdfIdentifier};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;

use super::interface::{
    DependencyClosureMode, DependencyClosureModeAdmissionReturn, KeyDerivationLineage,
    KeyDerivationLineageAdmissionReturn, PostAdmissionRefusalProfile,
    PostAdmissionRefusalProfileAdmissionReturn, PublishStageCrashRepetitionBehavior,
    PublishStageCrashRepetitionBehaviorAdmissionReturn, PublishStageDeclarationError,
    PublishStageDomain, PublishStageDomainAdmissionReturn, PublishStageFinalityMode,
    PublishStageFinalityModeAdmissionReturn, PublishStageIdentifier,
    PublishStageIdentifierAdmissionReturn, PublishStageOperationKind,
    PublishStageOperationKindAdmissionReturn, SupplyIssuancePolicy,
    SupplyIssuancePolicyAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PublishStageDomain,
    name: &str,
) -> Result<T, PublishStageDeclarationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(PublishStageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

macro_rules! impl_try_from_str {
    ($ty:ty, $ret:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = PublishStageDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }
    };
}

impl PublishStageDomain {
    /// Complete ordered array of all `14` closed [`PublishStageDomain`] variants.
    pub const ALL: [Self; 14] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::OperationKind,
        Self::KeyDerivationLineage,
        Self::SupplyIssuancePolicy,
        Self::CatalogPricingTier,
        Self::DependencyClosureMode,
        Self::FinalityMode,
        Self::CrashRepetitionBehavior,
        Self::PostAdmissionRefusalProfile,
        Self::InputSlotRole,
        Self::OutputSlotRole,
        Self::AcceptedFormSetKind,
        Self::InnerFamilySelection,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "member_identifier",
            Self::OperationKind => "operation_kind",
            Self::KeyDerivationLineage => "key_derivation_lineage",
            Self::SupplyIssuancePolicy => "supply_issuance_policy",
            Self::CatalogPricingTier => "catalog_pricing_tier",
            Self::DependencyClosureMode => "dependency_closure_mode",
            Self::FinalityMode => "finality_mode",
            Self::CrashRepetitionBehavior => "crash_repetition_behavior",
            Self::PostAdmissionRefusalProfile => "post_admission_refusal_profile",
            Self::InputSlotRole => "input_slot_role",
            Self::OutputSlotRole => "output_slot_role",
            Self::AcceptedFormSetKind => "accepted_form_set_kind",
            Self::InnerFamilySelection => "inner_family_selection",
        }
    }

    /// Admits boundary text into [`PublishStageDomain`].
    pub fn try_from_name(name: &str) -> PublishStageDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, PublishStageDomain::Domain, name)
    }
}

impl_try_from_str!(PublishStageDomain, PublishStageDomainAdmissionReturn);

impl PublishStageIdentifier {
    /// Complete ordered array containing the sole admitted [`PublishStageIdentifier`] variant.
    pub const ALL: [Self; 1] = [Self::ExplicitPublisher];

    /// Total canonical lowercase snake-case spelling for this member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExplicitPublisher => "explicit_publisher",
        }
    }

    /// Admits boundary text into [`PublishStageIdentifier`].
    pub fn try_from_name(name: &str) -> PublishStageIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::MemberIdentifier,
            name,
        )
    }
}

impl_try_from_str!(
    PublishStageIdentifier,
    PublishStageIdentifierAdmissionReturn
);

impl PublishStageOperationKind {
    /// Complete ordered array of all `4` closed [`PublishStageOperationKind`] variants.
    pub const ALL: [Self; 4] = [
        Self::DerivePublisherKeys,
        Self::PublishDeployment,
        Self::BootstrapDependencyClosure,
        Self::SetDynamicPricingAndMint,
    ];

    /// Total canonical lowercase snake-case spelling for this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DerivePublisherKeys => "derive_publisher_keys",
            Self::PublishDeployment => "publish_deployment",
            Self::BootstrapDependencyClosure => "bootstrap_dependency_closure",
            Self::SetDynamicPricingAndMint => "set_dynamic_pricing_and_mint",
        }
    }

    /// Admits boundary text into [`PublishStageOperationKind`].
    pub fn try_from_name(name: &str) -> PublishStageOperationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::OperationKind,
            name,
        )
    }

    /// Projects the [`DeploymentAuthorityPosture`] required by this operation (`FirstFinderEscrow` for `BootstrapDependencyClosure`, `ExplicitPublisher` otherwise).
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        match self {
            Self::DerivePublisherKeys
            | Self::PublishDeployment
            | Self::SetDynamicPricingAndMint => DeploymentAuthorityPosture::ExplicitPublisher,
            Self::BootstrapDependencyClosure => DeploymentAuthorityPosture::FirstFinderEscrow,
        }
    }
}

impl_try_from_str!(
    PublishStageOperationKind,
    PublishStageOperationKindAdmissionReturn
);

impl KeyDerivationLineage {
    /// Complete ordered array of both closed [`KeyDerivationLineage`] variants.
    pub const ALL: [Self; 2] = [Self::ExplicitPublisherHierarchy, Self::FirstFinderRandom];

    /// Total canonical lowercase snake-case spelling for this key-derivation lineage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExplicitPublisherHierarchy => "explicit_publisher_hierarchy",
            Self::FirstFinderRandom => "first_finder_random",
        }
    }

    /// Admits boundary text into [`KeyDerivationLineage`].
    pub fn try_from_name(name: &str) -> KeyDerivationLineageAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::KeyDerivationLineage,
            name,
        )
    }

    /// Projects the [`DeploymentAuthorityPosture`] corresponding to this key-derivation lineage.
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        match self {
            Self::ExplicitPublisherHierarchy => DeploymentAuthorityPosture::ExplicitPublisher,
            Self::FirstFinderRandom => DeploymentAuthorityPosture::FirstFinderEscrow,
        }
    }

    /// Returns `true` solely for [`KeyDerivationLineage::ExplicitPublisherHierarchy`].
    #[must_use]
    pub const fn requires_publisher_derivation_seed(self) -> bool {
        match self {
            Self::ExplicitPublisherHierarchy => true,
            Self::FirstFinderRandom => false,
        }
    }

    /// Checks whether `kdf_suite` is admitted for `capability_choice` under this lineage (`CR-05`).
    #[must_use]
    pub const fn admits_kdf_suite(
        self,
        kdf_suite: SuiteKdfIdentifier,
        capability_choice: AlgebraicCapabilityChoice,
    ) -> bool {
        match self {
            Self::ExplicitPublisherHierarchy | Self::FirstFinderRandom => {
                kdf_suite.admits_capability_choice(capability_choice)
            }
        }
    }
}

impl_try_from_str!(KeyDerivationLineage, KeyDerivationLineageAdmissionReturn);

impl SupplyIssuancePolicy {
    /// Complete ordered array containing the sole admitted [`SupplyIssuancePolicy`] variant.
    pub const ALL: [Self; 1] = [Self::UnboundedDiscretionary];

    /// Total canonical lowercase snake-case spelling for this supply-issuance policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnboundedDiscretionary => "unbounded_discretionary",
        }
    }

    /// Admits boundary text into [`SupplyIssuancePolicy`].
    pub fn try_from_name(name: &str) -> SupplyIssuancePolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::SupplyIssuancePolicy,
            name,
        )
    }
}

impl_try_from_str!(SupplyIssuancePolicy, SupplyIssuancePolicyAdmissionReturn);

impl DependencyClosureMode {
    /// Complete ordered array of both closed [`DependencyClosureMode`] variants.
    pub const ALL: [Self; 2] = [
        Self::LeafPackageZeroDependencies,
        Self::VerifyPresentAndBootstrapAbsentAsEscrow,
    ];

    /// Total canonical lowercase snake-case spelling for this dependency-closure mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LeafPackageZeroDependencies => "leaf_package_zero_dependencies",
            Self::VerifyPresentAndBootstrapAbsentAsEscrow => {
                "verify_present_and_bootstrap_absent_as_escrow"
            }
        }
    }

    /// Admits boundary text into [`DependencyClosureMode`].
    pub fn try_from_name(name: &str) -> DependencyClosureModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::DependencyClosureMode,
            name,
        )
    }
}

impl_try_from_str!(DependencyClosureMode, DependencyClosureModeAdmissionReturn);

impl PublishStageFinalityMode {
    /// Complete ordered array of all `3` closed [`PublishStageFinalityMode`] variants.
    pub const ALL: [Self; 3] = [Self::Compensable, Self::Terminal, Self::Resumable];

    /// Total canonical lowercase snake-case spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Terminal => "terminal",
            Self::Resumable => "resumable",
        }
    }

    /// Admits boundary text into [`PublishStageFinalityMode`].
    pub fn try_from_name(name: &str) -> PublishStageFinalityModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::FinalityMode,
            name,
        )
    }

    /// Returns `true` solely for [`PublishStageFinalityMode::Compensable`].
    #[must_use]
    pub const fn requires_compensation_and_finalizer(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal | Self::Resumable => false,
        }
    }

    /// Returns `true` solely for [`PublishStageFinalityMode::Compensable`].
    #[must_use]
    pub const fn admits_post_effect_refusal(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal | Self::Resumable => false,
        }
    }
}

impl_try_from_str!(
    PublishStageFinalityMode,
    PublishStageFinalityModeAdmissionReturn
);

impl PublishStageCrashRepetitionBehavior {
    /// Complete ordered array of both closed [`PublishStageCrashRepetitionBehavior`] variants.
    pub const ALL: [Self; 2] = [
        Self::DeduplicatedByIdempotencyKey,
        Self::MayRepeatAfterCrashRequiresPlanAdmission,
    ];

    /// Total canonical lowercase snake-case spelling for this crash-repetition behavior.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeduplicatedByIdempotencyKey => "deduplicated_by_idempotency_key",
            Self::MayRepeatAfterCrashRequiresPlanAdmission => {
                "may_repeat_after_crash_requires_plan_admission"
            }
        }
    }

    /// Admits boundary text into [`PublishStageCrashRepetitionBehavior`].
    pub fn try_from_name(name: &str) -> PublishStageCrashRepetitionBehaviorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::CrashRepetitionBehavior,
            name,
        )
    }
}

impl_try_from_str!(
    PublishStageCrashRepetitionBehavior,
    PublishStageCrashRepetitionBehaviorAdmissionReturn
);

impl PostAdmissionRefusalProfile {
    /// Complete ordered array of all `3` closed [`PostAdmissionRefusalProfile`] variants.
    pub const ALL: [Self; 3] = [
        Self::NeverRefusesAfterAdmission,
        Self::RefusesBeforeOwnEffectOnly,
        Self::RefusesBeforeOrAfterOwnEffect,
    ];

    /// Total canonical lowercase snake-case spelling for this post-admission refusal profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NeverRefusesAfterAdmission => "never_refuses_after_admission",
            Self::RefusesBeforeOwnEffectOnly => "refuses_before_own_effect_only",
            Self::RefusesBeforeOrAfterOwnEffect => "refuses_before_or_after_own_effect",
        }
    }

    /// Admits boundary text into [`PostAdmissionRefusalProfile`].
    pub fn try_from_name(name: &str) -> PostAdmissionRefusalProfileAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::PostAdmissionRefusalProfile,
            name,
        )
    }

    /// Returns `true` when this profile can raise a refusal after stage admission.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::NeverRefusesAfterAdmission => false,
            Self::RefusesBeforeOwnEffectOnly | Self::RefusesBeforeOrAfterOwnEffect => true,
        }
    }

    /// Returns `true` solely when refusal may follow the stage's own provisional effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        match self {
            Self::NeverRefusesAfterAdmission | Self::RefusesBeforeOwnEffectOnly => false,
            Self::RefusesBeforeOrAfterOwnEffect => true,
        }
    }

    /// Checks whether this refusal profile respects finality ordering under `finality_mode`.
    #[must_use]
    pub const fn is_compatible_with_finality(
        self,
        finality_mode: PublishStageFinalityMode,
    ) -> bool {
        !self.refusal_can_follow_own_effect() || finality_mode.admits_post_effect_refusal()
    }
}

impl_try_from_str!(
    PostAdmissionRefusalProfile,
    PostAdmissionRefusalProfileAdmissionReturn
);
