//! Implementations for fold closed-set identifiers, [`FoldPrimitiveError`], and value-object constructors and accessors for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use chain_port::declaration::MIN_QUORUM_ENDPOINT_COUNT;
use chain_port::ledger_views::ChainIdentifier;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::error::{MissingCompensableHandlerKind, StageFinalityMode};

use super::interface::{
    EmptyStageSlotCustodyBindingsParams, ExpectedHashCardChainPolicy, FoldCheckPhase,
    FoldPrimitiveError, IrreversibleStageEffectParams, MAX_CUSTODY_SLOTS_PER_STAGE,
    NonIrreversibleStageEffectParams, SecretSlotFormMap, SingleUseSlotFormMap,
    StageCrashRepetitionRequirement, StageEffectProfile, StageEffectProfileParams,
    StageEffectProfileReturn, StageInnerChainExpectation, StageInnerChainExpectationParams,
    StageInnerChainExpectationReturn, StageRefusalPosture, StageSagaHandlerWiring,
    StageSlotCustodyBindings, StageSlotCustodyBindingsParams, StageSlotCustodyBindingsReturn,
};

impl StageCrashRepetitionRequirement {
    /// All closed variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [
        Self::IdempotentOrDeduplicated,
        Self::RequiresExplicitPlanAdmission,
    ];

    /// Returns the canonical lowercase snake-case spelling of this variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdempotentOrDeduplicated => "idempotent_or_deduplicated",
            Self::RequiresExplicitPlanAdmission => "requires_explicit_plan_admission",
        }
    }
}

impl StageRefusalPosture {
    /// All closed variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::NeverAfterAdmission,
        Self::PreEffectOnly,
        Self::MayFollowOwnEffect,
    ];

    /// Returns the canonical lowercase snake-case spelling of this variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NeverAfterAdmission => "never_after_admission",
            Self::PreEffectOnly => "pre_effect_only",
            Self::MayFollowOwnEffect => "may_follow_own_effect",
        }
    }

    /// Returns whether this posture permits raising a post-admission refusal.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::NeverAfterAdmission => false,
            Self::PreEffectOnly | Self::MayFollowOwnEffect => true,
        }
    }

    /// Returns whether a post-admission refusal can follow the stage's own irreversible effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        match self {
            Self::NeverAfterAdmission | Self::PreEffectOnly => false,
            Self::MayFollowOwnEffect => true,
        }
    }
}

impl FoldCheckPhase {
    /// All closed variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::DagStructure,
        Self::DeclarationCoverage,
        Self::InnerServiceExpectation,
        Self::FamilyAcceptance,
        Self::CompatibilitySuite,
        Self::CustodyAndRepetition,
        Self::FinalityOrdering,
    ];

    /// Returns the canonical lowercase snake-case spelling of this variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DagStructure => "dag_structure",
            Self::DeclarationCoverage => "declaration_coverage",
            Self::InnerServiceExpectation => "inner_service_expectation",
            Self::FamilyAcceptance => "family_acceptance",
            Self::CompatibilitySuite => "compatibility_suite",
            Self::CustodyAndRepetition => "custody_and_repetition",
            Self::FinalityOrdering => "finality_ordering",
        }
    }
}

impl fmt::Display for FoldPrimitiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::CustodySlotsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "stage custody slot count {actual_count} exceeds maximum {max_count}"
            ),
            Self::InvalidQuorumEndpointFloor {
                requested_endpoints,
                min_required,
            } => write!(
                f,
                "requested quorum endpoint floor {requested_endpoints} is below minimum required {min_required}"
            ),
            Self::InvalidIrreversibleFinalityProfile => write!(
                f,
                "stage effect profile irreversible flag disagrees with finality mode presence"
            ),
            Self::InvalidRefusalFollowsOwnEffectProfile => write!(
                f,
                "stage effect profile forbids refusal following own effect unless irreversible and refusal-capable"
            ),
        }
    }
}

impl std::error::Error for FoldPrimitiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

impl StageSagaHandlerWiring {
    /// Classifies any missing handler required for a `Compensable` irreversible stage.
    #[must_use]
    pub const fn missing_compensable_handler(self) -> Option<MissingCompensableHandlerKind> {
        match (self.compensation_wired, self.finalizer_wired) {
            (true, true) => None,
            (false, true) => Some(MissingCompensableHandlerKind::Compensation),
            (true, false) => Some(MissingCompensableHandlerKind::Finalizer),
            (false, false) => Some(MissingCompensableHandlerKind::CompensationAndFinalizer),
        }
    }
}

impl StageEffectProfile {
    /// Validates and constructs a [`StageEffectProfile`] at an untrusted or external boundary.
    pub fn try_new(params: StageEffectProfileParams) -> StageEffectProfileReturn {
        if params.performs_irreversible_effect != params.finality_mode.is_some() {
            return Err(FoldPrimitiveError::InvalidIrreversibleFinalityProfile);
        }
        if params.refusal_can_follow_own_effect
            && (!params.performs_irreversible_effect || !params.can_raise_post_admission_refusal)
        {
            return Err(FoldPrimitiveError::InvalidRefusalFollowsOwnEffectProfile);
        }
        Ok(Self {
            performs_irreversible_effect: params.performs_irreversible_effect,
            finality_mode: params.finality_mode,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
            crash_repetition: params.crash_repetition,
        })
    }

    /// Infallibly constructs a non-irreversible [`StageEffectProfile`] with zero runtime checks.
    #[must_use]
    pub const fn non_irreversible(params: NonIrreversibleStageEffectParams) -> Self {
        Self {
            performs_irreversible_effect: false,
            finality_mode: None,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: false,
            crash_repetition: StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
        }
    }

    /// Infallibly constructs an irreversible [`StageEffectProfile`] from typed state with zero runtime checks.
    #[must_use]
    pub const fn irreversible(params: IrreversibleStageEffectParams) -> Self {
        Self {
            performs_irreversible_effect: true,
            finality_mode: Some(params.finality_mode),
            can_raise_post_admission_refusal: params
                .refusal_posture
                .can_raise_post_admission_refusal(),
            refusal_can_follow_own_effect: params.refusal_posture.refusal_can_follow_own_effect(),
            crash_repetition: params.crash_repetition,
        }
    }

    /// Returns whether this stage performs an irreversible side effect.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        self.performs_irreversible_effect
    }

    /// Returns the stage's [`StageFinalityMode`] when irreversible, or `None` otherwise.
    #[must_use]
    pub const fn finality_mode(self) -> Option<StageFinalityMode> {
        self.finality_mode
    }

    /// Returns whether this stage can raise a post-admission refusal.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether a post-admission refusal can follow this stage's own irreversible effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        self.refusal_can_follow_own_effect
    }

    /// Returns the stage's crash-repetition admission requirement.
    #[must_use]
    pub const fn crash_repetition(self) -> StageCrashRepetitionRequirement {
        self.crash_repetition
    }
}

impl StageInnerChainExpectation {
    /// Validates the quorum endpoint floor and constructs a [`StageInnerChainExpectation`].
    pub fn try_new(params: StageInnerChainExpectationParams) -> StageInnerChainExpectationReturn {
        if let Some(requested_endpoints) = params.minimum_quorum_endpoints
            && requested_endpoints < MIN_QUORUM_ENDPOINT_COUNT
        {
            return Err(FoldPrimitiveError::InvalidQuorumEndpointFloor {
                requested_endpoints,
                min_required: MIN_QUORUM_ENDPOINT_COUNT,
            });
        }
        Ok(Self {
            target_chain: params.target_chain,
            expected_verifier_forms: params.expected_verifier_forms,
            expected_content_terms_forms: params.expected_content_terms_forms,
            expected_payment_asset_forms: params.expected_payment_asset_forms,
            expected_hash_card_policy: params.expected_hash_card_policy,
            expected_tls_profile_form: params.expected_tls_profile_form,
            minimum_quorum_endpoints: params.minimum_quorum_endpoints,
            expected_deployment_id_form: params.expected_deployment_id_form,
        })
    }

    /// Returns the target chain identifier.
    #[must_use]
    pub const fn target_chain(&self) -> ChainIdentifier {
        self.target_chain
    }

    /// Returns the expected delivery verifier forms.
    #[must_use]
    pub const fn expected_verifier_forms(&self) -> &BTreeSet<VerifierForm> {
        &self.expected_verifier_forms
    }

    /// Returns the expected content-terms forms.
    #[must_use]
    pub const fn expected_content_terms_forms(&self) -> &BTreeSet<ContentTermsFormDescriptor> {
        &self.expected_content_terms_forms
    }

    /// Returns the expected payment-asset forms.
    #[must_use]
    pub const fn expected_payment_asset_forms(&self) -> &BTreeSet<PaymentAssetIdFormDescriptor> {
        &self.expected_payment_asset_forms
    }

    /// Returns the optional expected deployment hash-card chain policy.
    #[must_use]
    pub const fn expected_hash_card_policy(&self) -> Option<ExpectedHashCardChainPolicy> {
        self.expected_hash_card_policy
    }

    /// Returns the optional expected TLS profile form descriptor.
    #[must_use]
    pub const fn expected_tls_profile_form(&self) -> Option<TlsProfileDescriptorFormDescriptor> {
        self.expected_tls_profile_form
    }

    /// Returns the optional minimum quorum endpoint count floor.
    #[must_use]
    pub const fn minimum_quorum_endpoints(&self) -> Option<u8> {
        self.minimum_quorum_endpoints
    }

    /// Returns the optional expected deployment-identifier allocation form descriptor.
    #[must_use]
    pub const fn expected_deployment_id_form(&self) -> Option<DeploymentIdFormDescriptor> {
        self.expected_deployment_id_form
    }
}

impl StageSlotCustodyBindings {
    /// Validates all four custody slot maps against [`MAX_CUSTODY_SLOTS_PER_STAGE`].
    pub fn try_new(params: StageSlotCustodyBindingsParams) -> StageSlotCustodyBindingsReturn {
        if params.produced_single_use_slots.len() > MAX_CUSTODY_SLOTS_PER_STAGE {
            return Err(FoldPrimitiveError::CustodySlotsExceedMaximum {
                actual_count: params.produced_single_use_slots.len(),
                max_count: MAX_CUSTODY_SLOTS_PER_STAGE,
            });
        }
        if params.expected_single_use_input_slots.len() > MAX_CUSTODY_SLOTS_PER_STAGE {
            return Err(FoldPrimitiveError::CustodySlotsExceedMaximum {
                actual_count: params.expected_single_use_input_slots.len(),
                max_count: MAX_CUSTODY_SLOTS_PER_STAGE,
            });
        }
        if params.produced_secret_slots.len() > MAX_CUSTODY_SLOTS_PER_STAGE {
            return Err(FoldPrimitiveError::CustodySlotsExceedMaximum {
                actual_count: params.produced_secret_slots.len(),
                max_count: MAX_CUSTODY_SLOTS_PER_STAGE,
            });
        }
        if params.expected_secret_input_slots.len() > MAX_CUSTODY_SLOTS_PER_STAGE {
            return Err(FoldPrimitiveError::CustodySlotsExceedMaximum {
                actual_count: params.expected_secret_input_slots.len(),
                max_count: MAX_CUSTODY_SLOTS_PER_STAGE,
            });
        }
        Ok(Self {
            produced_single_use_slots: params.produced_single_use_slots,
            expected_single_use_input_slots: params.expected_single_use_input_slots,
            produced_secret_slots: params.produced_secret_slots,
            expected_secret_input_slots: params.expected_secret_input_slots,
        })
    }

    /// Infallibly constructs an empty [`StageSlotCustodyBindings`] with zero runtime checks.
    #[must_use]
    pub const fn empty(_params: EmptyStageSlotCustodyBindingsParams) -> Self {
        Self {
            produced_single_use_slots: BTreeMap::new(),
            expected_single_use_input_slots: BTreeMap::new(),
            produced_secret_slots: BTreeMap::new(),
            expected_secret_input_slots: BTreeMap::new(),
        }
    }

    /// Borrows the produced single-use slot map.
    #[must_use]
    pub const fn produced_single_use_slots(&self) -> &SingleUseSlotFormMap {
        &self.produced_single_use_slots
    }

    /// Borrows the expected single-use input slot map.
    #[must_use]
    pub const fn expected_single_use_input_slots(&self) -> &SingleUseSlotFormMap {
        &self.expected_single_use_input_slots
    }

    /// Borrows the produced secret slot map.
    #[must_use]
    pub const fn produced_secret_slots(&self) -> &SecretSlotFormMap {
        &self.produced_secret_slots
    }

    /// Borrows the expected secret input slot map.
    #[must_use]
    pub const fn expected_secret_input_slots(&self) -> &SecretSlotFormMap {
        &self.expected_secret_input_slots
    }
}
