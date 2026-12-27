//! Public constants, typed parameter structs, return and function-signature aliases, and [`HedgedResolutionDeclarationError`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use resolution_stage_port::declaration::{
    ResolutionCrashRepetitionPolicy, ResolutionCrossSlotRelation, ResolutionInnerFamilySlot,
    ResolutionOperatingMode, ResolutionStageDeclarationError, ResolutionStageFinalityMode,
    ResolutionStageIdentifier, ResolutionStageInputForm, ResolutionStageMemberDeclaration,
    ResolutionStageOperationKind, ResolutionStageOutputForm, ResolutionStagePlanParameters,
};

use crate::settings::Settings;

/// Canonical [`ResolutionStageIdentifier`] member owned by `concrete-resolution-stage`.
pub const HEDGED_RESOLUTION_MEMBER_ID: ResolutionStageIdentifier =
    ResolutionStageIdentifier::HedgedResolution;

/// Total count of admitted [`ResolutionOperatingMode`] variants (`2`: `DefaultHedged`, `CacheOnly`; `SI-20`).
pub const HEDGED_RESOLUTION_OPERATING_MODE_COUNT: usize = ResolutionOperatingMode::ALL.len();

/// Total count of admitted [`ResolutionStageOperationKind`] variants (`5`).
pub const HEDGED_RESOLUTION_OPERATION_COUNT: usize = ResolutionStageOperationKind::ALL.len();

/// Total count of canonical accepted [`ResolutionStageInputForm`] descriptors (`134`).
pub const HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT: usize = 134_usize;

/// Total count of canonical emitted [`ResolutionStageOutputForm`] descriptors (`90`).
pub const HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT: usize = 90_usize;

/// Total count of required [`ResolutionCrossSlotRelation`] invariants (`10`).
pub const HEDGED_RESOLUTION_CROSS_SLOT_RELATION_COUNT: usize =
    ResolutionCrossSlotRelation::ALL.len();

/// Total count of declared [`ResolutionInnerFamilySlot`] dependencies (`12`, including `ConsumptionStage`).
pub const HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT: usize = ResolutionInnerFamilySlot::ALL.len();

/// Count of [`ResolutionInnerFamilySlot`] dependencies active in `CacheOnly` mode (`4`: `Cas`, `Ingest`, `Storage`, `Clock`; `SI-20`).
pub const HEDGED_RESOLUTION_CACHE_ONLY_INNER_FAMILY_SLOT_COUNT: usize = 4_usize;

/// Count of [`ResolutionStageOperationKind`] operations admitted in `CacheOnly` mode (`2`: `ResolvePackage`, `EvaluateIndependenceHealth`; `SI-20`).
pub const HEDGED_RESOLUTION_CACHE_ONLY_OPERATION_COUNT: usize = 2_usize;

/// Total count of supported [`ResolutionStageFinalityMode`] variants (`2`: `Compensable`, `Resumable`).
pub const HEDGED_RESOLUTION_FINALITY_MODE_COUNT: usize = ResolutionStageFinalityMode::ALL.len();

/// Canonical [`ResolutionCrashRepetitionPolicy`] for `ResolutionStageIdentifier::HedgedResolution`.
pub const HEDGED_RESOLUTION_CRASH_REPETITION_POLICY: ResolutionCrashRepetitionPolicy =
    ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse;

/// Whether `ResolutionStageIdentifier::HedgedResolution` performs irreversible write-path side effects (`true`).
pub const HEDGED_RESOLUTION_PERFORMS_IRREVERSIBLE_SIDE_EFFECT: bool = true;

/// Whether `ResolutionStageIdentifier::HedgedResolution` can raise post-admission refusals (`true`).
pub const HEDGED_RESOLUTION_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true;

/// Whether a post-admission refusal can follow `ResolutionStageIdentifier::HedgedResolution`'s own irreversible effect (`true`).
pub const HEDGED_RESOLUTION_REFUSAL_CAN_FOLLOW_OWN_EFFECT: bool = true;

/// Typed parameters for [`super::build_plan_parameters_from_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanParametersFromSettingsParams<'a> {
    /// Validated concrete stage settings from [`crate::settings`].
    pub settings: &'a Settings,
    /// Planned resolution-stage operation kind.
    pub operation_kind: ResolutionStageOperationKind,
    /// Planned finality mode (`Compensable` or `Resumable`).
    pub finality_mode: ResolutionStageFinalityMode,
    /// Optional admitted release compatibility set form (`Some` required in `DefaultHedged`).
    pub admitted_release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
}

/// Typed parameters for [`super::derive_output_form_for_input`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveOutputFormParams<'a> {
    /// Validated concrete stage settings from [`crate::settings`].
    pub settings: &'a Settings,
    /// Candidate [`ResolutionStageInputForm`] to validate and project into an inherited output form.
    pub input_form: ResolutionStageInputForm,
}

/// Two-arm return type for [`super::verify_member_declaration_conformance`].
pub type MemberDeclarationConformanceReturn = Result<(), HedgedResolutionDeclarationError>;

/// Two-arm return type for [`super::build_plan_parameters_from_settings`].
pub type PlanParametersFromSettingsReturn =
    Result<ResolutionStagePlanParameters, HedgedResolutionDeclarationError>;

/// Two-arm return type for [`super::derive_output_form_for_input`].
pub type DeriveOutputFormReturn =
    Result<ResolutionStageOutputForm, HedgedResolutionDeclarationError>;

/// Standalone function signature alias for [`super::hedged_resolution_member_declaration`].
pub type HedgedResolutionMemberDeclarationFn = fn() -> ResolutionStageMemberDeclaration;

/// Standalone function signature alias for [`super::verify_member_declaration_conformance`].
pub type VerifyMemberDeclarationConformanceFn =
    fn(&ResolutionStageMemberDeclaration) -> MemberDeclarationConformanceReturn;

/// Standalone function signature alias for [`super::build_plan_parameters_from_settings`].
pub type BuildPlanParametersFromSettingsFn =
    fn(PlanParametersFromSettingsParams<'_>) -> PlanParametersFromSettingsReturn;

/// Standalone function signature alias for [`super::derive_output_form_for_input`].
pub type DeriveOutputFormForInputFn = fn(DeriveOutputFormParams<'_>) -> DeriveOutputFormReturn;

/// Standalone function signature alias for [`super::active_inner_family_slots_for_settings`].
pub type ActiveInnerFamilySlotsForSettingsFn = fn(&Settings) -> BTreeSet<ResolutionInnerFamilySlot>;

/// Standalone function signature alias for [`super::admitted_operations_for_settings`].
pub type AdmittedOperationsForSettingsFn = fn(&Settings) -> BTreeSet<ResolutionStageOperationKind>;

/// Distinct pre-fold concrete declaration refusal error for [`super`], carrying zero secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: SI-13, SI-20, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// // Contract: HedgedResolutionDeclarationError renders secret-free Display text and exposes Error::source solely on DeclarationPolicy.
/// // Arrange: a leaf HealthProbeCustodyClassMismatch error and a wrapped DeclarationPolicy error.
/// // Act: format both via Display and inspect std::error::Error::source on both.
/// // Assert: Display names expected/actual custody classes or inner policy error; source returns None on the leaf variant and Some on DeclarationPolicy.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretCustodyClass;
/// use concrete_resolution_stage::declaration::HedgedResolutionDeclarationError;
/// use resolution_stage_port::declaration::ResolutionStageDeclarationError;
///
/// // Arrange
/// let leaf = HedgedResolutionDeclarationError::HealthProbeCustodyClassMismatch {
///     expected_custody_class: SecretCustodyClass::MemoryOnly,
///     actual_custody_class: SecretCustodyClass::CustodyProtected,
/// };
/// let delegated = HedgedResolutionDeclarationError::DeclarationPolicy(
///     ResolutionStageDeclarationError::EmptyHealthProbeComponents,
/// );
///
/// // Act
/// let leaf_msg = leaf.to_string();
/// let delegated_msg = delegated.to_string();
/// let leaf_source = leaf.source();
/// let delegated_source = delegated.source();
///
/// // Assert
/// assert!(leaf_msg.contains("memory_only"));
/// assert!(leaf_msg.contains("custody_protected"));
/// assert!(leaf_source.is_none());
/// assert!(!delegated_msg.is_empty());
/// assert!(delegated_source.is_some());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HedgedResolutionDeclarationError {
    /// Supplied [`ResolutionStageMemberDeclaration`] diverged from the canonical `HedgedResolution` declaration.
    DeclarationDoesNotMatchCanonicalMember,
    /// Candidate [`ResolutionStageInputForm`] required an operating mode disagreeing with admitted [`Settings`].
    InputFormModeMismatch {
        /// Active operating mode from admitted [`Settings`].
        settings_mode: ResolutionOperatingMode,
        /// Operating mode required by the candidate input form.
        form_required_mode: ResolutionOperatingMode,
    },
    /// Candidate [`ResolutionStageInputForm`] lies outside the `134` canonical forms admitted by `HedgedResolution`.
    InputFormNotAdmittedByMember {
        /// Rejected input form descriptor.
        input_form: ResolutionStageInputForm,
    },
    /// `EvaluateIndependenceHealth` input form carried a [`SecretCustodyClass`] disagreeing with admitted [`Settings`].
    HealthProbeCustodyClassMismatch {
        /// Expected custody class projected from admitted [`Settings`].
        expected_custody_class: SecretCustodyClass,
        /// Actual custody class supplied on the input form descriptor.
        actual_custody_class: SecretCustodyClass,
    },
    /// Upstream [`ResolutionStageDeclarationError`] returned while validating projected plan parameters.
    DeclarationPolicy(ResolutionStageDeclarationError),
}
