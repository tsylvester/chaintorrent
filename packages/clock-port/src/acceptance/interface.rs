//! Public four-slot acceptance inputs, computed output form descriptor, distinct composition-refusal error, and function/return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;

use crate::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockStagePlanParams, ClockTimestampForm,
};

/// Fieldless collaborator struct for [`super::accept_clock_forms`] carrying zero port handles because clock slot form acceptance is a pure deterministic calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptClockFormsDeps {}

/// Trusted stage-configuration input for [`super::accept_clock_forms`] pairing the selected member's validated [`ClockDeclaration`] with fixed [`ClockStagePlanParams`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptClockFormsParams {
    /// Validated static member declaration advertising holder-scoped authority and accepted [`ClockRequestForm`]s.
    pub declaration: ClockDeclaration,
    /// Stage plan parameters fixing `required_authority_scope` and `requested_form` before execution.
    pub plan_params: ClockStagePlanParams,
}

/// Trusted descriptor input for [`super::accept_clock_forms`] carrying the candidate [`ClockRequestForm`] presented on [`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptClockFormsPayload {
    /// Candidate request form descriptor presented on [`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`] (`"clock_request"`).
    pub request_form: ClockRequestForm,
}

/// Computed output form descriptor emitted by [`super::accept_clock_forms`] for [`crate::declaration::CLOCK_TIMESTAMP_OUTPUT_SLOT`] (`"clock_timestamp"`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BRANCH-ACCEPT-CLOCK-FRESHNESS-WINDOW-CHECK
/// // Contract: accept_clock_forms inherits XA-06 FreshnessWindowBounds unchanged into ClockTimestampForm::FreshnessEvaluated with PublicMultiUse custody and Unix timestamp eligibility.
/// // Arrange: OsClock declaration under WallAndMonotonicReadAndWait advertising FreshnessWindowCheck(45_000, Some(12_000)) and a narrower WallAndMonotonicReadOnly stage plan.
/// // Act: invoke accept_clock_forms for the XA-06 freshness stage plan.
/// // Assert: output is FreshnessEvaluated(45_000, Some(12_000)), output_custody_mode is PublicMultiUse, emits_idempotency_unix_timestamp is true, and performs_irreversible_effect is false.
/// use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
/// use clock_port::acceptance::{
///     AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload,
///     ClockCompositionRefusal, accept_clock_forms,
/// };
/// use std::collections::BTreeSet;
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
///     ClockIdentifier, ClockRequestForm, ClockStagePlanParams, ClockTimestampForm,
///     FreshnessWindowBounds, FreshnessWindowBoundsParams,
/// };
///
/// // Arrange
/// let freshness_bounds = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
///     declared_window_millis: 45_000,
///     stricter_local_cap_millis: Some(12_000),
/// })
/// .unwrap();
/// let freshness_request = ClockRequestForm::FreshnessWindowCheck(freshness_bounds);
/// let declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
///     accepted_request_forms: BTreeSet::from([freshness_request]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })
/// .unwrap();
/// let deps = AcceptClockFormsDeps {};
///
/// // Act
/// let accepted = accept_clock_forms(
///     &deps,
///     AcceptClockFormsParams {
///         declaration,
///         plan_params: ClockStagePlanParams {
///             required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///             requested_form: freshness_request,
///         },
///     },
///     AcceptClockFormsPayload {
///         request_form: freshness_request,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(accepted.member_identifier, ClockIdentifier::OsClock);
/// assert_eq!(
///     accepted.granted_authority_scope,
///     ClockAuthorityScope::WallAndMonotonicReadAndWait
/// );
/// assert_eq!(
///     accepted.required_authority_scope,
///     ClockAuthorityScope::WallAndMonotonicReadOnly
/// );
/// assert_eq!(
///     accepted.emitted_timestamp_form,
///     ClockTimestampForm::FreshnessEvaluated(freshness_bounds)
/// );
/// assert_eq!(
///     accepted.output_custody_mode,
///     OutputSlotCustodyMode::PublicMultiUse
/// );
/// assert!(accepted.emits_idempotency_unix_timestamp);
/// assert!(!accepted.performs_irreversible_effect);
/// Ok::<(), ClockCompositionRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptedClockForms {
    /// Admitted production clock member identifier.
    pub member_identifier: ClockIdentifier,
    /// Holder-scoped authority granted to the selected [`ClockDeclaration`].
    pub granted_authority_scope: ClockAuthorityScope,
    /// Stage-plan authority scope verified to be contained within `granted_authority_scope`.
    pub required_authority_scope: ClockAuthorityScope,
    /// Input request form admitted on [`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`] (`"clock_request"`).
    pub accepted_request_form: ClockRequestForm,
    /// Deterministically inherited output timestamp form on [`crate::declaration::CLOCK_TIMESTAMP_OUTPUT_SLOT`] (`"clock_timestamp"`).
    pub emitted_timestamp_form: ClockTimestampForm,
    /// Output custody classification ([`OutputSlotCustodyMode::PublicMultiUse`]).
    pub output_custody_mode: OutputSlotCustodyMode,
    /// Whether `emitted_timestamp_form` produces calendar Unix epoch timestamps (`>= MIN_ISSUED_AT_UNIX_MILLIS`) eligible for idempotency keys and settlement envelopes.
    pub emits_idempotency_unix_timestamp: bool,
    /// Whether the admitted clock stage performs an irreversible side effect (`false`).
    pub performs_irreversible_effect: bool,
}

/// Secret-free, heap-free, thread-safe composition-refusal error returned by [`super::accept_clock_forms`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BRANCH-ACCEPT-CLOCK-INSUFFICIENT-GRANTED-AUTHORITY, BRANCH-CLOCK-REFUSAL-SLOT, BRANCH-CLOCK-REFUSAL-DISPLAY, BRANCH-CLOCK-REFUSAL-SOURCE-NONE
/// // Contract: accept_clock_forms refuses least-authority handle widening with ClockCompositionRefusal::InsufficientGrantedAuthority naming CLOCK_REQUEST_INPUT_SLOT and canonical .name() spellings.
/// // Arrange: OsClock declaration restricted to WallClockReadOnly and a stage plan requesting WallAndMonotonicReadOnly.
/// // Act: invoke accept_clock_forms and inspect refused_slot(), Display formatting, and Error::source.
/// // Assert: returns InsufficientGrantedAuthority, refused_slot() equals "clock_request", Display includes canonical identifier spellings without Debug tokens, and Error::source is None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
/// use clock_port::acceptance::{
///     AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload,
///     ClockCompositionRefusal, accept_clock_forms,
/// };
/// use clock_port::declaration::{
///     CLOCK_REQUEST_INPUT_SLOT, ClockAuthorityScope, ClockDeclaration,
///     ClockDeclarationConstructorParams, ClockIdentifier, ClockRequestForm,
///     ClockStagePlanParams,
/// };
///
/// // Arrange
/// let declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::WallClockReadOnly,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })
/// .unwrap();
/// let deps = AcceptClockFormsDeps {};
///
/// // Act
/// let refusal = accept_clock_forms(
///     &deps,
///     AcceptClockFormsParams {
///         declaration,
///         plan_params: ClockStagePlanParams {
///             required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///             requested_form: ClockRequestForm::WallClockSample,
///         },
///     },
///     AcceptClockFormsPayload {
///         request_form: ClockRequestForm::WallClockSample,
///     },
/// )
/// .unwrap_err();
/// let rendered = refusal.to_string();
///
/// // Assert
/// assert_eq!(
///     refusal,
///     ClockCompositionRefusal::InsufficientGrantedAuthority {
///         member: ClockIdentifier::OsClock,
///         granted_scope: ClockAuthorityScope::WallClockReadOnly,
///         required_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     }
/// );
/// assert_eq!(refusal.refused_slot(), CLOCK_REQUEST_INPUT_SLOT);
/// assert!(rendered.contains("clock_request"));
/// assert!(rendered.contains("os_clock"));
/// assert!(rendered.contains("wall_clock_read_only"));
/// assert!(rendered.contains("wall_and_monotonic_read_only"));
/// assert!(Error::source(&refusal).is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockCompositionRefusal {
    /// Stage plan `required_authority_scope` denies the operation kind of `requested_form`.
    StageScopeDeniesOperation {
        /// Authority scope fixed by `plan_params.required_authority_scope`.
        required_scope: ClockAuthorityScope,
        /// Operation kind required by `plan_params.requested_form`.
        requested_operation: ClockOperationKind,
        /// Requested clock request form denied by `required_scope`.
        requested_form: ClockRequestForm,
    },
    /// Selected member's `granted_authority_scope` does not contain `plan_params.required_authority_scope`.
    InsufficientGrantedAuthority {
        /// Selected member identifier whose handle authority is narrower than required.
        member: ClockIdentifier,
        /// Holder-scoped authority granted to `member`.
        granted_scope: ClockAuthorityScope,
        /// Wider authority scope requested by `plan_params.required_authority_scope`.
        required_scope: ClockAuthorityScope,
    },
    /// Selected member declaration does not advertise `plan_params.requested_form`.
    RequestedFormNotDeclared {
        /// Selected member identifier.
        member: ClockIdentifier,
        /// Stage-plan request form (or bounds profile) absent from `declaration.accepted_request_forms()`.
        requested_form: ClockRequestForm,
    },
    /// Candidate input descriptor on [`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`] is not accepted by `declaration`.
    UnacceptedSlotDescriptor {
        /// Selected member identifier.
        member: ClockIdentifier,
        /// Admitted stage-plan request form expected on [`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`].
        expected_form: ClockRequestForm,
        /// Unaccepted candidate request form presented on [`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`].
        received_form: ClockRequestForm,
    },
    /// Candidate input descriptor is accepted by `declaration` yet diverges from `plan_params.requested_form`.
    InputDivergesFromStagePlan {
        /// Selected member identifier.
        member: ClockIdentifier,
        /// Request form fixed by `plan_params.requested_form`.
        planned_form: ClockRequestForm,
        /// Diverging request form presented on [`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`].
        received_form: ClockRequestForm,
    },
}

/// Direct two-arm acceptance return alias for [`super::accept_clock_forms`] with zero per-function return wrapper structs.
pub type AcceptClockFormsReturn = Result<AcceptedClockForms, ClockCompositionRefusal>;

/// Trusted four-slot standalone acceptance function-pointer alias matching [`super::accept_clock_forms`].
pub type AcceptClockFormsFn = fn(
    &AcceptClockFormsDeps,
    AcceptClockFormsParams,
    AcceptClockFormsPayload,
) -> AcceptClockFormsReturn;
