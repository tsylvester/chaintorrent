//! Reusable `test-support` builders and standalone function mock for [`super`] owned structs and acceptance entrypoint.

use boundary_wrappers::idempotency_primitives::{MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode};

use crate::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
    ClockStagePlanParamsOverrides, ClockTimestampForm, MIN_WALL_CLOCK_UNIX_MILLIS,
    build_clock_declaration, build_clock_stage_plan_params,
};

use super::interface::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, AcceptClockFormsReturn,
    AcceptedClockForms,
};

/// Optional field overrides for [`build_accept_clock_forms_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcceptClockFormsDepsOverrides {}

/// Builds a valid fieldless [`AcceptClockFormsDeps`] instance.
#[must_use]
pub const fn build_accept_clock_forms_deps(
    overrides: AcceptClockFormsDepsOverrides,
) -> AcceptClockFormsDeps {
    let AcceptClockFormsDepsOverrides {} = overrides;
    AcceptClockFormsDeps {}
}

/// Optional field overrides for [`build_accept_clock_forms_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptClockFormsParamsOverrides {
    /// Optional replacement [`ClockDeclaration`].
    pub declaration: Option<ClockDeclaration>,
    /// Optional replacement [`ClockStagePlanParams`].
    pub plan_params: Option<ClockStagePlanParams>,
}

/// Builds a valid [`AcceptClockFormsParams`] instance defaulting `declaration` and `plan_params` to an admitted least-authority pair.
#[must_use]
pub fn build_accept_clock_forms_params(
    overrides: AcceptClockFormsParamsOverrides,
) -> AcceptClockFormsParams {
    AcceptClockFormsParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_clock_declaration(Default::default())),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_clock_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_accept_clock_forms_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcceptClockFormsPayloadOverrides {
    /// Optional replacement [`ClockRequestForm`].
    pub request_form: Option<ClockRequestForm>,
}

/// Builds a valid [`AcceptClockFormsPayload`] instance defaulting `request_form` to [`build_clock_stage_plan_params`]'s default `requested_form`.
#[must_use]
pub fn build_accept_clock_forms_payload(
    overrides: AcceptClockFormsPayloadOverrides,
) -> AcceptClockFormsPayload {
    AcceptClockFormsPayload {
        request_form: overrides
            .request_form
            .unwrap_or_else(|| build_clock_stage_plan_params(Default::default()).requested_form),
    }
}

/// Optional field overrides for [`build_accepted_clock_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptedClockFormsOverrides {
    /// Optional replacement [`ClockIdentifier`].
    pub member_identifier: Option<ClockIdentifier>,
    /// Optional replacement `granted_authority_scope`.
    pub granted_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement `required_authority_scope`.
    pub required_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement `accepted_request_form`.
    pub accepted_request_form: Option<ClockRequestForm>,
    /// Optional replacement `emitted_timestamp_form`.
    pub emitted_timestamp_form: Option<ClockTimestampForm>,
    /// Optional replacement `output_custody_mode`.
    pub output_custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement `emits_idempotency_unix_timestamp`.
    pub emits_idempotency_unix_timestamp: Option<bool>,
    /// Optional replacement `performs_irreversible_effect`.
    pub performs_irreversible_effect: Option<bool>,
}

/// Builds a valid [`AcceptedClockForms`] instance deriving coherent output descriptor, custody, Unix-timestamp eligibility, and effect flags when unoverridden.
#[must_use]
pub fn build_accepted_clock_forms(overrides: AcceptedClockFormsOverrides) -> AcceptedClockForms {
    let default_declaration = build_clock_declaration(Default::default());
    let accepted_request_form = overrides
        .accepted_request_form
        .unwrap_or_else(|| build_clock_stage_plan_params(Default::default()).requested_form);
    let default_required_scope = build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
        required_authority_scope: None,
        requested_form: Some(accepted_request_form),
    })
    .required_authority_scope;
    let emitted_timestamp_form = overrides
        .emitted_timestamp_form
        .unwrap_or_else(|| accepted_request_form.expected_output_form());
    let default_emits_unix = match emitted_timestamp_form {
        ClockTimestampForm::WallClock | ClockTimestampForm::FreshnessEvaluated(_) => {
            MIN_WALL_CLOCK_UNIX_MILLIS >= MIN_ISSUED_AT_UNIX_MILLIS
        }
        ClockTimestampForm::Monotonic | ClockTimestampForm::RetryWindowCompleted(_) => false,
    };
    AcceptedClockForms {
        member_identifier: overrides
            .member_identifier
            .unwrap_or_else(|| default_declaration.identifier()),
        granted_authority_scope: overrides
            .granted_authority_scope
            .unwrap_or_else(|| default_declaration.granted_authority_scope()),
        required_authority_scope: overrides
            .required_authority_scope
            .unwrap_or(default_required_scope),
        accepted_request_form,
        emitted_timestamp_form,
        output_custody_mode: overrides
            .output_custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
        emits_idempotency_unix_timestamp: overrides
            .emits_idempotency_unix_timestamp
            .unwrap_or(default_emits_unix),
        performs_irreversible_effect: overrides
            .performs_irreversible_effect
            .unwrap_or_else(|| default_declaration.performs_irreversible_effect()),
    }
}

/// Production-typed standalone function mock satisfying [`super::AcceptClockFormsFn`] with zero extra parameters.
pub fn mock_accept_clock_forms(
    _deps: &AcceptClockFormsDeps,
    _params: AcceptClockFormsParams,
    _payload: AcceptClockFormsPayload,
) -> AcceptClockFormsReturn {
    Ok(build_accepted_clock_forms(Default::default()))
}
