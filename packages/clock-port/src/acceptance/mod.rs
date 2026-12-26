//! Clock slot form acceptance over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`].
//!
//! This pure family-acceptance folder depends exclusively on [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`] with zero process-boundary, concrete, vendor, or runtime port dependencies, zero telemetry reporting, and zero `tracing` or `telemetry-capture` dependencies (adapters alone report telemetry), owning the single `clock-port` slot form acceptance entrypoint invoked both during pre-run DAG folding and on runtime receipt ahead of product byte decoding across both direct no-deadline time reads (`ClockRequestForm::is_read() == true`) and deadlined retry waits (`ClockRequestForm::is_read() == false`):
//! - Four-slot standalone acceptance signature and input types (omitting `Default` on every production struct):
//!   - Direct two-arm acceptance return alias `AcceptClockFormsReturn` (`Result<AcceptedClockForms, ClockCompositionRefusal>`, with zero per-function return wrapper structs) and trusted four-slot function-pointer alias `AcceptClockFormsFn` (`fn(&AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload) -> AcceptClockFormsReturn`).
//!   - Primary acceptance function `accept_clock_forms(deps: &AcceptClockFormsDeps, params: AcceptClockFormsParams, payload: AcceptClockFormsPayload) -> AcceptClockFormsReturn`, checking stage-plan least-authority consistency, holder-scoped handle containment, member-declaration form admission, and `CLOCK_REQUEST_INPUT_SLOT` (`"clock_request"`) form agreement before computing the `CLOCK_TIMESTAMP_OUTPUT_SLOT` (`"clock_timestamp"`) output descriptor.
//!   - Fieldless collaborator struct `AcceptClockFormsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, written `pub struct AcceptClockFormsDeps {}`) carrying zero port handles because form acceptance is a pure deterministic calculation over declarations, plan parameters, and form descriptors.
//!   - Trusted stage-configuration input `AcceptClockFormsParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub declaration: ClockDeclaration` (the selected member's validated static declaration from [`crate::declaration`]) and `pub plan_params: ClockStagePlanParams` (`required_authority_scope` and `requested_form` fixed by the stage plan).
//!   - Trusted descriptor input `AcceptClockFormsPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) holding `pub request_form: ClockRequestForm` presented on `CLOCK_REQUEST_INPUT_SLOT` (`"clock_request"`).
//!     Rationale: keeping `AcceptClockFormsPayload` strictly descriptor-valued — carrying zero encoded payload bytes and zero per-run `StageIdempotencyKey` — enables identical execution during pre-run DAG folding (where only declarations and plan parameters exist) and at runtime receipt (where `ClockRequestProduct::form()` is checked prior to `ClockRequestProduct::decode_receipt`).
//! - Computed output form descriptor `AcceptedClockForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds `pub member_identifier: ClockIdentifier`, `pub granted_authority_scope: ClockAuthorityScope`, `pub required_authority_scope: ClockAuthorityScope`, `pub accepted_request_form: ClockRequestForm` (admitted on `CLOCK_REQUEST_INPUT_SLOT`), and `pub emitted_timestamp_form: ClockTimestampForm` (computed deterministically for `CLOCK_TIMESTAMP_OUTPUT_SLOT` via `ClockRequestForm::expected_output_form`, inheriting `FreshnessWindowBounds` for `XA-06` `τ_soft`/`τ_wallet` evaluations or `RetryBackoffBounds` for `XA-10` retry windows unchanged from `CLOCK_REQUEST_INPUT_SLOT`).
//!   - Holds `pub output_custody_mode: OutputSlotCustodyMode` (`OutputSlotCustodyMode::PublicMultiUse` from [`boundary_wrappers::idempotency_primitives`]), `pub emits_idempotency_unix_timestamp: bool` (`MIN_WALL_CLOCK_UNIX_MILLIS >= MIN_ISSUED_AT_UNIX_MILLIS` — `true` — for calendar wall-clock outputs `ClockTimestampForm::WallClock` and `ClockTimestampForm::FreshnessEvaluated(_)`, and `false` for process-monotonic tick outputs `ClockTimestampForm::Monotonic` and `ClockTimestampForm::RetryWindowCompleted(_)`), and `pub performs_irreversible_effect: bool` (`declaration.performs_irreversible_effect()`, `false`).
//!   - Rationale: pairing `emitted_timestamp_form` with `OutputSlotCustodyMode::PublicMultiUse` and `emits_idempotency_unix_timestamp` (verified against `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`]) lets the DAG fold verify single-use custody rules, non-irreversible crash-repetition admission, and downstream `StageIdempotencyKey`, `ObservedServiceSettlement`, and `SettlementOutcomeEnvelope` Unix-timestamp eligibility from declarations and plan parameters alone without inspecting runtime payload bytes.
//! - Secret-free, heap-free, thread-safe distinct composition-refusal error `ClockCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`), separate from `ClockDeclarationError` and runtime `ClockError`:
//!   - Closed variants (sharing zero leading prefix word and zero trailing suffix word):
//!     - `StageScopeDeniesOperation { required_scope: ClockAuthorityScope, requested_operation: ClockOperationKind, requested_form: ClockRequestForm }` when `plan_params.required_authority_scope` denies `plan_params.requested_form.operation_kind()`.
//!     - `InsufficientGrantedAuthority { member: ClockIdentifier, granted_scope: ClockAuthorityScope, required_scope: ClockAuthorityScope }` when `declaration.granted_authority_scope()` does not contain `plan_params.required_authority_scope`, refusing least-authority handle widening.
//!     - `RequestedFormNotDeclared { member: ClockIdentifier, requested_form: ClockRequestForm }` when `declaration.accepts_request_form(plan_params.requested_form)` is `false` (including `XA-06` `FreshnessWindowBounds` or `XA-10` `RetryBackoffBounds` profile differences).
//!     - `UnacceptedSlotDescriptor { member: ClockIdentifier, expected_form: ClockRequestForm, received_form: ClockRequestForm }` when `declaration.accepts_request_form(payload.request_form)` is `false` on `CLOCK_REQUEST_INPUT_SLOT`.
//!     - `InputDivergesFromStagePlan { member: ClockIdentifier, planned_form: ClockRequestForm, received_form: ClockRequestForm }` when `declaration` accepts both forms yet `payload.request_form != plan_params.requested_form`, preventing cross-operation or cross-bound substitution on a multi-form clock handle.
//!   - Exposes `ClockCompositionRefusal::refused_slot(self) -> &'static str` returning `CLOCK_REQUEST_INPUT_SLOT` (`"clock_request"`) via exhaustive `match` so runtime receipt callers map any refusal into `ReceiptFormRefusal { expected_slot }` without hardcoding slot text, diagnostics-only `std::fmt::Display` rendering closed identifiers exclusively via `ClockIdentifier::name`, `ClockAuthorityScope::name`, and `ClockOperationKind::name` plus numeric bound fields (never `Debug` text, and never admitted, compared, keyed, or persisted at boundaries), and `std::error::Error::source` returning `None`.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and standalone function mock (`ClockCompositionRefusal` is an enum and takes no builder):
//!   - `AcceptClockFormsDepsOverrides` (`#[derive(Default)]`) and `build_accept_clock_forms_deps(overrides: AcceptClockFormsDepsOverrides) -> AcceptClockFormsDeps`.
//!   - `AcceptClockFormsParamsOverrides` (`#[derive(Default)]`) and `build_accept_clock_forms_params(overrides: AcceptClockFormsParamsOverrides) -> AcceptClockFormsParams`, defaulting `declaration` and `plan_params` through `build_clock_declaration` and `build_clock_stage_plan_params` from [`crate::declaration`] so default inputs form an admitted least-authority pair.
//!   - `AcceptClockFormsPayloadOverrides` (`#[derive(Default)]`) and `build_accept_clock_forms_payload(overrides: AcceptClockFormsPayloadOverrides) -> AcceptClockFormsPayload`, defaulting `request_form` to `build_clock_stage_plan_params(Default::default()).requested_form` so built defaults succeed under `accept_clock_forms`.
//!   - `AcceptedClockFormsOverrides` (`#[derive(Default)]`) and `build_accepted_clock_forms(overrides: AcceptedClockFormsOverrides) -> AcceptedClockForms`, deriving coherent `emitted_timestamp_form`, `OutputSlotCustodyMode::PublicMultiUse`, `emits_idempotency_unix_timestamp`, and `performs_irreversible_effect` defaults when unoverridden.
//!   - Production-typed standalone function mock `mock_accept_clock_forms(_deps: &AcceptClockFormsDeps, _params: AcceptClockFormsParams, _payload: AcceptClockFormsPayload) -> AcceptClockFormsReturn` satisfying `AcceptClockFormsFn` with zero extra parameters and returning `Ok(build_accepted_clock_forms(Default::default()))`.
//!
//! Requirements:
//! - `XA-06@v3`
//! - `XA-10@v3`
//!
//! Coupled: clock-port/{declaration,error,port,acceptance,call,port_substitute}
//!
//! Branches (`accept_clock_forms`):
//! - `BRANCH-ACCEPT-CLOCK-STAGE-SCOPE-DENIES-OPERATION`: Condition: `!params.plan_params.required_authority_scope.permits_operation(params.plan_params.requested_form.operation_kind())`. Decision: refuses internally inconsistent stage plan parameters whose `requested_form` demands a clock operation denied by `required_authority_scope`. Dependency: `ClockRequestForm::operation_kind` and `ClockAuthorityScope::permits_operation`. Outcome: returns `Err(ClockCompositionRefusal::StageScopeDeniesOperation { required_scope: params.plan_params.required_authority_scope, requested_operation: params.plan_params.requested_form.operation_kind(), requested_form: params.plan_params.requested_form })`.
//! - `BRANCH-ACCEPT-CLOCK-INSUFFICIENT-GRANTED-AUTHORITY`: Condition: `params.plan_params.required_authority_scope.permits_operation(params.plan_params.requested_form.operation_kind())` holds and `!params.declaration.granted_authority_scope().permits_scope(params.plan_params.required_authority_scope)`. Decision: refuses least-authority handle widening when the stage plan requires authority exceeding `params.declaration.granted_authority_scope()`. Dependency: `ClockRequestForm::operation_kind`, `ClockAuthorityScope::permits_operation`, `ClockDeclaration::granted_authority_scope`, `ClockAuthorityScope::permits_scope`, and `ClockDeclaration::identifier`. Outcome: returns `Err(ClockCompositionRefusal::InsufficientGrantedAuthority { member: params.declaration.identifier(), granted_scope: params.declaration.granted_authority_scope(), required_scope: params.plan_params.required_authority_scope })`.
//! - `BRANCH-ACCEPT-CLOCK-REQUESTED-FORM-NOT-DECLARED`: Condition: `params.plan_params.required_authority_scope.permits_operation(params.plan_params.requested_form.operation_kind())` and `params.declaration.granted_authority_scope().permits_scope(params.plan_params.required_authority_scope)` both hold, and `!params.declaration.accepts_request_form(params.plan_params.requested_form)`. Decision: refuses stage plan requesting an operation form or `XA-06` `FreshnessWindowBounds` / `XA-10` `RetryBackoffBounds` profile omitted from `params.declaration.accepted_request_forms()`. Dependency: `ClockDeclaration::accepts_request_form` and `ClockDeclaration::identifier`. Outcome: returns `Err(ClockCompositionRefusal::RequestedFormNotDeclared { member: params.declaration.identifier(), requested_form: params.plan_params.requested_form })`.
//! - `BRANCH-ACCEPT-CLOCK-UNACCEPTED-SLOT-DESCRIPTOR`: Condition: `params.plan_params` is self-consistent, contained within `params.declaration.granted_authority_scope()`, and admitted by `params.declaration.accepts_request_form(params.plan_params.requested_form)`, and `!params.declaration.accepts_request_form(payload.request_form)`. Decision: refuses candidate `CLOCK_REQUEST_INPUT_SLOT` descriptor `payload.request_form` unaccepted by `params.declaration` prior to receipt byte decoding. Dependency: `ClockDeclaration::accepts_request_form` and `ClockDeclaration::identifier`. Outcome: returns `Err(ClockCompositionRefusal::UnacceptedSlotDescriptor { member: params.declaration.identifier(), expected_form: params.plan_params.requested_form, received_form: payload.request_form })`.
//! - `BRANCH-ACCEPT-CLOCK-INPUT-DIVERGES-FROM-STAGE-PLAN`: Condition: `params.plan_params` is admitted by `params.declaration`, `params.declaration.accepts_request_form(payload.request_form)` holds, and `payload.request_form != params.plan_params.requested_form`. Decision: refuses cross-operation or cross-bound substitution when a multi-form clock declaration supports `payload.request_form` yet `payload.request_form` diverges from the stage's fixed `params.plan_params.requested_form`. Dependency: `ClockDeclaration::accepts_request_form`, `PartialEq::ne`, and `ClockDeclaration::identifier`. Outcome: returns `Err(ClockCompositionRefusal::InputDivergesFromStagePlan { member: params.declaration.identifier(), planned_form: params.plan_params.requested_form, received_form: payload.request_form })`.
//! - `BRANCH-ACCEPT-CLOCK-WALL-CLOCK-SAMPLE`: Condition: authority containment, member declaration support, and `payload.request_form == params.plan_params.requested_form` all hold, and `payload.request_form` is `ClockRequestForm::WallClockSample`.
//!   Decision: computes `ClockTimestampForm::WallClock` for `CLOCK_TIMESTAMP_OUTPUT_SLOT` via `ClockRequestForm::expected_output_form`, classifies `emits_idempotency_unix_timestamp` via `MIN_WALL_CLOCK_UNIX_MILLIS >= MIN_ISSUED_AT_UNIX_MILLIS` (`true`), and records `OutputSlotCustodyMode::PublicMultiUse` and `params.declaration.performs_irreversible_effect()` (`false`).
//!   Dependency: `ClockRequestForm::expected_output_form`, `ClockDeclaration::identifier`, `ClockDeclaration::granted_authority_scope`, and `ClockDeclaration::performs_irreversible_effect`. Outcome: returns `Ok(AcceptedClockForms)` with `emitted_timestamp_form == ClockTimestampForm::WallClock`, `output_custody_mode == OutputSlotCustodyMode::PublicMultiUse`, `emits_idempotency_unix_timestamp == true`, and `performs_irreversible_effect == false`.
//! - `BRANCH-ACCEPT-CLOCK-MONOTONIC-SAMPLE`: Condition: authority containment, member declaration support, and `payload.request_form == params.plan_params.requested_form` all hold, and `payload.request_form` is `ClockRequestForm::MonotonicSample`.
//!   Decision: computes `ClockTimestampForm::Monotonic` for `CLOCK_TIMESTAMP_OUTPUT_SLOT` via `ClockRequestForm::expected_output_form`, sets `emits_idempotency_unix_timestamp` to `false` because process-monotonic elapsed ticks cannot seed calendar Unix epoch timestamps in [`boundary_wrappers::idempotency_primitives`], and records `OutputSlotCustodyMode::PublicMultiUse` and `params.declaration.performs_irreversible_effect()` (`false`).
//!   Dependency: `ClockRequestForm::expected_output_form`, `ClockDeclaration::identifier`, `ClockDeclaration::granted_authority_scope`, and `ClockDeclaration::performs_irreversible_effect`. Outcome: returns `Ok(AcceptedClockForms)` with `emitted_timestamp_form == ClockTimestampForm::Monotonic`, `output_custody_mode == OutputSlotCustodyMode::PublicMultiUse`, `emits_idempotency_unix_timestamp == false`, and `performs_irreversible_effect == false`.
//! - `BRANCH-ACCEPT-CLOCK-FRESHNESS-WINDOW-CHECK`: Condition: authority containment, member declaration support, and `payload.request_form == params.plan_params.requested_form` all hold, and `payload.request_form` is `ClockRequestForm::FreshnessWindowCheck(bounds)`.
//!   Decision: computes `ClockTimestampForm::FreshnessEvaluated(bounds)` for `CLOCK_TIMESTAMP_OUTPUT_SLOT` via `ClockRequestForm::expected_output_form` (inheriting `FreshnessWindowBounds` — both `declared_window_millis` and `stricter_local_cap_millis` — unchanged from `CLOCK_REQUEST_INPUT_SLOT` for `XA-06` `τ_soft`/`τ_wallet` freshness verification), classifies `emits_idempotency_unix_timestamp` via `MIN_WALL_CLOCK_UNIX_MILLIS >= MIN_ISSUED_AT_UNIX_MILLIS` (`true`), and records `OutputSlotCustodyMode::PublicMultiUse` and `params.declaration.performs_irreversible_effect()` (`false`).
//!   Dependency: `ClockRequestForm::expected_output_form`, `ClockDeclaration::identifier`, `ClockDeclaration::granted_authority_scope`, and `ClockDeclaration::performs_irreversible_effect`. Outcome: returns `Ok(AcceptedClockForms)` with `emitted_timestamp_form == ClockTimestampForm::FreshnessEvaluated(bounds)`, `output_custody_mode == OutputSlotCustodyMode::PublicMultiUse`, `emits_idempotency_unix_timestamp == true`, and `performs_irreversible_effect == false`.
//! - `BRANCH-ACCEPT-CLOCK-RETRY-BACKOFF-WAIT`: Condition: authority containment, member declaration support, and `payload.request_form == params.plan_params.requested_form` all hold, and `payload.request_form` is `ClockRequestForm::RetryBackoffWait(bounds)`.
//!   Decision: computes `ClockTimestampForm::RetryWindowCompleted(bounds)` for `CLOCK_TIMESTAMP_OUTPUT_SLOT` via `ClockRequestForm::expected_output_form` (inheriting `RetryBackoffBounds` — `base_delay_millis`, `max_ceiling_millis`, and `max_attempts` — unchanged from `CLOCK_REQUEST_INPUT_SLOT` for `XA-10` bounded exponential backoff verification), sets `emits_idempotency_unix_timestamp` to `false` because retry-completion readings are process-monotonic ticks, and records `OutputSlotCustodyMode::PublicMultiUse` and `params.declaration.performs_irreversible_effect()` (`false`).
//!   Dependency: `ClockRequestForm::expected_output_form`, `ClockDeclaration::identifier`, `ClockDeclaration::granted_authority_scope`, and `ClockDeclaration::performs_irreversible_effect`. Outcome: returns `Ok(AcceptedClockForms)` with `emitted_timestamp_form == ClockTimestampForm::RetryWindowCompleted(bounds)`, `output_custody_mode == OutputSlotCustodyMode::PublicMultiUse`, `emits_idempotency_unix_timestamp == false`, and `performs_irreversible_effect == false`.
//!
//! Branches (`ClockCompositionRefusal::refused_slot`):
//! - `BRANCH-CLOCK-REFUSAL-SLOT`: Condition: `self` is any closed `ClockCompositionRefusal` variant (`StageScopeDeniesOperation`, `InsufficientGrantedAuthority`, `RequestedFormNotDeclared`, `UnacceptedSlotDescriptor`, or `InputDivergesFromStagePlan`). Decision: exhaustive `match` maps every clock input-slot acceptance refusal variant to `CLOCK_REQUEST_INPUT_SLOT` (`"clock_request"`). Dependency: none. Outcome: returns `CLOCK_REQUEST_INPUT_SLOT` (`"clock_request"`).
//!
//! Branches (`ClockCompositionRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-CLOCK-REFUSAL-DISPLAY`: Condition: any `ClockCompositionRefusal` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats secret-free diagnostics-only failure context naming `CLOCK_REQUEST_INPUT_SLOT`, rendering closed identifiers exclusively via `ClockIdentifier::name`, `ClockAuthorityScope::name`, and `ClockOperationKind::name` alongside numeric `FreshnessWindowBounds` (`declared_window_millis`, `stricter_local_cap_millis`) or `RetryBackoffBounds` (`base_delay_millis`, `max_ceiling_millis`, `max_attempts`) fields (never `Debug` text, and never admitted, compared, keyed, or persisted at boundaries).
//!   Dependency: `ClockCompositionRefusal::refused_slot`, `ClockIdentifier::name`, `ClockAuthorityScope::name`, `ClockOperationKind::name`, `ClockRequestForm::operation_kind`, `FreshnessWindowBounds::declared_window_millis`, `FreshnessWindowBounds::stricter_local_cap_millis`, `RetryBackoffBounds::base_delay_millis`, `RetryBackoffBounds::max_ceiling_millis`, `RetryBackoffBounds::max_attempts`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`ClockCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-CLOCK-REFUSAL-SOURCE-NONE`: Condition: any `ClockCompositionRefusal` variant inspected via `std::error::Error::source`. Decision: reports no nested underlying error cause. Dependency: none. Outcome: returns `None`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_refusals;

use std::error::Error;
use std::fmt;

use boundary_wrappers::idempotency_primitives::{MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode};

use crate::declaration::{CLOCK_REQUEST_INPUT_SLOT, ClockRequestForm, MIN_WALL_CLOCK_UNIX_MILLIS};

pub use self::interface::{
    AcceptClockFormsDeps, AcceptClockFormsFn, AcceptClockFormsParams, AcceptClockFormsPayload,
    AcceptClockFormsReturn, AcceptedClockForms, ClockCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AcceptClockFormsDepsOverrides, AcceptClockFormsParamsOverrides,
    AcceptClockFormsPayloadOverrides, AcceptedClockFormsOverrides, build_accept_clock_forms_deps,
    build_accept_clock_forms_params, build_accept_clock_forms_payload, build_accepted_clock_forms,
    mock_accept_clock_forms,
};

/// Validates stage-plan authority consistency, holder-scoped handle containment, member declaration form support, and `clock_request` slot agreement before computing the `clock_timestamp` output descriptor.
///
/// # Examples
///
/// ```
/// // Covers: XA-10, BRANCH-ACCEPT-CLOCK-RETRY-BACKOFF-WAIT, BRANCH-ACCEPT-CLOCK-INPUT-DIVERGES-FROM-STAGE-PLAN
/// // Contract: accept_clock_forms admits an XA-10 RetryBackoffWait stage plan into RetryWindowCompleted and refuses cross-operation MonotonicSample substitution on the same multi-form declaration.
/// // Arrange: OsClock declaration under MonotonicReadAndWait advertising MonotonicSample and RetryBackoffWait(200, 6_000, 4).
/// // Act: invoke accept_clock_forms once with matching RetryBackoffWait payload and once with diverging MonotonicSample payload.
/// // Assert: matching call emits RetryWindowCompleted(200, 6_000, 4) with emits_idempotency_unix_timestamp == false, and diverging call returns Err(InputDivergesFromStagePlan).
/// use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
/// use clock_port::acceptance::{
///     AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload,
///     ClockCompositionRefusal, accept_clock_forms,
/// };
/// use std::collections::BTreeSet;
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
///     ClockIdentifier, ClockRequestForm, ClockStagePlanParams, ClockTimestampForm,
///     RetryBackoffBounds, RetryBackoffBoundsParams,
/// };
///
/// // Arrange
/// let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///     base_delay_millis: 200,
///     max_ceiling_millis: 6_000,
///     max_attempts: 4,
/// })
/// .unwrap();
/// let retry_request = ClockRequestForm::RetryBackoffWait(retry_bounds);
/// let admitted_declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample, retry_request]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })
/// .unwrap();
/// let diverging_declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample, retry_request]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })
/// .unwrap();
/// let plan_params = ClockStagePlanParams {
///     required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
///     requested_form: retry_request,
/// };
/// let deps = AcceptClockFormsDeps {};
///
/// // Act
/// let accepted = accept_clock_forms(
///     &deps,
///     AcceptClockFormsParams {
///         declaration: admitted_declaration,
///         plan_params,
///     },
///     AcceptClockFormsPayload {
///         request_form: retry_request,
///     },
/// )?;
/// let diverged = accept_clock_forms(
///     &deps,
///     AcceptClockFormsParams {
///         declaration: diverging_declaration,
///         plan_params,
///     },
///     AcceptClockFormsPayload {
///         request_form: ClockRequestForm::MonotonicSample,
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     accepted.emitted_timestamp_form,
///     ClockTimestampForm::RetryWindowCompleted(retry_bounds)
/// );
/// assert_eq!(
///     accepted.output_custody_mode,
///     OutputSlotCustodyMode::PublicMultiUse
/// );
/// assert!(!accepted.emits_idempotency_unix_timestamp);
/// assert!(!accepted.performs_irreversible_effect);
/// assert_eq!(
///     diverged,
///     Err(ClockCompositionRefusal::InputDivergesFromStagePlan {
///         member: ClockIdentifier::OsClock,
///         planned_form: retry_request,
///         received_form: ClockRequestForm::MonotonicSample,
///     })
/// );
/// Ok::<(), ClockCompositionRefusal>(())
/// ```
pub fn accept_clock_forms(
    deps: &AcceptClockFormsDeps,
    params: AcceptClockFormsParams,
    payload: AcceptClockFormsPayload,
) -> AcceptClockFormsReturn {
    let AcceptClockFormsDeps {} = *deps;
    let requested_operation = params.plan_params.requested_form.operation_kind();
    if !params
        .plan_params
        .required_authority_scope
        .permits_operation(requested_operation)
    {
        return Err(ClockCompositionRefusal::StageScopeDeniesOperation {
            required_scope: params.plan_params.required_authority_scope,
            requested_operation,
            requested_form: params.plan_params.requested_form,
        });
    }

    let granted_scope = params.declaration.granted_authority_scope();
    let member_identifier = params.declaration.identifier();
    if !granted_scope.permits_scope(params.plan_params.required_authority_scope) {
        return Err(ClockCompositionRefusal::InsufficientGrantedAuthority {
            member: member_identifier,
            granted_scope,
            required_scope: params.plan_params.required_authority_scope,
        });
    }

    if !params
        .declaration
        .accepts_request_form(params.plan_params.requested_form)
    {
        return Err(ClockCompositionRefusal::RequestedFormNotDeclared {
            member: member_identifier,
            requested_form: params.plan_params.requested_form,
        });
    }

    if !params
        .declaration
        .accepts_request_form(payload.request_form)
    {
        return Err(ClockCompositionRefusal::UnacceptedSlotDescriptor {
            member: member_identifier,
            expected_form: params.plan_params.requested_form,
            received_form: payload.request_form,
        });
    }

    if payload.request_form != params.plan_params.requested_form {
        return Err(ClockCompositionRefusal::InputDivergesFromStagePlan {
            member: member_identifier,
            planned_form: params.plan_params.requested_form,
            received_form: payload.request_form,
        });
    }

    let emitted_timestamp_form = payload.request_form.expected_output_form();
    let emits_idempotency_unix_timestamp = match payload.request_form {
        ClockRequestForm::WallClockSample | ClockRequestForm::FreshnessWindowCheck(_) => {
            MIN_WALL_CLOCK_UNIX_MILLIS >= MIN_ISSUED_AT_UNIX_MILLIS
        }
        ClockRequestForm::MonotonicSample | ClockRequestForm::RetryBackoffWait(_) => false,
    };

    Ok(AcceptedClockForms {
        member_identifier,
        granted_authority_scope: granted_scope,
        required_authority_scope: params.plan_params.required_authority_scope,
        accepted_request_form: payload.request_form,
        emitted_timestamp_form,
        output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        emits_idempotency_unix_timestamp,
        performs_irreversible_effect: params.declaration.performs_irreversible_effect(),
    })
}

impl ClockCompositionRefusal {
    /// Returns [`CLOCK_REQUEST_INPUT_SLOT`] (`"clock_request"`) for every closed input-slot refusal variant.
    #[must_use]
    pub const fn refused_slot(self) -> &'static str {
        match self {
            Self::StageScopeDeniesOperation { .. }
            | Self::InsufficientGrantedAuthority { .. }
            | Self::RequestedFormNotDeclared { .. }
            | Self::UnacceptedSlotDescriptor { .. }
            | Self::InputDivergesFromStagePlan { .. } => CLOCK_REQUEST_INPUT_SLOT,
        }
    }
}

fn write_request_form_diagnostic(
    f: &mut fmt::Formatter<'_>,
    form: ClockRequestForm,
) -> fmt::Result {
    let operation_name = form.operation_kind().name();
    match form {
        ClockRequestForm::WallClockSample | ClockRequestForm::MonotonicSample => {
            write!(f, "{operation_name}")
        }
        ClockRequestForm::FreshnessWindowCheck(bounds) => {
            match bounds.stricter_local_cap_millis() {
                Some(local_cap_millis) => write!(
                    f,
                    "{operation_name}(declared_window_millis={}, stricter_local_cap_millis={local_cap_millis})",
                    bounds.declared_window_millis()
                ),
                None => write!(
                    f,
                    "{operation_name}(declared_window_millis={}, stricter_local_cap_millis=none)",
                    bounds.declared_window_millis()
                ),
            }
        }
        ClockRequestForm::RetryBackoffWait(bounds) => write!(
            f,
            "{operation_name}(base_delay_millis={}, max_ceiling_millis={}, max_attempts={})",
            bounds.base_delay_millis(),
            bounds.max_ceiling_millis(),
            bounds.max_attempts()
        ),
    }
}

impl fmt::Display for ClockCompositionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slot = self.refused_slot();
        match *self {
            Self::StageScopeDeniesOperation {
                required_scope,
                requested_operation,
                requested_form,
            } => {
                write!(
                    f,
                    "clock slot {slot} stage authority scope {} denies operation {} for form ",
                    required_scope.name(),
                    requested_operation.name()
                )?;
                write_request_form_diagnostic(f, requested_form)
            }
            Self::InsufficientGrantedAuthority {
                member,
                granted_scope,
                required_scope,
            } => write!(
                f,
                "clock slot {slot} member {} granted authority scope {} does not contain required stage scope {}",
                member.name(),
                granted_scope.name(),
                required_scope.name()
            ),
            Self::RequestedFormNotDeclared {
                member,
                requested_form,
            } => {
                write!(
                    f,
                    "clock slot {slot} member {} does not declare requested form ",
                    member.name()
                )?;
                write_request_form_diagnostic(f, requested_form)
            }
            Self::UnacceptedSlotDescriptor {
                member,
                expected_form,
                received_form,
            } => {
                write!(
                    f,
                    "clock slot {slot} member {} refused unaccepted descriptor ",
                    member.name()
                )?;
                write_request_form_diagnostic(f, received_form)?;
                write!(f, " while expecting ")?;
                write_request_form_diagnostic(f, expected_form)
            }
            Self::InputDivergesFromStagePlan {
                member,
                planned_form,
                received_form,
            } => {
                write!(
                    f,
                    "clock slot {slot} member {} received descriptor ",
                    member.name()
                )?;
                write_request_form_diagnostic(f, received_form)?;
                write!(f, " diverging from stage plan ")?;
                write_request_form_diagnostic(f, planned_form)
            }
        }
    }
}

impl Error for ClockCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StageScopeDeniesOperation { .. }
            | Self::InsufficientGrantedAuthority { .. }
            | Self::RequestedFormNotDeclared { .. }
            | Self::UnacceptedSlotDescriptor { .. }
            | Self::InputDivergesFromStagePlan { .. } => None,
        }
    }
}
