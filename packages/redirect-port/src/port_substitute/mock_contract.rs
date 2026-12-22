//! Reusable `test-support` builders for port-contract harness/driver/runner structs and production-typed function mock [`mock_run_redirect_port_contract`] in [`super`].

use std::fmt::{Debug, Formatter};

use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, build_idempotency_store_declaration,
};

use crate::call::RedirectPortHandle;
use crate::declaration::{
    RedirectIdentifier, RedirectMemberDeclaration, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopedBinding, RedirectScopedBindingForm,
    build_redirect_member_declaration,
};

use super::interface::{
    AdvanceRedirectContractClockParams, AdvanceRedirectContractClockPayload,
    InjectRedirectHostDriftParams, InjectRedirectHostDriftPayload,
    PrepareRedirectPortContractSubjectParams, PrepareRedirectPortContractSubjectPayload,
    PreparedRedirectPortContractSubject, RedirectInitialHostConfig, RedirectPortContractCheck,
    RedirectPortContractRegressionCase, RedirectPortContractReport, RedirectPortContractRunnerDeps,
    RedirectPortContractRunnerFuture, RedirectPortContractRunnerParams,
    RedirectPortContractRunnerPayload, RunRedirectPortContractFn, SharedRedirectPortContractDriver,
    SharedRedirectPortContractSubjectFactory,
};
use super::mock::{
    DEFAULT_INITIAL_UNIX_MILLIS, DEFAULT_PRESENT_ROOT_FORM, build_default_prior_absent_baseline,
    build_default_store_deps_and_substitute, build_default_store_plan_params,
};

const DEFAULT_PORT_CONTRACT_SEED: [u8; 32] = [0x6C_u8; 32];
const DEFAULT_SAMPLE_COUNT: u32 = 2_u32;
const DEFAULT_CLOCK_STEP_MILLIS: u64 = 10_000_u64;
const DEFAULT_DRIFT_SEED: [u8; 32] = [0xD2_u8; 32];
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 10_u16;
const DEFAULT_REPORT_CASE_COUNT: u32 = 20_u32;
const DEFAULT_REGRESSION_LABEL: &str = "default_redirect_port_regression";

/// Optional field overrides for [`build_advance_redirect_contract_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceRedirectContractClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceRedirectContractClockParams`].
#[must_use]
pub const fn build_advance_redirect_contract_clock_params(
    overrides: AdvanceRedirectContractClockParamsOverrides,
) -> AdvanceRedirectContractClockParams {
    AdvanceRedirectContractClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_STEP_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_redirect_contract_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceRedirectContractClockPayloadOverrides;

/// Builds valid [`AdvanceRedirectContractClockPayload`].
#[must_use]
pub const fn build_advance_redirect_contract_clock_payload(
    _overrides: AdvanceRedirectContractClockPayloadOverrides,
) -> AdvanceRedirectContractClockPayload {
    AdvanceRedirectContractClockPayload
}

/// Optional field overrides for [`build_inject_redirect_host_drift_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InjectRedirectHostDriftParamsOverrides {
    /// Optional replacement target [`RedirectScope`].
    pub scope: Option<RedirectScope>,
    /// Optional replacement [`RedirectScopedBindingForm`].
    pub scoped_binding_form: Option<RedirectScopedBindingForm>,
    /// Optional replacement [`RedirectPresentRootForm`].
    pub drifted_root_form: Option<RedirectPresentRootForm>,
    /// Optional replacement `32`-byte `drift_seed`.
    pub drift_seed: Option<[u8; 32]>,
}

/// Builds valid [`InjectRedirectHostDriftParams`].
#[must_use]
pub const fn build_inject_redirect_host_drift_params(
    overrides: InjectRedirectHostDriftParamsOverrides,
) -> InjectRedirectHostDriftParams {
    InjectRedirectHostDriftParams {
        scope: match overrides.scope {
            Some(scope) => scope,
            None => RedirectScope::User,
        },
        scoped_binding_form: match overrides.scoped_binding_form {
            Some(form) => form,
            None => RedirectScopedBindingForm::User,
        },
        drifted_root_form: match overrides.drifted_root_form {
            Some(form) => form,
            None => DEFAULT_PRESENT_ROOT_FORM,
        },
        drift_seed: match overrides.drift_seed {
            Some(seed) => seed,
            None => DEFAULT_DRIFT_SEED,
        },
    }
}

/// Optional field overrides for [`build_inject_redirect_host_drift_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InjectRedirectHostDriftPayloadOverrides {
    /// Optional replacement [`RedirectScopedBinding`].
    pub scoped_binding: Option<RedirectScopedBinding>,
}

/// Builds valid [`InjectRedirectHostDriftPayload`].
#[must_use]
pub fn build_inject_redirect_host_drift_payload(
    overrides: InjectRedirectHostDriftPayloadOverrides,
) -> InjectRedirectHostDriftPayload {
    InjectRedirectHostDriftPayload {
        scoped_binding: overrides
            .scoped_binding
            .unwrap_or(RedirectScopedBinding::User),
    }
}

/// Optional field overrides for [`build_redirect_initial_host_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectInitialHostConfigOverrides {
    /// Optional replacement target [`RedirectScope`].
    pub scope: Option<RedirectScope>,
    /// Optional replacement [`RedirectScopedBindingForm`].
    pub scoped_binding_form: Option<RedirectScopedBindingForm>,
    /// Optional replacement [`RedirectScopedBinding`].
    pub scoped_binding: Option<RedirectScopedBinding>,
    /// Optional replacement [`RedirectPresentRootForm`].
    pub prior_config_root_form: Option<RedirectPresentRootForm>,
    /// Optional replacement [`RedirectPriorConfigBaseline`].
    pub prior_baseline: Option<RedirectPriorConfigBaseline>,
}

/// Builds valid [`RedirectInitialHostConfig`].
#[must_use]
pub fn build_redirect_initial_host_config(
    overrides: RedirectInitialHostConfigOverrides,
) -> RedirectInitialHostConfig {
    RedirectInitialHostConfig {
        scope: overrides.scope.unwrap_or(RedirectScope::User),
        scoped_binding_form: overrides
            .scoped_binding_form
            .unwrap_or(RedirectScopedBindingForm::User),
        scoped_binding: overrides
            .scoped_binding
            .unwrap_or(RedirectScopedBinding::User),
        prior_config_root_form: overrides
            .prior_config_root_form
            .unwrap_or(DEFAULT_PRESENT_ROOT_FORM),
        prior_baseline: overrides
            .prior_baseline
            .unwrap_or_else(build_default_prior_absent_baseline),
    }
}

/// Optional field overrides for [`build_prepare_redirect_port_contract_subject_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareRedirectPortContractSubjectParamsOverrides {
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`PrepareRedirectPortContractSubjectParams`].
#[must_use]
pub const fn build_prepare_redirect_port_contract_subject_params(
    overrides: PrepareRedirectPortContractSubjectParamsOverrides,
) -> PrepareRedirectPortContractSubjectParams {
    PrepareRedirectPortContractSubjectParams {
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_prepare_redirect_port_contract_subject_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepareRedirectPortContractSubjectPayloadOverrides {
    /// Optional replacement `initial_host_configs`.
    pub initial_host_configs: Option<Vec<RedirectInitialHostConfig>>,
}

/// Builds valid [`PrepareRedirectPortContractSubjectPayload`].
#[must_use]
pub fn build_prepare_redirect_port_contract_subject_payload(
    overrides: PrepareRedirectPortContractSubjectPayloadOverrides,
) -> PrepareRedirectPortContractSubjectPayload {
    PrepareRedirectPortContractSubjectPayload {
        initial_host_configs: overrides.initial_host_configs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_prepared_redirect_port_contract_subject`].
#[derive(Clone, Default)]
pub struct PreparedRedirectPortContractSubjectOverrides {
    /// Optional replacement [`RedirectMemberDeclaration`].
    pub declaration: Option<RedirectMemberDeclaration>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_member: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

impl Debug for PreparedRedirectPortContractSubjectOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedRedirectPortContractSubjectOverrides")
            .field("has_declaration", &self.declaration.is_some())
            .field("has_idempotency_store", &self.idempotency_store.is_some())
            .field("store_member", &self.store_member)
            .field("has_store_plan_params", &self.store_plan_params.is_some())
            .field("current_unix_millis", &self.current_unix_millis)
            .finish()
    }
}

/// Builds valid [`PreparedRedirectPortContractSubject`] over handed `port` and `driver` collaborators ahead of `overrides`.
#[must_use]
pub fn build_prepared_redirect_port_contract_subject(
    port: RedirectPortHandle,
    driver: SharedRedirectPortContractDriver,
    overrides: PreparedRedirectPortContractSubjectOverrides,
) -> PreparedRedirectPortContractSubject {
    let current_unix_millis = overrides
        .current_unix_millis
        .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS);
    let store_decl = build_idempotency_store_declaration(Default::default());
    let default_store_member = store_decl.identifier();
    let (default_store_deps, _default_store_sub) =
        build_default_store_deps_and_substitute(current_unix_millis.max(1), store_decl);
    PreparedRedirectPortContractSubject {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_redirect_member_declaration(Default::default())),
        port,
        idempotency_store: overrides.idempotency_store.unwrap_or(default_store_deps),
        store_member: overrides.store_member.unwrap_or(default_store_member),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(build_default_store_plan_params),
        current_unix_millis,
        driver,
    }
}

/// Optional field overrides for [`build_redirect_port_contract_runner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectPortContractRunnerDepsOverrides;

/// Builds valid [`RedirectPortContractRunnerDeps`] over the handed `subject_factory` collaborator ahead of `overrides`.
#[must_use]
pub fn build_redirect_port_contract_runner_deps(
    subject_factory: SharedRedirectPortContractSubjectFactory,
    _overrides: RedirectPortContractRunnerDepsOverrides,
) -> RedirectPortContractRunnerDeps {
    RedirectPortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_redirect_port_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectPortContractRunnerParamsOverrides {
    /// Optional replacement `32`-byte deterministic seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `sample_count`.
    pub sample_count: Option<u32>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`RedirectPortContractRunnerParams`].
#[must_use]
pub const fn build_redirect_port_contract_runner_params(
    overrides: RedirectPortContractRunnerParamsOverrides,
) -> RedirectPortContractRunnerParams {
    RedirectPortContractRunnerParams {
        seed: match overrides.seed {
            Some(seed) => seed,
            None => DEFAULT_PORT_CONTRACT_SEED,
        },
        sample_count: match overrides.sample_count {
            Some(count) => count,
            None => DEFAULT_SAMPLE_COUNT,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_redirect_port_contract_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectPortContractRegressionCaseOverrides {
    /// Optional replacement [`RedirectPortContractCheck`].
    pub check: Option<RedirectPortContractCheck>,
    /// Optional replacement `case_label`.
    pub case_label: Option<String>,
    /// Optional replacement `32`-byte seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`RedirectPortContractRegressionCase`].
#[must_use]
pub fn build_redirect_port_contract_regression_case(
    overrides: RedirectPortContractRegressionCaseOverrides,
) -> RedirectPortContractRegressionCase {
    RedirectPortContractRegressionCase {
        check: overrides
            .check
            .unwrap_or(RedirectPortContractCheck::PriorAbsentApplyAndRestore),
        case_label: overrides
            .case_label
            .unwrap_or_else(|| DEFAULT_REGRESSION_LABEL.to_owned()),
        seed: overrides.seed.unwrap_or(DEFAULT_PORT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_redirect_port_contract_runner_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectPortContractRunnerPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<RedirectPortContractRegressionCase>>,
}

/// Builds valid [`RedirectPortContractRunnerPayload`].
#[must_use]
pub fn build_redirect_port_contract_runner_payload(
    overrides: RedirectPortContractRunnerPayloadOverrides,
) -> RedirectPortContractRunnerPayload {
    RedirectPortContractRunnerPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_redirect_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectPortContractReportOverrides {
    /// Optional replacement [`RedirectIdentifier`].
    pub member_identifier: Option<RedirectIdentifier>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u32>,
}

/// Builds valid [`RedirectPortContractReport`].
#[must_use]
pub const fn build_redirect_port_contract_report(
    overrides: RedirectPortContractReportOverrides,
) -> RedirectPortContractReport {
    RedirectPortContractReport {
        member_identifier: match overrides.member_identifier {
            Some(id) => id,
            None => RedirectIdentifier::Npm,
        },
        verified_check_count: match overrides.verified_check_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CHECK_COUNT,
        },
        verified_case_count: match overrides.verified_case_count {
            Some(count) => count,
            None => DEFAULT_REPORT_CASE_COUNT,
        },
    }
}

/// Production-typed function mock implementing [`RunRedirectPortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_redirect_port_contract<'a>(
    _deps: &'a RedirectPortContractRunnerDeps,
    _params: RedirectPortContractRunnerParams,
    _payload: RedirectPortContractRunnerPayload,
) -> RedirectPortContractRunnerFuture<'a> {
    let _signature_check: RunRedirectPortContractFn = mock_run_redirect_port_contract;
    Box::pin(std::future::ready(Ok(build_redirect_port_contract_report(
        RedirectPortContractReportOverrides::default(),
    ))))
}
