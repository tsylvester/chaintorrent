//! Reusable `test-support` `<Type>Overrides`, `build_*` builders, and [`mock_call_redirect`] function mock for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};

use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    RedirectBackupSnapshotConstructorParamsOverrides, RedirectBackupSnapshotForm,
    RedirectExecutionPayload, RedirectIdentifier, RedirectInvocationEnvelope, RedirectOutput,
    RedirectPresentRootForm, RedirectScope, RedirectScopeForm, RedirectScopeFormOverrides,
    RedirectScopedBindingForm, RedirectStagePlanParams, RedirectStagePlanParamsOverrides,
    build_redirect_backup_snapshot, build_redirect_scope_form, build_redirect_stage_plan_params,
};

use super::interface::{
    RedirectCallDeps, RedirectCallFuture, RedirectCallParams, RedirectMemberMap, RedirectPortHandle,
};
use super::interface_contract::{
    RedirectContractCheck, RedirectContractRegressionCase, RedirectContractRunnerDeps,
    RedirectContractRunnerParams, RedirectContractRunnerPayload, RedirectContractSuccessReturn,
    RedirectContractViolation, RedirectMemberFactory,
};

const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x5A_u8; 32];
const DEFAULT_CONTRACT_SAMPLE_COUNT: u32 = 4_u32;
const DEFAULT_CONTRACT_CASES_VERIFIED: usize = 1_usize;
const DEFAULT_REGRESSION_CASE_LABEL: &str = "default_npm_apply_regression";
const DEFAULT_VIOLATION_DETAIL: &str = "redirect contract violation";
const DEFAULT_PRESENT_ROOT_FORM: RedirectPresentRootForm =
    RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };

fn default_scoped_binding_form_for_scope(scope: RedirectScope) -> RedirectScopedBindingForm {
    match scope {
        RedirectScope::User => RedirectScopedBindingForm::User,
        RedirectScope::Project => RedirectScopedBindingForm::Project {
            directory_root_form: DEFAULT_PRESENT_ROOT_FORM,
        },
        RedirectScope::Workspace => RedirectScopedBindingForm::Workspace {
            directory_root_form: DEFAULT_PRESENT_ROOT_FORM,
        },
        RedirectScope::Proxy => RedirectScopedBindingForm::ProxyUser,
        RedirectScope::CustomRegistry => RedirectScopedBindingForm::CustomRegistryUser,
    }
}

/// Optional field overrides for [`build_redirect_call_deps`].
#[derive(Clone, Default)]
pub struct RedirectCallDepsOverrides {
    /// Optional replacement registered member map (defaults to `{ RedirectIdentifier::Npm => npm_port }`).
    pub members: Option<RedirectMemberMap>,
}

impl Debug for RedirectCallDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Option<Vec<&'static str>> = self
            .members
            .as_ref()
            .map(|map| map.keys().map(|id| id.name()).collect());
        f.debug_struct("RedirectCallDepsOverrides")
            .field("members", &member_names)
            .finish()
    }
}

/// Builds [`RedirectCallDeps`], taking handed `npm_port` ahead of `overrides` and defaulting to a single-entry `Npm` map.
#[must_use]
pub fn build_redirect_call_deps(
    npm_port: RedirectPortHandle,
    overrides: RedirectCallDepsOverrides,
) -> RedirectCallDeps {
    RedirectCallDeps {
        members: overrides
            .members
            .unwrap_or_else(|| BTreeMap::from([(RedirectIdentifier::Npm, npm_port)])),
    }
}

/// Optional field overrides for [`build_redirect_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectCallParamsOverrides {
    /// Optional replacement package-manager redirect member identifier.
    pub identifier: Option<RedirectIdentifier>,
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<RedirectStagePlanParams>,
}

/// Builds valid [`RedirectCallParams`].
#[must_use]
pub fn build_redirect_call_params(overrides: RedirectCallParamsOverrides) -> RedirectCallParams {
    RedirectCallParams {
        identifier: overrides.identifier.unwrap_or(RedirectIdentifier::Npm),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides::default())
        }),
    }
}

/// Standalone function mock matching [`super::RedirectCallFn`] with zero extra parameters.
pub fn mock_call_redirect<'a>(
    _deps: &'a RedirectCallDeps,
    params: RedirectCallParams,
    payload: RedirectExecutionPayload,
) -> RedirectCallFuture<'a> {
    let operation = params.plan_params.operation;
    let originating_key = payload.idempotency_key;
    let output = match payload.envelope {
        RedirectInvocationEnvelope::Fresh(input) => {
            let active_scope_form = input.scope_form;
            let snapshot_form = RedirectBackupSnapshotForm {
                member: active_scope_form.member,
                scoped_binding: active_scope_form.scoped_binding,
                backup_policy: active_scope_form.backup_policy,
                principal_form: active_scope_form.principal_form,
                config_root_form: active_scope_form.applied_config_root_form,
                lifecycle_state: operation.emitted_lifecycle_state(),
            };
            let backup_snapshot =
                build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
                    form: Some(snapshot_form),
                    originating_key: Some(originating_key),
                    authorizing_principal: Some(input.authorizing_principal),
                    scoped_binding: Some(input.scoped_binding),
                    loopback_port: Some(input.loopback_port),
                    ..Default::default()
                });
            RedirectOutput {
                operation,
                active_scope_form,
                backup_snapshot,
            }
        }
        RedirectInvocationEnvelope::ResumeByKey => {
            let active_scope_form: RedirectScopeForm =
                build_redirect_scope_form(RedirectScopeFormOverrides {
                    member: Some(params.identifier),
                    scoped_binding: Some(default_scoped_binding_form_for_scope(
                        params.plan_params.scope,
                    )),
                    backup_policy: Some(params.plan_params.backup_policy),
                    ..Default::default()
                });
            let snapshot_form = RedirectBackupSnapshotForm {
                member: active_scope_form.member,
                scoped_binding: active_scope_form.scoped_binding,
                backup_policy: active_scope_form.backup_policy,
                principal_form: active_scope_form.principal_form,
                config_root_form: active_scope_form.applied_config_root_form,
                lifecycle_state: operation.emitted_lifecycle_state(),
            };
            let backup_snapshot =
                build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
                    form: Some(snapshot_form),
                    originating_key: Some(originating_key),
                    loopback_port: Some(params.plan_params.loopback_port),
                    ..Default::default()
                });
            RedirectOutput {
                operation,
                active_scope_form,
                backup_snapshot,
            }
        }
    };
    Box::pin(std::future::ready(Ok(output)))
}

/// Optional field overrides for [`build_redirect_contract_runner_deps`].
#[derive(Clone, Default)]
pub struct RedirectContractRunnerDepsOverrides {
    /// Optional replacement isolated member factory closure.
    pub build_member: Option<RedirectMemberFactory>,
}

impl Debug for RedirectContractRunnerDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectContractRunnerDepsOverrides")
            .field("has_build_member", &self.build_member.is_some())
            .finish()
    }
}

/// Builds [`RedirectContractRunnerDeps`], taking handed `build_member` ahead of `overrides`.
#[must_use]
pub fn build_redirect_contract_runner_deps(
    build_member: RedirectMemberFactory,
    overrides: RedirectContractRunnerDepsOverrides,
) -> RedirectContractRunnerDeps {
    RedirectContractRunnerDeps {
        build_member: overrides.build_member.unwrap_or(build_member),
    }
}

/// Optional field overrides for [`build_redirect_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectContractRunnerParamsOverrides {
    /// Optional replacement `32`-byte deterministic seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement sample count.
    pub sample_count: Option<u32>,
}

/// Builds [`RedirectContractRunnerParams`], taking borrowed `declaration` ahead of `overrides`.
#[must_use]
pub fn build_redirect_contract_runner_params<'a>(
    declaration: &'a crate::declaration::RedirectMemberDeclaration,
    overrides: RedirectContractRunnerParamsOverrides,
) -> RedirectContractRunnerParams<'a> {
    RedirectContractRunnerParams {
        declaration,
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        sample_count: overrides
            .sample_count
            .unwrap_or(DEFAULT_CONTRACT_SAMPLE_COUNT),
    }
}

/// Optional field overrides for [`build_redirect_contract_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectContractRegressionCaseOverrides {
    /// Optional replacement [`RedirectContractCheck`].
    pub check: Option<RedirectContractCheck>,
    /// Optional replacement diagnostic case label.
    pub case_label: Option<String>,
    /// Optional replacement `32`-byte deterministic seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds a valid [`RedirectContractRegressionCase`].
#[must_use]
pub fn build_redirect_contract_regression_case(
    overrides: RedirectContractRegressionCaseOverrides,
) -> RedirectContractRegressionCase {
    RedirectContractRegressionCase {
        check: overrides
            .check
            .unwrap_or(RedirectContractCheck::ForwardApplyEmission),
        case_label: overrides
            .case_label
            .unwrap_or_else(|| DEFAULT_REGRESSION_CASE_LABEL.to_owned()),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_redirect_contract_runner_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectContractRunnerPayloadOverrides {
    /// Optional replacement regression case list (defaults to empty `Vec`).
    pub regression_cases: Option<Vec<RedirectContractRegressionCase>>,
}

/// Builds a valid [`RedirectContractRunnerPayload`].
#[must_use]
pub fn build_redirect_contract_runner_payload(
    overrides: RedirectContractRunnerPayloadOverrides,
) -> RedirectContractRunnerPayload {
    RedirectContractRunnerPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_redirect_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`RedirectContractSuccessReturn`].
#[must_use]
pub fn build_redirect_contract_success_return(
    overrides: RedirectContractSuccessReturnOverrides,
) -> RedirectContractSuccessReturn {
    RedirectContractSuccessReturn {
        cases_verified: overrides
            .cases_verified
            .unwrap_or(DEFAULT_CONTRACT_CASES_VERIFIED),
    }
}

/// Optional field overrides for [`build_redirect_contract_violation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectContractViolationOverrides {
    /// Optional replacement failing [`RedirectContractCheck`].
    pub check: Option<RedirectContractCheck>,
    /// Optional replacement member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement secret-free diagnostic detail.
    pub detail: Option<String>,
}

/// Builds a valid [`RedirectContractViolation`].
#[must_use]
pub fn build_redirect_contract_violation(
    overrides: RedirectContractViolationOverrides,
) -> RedirectContractViolation {
    RedirectContractViolation {
        check: overrides
            .check
            .unwrap_or(RedirectContractCheck::ForwardApplyEmission),
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        detail: overrides
            .detail
            .unwrap_or_else(|| DEFAULT_VIOLATION_DETAIL.to_owned()),
    }
}
