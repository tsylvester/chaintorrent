//! Test-support `Option`-override builders, standalone function mock, and convenience declaration builder for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{LifecycleMemberDeclaration, LifecycleMemberDeclarationParams};

use crate::settings::{
    SCHEDULED_TASK_HOST_PLATFORM, SCHEDULED_TASK_LIFECYCLE_IDENTIFIER,
    ScheduledTaskLifecycleSettings, ScheduledTaskSettingsDocumentOverrides,
    build_scheduled_task_lifecycle_settings,
};

use super::declare_scheduled_task_lifecycle;
use super::interface::{
    SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS, SCHEDULED_TASK_FINALITY_PROFILE,
    SCHEDULED_TASK_LOCK_ADMISSION, SCHEDULED_TASK_PRINCIPAL_ADMISSION,
    SCHEDULED_TASK_PRIVILEGE_ADMISSION, ScheduledTaskDeclarationDeps,
    ScheduledTaskDeclarationParams, ScheduledTaskDeclarationPayload,
    ScheduledTaskDeclarationReturn,
};

/// Fieldless test-support override struct for [`build_scheduled_task_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskDeclarationDepsOverrides {}

/// Builds a [`ScheduledTaskDeclarationDeps`] value from overrides.
#[must_use]
pub const fn build_scheduled_task_declaration_deps(
    _overrides: ScheduledTaskDeclarationDepsOverrides,
) -> ScheduledTaskDeclarationDeps {
    ScheduledTaskDeclarationDeps {}
}

/// Fieldless test-support override struct for [`build_scheduled_task_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskDeclarationParamsOverrides {}

/// Builds a [`ScheduledTaskDeclarationParams`] value from overrides.
#[must_use]
pub const fn build_scheduled_task_declaration_params(
    _overrides: ScheduledTaskDeclarationParamsOverrides,
) -> ScheduledTaskDeclarationParams {
    ScheduledTaskDeclarationParams {}
}

/// Test-support override struct for [`build_scheduled_task_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskDeclarationPayloadOverrides {
    /// Optional replacement admitted [`ScheduledTaskLifecycleSettings`].
    pub settings: Option<ScheduledTaskLifecycleSettings>,
}

/// Builds a [`ScheduledTaskDeclarationPayload`], defaulting `settings` via [`build_scheduled_task_lifecycle_settings`].
#[must_use]
pub fn build_scheduled_task_declaration_payload(
    overrides: ScheduledTaskDeclarationPayloadOverrides,
) -> ScheduledTaskDeclarationPayload {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_scheduled_task_lifecycle_settings(ScheduledTaskSettingsDocumentOverrides::default())
    });
    ScheduledTaskDeclarationPayload { settings }
}

/// Standalone function mock matching [`super::ScheduledTaskDeclarationFn`], returning the static [`LifecycleMemberDeclaration`] without external I/O.
#[must_use]
pub fn mock_declare_scheduled_task_lifecycle(
    _deps: &ScheduledTaskDeclarationDeps,
    _params: ScheduledTaskDeclarationParams,
    _payload: ScheduledTaskDeclarationPayload,
) -> ScheduledTaskDeclarationReturn {
    LifecycleMemberDeclaration::new(LifecycleMemberDeclarationParams {
        identifier: SCHEDULED_TASK_LIFECYCLE_IDENTIFIER,
        host_platform: SCHEDULED_TASK_HOST_PLATFORM,
        privilege_admission: SCHEDULED_TASK_PRIVILEGE_ADMISSION,
        lock_admission: SCHEDULED_TASK_LOCK_ADMISSION,
        principal_admission: SCHEDULED_TASK_PRINCIPAL_ADMISSION,
        finality_profile: SCHEDULED_TASK_FINALITY_PROFILE,
        crash_repeating_primary_mutations: BTreeSet::from(SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS),
    })
}

/// Convenience builder returning the static Windows Task Scheduler [`LifecycleMemberDeclaration`] via [`declare_scheduled_task_lifecycle`].
#[must_use]
pub fn build_scheduled_task_member_declaration() -> LifecycleMemberDeclaration {
    let deps =
        build_scheduled_task_declaration_deps(ScheduledTaskDeclarationDepsOverrides::default());
    let params =
        build_scheduled_task_declaration_params(ScheduledTaskDeclarationParamsOverrides::default());
    let payload = build_scheduled_task_declaration_payload(
        ScheduledTaskDeclarationPayloadOverrides::default(),
    );
    declare_scheduled_task_lifecycle(&deps, params, payload)
}
