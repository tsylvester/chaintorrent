//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use clock_port::declaration::{
    ClockAuthorityScope, ClockRequestForm, FreshnessWindowBoundsOverrides,
    RetryBackoffBoundsOverrides, build_freshness_window_bounds, build_retry_backoff_bounds,
};

use crate::settings::{OsClockSettings, OsClockSettingsOverrides, build_os_clock_settings};

use super::interface::{
    DeclareOsClockDeps, DeclareOsClockParams, DeclareOsClockPayload, DeclareOsClockReturn,
    NarrowOsClockAuthorityScopeParams, OsClockDeclaration,
};

fn default_accepted_forms_for_scope(scope: ClockAuthorityScope) -> BTreeSet<ClockRequestForm> {
    let freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let retry = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    match scope {
        ClockAuthorityScope::WallClockReadOnly => {
            BTreeSet::from([ClockRequestForm::WallClockSample])
        }
        ClockAuthorityScope::MonotonicReadOnly => {
            BTreeSet::from([ClockRequestForm::MonotonicSample])
        }
        ClockAuthorityScope::WallAndMonotonicReadOnly => BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            freshness,
        ]),
        ClockAuthorityScope::MonotonicReadAndWait => {
            BTreeSet::from([ClockRequestForm::MonotonicSample, retry])
        }
        ClockAuthorityScope::WallAndMonotonicReadAndWait => BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            freshness,
            retry,
        ]),
    }
}

/// Optional field overrides for [`build_declare_os_clock_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareOsClockDepsOverrides {}

/// Builds a valid fieldless [`DeclareOsClockDeps`] instance.
#[must_use]
pub const fn build_declare_os_clock_deps(
    overrides: DeclareOsClockDepsOverrides,
) -> DeclareOsClockDeps {
    let DeclareOsClockDepsOverrides {} = overrides;
    DeclareOsClockDeps {}
}

/// Optional field overrides for [`build_declare_os_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareOsClockParamsOverrides {
    /// Optional replacement admitted [`OsClockSettings`] (defaults to [`build_os_clock_settings`]).
    pub settings: Option<OsClockSettings>,
    /// Optional replacement `Option<ClockAuthorityScope>` narrowing (`Some(None)` clears narrowing; outer `None` defaults to `None`).
    pub narrowed_authority_scope: Option<Option<ClockAuthorityScope>>,
}

/// Builds valid [`DeclareOsClockParams`] composing [`build_os_clock_settings`] with no scope narrowing by default.
#[must_use]
pub fn build_declare_os_clock_params(
    overrides: DeclareOsClockParamsOverrides,
) -> DeclareOsClockParams {
    DeclareOsClockParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_os_clock_settings(OsClockSettingsOverrides::default())),
        narrowed_authority_scope: overrides.narrowed_authority_scope.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_declare_os_clock_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareOsClockPayloadOverrides {
    /// Optional replacement accepted [`ClockRequestForm`] set (defaults to wall, monotonic, and freshness forms permitted by `WallAndMonotonicReadOnly`).
    pub accepted_request_forms: Option<BTreeSet<ClockRequestForm>>,
}

/// Builds a valid [`DeclareOsClockPayload`] matching [`build_declare_os_clock_params`]'s default `WallAndMonotonicReadOnly` scope.
#[must_use]
pub fn build_declare_os_clock_payload(
    overrides: DeclareOsClockPayloadOverrides,
) -> DeclareOsClockPayload {
    DeclareOsClockPayload {
        accepted_request_forms: overrides.accepted_request_forms.unwrap_or_else(|| {
            default_accepted_forms_for_scope(ClockAuthorityScope::WallAndMonotonicReadOnly)
        }),
    }
}

/// Optional field overrides for [`build_narrow_os_clock_authority_scope_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NarrowOsClockAuthorityScopeParamsOverrides {
    /// Optional replacement target [`ClockAuthorityScope`] (defaults to [`ClockAuthorityScope::WallClockReadOnly`]).
    pub target_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement `Option<BTreeSet<ClockRequestForm>>` (`Some(None)` retains parent forms; outer `None` defaults to `Some({WallClockSample})`).
    pub accepted_request_forms: Option<Option<BTreeSet<ClockRequestForm>>>,
}

/// Builds valid [`NarrowOsClockAuthorityScopeParams`] narrowing the default declaration to [`ClockAuthorityScope::WallClockReadOnly`] and `{WallClockSample}`.
#[must_use]
pub fn build_narrow_os_clock_authority_scope_params(
    overrides: NarrowOsClockAuthorityScopeParamsOverrides,
) -> NarrowOsClockAuthorityScopeParams {
    let target_authority_scope = overrides
        .target_authority_scope
        .unwrap_or(ClockAuthorityScope::WallClockReadOnly);
    let accepted_request_forms = overrides
        .accepted_request_forms
        .unwrap_or_else(|| Some(default_accepted_forms_for_scope(target_authority_scope)));
    NarrowOsClockAuthorityScopeParams {
        target_authority_scope,
        accepted_request_forms,
    }
}

/// Optional field overrides for [`build_os_clock_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsClockDeclarationOverrides {
    /// Optional replacement admitted [`OsClockSettings`] (defaults to [`build_os_clock_settings`]).
    pub settings: Option<OsClockSettings>,
    /// Optional replacement `Option<ClockAuthorityScope>` narrowing passed to [`super::declare_os_clock`].
    pub narrowed_authority_scope: Option<Option<ClockAuthorityScope>>,
    /// Optional replacement accepted [`ClockRequestForm`] set (defaults to forms matching the effective granted scope).
    pub accepted_request_forms: Option<BTreeSet<ClockRequestForm>>,
}

/// Builds a validated [`OsClockDeclaration`] instance by routing through [`super::declare_os_clock`].
#[must_use]
pub fn build_os_clock_declaration(overrides: OsClockDeclarationOverrides) -> OsClockDeclaration {
    let deps = build_declare_os_clock_deps(DeclareOsClockDepsOverrides::default());
    let params = build_declare_os_clock_params(DeclareOsClockParamsOverrides {
        settings: overrides.settings,
        narrowed_authority_scope: overrides.narrowed_authority_scope,
    });
    let effective_scope = params
        .narrowed_authority_scope
        .unwrap_or_else(|| params.settings.authority_scope());
    let payload = build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
        accepted_request_forms: Some(
            overrides
                .accepted_request_forms
                .unwrap_or_else(|| default_accepted_forms_for_scope(effective_scope)),
        ),
    });
    super::declare_os_clock(&deps, params, payload)
        .expect("built OsClockDeclarationOverrides satisfy declare_os_clock")
}

/// Production-typed function mock implementing [`super::DeclareOsClockFn`] and returning a built default [`OsClockDeclaration`].
pub fn mock_declare_os_clock(
    _deps: &DeclareOsClockDeps,
    _params: DeclareOsClockParams,
    _payload: DeclareOsClockPayload,
) -> DeclareOsClockReturn {
    Ok(build_os_clock_declaration(
        OsClockDeclarationOverrides::default(),
    ))
}
