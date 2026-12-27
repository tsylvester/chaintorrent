//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallOperationKind, FirewallPresenceNonce,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallRuleLabel,
    FirewallRuleLabelConstructorParamsOverrides, build_firewall_presence_nonce,
    build_firewall_rule_label,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, IdempotencyStoreRefusalKind,
    build_idempotency_store_error,
};

use super::interface::{
    WindowsFirewallComHresult, WindowsFirewallComHresultConstructorParams,
    WindowsFirewallComOperation, WindowsFirewallDeclarationFailureParams, WindowsFirewallError,
    WindowsFirewallErrorCause, WindowsFirewallErrorConstructorParams, WindowsFirewallErrorSplit,
    WindowsFirewallFailureKind, WindowsFirewallIdempotencyStoreFailureParams,
    WindowsFirewallLocalDetail, WindowsFirewallLocalDetailConstructorParams,
    WindowsFirewallPostCustodyLocalParams, WindowsFirewallPreEffectLocalParams,
    WindowsFirewallStoreOnlyFailureParams,
};

/// Default negative Win32/COM failure HRESULT (`E_ACCESSDENIED` = `0x80070005`).
const DEFAULT_COM_HRESULT_RAW: i32 = -2_147_024_891_i32;

/// Optional field overrides for [`build_windows_firewall_com_hresult_constructor_params`] and [`build_windows_firewall_com_hresult`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WindowsFirewallComHresultConstructorParamsOverrides {
    pub raw_code: Option<i32>,
}

/// Builds valid [`WindowsFirewallComHresultConstructorParams`] defaulting to `E_ACCESSDENIED` (`0x80070005`).
#[must_use]
pub fn build_windows_firewall_com_hresult_constructor_params(
    overrides: WindowsFirewallComHresultConstructorParamsOverrides,
) -> WindowsFirewallComHresultConstructorParams {
    WindowsFirewallComHresultConstructorParams {
        raw_code: overrides.raw_code.unwrap_or(DEFAULT_COM_HRESULT_RAW),
    }
}

/// Builds a validated [`WindowsFirewallComHresult`] via [`WindowsFirewallComHresult::try_new`].
#[must_use]
pub fn build_windows_firewall_com_hresult(
    overrides: WindowsFirewallComHresultConstructorParamsOverrides,
) -> WindowsFirewallComHresult {
    WindowsFirewallComHresult::try_new(build_windows_firewall_com_hresult_constructor_params(
        overrides,
    ))
    .expect("built WindowsFirewallComHresultConstructorParams satisfy try_new invariants")
}

/// Optional field overrides for [`build_windows_firewall_local_detail_constructor_params`] and [`build_windows_firewall_local_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallLocalDetailConstructorParamsOverrides {
    pub failure_kind: Option<WindowsFirewallFailureKind>,
    pub operation: Option<FirewallOperationKind>,
    pub com_operation: Option<Option<WindowsFirewallComOperation>>,
    pub hresult: Option<Option<WindowsFirewallComHresult>>,
    pub rule_label: Option<Option<FirewallRuleLabel>>,
}

/// Builds valid [`WindowsFirewallLocalDetailConstructorParams`], aligning default `com_operation` and `hresult` when `failure_kind` is `ComApiFault`.
#[must_use]
pub fn build_windows_firewall_local_detail_constructor_params(
    overrides: WindowsFirewallLocalDetailConstructorParamsOverrides,
) -> WindowsFirewallLocalDetailConstructorParams {
    let failure_kind = overrides
        .failure_kind
        .unwrap_or(WindowsFirewallFailureKind::ComApiFault);
    let com_operation = overrides.com_operation.unwrap_or_else(|| {
        if failure_kind == WindowsFirewallFailureKind::ComApiFault {
            Some(WindowsFirewallComOperation::AddRule)
        } else {
            None
        }
    });
    let hresult = overrides.hresult.unwrap_or_else(|| {
        if failure_kind == WindowsFirewallFailureKind::ComApiFault {
            Some(build_windows_firewall_com_hresult(
                WindowsFirewallComHresultConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    let rule_label = overrides.rule_label.unwrap_or_else(|| {
        Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides::default(),
        ))
    });
    WindowsFirewallLocalDetailConstructorParams {
        failure_kind,
        operation: overrides
            .operation
            .unwrap_or(FirewallOperationKind::ApplyRule),
        com_operation,
        hresult,
        rule_label,
    }
}

/// Builds a validated [`WindowsFirewallLocalDetail`] via [`WindowsFirewallLocalDetail::try_new`].
#[must_use]
pub fn build_windows_firewall_local_detail(
    overrides: WindowsFirewallLocalDetailConstructorParamsOverrides,
) -> WindowsFirewallLocalDetail {
    WindowsFirewallLocalDetail::try_new(build_windows_firewall_local_detail_constructor_params(
        overrides,
    ))
    .expect("built WindowsFirewallLocalDetailConstructorParams satisfy try_new invariants")
}

/// Optional field overrides for [`build_windows_firewall_error_cause`].
#[derive(Debug, Default)]
pub struct WindowsFirewallErrorCauseOverrides {
    pub cause: Option<WindowsFirewallErrorCause>,
}

/// Builds a valid [`WindowsFirewallErrorCause`] defaulting to a `LocalFailure` `ComApiFault`.
#[must_use]
pub fn build_windows_firewall_error_cause(
    overrides: WindowsFirewallErrorCauseOverrides,
) -> WindowsFirewallErrorCause {
    overrides.cause.unwrap_or_else(|| {
        WindowsFirewallErrorCause::LocalFailure(build_windows_firewall_local_detail(
            WindowsFirewallLocalDetailConstructorParamsOverrides::default(),
        ))
    })
}

/// Optional field overrides for [`build_windows_firewall_pre_effect_local_params`].
#[derive(Debug, Default)]
pub struct WindowsFirewallPreEffectLocalParamsOverrides {
    pub disposition: Option<FirewallPreEffectDisposition>,
    pub detail: Option<WindowsFirewallLocalDetail>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`WindowsFirewallPreEffectLocalParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_windows_firewall_pre_effect_local_params(
    overrides: WindowsFirewallPreEffectLocalParamsOverrides,
) -> WindowsFirewallPreEffectLocalParams {
    WindowsFirewallPreEffectLocalParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPreEffectDisposition::PreEffectFailure),
        detail: overrides.detail.unwrap_or_else(|| {
            build_windows_firewall_local_detail(
                WindowsFirewallLocalDetailConstructorParamsOverrides::default(),
            )
        }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_windows_firewall_post_custody_local_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallPostCustodyLocalParamsOverrides {
    pub disposition: Option<FirewallPostCustodyDisposition>,
    pub detail: Option<WindowsFirewallLocalDetail>,
}

/// Builds valid [`WindowsFirewallPostCustodyLocalParams`].
#[must_use]
pub fn build_windows_firewall_post_custody_local_params(
    overrides: WindowsFirewallPostCustodyLocalParamsOverrides,
) -> WindowsFirewallPostCustodyLocalParams {
    WindowsFirewallPostCustodyLocalParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPostCustodyDisposition::SettledPostEffectFailure),
        detail: overrides.detail.unwrap_or_else(|| {
            build_windows_firewall_local_detail(
                WindowsFirewallLocalDetailConstructorParamsOverrides {
                    failure_kind: Some(WindowsFirewallFailureKind::RuleStateDriftObserved),
                    ..WindowsFirewallLocalDetailConstructorParamsOverrides::default()
                },
            )
        }),
    }
}

/// Optional field overrides for [`build_windows_firewall_declaration_failure_params`].
#[derive(Debug, Default)]
pub struct WindowsFirewallDeclarationFailureParamsOverrides {
    pub disposition: Option<FirewallPreEffectDisposition>,
    pub error: Option<FirewallDeclarationError>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`WindowsFirewallDeclarationFailureParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_windows_firewall_declaration_failure_params(
    overrides: WindowsFirewallDeclarationFailureParamsOverrides,
) -> WindowsFirewallDeclarationFailureParams {
    WindowsFirewallDeclarationFailureParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPreEffectDisposition::ValueRefusal),
        error: overrides.error.unwrap_or(
            FirewallDeclarationError::DisabledConsentPolicyForbidsMutation {
                operation: FirewallOperationKind::ApplyRule,
            },
        ),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_windows_firewall_idempotency_store_failure_params`].
#[derive(Debug, Default)]
pub struct WindowsFirewallIdempotencyStoreFailureParamsOverrides {
    pub error: Option<IdempotencyStoreError>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`WindowsFirewallIdempotencyStoreFailureParams`], aligning default presence nonce to the selected store error disposition and refusal kind.
#[must_use]
pub fn build_windows_firewall_idempotency_store_failure_params(
    overrides: WindowsFirewallIdempotencyStoreFailureParamsOverrides,
) -> WindowsFirewallIdempotencyStoreFailureParams {
    let error = overrides.error.unwrap_or_else(|| {
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default())
    });
    let admits_presence = error.disposition().permits_single_use_recovery()
        && error.refusal_kind() != Some(IdempotencyStoreRefusalKind::ReplayedFailure);
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if admits_presence {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    WindowsFirewallIdempotencyStoreFailureParams {
        error,
        unconsumed_presence_nonce,
    }
}

/// Optional field overrides for [`build_windows_firewall_store_only_failure_params`].
#[derive(Debug, Default)]
pub struct WindowsFirewallStoreOnlyFailureParamsOverrides {
    pub error: Option<IdempotencyStoreError>,
}

/// Builds valid [`WindowsFirewallStoreOnlyFailureParams`].
#[must_use]
pub fn build_windows_firewall_store_only_failure_params(
    overrides: WindowsFirewallStoreOnlyFailureParamsOverrides,
) -> WindowsFirewallStoreOnlyFailureParams {
    WindowsFirewallStoreOnlyFailureParams {
        error: overrides.error.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default())
        }),
    }
}

fn default_admits_presence_nonce(
    disposition: FirewallDisposition,
    cause: &WindowsFirewallErrorCause,
) -> bool {
    if !disposition.admits_single_use_recovery() {
        return false;
    }
    match cause {
        WindowsFirewallErrorCause::LocalFailure(_)
        | WindowsFirewallErrorCause::FirewallDeclaration(_) => true,
        WindowsFirewallErrorCause::IdempotencyStore(store_error) => {
            store_error.refusal_kind() != Some(IdempotencyStoreRefusalKind::ReplayedFailure)
        }
    }
}

/// Optional field overrides for [`build_windows_firewall_error_constructor_params`] and [`build_windows_firewall_error`].
#[derive(Debug, Default)]
pub struct WindowsFirewallErrorConstructorParamsOverrides {
    pub disposition: Option<FirewallDisposition>,
    pub cause: Option<WindowsFirewallErrorCause>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`WindowsFirewallErrorConstructorParams`], aligning default `unconsumed_presence_nonce` to disposition and cause when omitted.
#[must_use]
pub fn build_windows_firewall_error_constructor_params(
    overrides: WindowsFirewallErrorConstructorParamsOverrides,
) -> WindowsFirewallErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(FirewallDisposition::PreEffectFailure);
    let cause = overrides.cause.unwrap_or_else(|| {
        build_windows_firewall_error_cause(WindowsFirewallErrorCauseOverrides::default())
    });
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if default_admits_presence_nonce(disposition, &cause) {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    WindowsFirewallErrorConstructorParams {
        disposition,
        cause,
        unconsumed_presence_nonce,
    }
}

/// Builds a validated [`WindowsFirewallError`] via [`WindowsFirewallError::try_new`].
#[must_use]
pub fn build_windows_firewall_error(
    overrides: WindowsFirewallErrorConstructorParamsOverrides,
) -> WindowsFirewallError {
    WindowsFirewallError::try_new(build_windows_firewall_error_constructor_params(overrides))
        .expect("built WindowsFirewallErrorConstructorParams satisfy try_new invariants")
}

/// Optional field overrides for [`build_windows_firewall_error_split`].
#[derive(Debug, Default)]
pub struct WindowsFirewallErrorSplitOverrides {
    pub error_without_presence: Option<WindowsFirewallError>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds a valid [`WindowsFirewallErrorSplit`].
#[must_use]
pub fn build_windows_firewall_error_split(
    overrides: WindowsFirewallErrorSplitOverrides,
) -> WindowsFirewallErrorSplit {
    WindowsFirewallErrorSplit {
        error_without_presence: overrides.error_without_presence.unwrap_or_else(|| {
            build_windows_firewall_error(WindowsFirewallErrorConstructorParamsOverrides {
                unconsumed_presence_nonce: Some(None),
                ..WindowsFirewallErrorConstructorParamsOverrides::default()
            })
        }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}
