//! Reusable `test-support` `<Type>Overrides` and `build_*` builders for [`super`].

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallDomain, FirewallOperationKind, FirewallPresenceNonce,
    FirewallPresenceNonceConstructorParamsOverrides, build_firewall_presence_nonce,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorConstructorParamsOverrides, IdempotencyStoreRefusalKind,
    build_idempotency_store_error,
};

use super::interface::{
    MacosFirewallBackendSurface, MacosFirewallCause, MacosFirewallDeclarationErrorParams,
    MacosFirewallError, MacosFirewallErrorConstructorParams, MacosFirewallErrorSplit,
    MacosFirewallIdempotencyStoreErrorParams, MacosFirewallLocalCause,
    MacosFirewallPostCustodyCause, MacosFirewallPostCustodyFaultParams,
    MacosFirewallPreEffectFaultParams,
};

const DEFAULT_DEADLINE_MILLIS: u64 = 10_000_u64;
const DEFAULT_OS_STATUS_CODE: i32 = 13_i32;

const fn default_admits_presence_nonce(
    disposition: FirewallDisposition,
    cause: &MacosFirewallCause,
) -> bool {
    let disposition_admits = match disposition {
        FirewallDisposition::ValueRefusal | FirewallDisposition::PreEffectFailure => true,
        FirewallDisposition::SettledPostEffectFailure
        | FirewallDisposition::AmbiguousInFlightFailure => false,
    };
    if !disposition_admits {
        return false;
    }
    match cause {
        MacosFirewallCause::IdempotencyStoreFault(inner) => !matches!(
            inner.refusal_kind(),
            Some(IdempotencyStoreRefusalKind::ReplayedFailure)
        ),
        MacosFirewallCause::ConsentDenied { .. }
        | MacosFirewallCause::PrivilegeRequired { .. }
        | MacosFirewallCause::AnchorUnavailable { .. }
        | MacosFirewallCause::RuleConflict { .. }
        | MacosFirewallCause::CallDeadlineElapsed { .. }
        | MacosFirewallCause::BackendCommandRejected { .. }
        | MacosFirewallCause::DeclarationViolation(_) => true,
    }
}

fn default_presence_nonce() -> FirewallPresenceNonce {
    build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides::default())
}

fn default_declaration_error() -> FirewallDeclarationError {
    FirewallDeclarationError::UnknownIdentifierName {
        domain: FirewallDomain::Identifier,
        unrecognized_name: "invalid_macos_rule_target".to_owned(),
    }
}

/// Optional field overrides for [`build_macos_firewall_pre_effect_fault_params`].
#[derive(Debug, Default)]
pub struct MacosFirewallPreEffectFaultParamsOverrides {
    pub disposition: Option<FirewallPreEffectDisposition>,
    pub cause: Option<MacosFirewallLocalCause>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`MacosFirewallPreEffectFaultParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_macos_firewall_pre_effect_fault_params(
    overrides: MacosFirewallPreEffectFaultParamsOverrides,
) -> MacosFirewallPreEffectFaultParams {
    MacosFirewallPreEffectFaultParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPreEffectDisposition::PreEffectFailure),
        cause: overrides
            .cause
            .unwrap_or(MacosFirewallLocalCause::AnchorUnavailable {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                os_status_code: Some(DEFAULT_OS_STATUS_CODE),
            }),
        unconsumed_presence_nonce: overrides
            .unconsumed_presence_nonce
            .unwrap_or_else(|| Some(default_presence_nonce())),
    }
}

/// Optional field overrides for [`build_macos_firewall_post_custody_fault_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MacosFirewallPostCustodyFaultParamsOverrides {
    pub disposition: Option<FirewallPostCustodyDisposition>,
    pub cause: Option<MacosFirewallPostCustodyCause>,
}

/// Builds valid [`MacosFirewallPostCustodyFaultParams`].
#[must_use]
pub fn build_macos_firewall_post_custody_fault_params(
    overrides: MacosFirewallPostCustodyFaultParamsOverrides,
) -> MacosFirewallPostCustodyFaultParams {
    MacosFirewallPostCustodyFaultParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPostCustodyDisposition::AmbiguousInFlightFailure),
        cause: overrides
            .cause
            .unwrap_or(MacosFirewallPostCustodyCause::CallDeadlineElapsed {
                operation: FirewallOperationKind::ApplyRule,
                surface: MacosFirewallBackendSurface::PacketFilterAnchor,
                deadline_millis: DEFAULT_DEADLINE_MILLIS,
            }),
    }
}

/// Optional field overrides for [`build_macos_firewall_declaration_error_params`].
#[derive(Debug, Default)]
pub struct MacosFirewallDeclarationErrorParamsOverrides {
    pub disposition: Option<FirewallPreEffectDisposition>,
    pub error: Option<FirewallDeclarationError>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`MacosFirewallDeclarationErrorParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_macos_firewall_declaration_error_params(
    overrides: MacosFirewallDeclarationErrorParamsOverrides,
) -> MacosFirewallDeclarationErrorParams {
    MacosFirewallDeclarationErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPreEffectDisposition::ValueRefusal),
        error: overrides.error.unwrap_or_else(default_declaration_error),
        unconsumed_presence_nonce: overrides
            .unconsumed_presence_nonce
            .unwrap_or_else(|| Some(default_presence_nonce())),
    }
}

/// Optional field overrides for [`build_macos_firewall_idempotency_store_error_params`].
#[derive(Debug, Default)]
pub struct MacosFirewallIdempotencyStoreErrorParamsOverrides {
    pub error: Option<IdempotencyStoreError>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`MacosFirewallIdempotencyStoreErrorParams`], aligning default presence nonce to the store error disposition and refusal kind when omitted.
#[must_use]
pub fn build_macos_firewall_idempotency_store_error_params(
    overrides: MacosFirewallIdempotencyStoreErrorParamsOverrides,
) -> MacosFirewallIdempotencyStoreErrorParams {
    let error = overrides.error.unwrap_or_else(|| {
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            ..IdempotencyStoreErrorConstructorParamsOverrides::default()
        })
    });
    let admits_presence = matches!(
        error.disposition(),
        IdempotencyStoreDisposition::ValueRefusal | IdempotencyStoreDisposition::PreEffectFailure
    ) && !matches!(
        error.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::ReplayedFailure)
    );
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if admits_presence {
            Some(default_presence_nonce())
        } else {
            None
        }
    });
    MacosFirewallIdempotencyStoreErrorParams {
        error,
        unconsumed_presence_nonce,
    }
}

/// Optional field overrides for [`build_macos_firewall_error_constructor_params`] and [`build_macos_firewall_error`].
#[derive(Debug, Default)]
pub struct MacosFirewallErrorConstructorParamsOverrides {
    pub disposition: Option<FirewallDisposition>,
    pub cause: Option<MacosFirewallCause>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Alias for [`MacosFirewallErrorConstructorParamsOverrides`].
pub type MacosFirewallErrorOverrides = MacosFirewallErrorConstructorParamsOverrides;

/// Builds valid [`MacosFirewallErrorConstructorParams`], aligning default `unconsumed_presence_nonce` to the selected disposition and cause when omitted.
#[must_use]
pub fn build_macos_firewall_error_constructor_params(
    overrides: MacosFirewallErrorConstructorParamsOverrides,
) -> MacosFirewallErrorConstructorParams {
    let cause = overrides
        .cause
        .unwrap_or(MacosFirewallCause::AnchorUnavailable {
            operation: FirewallOperationKind::ApplyRule,
            surface: MacosFirewallBackendSurface::PacketFilterAnchor,
            os_status_code: Some(DEFAULT_OS_STATUS_CODE),
        });
    let default_disposition = match &cause {
        MacosFirewallCause::IdempotencyStoreFault(inner) => match inner.disposition() {
            IdempotencyStoreDisposition::ValueRefusal => FirewallDisposition::ValueRefusal,
            IdempotencyStoreDisposition::PreEffectFailure => FirewallDisposition::PreEffectFailure,
            IdempotencyStoreDisposition::SettledPostEffectFailure => {
                FirewallDisposition::SettledPostEffectFailure
            }
            IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                FirewallDisposition::AmbiguousInFlightFailure
            }
        },
        MacosFirewallCause::ConsentDenied { .. }
        | MacosFirewallCause::PrivilegeRequired { .. }
        | MacosFirewallCause::DeclarationViolation(_) => FirewallDisposition::ValueRefusal,
        MacosFirewallCause::AnchorUnavailable { .. }
        | MacosFirewallCause::RuleConflict { .. }
        | MacosFirewallCause::CallDeadlineElapsed { .. }
        | MacosFirewallCause::BackendCommandRejected { .. } => {
            FirewallDisposition::PreEffectFailure
        }
    };
    let disposition = overrides.disposition.unwrap_or(default_disposition);
    let unconsumed_presence_nonce = overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
        if default_admits_presence_nonce(disposition, &cause) {
            Some(default_presence_nonce())
        } else {
            None
        }
    });
    MacosFirewallErrorConstructorParams {
        disposition,
        cause,
        unconsumed_presence_nonce,
    }
}

/// Builds a validated [`MacosFirewallError`] via [`MacosFirewallError::try_new`].
#[must_use]
pub fn build_macos_firewall_error(
    overrides: MacosFirewallErrorConstructorParamsOverrides,
) -> MacosFirewallError {
    MacosFirewallError::try_new(build_macos_firewall_error_constructor_params(overrides))
        .unwrap_or_else(|_| {
            MacosFirewallError::from_pre_effect_macos_fault(
                build_macos_firewall_pre_effect_fault_params(
                    MacosFirewallPreEffectFaultParamsOverrides::default(),
                ),
            )
        })
}

/// Optional field overrides for [`build_macos_firewall_error_split`].
#[derive(Debug, Default)]
pub struct MacosFirewallErrorSplitOverrides {
    pub error_without_presence: Option<MacosFirewallError>,
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds a valid [`MacosFirewallErrorSplit`].
#[must_use]
pub fn build_macos_firewall_error_split(
    overrides: MacosFirewallErrorSplitOverrides,
) -> MacosFirewallErrorSplit {
    let error_without_presence = overrides.error_without_presence.unwrap_or_else(|| {
        build_macos_firewall_error(MacosFirewallErrorConstructorParamsOverrides {
            unconsumed_presence_nonce: Some(None),
            ..MacosFirewallErrorConstructorParamsOverrides::default()
        })
    });
    let unconsumed_presence_nonce = overrides
        .unconsumed_presence_nonce
        .unwrap_or_else(|| Some(default_presence_nonce()));
    MacosFirewallErrorSplit {
        error_without_presence,
        unconsumed_presence_nonce,
    }
}
