//! Reusable `test-support` `Option`-override builders for [`super`], sourcing valid defaults from [`firewall_port::declaration`] and [`idempotency_store_port::error`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallDomain, FirewallIdentifier,
    FirewallOperationKind, FirewallPresenceNonce, FirewallPresenceNonceConstructorParamsOverrides,
    build_firewall_presence_nonce,
};
use firewall_port::error::{
    FirewallDisposition, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
    FirewallRecoveryAction,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, IdempotencyStoreRefusalKind,
    build_idempotency_store_error,
};

use crate::declaration::{LINUX_FIREWALL_IDENTIFIER, LinuxFirewallDeclarationError};

use super::interface::{
    LinuxFirewallBackendKind, LinuxFirewallDeclarationRefusalParams, LinuxFirewallError,
    LinuxFirewallErrorSplit, LinuxFirewallErrorSummary, LinuxFirewallFailureKind,
    LinuxFirewallIdempotencyStoreErrorParams, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
    LinuxFirewallOsFailureCategory, LinuxFirewallPortDeclarationRefusalParams,
    LinuxFirewallPostCustodyOsFailureKind, LinuxFirewallPostCustodyOsFailureParams,
    LinuxFirewallPreEffectOsFailureKind, LinuxFirewallPreEffectOsFailureParams,
};

const DEFAULT_OS_ERRNO: i32 = 13_i32;

/// Optional field overrides for [`build_linux_firewall_os_detail_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LinuxFirewallOsDetailParamsOverrides {
    /// Optional override for `backend`.
    pub backend: Option<LinuxFirewallBackendKind>,
    /// Optional override for `operation`.
    pub operation: Option<FirewallOperationKind>,
    /// Optional override for `category`.
    pub category: Option<LinuxFirewallOsFailureCategory>,
    /// Optional override for `os_errno`.
    pub os_errno: Option<Option<i32>>,
    /// Optional override for `exit_status`.
    pub exit_status: Option<Option<i32>>,
}

/// Builds valid [`LinuxFirewallOsDetailParams`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_os_detail_params(
    overrides: LinuxFirewallOsDetailParamsOverrides,
) -> LinuxFirewallOsDetailParams {
    LinuxFirewallOsDetailParams {
        backend: overrides
            .backend
            .unwrap_or(LinuxFirewallBackendKind::Nftables),
        operation: overrides
            .operation
            .unwrap_or(FirewallOperationKind::ApplyRule),
        category: overrides
            .category
            .unwrap_or(LinuxFirewallOsFailureCategory::PolkitConsentRefused),
        os_errno: overrides.os_errno.unwrap_or(Some(DEFAULT_OS_ERRNO)),
        exit_status: overrides.exit_status.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_linux_firewall_os_detail`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LinuxFirewallOsDetailOverrides {
    /// Optional override for `backend`.
    pub backend: Option<LinuxFirewallBackendKind>,
    /// Optional override for `operation`.
    pub operation: Option<FirewallOperationKind>,
    /// Optional override for `category`.
    pub category: Option<LinuxFirewallOsFailureCategory>,
    /// Optional override for `os_errno`.
    pub os_errno: Option<Option<i32>>,
    /// Optional override for `exit_status`.
    pub exit_status: Option<Option<i32>>,
}

/// Builds a valid [`LinuxFirewallOsDetail`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_os_detail(
    overrides: LinuxFirewallOsDetailOverrides,
) -> LinuxFirewallOsDetail {
    LinuxFirewallOsDetail::from_parts(build_linux_firewall_os_detail_params(
        LinuxFirewallOsDetailParamsOverrides {
            backend: overrides.backend,
            operation: overrides.operation,
            category: overrides.category,
            os_errno: overrides.os_errno,
            exit_status: overrides.exit_status,
        },
    ))
}

/// Optional field overrides for [`build_linux_firewall_declaration_refusal_params`].
#[derive(Debug, Default)]
pub struct LinuxFirewallDeclarationRefusalParamsOverrides {
    /// Optional override for `error`.
    pub error: Option<LinuxFirewallDeclarationError>,
    /// Optional override for `unconsumed_presence_nonce`.
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`LinuxFirewallDeclarationRefusalParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_linux_firewall_declaration_refusal_params(
    overrides: LinuxFirewallDeclarationRefusalParamsOverrides,
) -> LinuxFirewallDeclarationRefusalParams {
    LinuxFirewallDeclarationRefusalParams {
        error: overrides
            .error
            .unwrap_or(LinuxFirewallDeclarationError::RuleFormNotAccepted {
                operation: FirewallOperationKind::ApplyRule,
                platform: FirewallIdentifier::Linux,
            }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_port_declaration_refusal_params`].
#[derive(Debug, Default)]
pub struct LinuxFirewallPortDeclarationRefusalParamsOverrides {
    /// Optional override for `error`.
    pub error: Option<FirewallDeclarationError>,
    /// Optional override for `unconsumed_presence_nonce`.
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`LinuxFirewallPortDeclarationRefusalParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_linux_firewall_port_declaration_refusal_params(
    overrides: LinuxFirewallPortDeclarationRefusalParamsOverrides,
) -> LinuxFirewallPortDeclarationRefusalParams {
    LinuxFirewallPortDeclarationRefusalParams {
        error: overrides
            .error
            .unwrap_or_else(|| FirewallDeclarationError::UnknownIdentifierName {
                domain: FirewallDomain::Identifier,
                unrecognized_name: "unsupported_platform".to_owned(),
            }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_idempotency_store_error_params`].
#[derive(Debug, Default)]
pub struct LinuxFirewallIdempotencyStoreErrorParamsOverrides {
    /// Optional override for `error`.
    pub error: Option<IdempotencyStoreError>,
    /// Optional override for `unconsumed_presence_nonce`.
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`LinuxFirewallIdempotencyStoreErrorParams`] carrying a pre-effect store error and an unconsumed presence nonce by default.
#[must_use]
pub fn build_linux_firewall_idempotency_store_error_params(
    overrides: LinuxFirewallIdempotencyStoreErrorParamsOverrides,
) -> LinuxFirewallIdempotencyStoreErrorParams {
    LinuxFirewallIdempotencyStoreErrorParams {
        error: overrides.error.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default())
        }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_pre_effect_os_failure_params`].
#[derive(Debug, Default)]
pub struct LinuxFirewallPreEffectOsFailureParamsOverrides {
    /// Optional override for `disposition`.
    pub disposition: Option<FirewallPreEffectDisposition>,
    /// Optional override for `failure_kind`.
    pub failure_kind: Option<LinuxFirewallPreEffectOsFailureKind>,
    /// Optional override for `detail`.
    pub detail: Option<LinuxFirewallOsDetail>,
    /// Optional override for `unconsumed_presence_nonce`.
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`LinuxFirewallPreEffectOsFailureParams`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_linux_firewall_pre_effect_os_failure_params(
    overrides: LinuxFirewallPreEffectOsFailureParamsOverrides,
) -> LinuxFirewallPreEffectOsFailureParams {
    LinuxFirewallPreEffectOsFailureParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPreEffectDisposition::PreEffectFailure),
        failure_kind: overrides
            .failure_kind
            .unwrap_or(LinuxFirewallPreEffectOsFailureKind::ConsentDenied),
        detail: overrides.detail.unwrap_or_else(|| {
            build_linux_firewall_os_detail(LinuxFirewallOsDetailOverrides::default())
        }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_post_custody_os_failure_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LinuxFirewallPostCustodyOsFailureParamsOverrides {
    /// Optional override for `disposition`.
    pub disposition: Option<FirewallPostCustodyDisposition>,
    /// Optional override for `failure_kind`.
    pub failure_kind: Option<LinuxFirewallPostCustodyOsFailureKind>,
    /// Optional override for `detail`.
    pub detail: Option<LinuxFirewallOsDetail>,
}

/// Builds valid [`LinuxFirewallPostCustodyOsFailureParams`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_post_custody_os_failure_params(
    overrides: LinuxFirewallPostCustodyOsFailureParamsOverrides,
) -> LinuxFirewallPostCustodyOsFailureParams {
    LinuxFirewallPostCustodyOsFailureParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirewallPostCustodyDisposition::AmbiguousInFlightFailure),
        failure_kind: overrides
            .failure_kind
            .unwrap_or(LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous),
        detail: overrides.detail.unwrap_or_else(|| {
            build_linux_firewall_os_detail(LinuxFirewallOsDetailOverrides {
                category: Some(LinuxFirewallOsFailureCategory::PostMutationVerificationUncertain),
                ..LinuxFirewallOsDetailOverrides::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_error_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LinuxFirewallErrorSummaryOverrides {
    /// Optional override for `member_identifier`.
    pub member_identifier: Option<FirewallIdentifier>,
    /// Optional override for `disposition`.
    pub disposition: Option<FirewallDisposition>,
    /// Optional override for `failure_kind`.
    pub failure_kind: Option<LinuxFirewallFailureKind>,
    /// Optional override for `recovery_action`.
    pub recovery_action: Option<FirewallRecoveryAction>,
    /// Optional override for `os_detail`.
    pub os_detail: Option<Option<LinuxFirewallOsDetail>>,
    /// Optional override for `store_operation_kind`.
    pub store_operation_kind: Option<Option<IdempotencyStoreOperationKind>>,
    /// Optional override for `store_refusal_kind`.
    pub store_refusal_kind: Option<Option<IdempotencyStoreRefusalKind>>,
    /// Optional override for `store_observed_fact_kind`.
    pub store_observed_fact_kind: Option<Option<ObservedSettlementFactKind>>,
    /// Optional override for `unconsumed_presence_form`.
    pub unconsumed_presence_form: Option<Option<FirewallActivePresenceForm>>,
}

/// Builds a valid [`LinuxFirewallErrorSummary`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_error_summary(
    overrides: LinuxFirewallErrorSummaryOverrides,
) -> LinuxFirewallErrorSummary {
    LinuxFirewallErrorSummary {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(LINUX_FIREWALL_IDENTIFIER),
        disposition: overrides
            .disposition
            .unwrap_or(FirewallDisposition::PreEffectFailure),
        failure_kind: overrides
            .failure_kind
            .unwrap_or(LinuxFirewallFailureKind::ConsentDenied),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs),
        os_detail: overrides.os_detail.unwrap_or_else(|| {
            Some(build_linux_firewall_os_detail(
                LinuxFirewallOsDetailOverrides::default(),
            ))
        }),
        store_operation_kind: overrides.store_operation_kind.unwrap_or(None),
        store_refusal_kind: overrides.store_refusal_kind.unwrap_or(None),
        store_observed_fact_kind: overrides.store_observed_fact_kind.unwrap_or(None),
        unconsumed_presence_form: overrides
            .unconsumed_presence_form
            .unwrap_or(Some(FirewallActivePresenceForm::SingleUsePresenceNonce32)),
    }
}

/// Optional field overrides for [`build_linux_firewall_error`].
#[derive(Debug, Default)]
pub struct LinuxFirewallErrorOverrides {
    /// Optional override for `disposition`.
    pub disposition: Option<FirewallPreEffectDisposition>,
    /// Optional override for `failure_kind`.
    pub failure_kind: Option<LinuxFirewallPreEffectOsFailureKind>,
    /// Optional override for `detail`.
    pub detail: Option<LinuxFirewallOsDetail>,
    /// Optional override for `unconsumed_presence_nonce`.
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds a valid pre-effect [`LinuxFirewallError`] carrying an unconsumed presence nonce by default.
#[must_use]
pub fn build_linux_firewall_error(overrides: LinuxFirewallErrorOverrides) -> LinuxFirewallError {
    LinuxFirewallError::from_pre_effect_os_failure(
        build_linux_firewall_pre_effect_os_failure_params(
            LinuxFirewallPreEffectOsFailureParamsOverrides {
                disposition: overrides.disposition,
                failure_kind: overrides.failure_kind,
                detail: overrides.detail,
                unconsumed_presence_nonce: overrides.unconsumed_presence_nonce,
            },
        ),
    )
}

/// Optional field overrides for [`build_linux_firewall_error_split`].
#[derive(Debug, Default)]
pub struct LinuxFirewallErrorSplitOverrides {
    /// Optional override for `error_without_nonce`.
    pub error_without_nonce: Option<LinuxFirewallError>,
    /// Optional override for `unconsumed_presence_nonce`.
    pub unconsumed_presence_nonce: Option<Option<FirewallPresenceNonce>>,
}

/// Builds a valid [`LinuxFirewallErrorSplit`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_error_split(
    overrides: LinuxFirewallErrorSplitOverrides,
) -> LinuxFirewallErrorSplit {
    LinuxFirewallErrorSplit {
        error_without_nonce: overrides.error_without_nonce.unwrap_or_else(|| {
            build_linux_firewall_error(LinuxFirewallErrorOverrides {
                unconsumed_presence_nonce: Some(None),
                ..LinuxFirewallErrorOverrides::default()
            })
        }),
        unconsumed_presence_nonce: overrides.unconsumed_presence_nonce.unwrap_or_else(|| {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        }),
    }
}
