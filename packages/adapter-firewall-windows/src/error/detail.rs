//! Boundary constructors and projections for [`WindowsFirewallComHresult`], [`WindowsFirewallLocalDetail`], and [`WindowsFirewallErrorCause`].

use firewall_port::declaration::{
    FirewallDeclarationError, FirewallOperationKind, FirewallRuleLabel,
};
use idempotency_store_port::error::IdempotencyStoreError;

use super::interface::{
    WindowsFirewallComHresult, WindowsFirewallComHresultConstructorParams,
    WindowsFirewallComHresultReturn, WindowsFirewallComOperation, WindowsFirewallErrorCause,
    WindowsFirewallErrorCauseKind, WindowsFirewallErrorConstructionError,
    WindowsFirewallFailureKind, WindowsFirewallLocalDetail,
    WindowsFirewallLocalDetailConstructorParams, WindowsFirewallLocalDetailReturn,
};

impl WindowsFirewallComHresult {
    /// Boundary constructor enforcing `params.raw_code < 0` (the Win32 `FAILED(hr)` invariant).
    pub fn try_new(
        params: WindowsFirewallComHresultConstructorParams,
    ) -> WindowsFirewallComHresultReturn {
        if params.raw_code >= 0_i32 {
            return Err(WindowsFirewallErrorConstructionError::NonFailureHresult {
                raw_code: params.raw_code,
            });
        }
        Ok(Self {
            raw_code: params.raw_code,
        })
    }

    /// Returns the validated negative Win32/COM `HRESULT` integer.
    #[must_use]
    pub const fn raw_code(self) -> i32 {
        self.raw_code
    }
}

impl WindowsFirewallLocalDetail {
    /// Boundary constructor requiring both `com_operation` and `hresult` whenever `failure_kind == WindowsFirewallFailureKind::ComApiFault`.
    pub fn try_new(
        params: WindowsFirewallLocalDetailConstructorParams,
    ) -> WindowsFirewallLocalDetailReturn {
        if params.failure_kind == WindowsFirewallFailureKind::ComApiFault
            && (params.com_operation.is_none() || params.hresult.is_none())
        {
            return Err(
                WindowsFirewallErrorConstructionError::ComApiFaultRequiresOperationAndHresult,
            );
        }
        Ok(Self {
            failure_kind: params.failure_kind,
            operation: params.operation,
            com_operation: params.com_operation,
            hresult: params.hresult,
            rule_label: params.rule_label,
        })
    }

    /// Returns the sanitized local [`WindowsFirewallFailureKind`].
    #[must_use]
    pub const fn failure_kind(&self) -> WindowsFirewallFailureKind {
        self.failure_kind
    }

    /// Returns the [`FirewallOperationKind`] associated with this failure.
    #[must_use]
    pub const fn operation(&self) -> FirewallOperationKind {
        self.operation
    }

    /// Returns the optional Windows Defender Firewall COM/API call site.
    #[must_use]
    pub const fn com_operation(&self) -> Option<WindowsFirewallComOperation> {
        self.com_operation
    }

    /// Returns the optional sanitized negative Win32/COM `HRESULT`.
    #[must_use]
    pub const fn hresult(&self) -> Option<WindowsFirewallComHresult> {
        self.hresult
    }

    /// Borrows the optional validated [`FirewallRuleLabel`].
    #[must_use]
    pub const fn rule_label(&self) -> Option<&FirewallRuleLabel> {
        self.rule_label.as_ref()
    }
}

impl WindowsFirewallErrorCause {
    /// Classifies which cause arm `self` holds.
    #[must_use]
    pub const fn kind(&self) -> WindowsFirewallErrorCauseKind {
        match self {
            Self::LocalFailure(_) => WindowsFirewallErrorCauseKind::LocalFailure,
            Self::FirewallDeclaration(_) => WindowsFirewallErrorCauseKind::FirewallDeclaration,
            Self::IdempotencyStore(_) => WindowsFirewallErrorCauseKind::IdempotencyStore,
        }
    }

    /// Borrows the sanitized [`WindowsFirewallLocalDetail`] when `self` is `LocalFailure`.
    #[must_use]
    pub const fn local_detail(&self) -> Option<&WindowsFirewallLocalDetail> {
        match self {
            Self::LocalFailure(detail) => Some(detail),
            Self::FirewallDeclaration(_) | Self::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the upstream [`FirewallDeclarationError`] when `self` is `FirewallDeclaration`.
    #[must_use]
    pub const fn firewall_declaration_error(&self) -> Option<&FirewallDeclarationError> {
        match self {
            Self::FirewallDeclaration(error) => Some(error),
            Self::LocalFailure(_) | Self::IdempotencyStore(_) => None,
        }
    }

    /// Borrows the inner [`IdempotencyStoreError`] when `self` is `IdempotencyStore`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(error) => Some(error.as_ref()),
            Self::LocalFailure(_) | Self::FirewallDeclaration(_) => None,
        }
    }
}
