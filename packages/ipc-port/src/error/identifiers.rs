//! Closed-set identifier tables, canonical names, nonzero wire codes, boundary admissions, and disposition narrowing/widening implementations for [`super`].

use super::interface::{
    InternalErrorAdmissionReturn, IpcDisposition, IpcDispositionAdmissionReturn,
    IpcDispositionNarrowing, IpcErrorAdmissionError, IpcErrorDomain, IpcErrorDomainAdmissionReturn,
    IpcFailedCapability, IpcFailedCapabilityAdmissionReturn, IpcPostCustodyDisposition,
    IpcPostCustodyDispositionAdmissionReturn, IpcPreEffectDisposition,
    IpcPreEffectDispositionAdmissionReturn, IpcRecoveryAction, IpcRecoveryActionAdmissionReturn,
    IpcReplayedDispositionNarrowing, IpcSettledFailureDisposition,
    IpcSettledFailureDispositionAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: IpcErrorDomain,
    candidate: &str,
) -> InternalErrorAdmissionReturn<T> {
    for &item in all {
        if name_fn(item) == candidate {
            return Ok(item);
        }
    }
    Err(IpcErrorAdmissionError::IdentifierName { domain })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: IpcErrorDomain,
    wire_code: u8,
) -> InternalErrorAdmissionReturn<T> {
    if wire_code == 0_u8 {
        return Err(IpcErrorAdmissionError::WireCode { domain, wire_code });
    }
    for &item in all {
        if wire_fn(item) == wire_code {
            return Ok(item);
        }
    }
    Err(IpcErrorAdmissionError::WireCode { domain, wire_code })
}

macro_rules! impl_closed_set_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits exact canonical boundary text into this closed-set identifier.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a nonzero boundary `u8` wire code into this closed-set identifier.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = IpcErrorAdmissionError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = IpcErrorAdmissionError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl IpcErrorDomain {
    /// Complete ordered slice of all closed [`IpcErrorDomain`] variants (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::Domain,
        Self::Disposition,
        Self::PreEffectDisposition,
        Self::PostCustodyDisposition,
        Self::SettledFailureDisposition,
        Self::FailedCapability,
        Self::RecoveryAction,
    ];

    /// Total canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::PreEffectDisposition => "pre_effect_disposition",
            Self::PostCustodyDisposition => "post_custody_disposition",
            Self::SettledFailureDisposition => "settled_failure_disposition",
            Self::FailedCapability => "failed_capability",
            Self::RecoveryAction => "recovery_action",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::PreEffectDisposition => 3_u8,
            Self::PostCustodyDisposition => 4_u8,
            Self::SettledFailureDisposition => 5_u8,
            Self::FailedCapability => 6_u8,
            Self::RecoveryAction => 7_u8,
        }
    }
}

impl_closed_set_admissions!(
    IpcErrorDomain,
    IpcErrorDomainAdmissionReturn,
    IpcErrorDomain::Domain
);

impl IpcDisposition {
    /// Complete ordered slice of all closed [`IpcDisposition`] variants (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Returns `true` for pre-effect dispositions eligible to return unconsumed move-only boundary inputs (`ValueRefusal` and `PreEffectFailure`).
    #[must_use]
    pub const fn admits_input_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Partitions `self` in one exhaustive consuming match into pre-effect vs post-custody subsets.
    #[must_use]
    pub const fn into_narrowing(self) -> IpcDispositionNarrowing {
        match self {
            Self::ValueRefusal => {
                IpcDispositionNarrowing::PreEffect(IpcPreEffectDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => {
                IpcDispositionNarrowing::PreEffect(IpcPreEffectDisposition::PreEffectFailure)
            }
            Self::SettledPostEffectFailure => {
                IpcDispositionNarrowing::PostCustody(IpcPostCustodyDisposition::SettledPostEffect)
            }
            Self::AmbiguousInFlightFailure => {
                IpcDispositionNarrowing::PostCustody(IpcPostCustodyDisposition::AmbiguousInFlight)
            }
        }
    }

    /// Partitions `self` in one exhaustive consuming match into settled replayable failure dispositions vs unchanged non-replayable wider dispositions.
    #[must_use]
    pub const fn into_replayed_narrowing(self) -> IpcReplayedDispositionNarrowing {
        match self {
            Self::ValueRefusal => IpcReplayedDispositionNarrowing::SettledFailure(
                IpcSettledFailureDisposition::ValueRefusal,
            ),
            Self::SettledPostEffectFailure => IpcReplayedDispositionNarrowing::SettledFailure(
                IpcSettledFailureDisposition::SettledPostEffect,
            ),
            Self::PreEffectFailure | Self::AmbiguousInFlightFailure => {
                IpcReplayedDispositionNarrowing::NonReplayable(self)
            }
        }
    }
}

impl_closed_set_admissions!(
    IpcDisposition,
    IpcDispositionAdmissionReturn,
    IpcErrorDomain::Disposition
);

impl IpcPreEffectDisposition {
    /// Complete ordered slice of all closed [`IpcPreEffectDisposition`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling for this pre-effect disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
        }
    }

    /// Widens this pre-effect subset variant into its exact [`IpcDisposition`] with zero runtime checks.
    #[must_use]
    pub const fn into_disposition(self) -> IpcDisposition {
        match self {
            Self::ValueRefusal => IpcDisposition::ValueRefusal,
            Self::PreEffectFailure => IpcDisposition::PreEffectFailure,
        }
    }
}

impl_closed_set_admissions!(
    IpcPreEffectDisposition,
    IpcPreEffectDispositionAdmissionReturn,
    IpcErrorDomain::PreEffectDisposition
);

impl IpcPostCustodyDisposition {
    /// Complete ordered slice of all closed [`IpcPostCustodyDisposition`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Total canonical lowercase snake-case spelling for this post-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect",
            Self::AmbiguousInFlight => "ambiguous_in_flight",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettledPostEffect => 1_u8,
            Self::AmbiguousInFlight => 2_u8,
        }
    }

    /// Widens this post-custody subset variant into its exact [`IpcDisposition`] with zero runtime checks.
    #[must_use]
    pub const fn into_disposition(self) -> IpcDisposition {
        match self {
            Self::SettledPostEffect => IpcDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => IpcDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl_closed_set_admissions!(
    IpcPostCustodyDisposition,
    IpcPostCustodyDispositionAdmissionReturn,
    IpcErrorDomain::PostCustodyDisposition
);

impl IpcSettledFailureDisposition {
    /// Complete ordered slice of all closed [`IpcSettledFailureDisposition`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffect];

    /// Total canonical lowercase snake-case spelling for this settled-failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::SettledPostEffect => "settled_post_effect",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::SettledPostEffect => 2_u8,
        }
    }

    /// Widens this settled-failure subset variant into its exact [`IpcDisposition`] with zero runtime checks.
    #[must_use]
    pub const fn into_disposition(self) -> IpcDisposition {
        match self {
            Self::ValueRefusal => IpcDisposition::ValueRefusal,
            Self::SettledPostEffect => IpcDisposition::SettledPostEffectFailure,
        }
    }
}

impl_closed_set_admissions!(
    IpcSettledFailureDisposition,
    IpcSettledFailureDispositionAdmissionReturn,
    IpcErrorDomain::SettledFailureDisposition
);

impl IpcFailedCapability {
    /// Complete ordered slice of all closed [`IpcFailedCapability`] variants (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::FrameBoundaryValidation,
        Self::AdapterMemberSelection,
        Self::ControlPrincipalAuthentication,
        Self::CallerAuthorityIsolation,
        Self::InteractivePresenceConfirmation,
        Self::IdempotencyAndSingleUseCustody,
        Self::LocalIpcAdapterExecution,
    ];

    /// Total canonical lowercase snake-case spelling for this failed capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FrameBoundaryValidation => "frame_boundary_validation",
            Self::AdapterMemberSelection => "adapter_member_selection",
            Self::ControlPrincipalAuthentication => "control_principal_authentication",
            Self::CallerAuthorityIsolation => "caller_authority_isolation",
            Self::InteractivePresenceConfirmation => "interactive_presence_confirmation",
            Self::IdempotencyAndSingleUseCustody => "idempotency_and_single_use_custody",
            Self::LocalIpcAdapterExecution => "local_ipc_adapter_execution",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FrameBoundaryValidation => 1_u8,
            Self::AdapterMemberSelection => 2_u8,
            Self::ControlPrincipalAuthentication => 3_u8,
            Self::CallerAuthorityIsolation => 4_u8,
            Self::InteractivePresenceConfirmation => 5_u8,
            Self::IdempotencyAndSingleUseCustody => 6_u8,
            Self::LocalIpcAdapterExecution => 7_u8,
        }
    }
}

impl_closed_set_admissions!(
    IpcFailedCapability,
    IpcFailedCapabilityAdmissionReturn,
    IpcErrorDomain::FailedCapability
);

impl IpcRecoveryAction {
    /// Complete ordered slice of all closed [`IpcRecoveryAction`] variants (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::SendValidBoundedIpcFrame,
        Self::SelectConfiguredPlatformIpcAdapter,
        Self::AuthenticateAsInstallingControlPrincipal,
        Self::InvokePermittedOperationForCallerTier,
        Self::ConfirmOnDaemonOwnedPresenceSurface,
        Self::ReconcileOrIssueFreshIdempotencyKey,
        Self::VerifyLocalDaemonEndpointAndRetry,
    ];

    /// Total canonical lowercase snake-case spelling for this safe recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SendValidBoundedIpcFrame => "send_valid_bounded_ipc_frame",
            Self::SelectConfiguredPlatformIpcAdapter => "select_configured_platform_ipc_adapter",
            Self::AuthenticateAsInstallingControlPrincipal => {
                "authenticate_as_installing_control_principal"
            }
            Self::InvokePermittedOperationForCallerTier => {
                "invoke_permitted_operation_for_caller_tier"
            }
            Self::ConfirmOnDaemonOwnedPresenceSurface => "confirm_on_daemon_owned_presence_surface",
            Self::ReconcileOrIssueFreshIdempotencyKey => "reconcile_or_issue_fresh_idempotency_key",
            Self::VerifyLocalDaemonEndpointAndRetry => "verify_local_daemon_endpoint_and_retry",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SendValidBoundedIpcFrame => 1_u8,
            Self::SelectConfiguredPlatformIpcAdapter => 2_u8,
            Self::AuthenticateAsInstallingControlPrincipal => 3_u8,
            Self::InvokePermittedOperationForCallerTier => 4_u8,
            Self::ConfirmOnDaemonOwnedPresenceSurface => 5_u8,
            Self::ReconcileOrIssueFreshIdempotencyKey => 6_u8,
            Self::VerifyLocalDaemonEndpointAndRetry => 7_u8,
        }
    }
}

impl_closed_set_admissions!(
    IpcRecoveryAction,
    IpcRecoveryActionAdmissionReturn,
    IpcErrorDomain::RecoveryAction
);
