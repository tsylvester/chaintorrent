//! Closed-set identifier `ALL` arrays, canonical snake-case spellings, nonzero `u8` wire codes, boundary admissions, and disposition/refusal-detail narrowings for [`super`].

use super::interface::{
    InternalErrorIdentifierAdmissionReturn, NonRecoveryPlatformPathsDisposition,
    NonReplayPlatformPathsRefusalDetail, PlatformPathsDisposition,
    PlatformPathsDispositionAdmissionReturn, PlatformPathsDispositionNarrowing,
    PlatformPathsErrorAdmissionError, PlatformPathsErrorDomain,
    PlatformPathsErrorDomainAdmissionReturn, PlatformPathsFailedCapability,
    PlatformPathsFailedCapabilityAdmissionReturn, PlatformPathsRecoveryAction,
    PlatformPathsRecoveryActionAdmissionReturn, PlatformPathsRefusalDetail,
    PlatformPathsRefusalDetailNarrowing, PreEffectPlatformPathsDisposition,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PlatformPathsErrorDomain,
    candidate: &str,
) -> InternalErrorIdentifierAdmissionReturn<T> {
    for &member in all {
        if name_fn(member) == candidate {
            return Ok(member);
        }
    }
    Err(PlatformPathsErrorAdmissionError::UnrecognizedIdentifierName { domain })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
    domain: PlatformPathsErrorDomain,
    wire_code: u8,
) -> InternalErrorIdentifierAdmissionReturn<T> {
    for &member in all {
        if wire_code_fn(member) == wire_code {
            return Ok(member);
        }
    }
    Err(PlatformPathsErrorAdmissionError::OutOfRangeWireCode { domain, wire_code })
}

impl PlatformPathsErrorDomain {
    /// Complete ordered array of all four [`PlatformPathsErrorDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ErrorDomain,
        Self::Disposition,
        Self::FailedCapability,
        Self::RecoveryAction,
    ];

    /// Returns the canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ErrorDomain => "error_domain",
            Self::Disposition => "disposition",
            Self::FailedCapability => "failed_capability",
            Self::RecoveryAction => "recovery_action",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this error domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ErrorDomain => 1_u8,
            Self::Disposition => 2_u8,
            Self::FailedCapability => 3_u8,
            Self::RecoveryAction => 4_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsErrorDomain`].
    pub fn try_from_name(name: &str) -> PlatformPathsErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::ErrorDomain, name)
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsErrorDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsErrorDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::ErrorDomain, wire_code)
    }
}

impl TryFrom<&str> for PlatformPathsErrorDomain {
    type Error = PlatformPathsErrorAdmissionError;

    fn try_from(value: &str) -> PlatformPathsErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsErrorDomain {
    type Error = PlatformPathsErrorAdmissionError;

    fn try_from(value: u8) -> PlatformPathsErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsDisposition {
    /// Complete ordered array of all four [`PlatformPathsDisposition`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this failure disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsDisposition`].
    pub fn try_from_name(name: &str) -> PlatformPathsDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsErrorDomain::Disposition,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsDisposition`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsDispositionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsErrorDomain::Disposition,
            wire_code,
        )
    }

    /// Returns `true` if and only if this disposition admits pre-effect single-use input recovery.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Exhaustively narrows this disposition into either [`PreEffectPlatformPathsDisposition`] or [`NonRecoveryPlatformPathsDisposition`].
    #[must_use]
    pub const fn into_narrowing(self) -> PlatformPathsDispositionNarrowing {
        match self {
            Self::ValueRefusal => PlatformPathsDispositionNarrowing::PreEffect(
                PreEffectPlatformPathsDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => PlatformPathsDispositionNarrowing::PreEffect(
                PreEffectPlatformPathsDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => PlatformPathsDispositionNarrowing::NonRecovery(
                NonRecoveryPlatformPathsDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => PlatformPathsDispositionNarrowing::NonRecovery(
                NonRecoveryPlatformPathsDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl TryFrom<&str> for PlatformPathsDisposition {
    type Error = PlatformPathsErrorAdmissionError;

    fn try_from(value: &str) -> PlatformPathsDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsDisposition {
    type Error = PlatformPathsErrorAdmissionError;

    fn try_from(value: u8) -> PlatformPathsDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PreEffectPlatformPathsDisposition {
    /// Complete ordered array of both [`PreEffectPlatformPathsDisposition`] variants in strictly ascending `Ord` and widened disposition order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Widens this pre-effect disposition back to [`PlatformPathsDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> PlatformPathsDisposition {
        match self {
            Self::ValueRefusal => PlatformPathsDisposition::ValueRefusal,
            Self::PreEffectFailure => PlatformPathsDisposition::PreEffectFailure,
        }
    }

    /// Returns the canonical lowercase snake-case spelling by delegating to [`PlatformPathsDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl NonRecoveryPlatformPathsDisposition {
    /// Complete ordered array of both [`NonRecoveryPlatformPathsDisposition`] variants in strictly ascending `Ord` and widened disposition order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Widens this non-recovery disposition back to [`PlatformPathsDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> PlatformPathsDisposition {
        match self {
            Self::SettledPostEffect => PlatformPathsDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => PlatformPathsDisposition::AmbiguousInFlightFailure,
        }
    }

    /// Returns the canonical lowercase snake-case spelling by delegating to [`PlatformPathsDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl PlatformPathsFailedCapability {
    /// Complete ordered array of all five [`PlatformPathsFailedCapability`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::AdapterSelectionAndHostDetection,
        Self::HolderPrincipalScope,
        Self::StoreRootDirectoryLayout,
        Self::OsDirectoryDiscoveryBoundary,
        Self::ExecutionIdempotencyGuard,
    ];

    /// Returns the canonical lowercase snake-case spelling for this failed capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdapterSelectionAndHostDetection => "adapter_selection_and_host_detection",
            Self::HolderPrincipalScope => "holder_principal_scope",
            Self::StoreRootDirectoryLayout => "store_root_directory_layout",
            Self::OsDirectoryDiscoveryBoundary => "os_directory_discovery_boundary",
            Self::ExecutionIdempotencyGuard => "execution_idempotency_guard",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this failed capability.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AdapterSelectionAndHostDetection => 1_u8,
            Self::HolderPrincipalScope => 2_u8,
            Self::StoreRootDirectoryLayout => 3_u8,
            Self::OsDirectoryDiscoveryBoundary => 4_u8,
            Self::ExecutionIdempotencyGuard => 5_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsFailedCapability`].
    pub fn try_from_name(name: &str) -> PlatformPathsFailedCapabilityAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsErrorDomain::FailedCapability,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsFailedCapability`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsFailedCapabilityAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsErrorDomain::FailedCapability,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsFailedCapability {
    type Error = PlatformPathsErrorAdmissionError;

    fn try_from(value: &str) -> PlatformPathsFailedCapabilityAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsFailedCapability {
    type Error = PlatformPathsErrorAdmissionError;

    fn try_from(value: u8) -> PlatformPathsFailedCapabilityAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsRecoveryAction {
    /// Complete ordered array of all five [`PlatformPathsRecoveryAction`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::SelectSupportedPlatformMember,
        Self::VerifyHolderPrincipalPermissions,
        Self::ConfigureDistinctBoundedStoreRoots,
        Self::RetryDiscoveryOrRunRepair,
        Self::InspectExecutionStateWithFreshKey,
    ];

    /// Returns the canonical lowercase snake-case spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SelectSupportedPlatformMember => "select_supported_platform_member",
            Self::VerifyHolderPrincipalPermissions => "verify_holder_principal_permissions",
            Self::ConfigureDistinctBoundedStoreRoots => "configure_distinct_bounded_store_roots",
            Self::RetryDiscoveryOrRunRepair => "retry_discovery_or_run_repair",
            Self::InspectExecutionStateWithFreshKey => "inspect_execution_state_with_fresh_key",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this recovery action.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SelectSupportedPlatformMember => 1_u8,
            Self::VerifyHolderPrincipalPermissions => 2_u8,
            Self::ConfigureDistinctBoundedStoreRoots => 3_u8,
            Self::RetryDiscoveryOrRunRepair => 4_u8,
            Self::InspectExecutionStateWithFreshKey => 5_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsRecoveryAction`].
    pub fn try_from_name(name: &str) -> PlatformPathsRecoveryActionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsErrorDomain::RecoveryAction,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsRecoveryAction`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsRecoveryActionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsErrorDomain::RecoveryAction,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsRecoveryAction {
    type Error = PlatformPathsErrorAdmissionError;

    fn try_from(value: &str) -> PlatformPathsRecoveryActionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsRecoveryAction {
    type Error = PlatformPathsErrorAdmissionError;

    fn try_from(value: u8) -> PlatformPathsRecoveryActionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsRefusalDetail {
    /// Exhaustively narrows this refusal detail into [`NonReplayPlatformPathsRefusalDetail`] or isolates [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`].
    #[must_use]
    pub fn into_narrowing(self) -> PlatformPathsRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                PlatformPathsRefusalDetailNarrowing::NonReplay(
                    NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot },
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                PlatformPathsRefusalDetailNarrowing::NonReplay(
                    NonReplayPlatformPathsRefusalDetail::UnselectedIdentifier { identifier },
                )
            }
            Self::ReplayedFailure { outcome } => {
                PlatformPathsRefusalDetailNarrowing::ReplayedFailure(outcome)
            }
            Self::LiveLeaseConflict => PlatformPathsRefusalDetailNarrowing::NonReplay(
                NonReplayPlatformPathsRefusalDetail::LiveLeaseConflict,
            ),
            Self::KeyPayloadMismatch => PlatformPathsRefusalDetailNarrowing::NonReplay(
                NonReplayPlatformPathsRefusalDetail::KeyPayloadMismatch,
            ),
            Self::AlreadyClaimedSingleUseOutput => PlatformPathsRefusalDetailNarrowing::NonReplay(
                NonReplayPlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
        }
    }
}

impl NonReplayPlatformPathsRefusalDetail {
    /// Widens this non-replay refusal detail back into [`PlatformPathsRefusalDetail`].
    #[must_use]
    pub const fn into_refusal_detail(self) -> PlatformPathsRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                PlatformPathsRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => PlatformPathsRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => PlatformPathsRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                PlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}
