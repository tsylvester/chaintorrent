//! Implementations of `ALL`, canonical spellings, boundary text admission, disposition narrowings, and operation capability projections for [`super`].

use crate::declaration::WalletOperationKind;

use super::interface::{
    PostCustodyWalletDisposition, PostCustodyWalletDispositionAdmissionReturn,
    RecoverableWalletDisposition, RecoverableWalletDispositionAdmissionReturn,
    ReplayedWalletDisposition, ReplayedWalletDispositionAdmissionReturn, WalletDisposition,
    WalletDispositionAdmissionReturn, WalletDispositionNarrowing, WalletErrorDomain,
    WalletErrorDomainAdmissionReturn, WalletErrorValidationReason, WalletFailedCapability,
    WalletFailedCapabilityAdmissionReturn, WalletRecoveryAction,
    WalletRecoveryActionAdmissionReturn,
};

fn admit_closed_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: WalletErrorDomain,
    candidate: &str,
) -> Result<T, WalletErrorValidationReason> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(WalletErrorValidationReason::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl WalletErrorDomain {
    /// All [`WalletErrorDomain`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 7] = [
        Self::Domain,
        Self::Disposition,
        Self::RecoverableDisposition,
        Self::PostCustodyDisposition,
        Self::ReplayedDisposition,
        Self::FailedCapability,
        Self::RecoveryAction,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::RecoverableDisposition => "recoverable_disposition",
            Self::PostCustodyDisposition => "post_custody_disposition",
            Self::ReplayedDisposition => "replayed_disposition",
            Self::FailedCapability => "failed_capability",
            Self::RecoveryAction => "recovery_action",
        }
    }

    /// Admits a canonical lowercase snake-case [`WalletErrorDomain`] spelling at a text boundary.
    ///
    /// # Errors
    ///
    /// Returns [`WalletErrorValidationReason::UnknownIdentifierName`] when `name` matches no variant in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> WalletErrorDomainAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for WalletErrorDomain {
    type Error = WalletErrorValidationReason;

    fn try_from(value: &str) -> WalletErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl WalletDisposition {
    /// All [`WalletDisposition`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the canonical lowercase snake-case spelling of this disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits a canonical lowercase snake-case [`WalletDisposition`] spelling at a text boundary.
    ///
    /// # Errors
    ///
    /// Returns [`WalletErrorValidationReason::UnknownIdentifierName`] when `name` matches no variant in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> WalletDispositionAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, WalletErrorDomain::Disposition, name)
    }

    /// Returns `true` when this disposition permits returning an unconsumed single-use presence ticket by move (`IW-07`).
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Partitions this disposition losslessly into [`WalletDispositionNarrowing::Recoverable`] vs [`WalletDispositionNarrowing::PostCustody`].
    #[must_use]
    pub const fn into_narrowing(self) -> WalletDispositionNarrowing {
        match self {
            Self::ValueRefusal => {
                WalletDispositionNarrowing::Recoverable(RecoverableWalletDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => WalletDispositionNarrowing::Recoverable(
                RecoverableWalletDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => WalletDispositionNarrowing::PostCustody(
                PostCustodyWalletDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => WalletDispositionNarrowing::PostCustody(
                PostCustodyWalletDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl TryFrom<&str> for WalletDisposition {
    type Error = WalletErrorValidationReason;

    fn try_from(value: &str) -> WalletDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RecoverableWalletDisposition {
    /// All [`RecoverableWalletDisposition`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the canonical lowercase snake-case spelling matching the widened [`WalletDisposition`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Admits a canonical lowercase snake-case [`RecoverableWalletDisposition`] spelling at a text boundary.
    ///
    /// # Errors
    ///
    /// Returns [`WalletErrorValidationReason::UnknownIdentifierName`] when `name` matches no variant in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> RecoverableWalletDispositionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            WalletErrorDomain::RecoverableDisposition,
            name,
        )
    }

    /// Infallibly widens this recoverable disposition into [`WalletDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> WalletDisposition {
        match self {
            Self::ValueRefusal => WalletDisposition::ValueRefusal,
            Self::PreEffectFailure => WalletDisposition::PreEffectFailure,
        }
    }
}

impl TryFrom<&str> for RecoverableWalletDisposition {
    type Error = WalletErrorValidationReason;

    fn try_from(value: &str) -> RecoverableWalletDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PostCustodyWalletDisposition {
    /// All [`PostCustodyWalletDisposition`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Returns the canonical lowercase snake-case spelling matching the widened [`WalletDisposition`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect_failure",
            Self::AmbiguousInFlight => "ambiguous_in_flight_failure",
        }
    }

    /// Admits a canonical lowercase snake-case [`PostCustodyWalletDisposition`] spelling at a text boundary.
    ///
    /// # Errors
    ///
    /// Returns [`WalletErrorValidationReason::UnknownIdentifierName`] when `name` matches no variant in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> PostCustodyWalletDispositionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            WalletErrorDomain::PostCustodyDisposition,
            name,
        )
    }

    /// Infallibly widens this post-custody disposition into [`WalletDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> WalletDisposition {
        match self {
            Self::SettledPostEffect => WalletDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => WalletDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl TryFrom<&str> for PostCustodyWalletDisposition {
    type Error = WalletErrorValidationReason;

    fn try_from(value: &str) -> PostCustodyWalletDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl ReplayedWalletDisposition {
    /// All [`ReplayedWalletDisposition`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffect];

    /// Returns the canonical lowercase snake-case spelling matching the widened [`WalletDisposition`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::SettledPostEffect => "settled_post_effect_failure",
        }
    }

    /// Admits a canonical lowercase snake-case [`ReplayedWalletDisposition`] spelling at a text boundary.
    ///
    /// # Errors
    ///
    /// Returns [`WalletErrorValidationReason::UnknownIdentifierName`] when `name` matches no variant in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> ReplayedWalletDispositionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            WalletErrorDomain::ReplayedDisposition,
            name,
        )
    }

    /// Infallibly widens this replayed disposition into [`WalletDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> WalletDisposition {
        match self {
            Self::ValueRefusal => WalletDisposition::ValueRefusal,
            Self::SettledPostEffect => WalletDisposition::SettledPostEffectFailure,
        }
    }
}

impl TryFrom<&str> for ReplayedWalletDisposition {
    type Error = WalletErrorValidationReason;

    fn try_from(value: &str) -> ReplayedWalletDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl WalletDispositionNarrowing {
    /// Infallibly widens this narrowed disposition partition back into [`WalletDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> WalletDisposition {
        match self {
            Self::Recoverable(recoverable) => recoverable.into_disposition(),
            Self::PostCustody(post_custody) => post_custody.into_disposition(),
        }
    }
}

impl WalletFailedCapability {
    /// All [`WalletFailedCapability`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::MemberDispatch,
        Self::ReceiptAndIsolationGate,
        Self::ActiveSessionInspection,
        Self::ExplicitNonceIntentSigning,
    ];

    /// Returns the canonical lowercase snake-case spelling of this capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberDispatch => "wallet_member_dispatch",
            Self::ReceiptAndIsolationGate => "wallet_receipt_and_isolation_gate",
            Self::ActiveSessionInspection => "wallet_active_session_inspection",
            Self::ExplicitNonceIntentSigning => "wallet_explicit_nonce_intent_signing",
        }
    }

    /// Admits a canonical lowercase snake-case [`WalletFailedCapability`] spelling at a text boundary.
    ///
    /// # Errors
    ///
    /// Returns [`WalletErrorValidationReason::UnknownIdentifierName`] when `name` matches no variant in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> WalletFailedCapabilityAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            WalletErrorDomain::FailedCapability,
            name,
        )
    }

    /// Projects the closed [`WalletFailedCapability`] corresponding to `operation` (`XA-04`).
    #[must_use]
    pub const fn for_operation(operation: WalletOperationKind) -> Self {
        match operation {
            WalletOperationKind::InspectActiveSession => Self::ActiveSessionInspection,
            WalletOperationKind::SignExplicitNonceIntent => Self::ExplicitNonceIntentSigning,
        }
    }
}

impl TryFrom<&str> for WalletFailedCapability {
    type Error = WalletErrorValidationReason;

    fn try_from(value: &str) -> WalletFailedCapabilityAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl WalletRecoveryAction {
    /// All [`WalletRecoveryAction`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::SelectConfiguredMember,
        Self::SwitchChainOrAccount,
        Self::RetryPromptOrSelectLocalCustody,
        Self::CorrectRequestOrAccessScope,
        Self::InspectTransportOrReconcileKey,
    ];

    /// Returns the canonical lowercase snake-case spelling of this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SelectConfiguredMember => "select_configured_member",
            Self::SwitchChainOrAccount => "switch_chain_or_account",
            Self::RetryPromptOrSelectLocalCustody => "retry_prompt_or_select_local_custody",
            Self::CorrectRequestOrAccessScope => "correct_request_or_access_scope",
            Self::InspectTransportOrReconcileKey => "inspect_transport_or_reconcile_key",
        }
    }

    /// Admits a canonical lowercase snake-case [`WalletRecoveryAction`] spelling at a text boundary.
    ///
    /// # Errors
    ///
    /// Returns [`WalletErrorValidationReason::UnknownIdentifierName`] when `name` matches no variant in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> WalletRecoveryActionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            WalletErrorDomain::RecoveryAction,
            name,
        )
    }
}

impl TryFrom<&str> for WalletRecoveryAction {
    type Error = WalletErrorValidationReason;

    fn try_from(value: &str) -> WalletRecoveryActionAdmissionReturn {
        Self::try_from_name(value)
    }
}
