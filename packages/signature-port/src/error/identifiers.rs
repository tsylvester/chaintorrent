//! Implementations of closed `signature-port/error` identifiers, boundary admissions, single-use recovery disposition gating and narrowing, and refusal/cause kind projections (`CR-03@v2`).

use super::interface::{
    InternalErrorAdmissionReturn, SignatureCauseKind, SignatureCauseKindAdmissionReturn,
    SignatureDisposition, SignatureDispositionAdmissionReturn, SignatureDispositionNarrowing,
    SignatureErrorCause, SignatureErrorDomain, SignatureErrorDomainAdmissionReturn,
    SignatureErrorValidationReason, SignaturePreEffectDisposition, SignatureRefusalDetail,
    SignatureRefusalKind, SignatureRefusalKindAdmissionReturn, SignatureSafeRecoveryAction,
    SignatureSafeRecoveryActionAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SignatureErrorDomain,
    candidate: &str,
) -> InternalErrorAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(SignatureErrorValidationReason::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_u8_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: SignatureErrorDomain,
    wire_code: u8,
) -> InternalErrorAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(SignatureErrorValidationReason::UnknownU8WireCode { domain, wire_code })
}

macro_rules! impl_try_from_str_and_u8 {
    ($ty:ty, $ret:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = SignatureErrorValidationReason;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SignatureErrorValidationReason;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl SignatureErrorDomain {
    /// Complete ordered array of all five closed [`SignatureErrorDomain`] variants.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::FailureDisposition,
        Self::RefusalKind,
        Self::CauseKind,
        Self::SafeRecoveryAction,
    ];

    /// Total canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::FailureDisposition => "failure_disposition",
            Self::RefusalKind => "refusal_kind",
            Self::CauseKind => "cause_kind",
            Self::SafeRecoveryAction => "safe_recovery_action",
        }
    }

    /// Admits boundary text into its owning [`SignatureErrorDomain`] variant.
    pub fn try_from_name(name: &str) -> SignatureErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, with `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::FailureDisposition => 2_u8,
            Self::RefusalKind => 3_u8,
            Self::CauseKind => 4_u8,
            Self::SafeRecoveryAction => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureErrorDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureErrorDomainAdmissionReturn {
        admit_by_u8_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl_try_from_str_and_u8!(SignatureErrorDomain, SignatureErrorDomainAdmissionReturn);

impl SignatureDisposition {
    /// Complete ordered array of all four closed [`SignatureDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits boundary text into its owning [`SignatureDisposition`] variant.
    pub fn try_from_name(name: &str) -> SignatureDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureErrorDomain::FailureDisposition,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`, with `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureDisposition`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureDispositionAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureErrorDomain::FailureDisposition,
            wire_code,
        )
    }

    /// Returns `true` strictly on [`Self::ValueRefusal`] and [`Self::PreEffectFailure`] where no irreversible effect has entered in-flight custody or settled.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes `self` and partitions it exhaustively into [`SignatureDispositionNarrowing`] without re-checking (`CR-03@v2`).
    #[must_use]
    pub const fn into_narrowing(self) -> SignatureDispositionNarrowing {
        match self {
            Self::ValueRefusal => SignatureDispositionNarrowing::AdmittedForSingleUseRecovery(
                SignaturePreEffectDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => SignatureDispositionNarrowing::AdmittedForSingleUseRecovery(
                SignaturePreEffectDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => {
                SignatureDispositionNarrowing::ForbidsSingleUseRecovery(
                    Self::SettledPostEffectFailure,
                )
            }
            Self::AmbiguousInFlightFailure => {
                SignatureDispositionNarrowing::ForbidsSingleUseRecovery(
                    Self::AmbiguousInFlightFailure,
                )
            }
        }
    }
}

impl_try_from_str_and_u8!(SignatureDisposition, SignatureDispositionAdmissionReturn);

impl SignaturePreEffectDisposition {
    /// Complete ordered array of both closed [`SignaturePreEffectDisposition`] variants (`CR-03@v2`).
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling for this narrowed pre-effect disposition (`CR-03@v2`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }

    /// Total widening back into [`SignatureDisposition`] (`CR-03@v2`).
    #[must_use]
    pub const fn into_disposition(self) -> SignatureDisposition {
        match self {
            Self::ValueRefusal => SignatureDisposition::ValueRefusal,
            Self::PreEffectFailure => SignatureDisposition::PreEffectFailure,
        }
    }
}

impl SignatureRefusalKind {
    /// Complete ordered array of all six closed [`SignatureRefusalKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }

    /// Admits boundary text into its owning [`SignatureRefusalKind`] variant.
    pub fn try_from_name(name: &str) -> SignatureRefusalKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureErrorDomain::RefusalKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, with `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReceiptFormRefusal => 1_u8,
            Self::UnselectedIdentifier => 2_u8,
            Self::ReplayedFailure => 3_u8,
            Self::LiveLeaseConflict => 4_u8,
            Self::KeyPayloadMismatch => 5_u8,
            Self::AlreadyClaimedSingleUseOutput => 6_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureRefusalKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureRefusalKindAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureErrorDomain::RefusalKind,
            wire_code,
        )
    }
}

impl_try_from_str_and_u8!(SignatureRefusalKind, SignatureRefusalKindAdmissionReturn);

impl SignatureCauseKind {
    /// Complete ordered array of both closed [`SignatureCauseKind`] variants.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Total canonical lowercase snake-case spelling for this cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Admits boundary text into its owning [`SignatureCauseKind`] variant.
    pub fn try_from_name(name: &str) -> SignatureCauseKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureErrorDomain::CauseKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`, with `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MemberSource => 1_u8,
            Self::RefusalDetail => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureCauseKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureCauseKindAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureErrorDomain::CauseKind,
            wire_code,
        )
    }
}

impl_try_from_str_and_u8!(SignatureCauseKind, SignatureCauseKindAdmissionReturn);

impl SignatureSafeRecoveryAction {
    /// Complete ordered array of all five closed [`SignatureSafeRecoveryAction`] variants.
    pub const ALL: [Self; 5] = [
        Self::RejectInputAndInspectCause,
        Self::RetryBeforeEffectWithRecoveredInput,
        Self::CorrectWiringOrPlanSelection,
        Self::AwaitOrReconcileInFlightLease,
        Self::InspectSettledOutcomeWithoutReplay,
    ];

    /// Total canonical lowercase snake-case spelling for this fail-closed safe recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RejectInputAndInspectCause => "reject_input_and_inspect_cause",
            Self::RetryBeforeEffectWithRecoveredInput => "retry_before_effect_with_recovered_input",
            Self::CorrectWiringOrPlanSelection => "correct_wiring_or_plan_selection",
            Self::AwaitOrReconcileInFlightLease => "await_or_reconcile_in_flight_lease",
            Self::InspectSettledOutcomeWithoutReplay => "inspect_settled_outcome_without_replay",
        }
    }

    /// Admits boundary text into its owning [`SignatureSafeRecoveryAction`] variant.
    pub fn try_from_name(name: &str) -> SignatureSafeRecoveryActionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SignatureErrorDomain::SafeRecoveryAction,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, with `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RejectInputAndInspectCause => 1_u8,
            Self::RetryBeforeEffectWithRecoveredInput => 2_u8,
            Self::CorrectWiringOrPlanSelection => 3_u8,
            Self::AwaitOrReconcileInFlightLease => 4_u8,
            Self::InspectSettledOutcomeWithoutReplay => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`SignatureSafeRecoveryAction`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> SignatureSafeRecoveryActionAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            SignatureErrorDomain::SafeRecoveryAction,
            wire_code,
        )
    }
}

impl_try_from_str_and_u8!(
    SignatureSafeRecoveryAction,
    SignatureSafeRecoveryActionAdmissionReturn
);

impl SignatureRefusalDetail {
    /// Projects the closed [`SignatureRefusalKind`] of `self` without cloning [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`].
    #[must_use]
    pub const fn kind(&self) -> SignatureRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => SignatureRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => SignatureRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => SignatureRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => SignatureRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => SignatureRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                SignatureRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl SignatureErrorCause {
    /// Projects the closed [`SignatureCauseKind`] of `self` without touching the boxed member error.
    #[must_use]
    pub const fn kind(&self) -> SignatureCauseKind {
        match self {
            Self::MemberSource(_) => SignatureCauseKind::MemberSource,
            Self::RefusalDetail(_) => SignatureCauseKind::RefusalDetail,
        }
    }
}
