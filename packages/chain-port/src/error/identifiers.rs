//! Wire-coded closed identifier admissions, [`ChainDisposition`] and [`ChainRefusalKind`] policy matrices, [`ChainReceiptSlot`] projections, narrowed subset projections, and safe-recovery mappings for [`super`].

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use crate::declaration::ChainInputSlot;

use super::interface::{
    BaseAdmittedReleaseForm, ChainDisposition, ChainDispositionAdmissionReturn, ChainErrorDomain,
    ChainErrorDomainAdmissionError, ChainErrorDomainAdmissionReturn, ChainPostEffectDisposition,
    ChainPreEffectDisposition, ChainQuorumFailureKind, ChainQuorumFailureKindAdmissionReturn,
    ChainReceiptSlot, ChainReceiptSlotKind, ChainReceiptSlotKindAdmissionReturn, ChainRefusalKind,
    ChainRefusalKindAdmissionReturn, ChainReplayDisposition, ChainSafeRecoveryAction,
    ChainSafeRecoveryActionAdmissionReturn, ChainSingleUseInputSlot, ServiceDeclarationFailureKind,
    ServiceDeclarationFailureKindAdmissionReturn,
};
use super::interface_chain_error::InternalDomainAdmissionReturn;

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ChainErrorDomain,
    name: &str,
) -> InternalDomainAdmissionReturn<T> {
    for candidate in all {
        if name_fn(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(ChainErrorDomainAdmissionError::UnknownIdentifierName { domain })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: ChainErrorDomain,
    wire_code: u8,
) -> InternalDomainAdmissionReturn<T> {
    for candidate in all {
        if code_fn(*candidate) == wire_code {
            return Ok(*candidate);
        }
    }
    Err(ChainErrorDomainAdmissionError::UnrecognizedWireCode { domain, wire_code })
}

macro_rules! impl_closed_u8_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $len:literal,
        [ $( ($variant:ident, $spelling:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $len] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for `self`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $spelling, )+
                }
            }

            /// Admits boundary text into `Self`, refusing unrecognized spellings fail-closed without retaining untrusted text.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary `u8` wire code into `Self`, refusing `0_u8` and out-of-range discriminants fail-closed.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ChainErrorDomainAdmissionError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ChainErrorDomainAdmissionError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_u8_identifier!(
    ChainErrorDomain,
    ChainErrorDomainAdmissionReturn,
    ChainErrorDomain::Domain,
    7,
    [
        (Domain, "domain", 1_u8),
        (Disposition, "disposition", 2_u8),
        (SafeRecoveryAction, "safe_recovery_action", 3_u8),
        (ReceiptSlotKind, "receipt_slot_kind", 4_u8),
        (QuorumFailure, "quorum_failure", 5_u8),
        (RefusalKind, "refusal_kind", 6_u8),
        (
            ServiceDeclarationFailure,
            "service_declaration_failure",
            7_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    ChainDisposition,
    ChainDispositionAdmissionReturn,
    ChainErrorDomain::Disposition,
    4,
    [
        (ValueRefusal, "value_refusal", 1_u8),
        (PreEffectFailure, "pre_effect_failure", 2_u8),
        (
            SettledPostEffectFailure,
            "settled_post_effect_failure",
            3_u8
        ),
        (
            AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            4_u8
        ),
    ]
);

impl ChainDisposition {
    /// Returns `true` solely on pre-effect dispositions (`ValueRefusal` and `PreEffectFailure`) where unconsumed single-use inputs may be returned by move.
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl_closed_u8_identifier!(
    ChainSafeRecoveryAction,
    ChainSafeRecoveryActionAdmissionReturn,
    ChainErrorDomain::SafeRecoveryAction,
    6,
    [
        (
            InspectPlanAndAdapterSelection,
            "inspect_plan_and_adapter_selection",
            1_u8
        ),
        (
            RefreshHealthyQuorumEndpoints,
            "refresh_healthy_quorum_endpoints",
            2_u8
        ),
        (
            EscalateDivergentOrUnprovedQuorum,
            "escalate_divergent_or_unproved_quorum",
            3_u8
        ),
        (
            AwaitRequiredSettlementFinality,
            "await_required_settlement_finality",
            4_u8
        ),
        (
            ReconcileIdempotencyRecord,
            "reconcile_idempotency_record",
            5_u8
        ),
        (
            VerifyOnChainResourceState,
            "verify_on_chain_resource_state",
            6_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    ChainReceiptSlotKind,
    ChainReceiptSlotKindAdmissionReturn,
    ChainErrorDomain::ReceiptSlotKind,
    3,
    [
        (Input, "input", 1_u8),
        (Output, "output", 2_u8),
        (CrossSlot, "cross_slot", 3_u8),
    ]
);

impl ChainReceiptSlot {
    /// Projects the closed [`ChainReceiptSlotKind`] classifying `self`.
    #[must_use]
    pub const fn slot_kind(self) -> ChainReceiptSlotKind {
        match self {
            Self::Input(_) => ChainReceiptSlotKind::Input,
            Self::Output(_) => ChainReceiptSlotKind::Output,
            Self::CrossSlot(_) => ChainReceiptSlotKind::CrossSlot,
        }
    }

    /// Projects the canonical upstream lowercase snake-case slot spelling from [`crate::declaration`].
    #[must_use]
    pub const fn slot_name(self) -> &'static str {
        match self {
            Self::Input(slot) => slot.name(),
            Self::Output(slot) => slot.name(),
            Self::CrossSlot(relation) => relation.name(),
        }
    }
}

impl_closed_u8_identifier!(
    ChainQuorumFailureKind,
    ChainQuorumFailureKindAdmissionReturn,
    ChainErrorDomain::QuorumFailure,
    6,
    [
        (
            InsufficientReachableAgreement,
            "insufficient_reachable_agreement",
            1_u8
        ),
        (
            DivergentStateAtReference,
            "divergent_state_at_reference",
            2_u8
        ),
        (
            InvalidProofAgainstHeader,
            "invalid_proof_against_header",
            3_u8
        ),
        (StaleBeyondTauSoft, "stale_beyond_tau_soft", 4_u8),
        (
            ReferenceSupersededByReorg,
            "reference_superseded_by_reorg",
            5_u8
        ),
        (
            InsufficientSettlementTier,
            "insufficient_settlement_tier",
            6_u8
        ),
    ]
);

impl ChainQuorumFailureKind {
    /// Projects the actionable, bypass-free [`ChainSafeRecoveryAction`] for `self` (`XA-04`, `XA-06`).
    #[must_use]
    pub const fn recovery_action(self) -> ChainSafeRecoveryAction {
        match self {
            Self::DivergentStateAtReference | Self::InvalidProofAgainstHeader => {
                ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum
            }
            Self::InsufficientSettlementTier => {
                ChainSafeRecoveryAction::AwaitRequiredSettlementFinality
            }
            Self::InsufficientReachableAgreement
            | Self::StaleBeyondTauSoft
            | Self::ReferenceSupersededByReorg => {
                ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
            }
        }
    }
}

impl_closed_u8_identifier!(
    ChainRefusalKind,
    ChainRefusalKindAdmissionReturn,
    ChainErrorDomain::RefusalKind,
    8,
    [
        (ReceiptForm, "receipt_form", 1_u8),
        (UnselectedMember, "unselected_member", 2_u8),
        (ReplayedOutcome, "replayed_outcome", 3_u8),
        (LiveLeaseConflict, "live_lease_conflict", 4_u8),
        (KeyPayloadMismatch, "key_payload_mismatch", 5_u8),
        (AlreadyClaimedOutput, "already_claimed_output", 6_u8),
        (AccessScopeViolation, "access_scope_violation", 7_u8),
        (QuorumVerification, "quorum_verification", 8_u8),
    ]
);

impl ChainRefusalKind {
    /// Returns `true` iff `disposition` is structurally admitted for a [`super::ChainRefusalDetail`] of kind `self`.
    #[must_use]
    pub const fn admits_disposition(self, disposition: ChainDisposition) -> bool {
        match self {
            Self::ReceiptForm
            | Self::UnselectedMember
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedOutput
            | Self::AccessScopeViolation => match disposition {
                ChainDisposition::ValueRefusal => true,
                ChainDisposition::PreEffectFailure
                | ChainDisposition::SettledPostEffectFailure
                | ChainDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict | Self::QuorumVerification => match disposition {
                ChainDisposition::ValueRefusal | ChainDisposition::PreEffectFailure => true,
                ChainDisposition::SettledPostEffectFailure
                | ChainDisposition::AmbiguousInFlightFailure => false,
            },
            Self::ReplayedOutcome => match disposition {
                ChainDisposition::ValueRefusal
                | ChainDisposition::PreEffectFailure
                | ChainDisposition::SettledPostEffectFailure => true,
                ChainDisposition::AmbiguousInFlightFailure => false,
            },
        }
    }
}

impl_closed_u8_identifier!(
    ServiceDeclarationFailureKind,
    ServiceDeclarationFailureKindAdmissionReturn,
    ChainErrorDomain::ServiceDeclarationFailure,
    7,
    [
        (EndpointUnreachable, "endpoint_unreachable", 1_u8),
        (TlsProfileRejected, "tls_profile_rejected", 2_u8),
        (ChainIdMismatch, "chain_id_mismatch", 3_u8),
        (ContractBindingInvalid, "contract_binding_invalid", 4_u8),
        (
            CapabilityPolicyViolation,
            "capability_policy_violation",
            5_u8
        ),
        (
            QuorumReadinessInsufficient,
            "quorum_readiness_insufficient",
            6_u8
        ),
        (
            DeclarationInvariantRejected,
            "declaration_invariant_rejected",
            7_u8
        ),
    ]
);

impl ServiceDeclarationFailureKind {
    /// Projects the actionable, bypass-free [`ChainSafeRecoveryAction`] for `self` (`IC-05`, `XA-04`).
    #[must_use]
    pub const fn recovery_action(self) -> ChainSafeRecoveryAction {
        match self {
            Self::EndpointUnreachable | Self::QuorumReadinessInsufficient => {
                ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
            }
            Self::TlsProfileRejected
            | Self::ChainIdMismatch
            | Self::ContractBindingInvalid
            | Self::CapabilityPolicyViolation
            | Self::DeclarationInvariantRejected => {
                ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
            }
        }
    }
}

impl ChainSingleUseInputSlot {
    /// Complete ordered array of single-use-eligible `chain-port` input slots.
    pub const ALL: [Self; 1] = [Self::ResourceEstimationTarget];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ResourceEstimationTarget => "resource_estimation_target",
        }
    }

    /// Total infallible widening into [`ChainInputSlot`].
    #[must_use]
    pub const fn into_input_slot(self) -> ChainInputSlot {
        match self {
            Self::ResourceEstimationTarget => ChainInputSlot::ResourceEstimationTarget,
        }
    }
}

impl BaseAdmittedReleaseForm {
    /// Complete ordered array of Stage-1 `Base`-admitted release compatibility set forms.
    pub const ALL: [Self; 1] = [Self::DualStage];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DualStage => "dual_stage",
        }
    }

    /// Total infallible widening into [`ReleaseCompatibilitySetFormDescriptor`].
    #[must_use]
    pub const fn into_release_form(self) -> ReleaseCompatibilitySetFormDescriptor {
        match self {
            Self::DualStage => ReleaseCompatibilitySetFormDescriptor::DualStage,
        }
    }
}

impl ChainPreEffectDisposition {
    /// Complete ordered array of pre-effect dispositions in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Total infallible widening into [`ChainDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ChainDisposition {
        match self {
            Self::ValueRefusal => ChainDisposition::ValueRefusal,
            Self::PreEffectFailure => ChainDisposition::PreEffectFailure,
        }
    }
}

impl ChainPostEffectDisposition {
    /// Complete ordered array of post-effect and ambiguous-in-flight dispositions in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect",
            Self::AmbiguousInFlight => "ambiguous_in_flight",
        }
    }

    /// Total infallible widening into [`ChainDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ChainDisposition {
        match self {
            Self::SettledPostEffect => ChainDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => ChainDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl ChainReplayDisposition {
    /// Complete ordered array of replay-admitted dispositions in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
        }
    }

    /// Total infallible widening into [`ChainDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ChainDisposition {
        match self {
            Self::ValueRefusal => ChainDisposition::ValueRefusal,
            Self::PreEffectFailure => ChainDisposition::PreEffectFailure,
            Self::SettledPostEffectFailure => ChainDisposition::SettledPostEffectFailure,
        }
    }
}
