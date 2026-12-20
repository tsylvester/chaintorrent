//! Closed identifier tables, canonical spellings, nonzero wire codes, boundary admissions, and disposition narrowing/posture gates for [`super`].

use crate::declaration::IngestEffectPosture;

use super::interface::{
    IngestBoundarySlot, IngestDisposition, IngestDispositionAdmissionReturn,
    IngestDispositionNarrowing, IngestErrorDomain, IngestErrorDomainAdmissionReturn,
    IngestErrorValidationError, IngestFailedCapability, IngestFailedCapabilityAdmissionReturn,
    IngestRecoveryAction, IngestRecoveryActionAdmissionReturn, PostCustodyIngestDisposition,
    PreEffectIngestDisposition,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: IngestErrorDomain,
    candidate: &str,
) -> Result<T, IngestErrorValidationError> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(IngestErrorValidationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: IngestErrorDomain,
    wire_code: u8,
) -> Result<T, IngestErrorValidationError> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(IngestErrorValidationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_error_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Boundary text admission mapping a canonical spelling onto its owning variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Boundary wire-code admission mapping a nonzero `u8` wire byte onto its owning variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = IngestErrorValidationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = IngestErrorValidationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_error_identifier!(
    IngestErrorDomain,
    IngestErrorDomainAdmissionReturn,
    IngestErrorDomain::Domain,
    4,
    [
        (Domain, "domain", 1_u8),
        (Disposition, "disposition", 2_u8),
        (FailedCapability, "failed_capability", 3_u8),
        (RecoveryAction, "recovery_action", 4_u8),
    ]
);

impl_closed_error_identifier!(
    IngestDisposition,
    IngestDispositionAdmissionReturn,
    IngestErrorDomain::Disposition,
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

impl IngestDisposition {
    /// Returns `true` on pre-effect dispositions (`ValueRefusal`, `PreEffectFailure`) admitting single-use input recovery.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` when this disposition is admitted under `posture` (solely `ValueRefusal` and `PreEffectFailure` under `ReadOnlyNonIrreversible`).
    #[must_use]
    pub const fn is_admitted_for_effect_posture(self, posture: IngestEffectPosture) -> bool {
        if posture.performs_irreversible_effect() {
            true
        } else {
            self.admits_single_use_recovery()
        }
    }

    /// Losslessly partitions this disposition into pre-effect versus post-custody subsets via one exhaustive `match`.
    #[must_use]
    pub const fn into_narrowing(self) -> IngestDispositionNarrowing {
        match self {
            Self::ValueRefusal => {
                IngestDispositionNarrowing::PreEffect(PreEffectIngestDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => {
                IngestDispositionNarrowing::PreEffect(PreEffectIngestDisposition::PreEffectFailure)
            }
            Self::SettledPostEffectFailure => IngestDispositionNarrowing::PostCustody(
                PostCustodyIngestDisposition::SettledPostEffectFailure,
            ),
            Self::AmbiguousInFlightFailure => IngestDispositionNarrowing::PostCustody(
                PostCustodyIngestDisposition::AmbiguousInFlightFailure,
            ),
        }
    }
}

impl PreEffectIngestDisposition {
    /// Complete ordered array of both pre-effect dispositions in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling for this pre-effect disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Infallibly widens this pre-effect disposition back into [`IngestDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> IngestDisposition {
        match self {
            Self::ValueRefusal => IngestDisposition::ValueRefusal,
            Self::PreEffectFailure => IngestDisposition::PreEffectFailure,
        }
    }
}

impl PostCustodyIngestDisposition {
    /// Complete ordered array of both post-custody dispositions in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this post-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Infallibly widens this post-custody disposition back into [`IngestDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> IngestDisposition {
        match self {
            Self::SettledPostEffectFailure => IngestDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlightFailure => IngestDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl_closed_error_identifier!(
    IngestFailedCapability,
    IngestFailedCapabilityAdmissionReturn,
    IngestErrorDomain::FailedCapability,
    6,
    [
        (FamilyDispatch, "family_dispatch", 1_u8),
        (ReceiptValidation, "receipt_validation", 2_u8),
        (UpstreamTransport, "upstream_transport", 3_u8),
        (TarballIntegrity, "tarball_integrity", 4_u8),
        (AttestationVerification, "attestation_verification", 5_u8),
        (EscrowProvenanceBinding, "escrow_provenance_binding", 6_u8),
    ]
);

impl_closed_error_identifier!(
    IngestRecoveryAction,
    IngestRecoveryActionAdmissionReturn,
    IngestErrorDomain::RecoveryAction,
    6,
    [
        (
            FallbackToSwarmGrantOrCache,
            "fallback_to_swarm_grant_or_cache",
            1_u8
        ),
        (
            MarkRootDeadAndBootstrapFreshAlias,
            "mark_root_dead_and_bootstrap_fresh_alias",
            2_u8
        ),
        (
            InspectPackageSpecifierAndLockfile,
            "inspect_package_specifier_and_lockfile",
            3_u8
        ),
        (
            RefreshGovernanceSourceKeys,
            "refresh_governance_source_keys",
            4_u8
        ),
        (
            ReconcileOrEscalateInFlightKey,
            "reconcile_or_escalate_in_flight_key",
            5_u8
        ),
        (
            CorrectAdmittedPlanSelection,
            "correct_admitted_plan_selection",
            6_u8
        ),
    ]
);

impl IngestBoundarySlot {
    /// Delegates to the carried [`crate::declaration::IngestInputSlot::name`] or [`crate::declaration::IngestOutputSlot::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Input(slot) => slot.name(),
            Self::Output(slot) => slot.name(),
        }
    }
}
