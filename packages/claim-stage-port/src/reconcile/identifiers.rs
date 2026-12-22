//! Closed identifier arrays, canonical spellings, nonzero wire codes, boundary admissions, escalation classification, and identifier error formatting for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface_identifiers::{
    ClaimStageReconcileDomain, ClaimStageReconcileDomainAdmissionReturn,
    ClaimStageReconcileFailureDisposition, ClaimStageReconcileFailureDispositionAdmissionReturn,
    ClaimStageReconcileIdentifierError, ClaimStageReconcileOutcomeKind,
    ClaimStageReconcileOutcomeKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: ClaimStageReconcileDomain,
    name: &str,
) -> Result<T, ClaimStageReconcileIdentifierError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(ClaimStageReconcileIdentifierError::UnrecognizedName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
    domain: ClaimStageReconcileDomain,
    wire_code: u8,
) -> Result<T, ClaimStageReconcileIdentifierError> {
    for &variant in all {
        if wire_code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(ClaimStageReconcileIdentifierError::InvalidWireCode { domain, wire_code })
}

macro_rules! impl_reconcile_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:expr, $code:expr) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending derived [`Ord`] and nonzero `wire_code` order (`0_u8` reserved).
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the distinct canonical lowercase snake-case `&'static str` spelling for `self`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary spelling matching [`Self::ALL`] or fails closed with [`ClaimStageReconcileIdentifierError::UnrecognizedName`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code matching [`Self::ALL`] or fails closed with [`ClaimStageReconcileIdentifierError::InvalidWireCode`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ClaimStageReconcileIdentifierError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ClaimStageReconcileIdentifierError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_reconcile_identifier!(
    ClaimStageReconcileDomain,
    ClaimStageReconcileDomainAdmissionReturn,
    ClaimStageReconcileDomain::Domain,
    3,
    [
        (Domain, "domain", 1_u8),
        (OutcomeKind, "outcome_kind", 2_u8),
        (FailureDisposition, "failure_disposition", 3_u8),
    ]
);

impl_reconcile_identifier!(
    ClaimStageReconcileOutcomeKind,
    ClaimStageReconcileOutcomeKindAdmissionReturn,
    ClaimStageReconcileDomain::OutcomeKind,
    4,
    [
        (AlreadySettled, "already_settled", 1_u8),
        (ObservedOutput, "observed_output", 2_u8),
        (ObservedRefusal, "observed_refusal", 3_u8),
        (ReexecutedOutput, "reexecuted_output", 4_u8),
    ]
);

impl_reconcile_identifier!(
    ClaimStageReconcileFailureDisposition,
    ClaimStageReconcileFailureDispositionAdmissionReturn,
    ClaimStageReconcileDomain::FailureDisposition,
    5,
    [
        (PreDispatchRefusal, "pre_dispatch_refusal", 1_u8),
        (LiveLeaseDeferral, "live_lease_deferral", 2_u8),
        (SettledRefusalReplay, "settled_refusal_replay", 3_u8),
        (TransientRetry, "transient_retry", 4_u8),
        (OperatorEscalation, "operator_escalation", 5_u8),
    ]
);

impl ClaimStageReconcileFailureDisposition {
    /// Returns `true` solely on [`Self::OperatorEscalation`] so completers route unresolvable lapsed records to `operator-escalation-port` deterministically (`XA-03`).
    #[must_use]
    pub const fn requires_operator_escalation(self) -> bool {
        match self {
            Self::OperatorEscalation => true,
            Self::PreDispatchRefusal
            | Self::LiveLeaseDeferral
            | Self::SettledRefusalReplay
            | Self::TransientRetry => false,
        }
    }
}

impl Display for ClaimStageReconcileIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized claim-stage reconcile identifier name '{unrecognized_name}' in domain {}",
                domain.name()
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid claim-stage reconcile wire code {wire_code} in domain {}",
                domain.name()
            ),
        }
    }
}

impl Error for ClaimStageReconcileIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
