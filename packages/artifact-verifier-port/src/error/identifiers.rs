//! Closed identifier `ALL`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `TryFrom`, disposition narrowing, slot-form projections, and refusal-detail narrowing for [`super`].

use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierInputForms, ArtifactVerifierInputSlot,
};

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierDispositionAdmissionReturn,
    ArtifactVerifierDispositionNarrowing, ArtifactVerifierErrorAdmissionError,
    ArtifactVerifierErrorDomain, ArtifactVerifierErrorDomainAdmissionReturn,
    ArtifactVerifierRecoveryAction, ArtifactVerifierRecoveryActionAdmissionReturn,
    ArtifactVerifierRefusalDetail, ArtifactVerifierRefusalDetailKind,
    ArtifactVerifierRefusalDetailKindAdmissionReturn, ArtifactVerifierRefusalDetailNarrowing,
    ArtifactVerifierSlotForm, InternalErrorAdmissionReturn,
    PostOrInFlightArtifactVerifierDisposition,
    PostOrInFlightArtifactVerifierDispositionAdmissionReturn, PreEffectArtifactVerifierDisposition,
    PreEffectArtifactVerifierDispositionAdmissionReturn, RecoverableArtifactVerifierRefusalDetail,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: ArtifactVerifierErrorDomain,
    candidate: &str,
) -> InternalErrorAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(
        ArtifactVerifierErrorAdmissionError::UnrecognizedIdentifierName {
            domain,
            unrecognized_name: candidate.to_owned(),
        },
    )
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: ArtifactVerifierErrorDomain,
    wire_code: u8,
) -> InternalErrorAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(ArtifactVerifierErrorAdmissionError::InvalidWireCode { domain, wire_code })
}

macro_rules! impl_wire_coded_closed_enum {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( $variant:ident => ($name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits boundary text into its owning closed variant.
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

            /// Admits a boundary `u8` wire code into its owning closed variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ArtifactVerifierErrorAdmissionError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ArtifactVerifierErrorAdmissionError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_wire_coded_closed_enum!(
    ArtifactVerifierErrorDomain,
    ArtifactVerifierErrorDomainAdmissionReturn,
    ArtifactVerifierErrorDomain::Domain,
    6,
    [
        Domain => ("domain", 1_u8),
        Disposition => ("disposition", 2_u8),
        PreEffectDisposition => ("pre_effect_disposition", 3_u8),
        PostOrInFlightDisposition => ("post_or_in_flight_disposition", 4_u8),
        RecoveryAction => ("recovery_action", 5_u8),
        RefusalDetailKind => ("refusal_detail_kind", 6_u8),
    ]
);

impl_wire_coded_closed_enum!(
    ArtifactVerifierDisposition,
    ArtifactVerifierDispositionAdmissionReturn,
    ArtifactVerifierErrorDomain::Disposition,
    4,
    [
        ValueRefusal => ("value_refusal", 1_u8),
        PreEffectFailure => ("pre_effect_failure", 2_u8),
        SettledPostEffectFailure => ("settled_post_effect_failure", 3_u8),
        AmbiguousInFlightFailure => ("ambiguous_in_flight_failure", 4_u8),
    ]
);

impl ArtifactVerifierDisposition {
    /// Returns `true` on [`Self::ValueRefusal`] and [`Self::PreEffectFailure`], and `false` on post-effect or in-flight dispositions.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes `self` and exhaustively partitions it into [`ArtifactVerifierDispositionNarrowing`].
    #[must_use]
    pub const fn into_narrowing(self) -> ArtifactVerifierDispositionNarrowing {
        match self {
            Self::ValueRefusal => ArtifactVerifierDispositionNarrowing::PreEffect(
                PreEffectArtifactVerifierDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => ArtifactVerifierDispositionNarrowing::PreEffect(
                PreEffectArtifactVerifierDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => ArtifactVerifierDispositionNarrowing::PostOrInFlight(
                PostOrInFlightArtifactVerifierDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => ArtifactVerifierDispositionNarrowing::PostOrInFlight(
                PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl_wire_coded_closed_enum!(
    PreEffectArtifactVerifierDisposition,
    PreEffectArtifactVerifierDispositionAdmissionReturn,
    ArtifactVerifierErrorDomain::PreEffectDisposition,
    2,
    [
        ValueRefusal => ("value_refusal", 1_u8),
        PreEffectFailure => ("pre_effect_failure", 2_u8),
    ]
);

impl PreEffectArtifactVerifierDisposition {
    /// Total infallible widening back into [`ArtifactVerifierDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ArtifactVerifierDisposition {
        match self {
            Self::ValueRefusal => ArtifactVerifierDisposition::ValueRefusal,
            Self::PreEffectFailure => ArtifactVerifierDisposition::PreEffectFailure,
        }
    }
}

impl_wire_coded_closed_enum!(
    PostOrInFlightArtifactVerifierDisposition,
    PostOrInFlightArtifactVerifierDispositionAdmissionReturn,
    ArtifactVerifierErrorDomain::PostOrInFlightDisposition,
    2,
    [
        SettledPostEffect => ("settled_post_effect", 1_u8),
        AmbiguousInFlight => ("ambiguous_in_flight", 2_u8),
    ]
);

impl PostOrInFlightArtifactVerifierDisposition {
    /// Total infallible widening back into [`ArtifactVerifierDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> ArtifactVerifierDisposition {
        match self {
            Self::SettledPostEffect => ArtifactVerifierDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => ArtifactVerifierDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl_wire_coded_closed_enum!(
    ArtifactVerifierRecoveryAction,
    ArtifactVerifierRecoveryActionAdmissionReturn,
    ArtifactVerifierErrorDomain::RecoveryAction,
    5,
    [
        FetchAuthenticCompatibleArtifact => ("fetch_authentic_compatible_artifact", 1_u8),
        VerifyConfigurationAndRetry => ("verify_configuration_and_retry", 2_u8),
        AwaitActiveLease => ("await_active_lease", 3_u8),
        IssueFreshExecutionKey => ("issue_fresh_execution_key", 4_u8),
        InspectRecordedSettlement => ("inspect_recorded_settlement", 5_u8),
    ]
);

impl_wire_coded_closed_enum!(
    ArtifactVerifierRefusalDetailKind,
    ArtifactVerifierRefusalDetailKindAdmissionReturn,
    ArtifactVerifierErrorDomain::RefusalDetailKind,
    6,
    [
        ReceiptForm => ("receipt_form", 1_u8),
        UnselectedIdentifier => ("unselected_identifier", 2_u8),
        ReplayedFailure => ("replayed_failure", 3_u8),
        LiveLeaseConflict => ("live_lease_conflict", 4_u8),
        KeyPayloadMismatch => ("key_payload_mismatch", 5_u8),
        AlreadyClaimedOutput => ("already_claimed_output", 6_u8),
    ]
);

impl ArtifactVerifierRefusalDetailKind {
    /// Returns `true` on refusal kinds admitting pre-effect unconsumed single-use ticket attachment (`ReceiptForm`, `UnselectedIdentifier`, `LiveLeaseConflict`, `KeyPayloadMismatch`) and `false` on `ReplayedFailure` and `AlreadyClaimedOutput`.
    #[must_use]
    pub const fn admits_unconsumed_single_use_ticket(self) -> bool {
        match self {
            Self::ReceiptForm
            | Self::UnselectedIdentifier
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch => true,
            Self::ReplayedFailure | Self::AlreadyClaimedOutput => false,
        }
    }
}

impl ArtifactVerifierSlotForm {
    /// Returns the [`ArtifactVerifierInputSlot`] bound to this typed slot form observation.
    #[must_use]
    pub const fn slot(self) -> ArtifactVerifierInputSlot {
        match self {
            Self::SignedBundle { .. } => ArtifactVerifierInputSlot::SignedBundle,
            Self::ProvenanceBundle { .. } => ArtifactVerifierInputSlot::ProvenanceBundle,
            Self::CompatibilitySuite { .. } => ArtifactVerifierInputSlot::CompatibilitySuite,
            Self::SignerKeyCommitment { .. } => ArtifactVerifierInputSlot::SignerKeyCommitment,
            Self::RotationAnchor { .. } => ArtifactVerifierInputSlot::RotationAnchor,
            Self::SingleUseTicket { .. } => ArtifactVerifierInputSlot::SingleUseTicket,
        }
    }

    /// Total projection from [`ArtifactVerifierInputForms`] and [`ArtifactVerifierInputSlot`] into the matching [`Self`] variant.
    #[must_use]
    pub const fn from_input_forms(
        forms: ArtifactVerifierInputForms,
        slot: ArtifactVerifierInputSlot,
    ) -> Self {
        match slot {
            ArtifactVerifierInputSlot::SignedBundle => Self::SignedBundle {
                received_form: forms.bundle_form,
            },
            ArtifactVerifierInputSlot::ProvenanceBundle => Self::ProvenanceBundle {
                received_form: forms.provenance_form,
            },
            ArtifactVerifierInputSlot::CompatibilitySuite => Self::CompatibilitySuite {
                received_form: forms.compatibility_suite_form,
            },
            ArtifactVerifierInputSlot::SignerKeyCommitment => Self::SignerKeyCommitment {
                received_form: forms.signer_commitment_form,
            },
            ArtifactVerifierInputSlot::RotationAnchor => Self::RotationAnchor {
                received_form: forms.rotation_anchor_form,
            },
            ArtifactVerifierInputSlot::SingleUseTicket => Self::SingleUseTicket {
                received_form: forms.single_use_ticket_form,
            },
        }
    }
}

impl ArtifactVerifierRefusalDetail {
    /// Projects the closed [`ArtifactVerifierRefusalDetailKind`] without cloning settlement records.
    #[must_use]
    pub const fn kind(&self) -> ArtifactVerifierRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => ArtifactVerifierRefusalDetailKind::ReceiptForm,
            Self::UnselectedIdentifier { .. } => {
                ArtifactVerifierRefusalDetailKind::UnselectedIdentifier
            }
            Self::ReplayedFailure { .. } => ArtifactVerifierRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict => ArtifactVerifierRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => ArtifactVerifierRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                ArtifactVerifierRefusalDetailKind::AlreadyClaimedOutput
            }
        }
    }

    /// Returns whether this refusal detail admits attaching a pre-effect unconsumed single-use ticket.
    #[must_use]
    pub const fn admits_unconsumed_single_use_ticket(&self) -> bool {
        self.kind().admits_unconsumed_single_use_ticket()
    }

    /// Projects the optional [`ArtifactVerifierIdentifier`] associated with this refusal detail.
    #[must_use]
    pub const fn verifier(&self) -> Option<ArtifactVerifierIdentifier> {
        match self {
            Self::ReceiptFormRefusal { verifier, .. } => *verifier,
            Self::UnselectedIdentifier { identifier } => Some(*identifier),
            Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => None,
        }
    }

    /// Consumes `self` and exhaustively partitions it into [`ArtifactVerifierRefusalDetailNarrowing`].
    #[must_use]
    pub fn into_narrowing(self) -> ArtifactVerifierRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal {
                verifier,
                slot_form,
            } => ArtifactVerifierRefusalDetailNarrowing::Recoverable(
                RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier,
                    slot_form,
                },
            ),
            Self::UnselectedIdentifier { identifier } => {
                ArtifactVerifierRefusalDetailNarrowing::Recoverable(
                    RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier { identifier },
                )
            }
            Self::LiveLeaseConflict => ArtifactVerifierRefusalDetailNarrowing::Recoverable(
                RecoverableArtifactVerifierRefusalDetail::LiveLeaseConflict,
            ),
            Self::KeyPayloadMismatch => ArtifactVerifierRefusalDetailNarrowing::Recoverable(
                RecoverableArtifactVerifierRefusalDetail::KeyPayloadMismatch,
            ),
            Self::ReplayedFailure { outcome } => {
                ArtifactVerifierRefusalDetailNarrowing::ReplayedSettlement(outcome)
            }
            Self::AlreadyClaimedSingleUseOutput => {
                ArtifactVerifierRefusalDetailNarrowing::AlreadyClaimedOutput
            }
        }
    }
}

impl RecoverableArtifactVerifierRefusalDetail {
    /// Projects the closed [`ArtifactVerifierRefusalDetailKind`] for this recoverable detail.
    #[must_use]
    pub const fn kind(self) -> ArtifactVerifierRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => ArtifactVerifierRefusalDetailKind::ReceiptForm,
            Self::UnselectedIdentifier { .. } => {
                ArtifactVerifierRefusalDetailKind::UnselectedIdentifier
            }
            Self::LiveLeaseConflict => ArtifactVerifierRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => ArtifactVerifierRefusalDetailKind::KeyPayloadMismatch,
        }
    }

    /// Projects the optional [`ArtifactVerifierIdentifier`] associated with this recoverable detail.
    #[must_use]
    pub const fn verifier(self) -> Option<ArtifactVerifierIdentifier> {
        match self {
            Self::ReceiptFormRefusal { verifier, .. } => verifier,
            Self::UnselectedIdentifier { identifier } => Some(identifier),
            Self::LiveLeaseConflict | Self::KeyPayloadMismatch => None,
        }
    }

    /// Total infallible widening back into [`ArtifactVerifierRefusalDetail`].
    #[must_use]
    pub const fn into_refusal_detail(self) -> ArtifactVerifierRefusalDetail {
        match self {
            Self::ReceiptFormRefusal {
                verifier,
                slot_form,
            } => ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier,
                slot_form,
            },
            Self::UnselectedIdentifier { identifier } => {
                ArtifactVerifierRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => ArtifactVerifierRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
        }
    }
}
