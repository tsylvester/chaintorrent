//! Closed-set wire-coded identifier tables, disposition narrowing/widening, and [`CustodyErrorConstructionError`] formatting for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    CustodyDisposition, CustodyDispositionAdmissionReturn, CustodyDispositionNarrowing,
    CustodyErrorConstructionError, CustodyErrorDomain, CustodyErrorDomainAdmissionReturn,
    CustodyFailedCapability, CustodyFailedCapabilityAdmissionReturn, CustodyRecoveryAction,
    CustodyRecoveryActionAdmissionReturn, CustodyRefusalDetailKind,
    CustodyRefusalDetailKindAdmissionReturn, IdentifierNameOfFn, IdentifierWireCodeOfFn,
    InternalAdmissionReturn, PostCustodyDisposition, PostCustodyDispositionAdmissionReturn,
    PreCustodyDisposition, PreCustodyDispositionAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &'static [T],
    name_of: IdentifierNameOfFn<T>,
    domain: CustodyErrorDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == name {
            return Ok(variant);
        }
    }
    Err(CustodyErrorConstructionError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &'static [T],
    wire_of: IdentifierWireCodeOfFn<T>,
    domain: CustodyErrorDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if wire_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(CustodyErrorConstructionError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_wire_coded_identifier {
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

            /// Total canonical lowercase snake-case spelling for this closed identifier variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits a boundary string into this closed identifier, refusing unknown spellings fail-closed.
            ///
            /// # Errors
            ///
            /// Returns [`CustodyErrorConstructionError::UnknownIdentifierName`] when `name` matches no variant in [`Self::ALL`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code for this closed identifier variant.
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary `u8` wire code into this closed identifier, refusing `0_u8` and unknown codes fail-closed.
            ///
            /// # Errors
            ///
            /// Returns [`CustodyErrorConstructionError::UnknownWireCode`] when `wire_code` matches no variant in [`Self::ALL`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = CustodyErrorConstructionError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = CustodyErrorConstructionError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_wire_coded_identifier!(
    CustodyErrorDomain,
    CustodyErrorDomainAdmissionReturn,
    CustodyErrorDomain::Domain,
    7,
    [
        Domain => ("domain", 1_u8),
        Disposition => ("disposition", 2_u8),
        PreCustodyDisposition => ("pre_custody_disposition", 3_u8),
        PostCustodyDisposition => ("post_custody_disposition", 4_u8),
        FailedCapability => ("failed_capability", 5_u8),
        RecoveryAction => ("recovery_action", 6_u8),
        RefusalDetailKind => ("refusal_detail_kind", 7_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyDisposition,
    CustodyDispositionAdmissionReturn,
    CustodyErrorDomain::Disposition,
    4,
    [
        ValueRefusal => ("value_refusal", 1_u8),
        PreEffectFailure => ("pre_effect_failure", 2_u8),
        SettledPostEffectFailure => ("settled_post_effect_failure", 3_u8),
        AmbiguousInFlightFailure => ("ambiguous_in_flight_failure", 4_u8),
    ]
);

impl_wire_coded_identifier!(
    PreCustodyDisposition,
    PreCustodyDispositionAdmissionReturn,
    CustodyErrorDomain::PreCustodyDisposition,
    2,
    [
        ValueRefusal => ("value_refusal", 1_u8),
        PreEffectFailure => ("pre_effect_failure", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    PostCustodyDisposition,
    PostCustodyDispositionAdmissionReturn,
    CustodyErrorDomain::PostCustodyDisposition,
    2,
    [
        SettledPostEffect => ("settled_post_effect", 1_u8),
        AmbiguousInFlight => ("ambiguous_in_flight", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyFailedCapability,
    CustodyFailedCapabilityAdmissionReturn,
    CustodyErrorDomain::FailedCapability,
    12,
    [
        MemberSelection => ("member_selection", 1_u8),
        SlotFormAcceptance => ("slot_form_acceptance", 2_u8),
        RoleAndSecretConfinement => ("role_and_secret_confinement", 3_u8),
        SigningAndAnchorAuthority => ("signing_and_anchor_authority", 4_u8),
        RecipientEnvelopeStorage => ("recipient_envelope_storage", 5_u8),
        SingleUseIssuanceStorage => ("single_use_issuance_storage", 6_u8),
        PublisherSeedDerivation => ("publisher_seed_derivation", 7_u8),
        WrappingKeyAndUserPresence => ("wrapping_key_and_user_presence", 8_u8),
        InPlaceUpgradeVerification => ("in_place_upgrade_verification", 9_u8),
        RootSeedAndEnvelopeRecovery => ("root_seed_and_envelope_recovery", 10_u8),
        RevokedDevicePurge => ("revoked_device_purge", 11_u8),
        IdempotencyLeaseAndOutcome => ("idempotency_lease_and_outcome", 12_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyRecoveryAction,
    CustodyRecoveryActionAdmissionReturn,
    CustodyErrorDomain::RecoveryAction,
    6,
    [
        CorrectInputFormOrSelection => ("correct_input_form_or_selection", 1_u8),
        UnlockKeystoreOrConfirmPresence => ("unlock_keystore_or_confirm_presence", 2_u8),
        RetainPreviousBlobAndRollbackUpgrade => ("retain_previous_blob_and_rollback_upgrade", 3_u8),
        RecoverFromHolderSeedOrChainHistory => ("recover_from_holder_seed_or_chain_history", 4_u8),
        AwaitActiveLeaseOrReconcileByKey => ("await_active_lease_or_reconcile_by_key", 5_u8),
        InspectSettledOutcomeOrIssueFreshKey => ("inspect_settled_outcome_or_issue_fresh_key", 6_u8),
    ]
);

impl_wire_coded_identifier!(
    CustodyRefusalDetailKind,
    CustodyRefusalDetailKindAdmissionReturn,
    CustodyErrorDomain::RefusalDetailKind,
    17,
    [
        ReceiptFormRefusal => ("receipt_form_refusal", 1_u8),
        UnselectedIdentifier => ("unselected_identifier", 2_u8),
        ReplayedFailure => ("replayed_failure", 3_u8),
        LiveLeaseConflict => ("live_lease_conflict", 4_u8),
        KeyPayloadMismatch => ("key_payload_mismatch", 5_u8),
        AlreadyClaimedSingleUseOutput => ("already_claimed_single_use_output", 6_u8),
        InvalidExecutionIdempotencyKey => ("invalid_execution_idempotency_key", 7_u8),
        MissingInFlightResumeRecord => ("missing_in_flight_resume_record", 8_u8),
        Declaration => ("declaration", 9_u8),
        MemoryOnlySecretPersistenceForbidden => ("memory_only_secret_persistence_forbidden", 10_u8),
        RoleConfinementViolation => ("role_confinement_violation", 11_u8),
        PairwisePairingMaterialForbidden => ("pairwise_pairing_material_forbidden", 12_u8),
        IssuanceParameterSetDigestMismatch => ("issuance_parameter_set_digest_mismatch", 13_u8),
        UpgradeIdentityBindingMismatch => ("upgrade_identity_binding_mismatch", 14_u8),
        HeldEnvelopeUpgradeVerificationFailed => ("held_envelope_upgrade_verification_failed", 15_u8),
        RootRecoveryBindingMismatch => ("root_recovery_binding_mismatch", 16_u8),
        MissingCustodiedEntitlementEnvelope => ("missing_custodied_entitlement_envelope", 17_u8),
    ]
);

impl CustodyDisposition {
    /// Returns `true` when unconsumed secret and single-use wrappers may be returned (`ValueRefusal | PreEffectFailure`), and `false` once custody is in flight or settled.
    #[must_use]
    pub const fn permits_unconsumed_input_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes this disposition into its closed pre-custody vs post-custody narrowing sum.
    #[must_use]
    pub const fn into_narrowing(self) -> CustodyDispositionNarrowing {
        match self {
            Self::ValueRefusal => CustodyDispositionNarrowing::BeforeInFlightCustody(
                PreCustodyDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => CustodyDispositionNarrowing::BeforeInFlightCustody(
                PreCustodyDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => CustodyDispositionNarrowing::InFlightOrSettled(
                PostCustodyDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => CustodyDispositionNarrowing::InFlightOrSettled(
                PostCustodyDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl PreCustodyDisposition {
    /// Infallibly widens this pre-custody disposition into [`CustodyDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> CustodyDisposition {
        match self {
            Self::ValueRefusal => CustodyDisposition::ValueRefusal,
            Self::PreEffectFailure => CustodyDisposition::PreEffectFailure,
        }
    }
}

impl PostCustodyDisposition {
    /// Infallibly widens this post-custody disposition into [`CustodyDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> CustodyDisposition {
        match self {
            Self::SettledPostEffect => CustodyDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => CustodyDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl Display for CustodyErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code: {wire_code}", domain.name())
            }
            Self::TooManyUnconsumedSecrets {
                actual_count,
                max_count,
            } => write!(
                f,
                "unconsumed secret wrappers count {actual_count} exceeds maximum {max_count}"
            ),
            Self::TooManyUnconsumedEnvelopeSecrets {
                actual_count,
                max_count,
            } => write!(
                f,
                "unconsumed recipient envelope secrets count {actual_count} exceeds maximum {max_count}"
            ),
            Self::TooManyUnconsumedSingleUseWrappers {
                actual_count,
                max_count,
            } => write!(
                f,
                "unconsumed single-use wrappers count {actual_count} exceeds maximum {max_count}"
            ),
            Self::UnconsumedInputsForbiddenForPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed inputs are forbidden for post-custody disposition {}",
                disposition.name()
            ),
            Self::UnconsumedInputsForbiddenOnReplayOrClaimRefusal { detail_kind } => write!(
                f,
                "unconsumed inputs are forbidden on replay or claim-once refusal {}",
                detail_kind.name()
            ),
            Self::InvalidDispositionForReplayOrClaimRefusal {
                disposition,
                detail_kind,
            } => write!(
                f,
                "post-custody disposition {} is invalid for replay or claim-once refusal {}",
                disposition.name(),
                detail_kind.name()
            ),
        }
    }
}

impl Error for CustodyErrorConstructionError {}
