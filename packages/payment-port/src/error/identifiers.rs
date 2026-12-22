//! Closed-set `ALL` tables, snake-case spellings, nonzero wire codes, boundary admissions, disposition classifications, and `PaymentRefusalDetail` projections for [`super`].

use super::interface::{
    InternalIdentifierAdmissionReturn, PaymentDisposition, PaymentDispositionAdmissionReturn,
    PaymentErrorDomain, PaymentErrorDomainAdmissionReturn, PaymentErrorIdentifierError,
    PaymentReceiptSlot, PaymentReceiptSlotAdmissionReturn, PaymentRecoveryAction,
    PaymentRecoveryActionAdmissionReturn, PaymentRefusalDetail, PaymentRefusalDetailKind,
    PaymentRefusalDetailKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PaymentErrorDomain,
    candidate: &str,
) -> InternalIdentifierAdmissionReturn<T> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(PaymentErrorIdentifierError::UnrecognizedName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl PaymentErrorDomain {
    /// Complete ordered slice of all closed [`PaymentErrorDomain`] variants.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::Disposition,
        Self::ReceiptSlot,
        Self::RefusalDetailKind,
        Self::RecoveryAction,
    ];

    /// Total canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::ReceiptSlot => "receipt_slot",
            Self::RefusalDetailKind => "refusal_detail_kind",
            Self::RecoveryAction => "recovery_action",
        }
    }

    /// Admits canonical boundary text into [`PaymentErrorDomain`].
    pub fn try_from_name(name: &str) -> PaymentErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this error domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::ReceiptSlot => 3_u8,
            Self::RefusalDetailKind => 4_u8,
            Self::RecoveryAction => 5_u8,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentErrorDomain`].
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentErrorDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::Disposition),
            3_u8 => Ok(Self::ReceiptSlot),
            4_u8 => Ok(Self::RefusalDetailKind),
            5_u8 => Ok(Self::RecoveryAction),
            0_u8 | 6_u8..=u8::MAX => Err(PaymentErrorIdentifierError::InvalidWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymentErrorDomain {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: &str) -> PaymentErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentErrorDomain {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: u8) -> PaymentErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentDisposition {
    /// Complete ordered slice of all closed [`PaymentDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this payment disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits canonical boundary text into [`PaymentDisposition`].
    pub fn try_from_name(name: &str) -> PaymentDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentErrorDomain::Disposition,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this payment disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentDisposition`].
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentDispositionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ValueRefusal),
            2_u8 => Ok(Self::PreEffectFailure),
            3_u8 => Ok(Self::SettledPostEffectFailure),
            4_u8 => Ok(Self::AmbiguousInFlightFailure),
            0_u8 | 5_u8..=u8::MAX => Err(PaymentErrorIdentifierError::InvalidWireCode {
                domain: PaymentErrorDomain::Disposition,
                wire_code,
            }),
        }
    }

    /// Returns `true` solely for `ValueRefusal` and `PreEffectFailure`, where unconsumed single-use inputs may be returned by move (`LC-05`, `RO-02`).
    #[must_use]
    pub const fn admits_unconsumed_input_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` solely for `AmbiguousInFlightFailure`, where lapsed-lease reconciliation is required (`LC-05`).
    #[must_use]
    pub const fn requires_reconciliation(self) -> bool {
        match self {
            Self::AmbiguousInFlightFailure => true,
            Self::ValueRefusal | Self::PreEffectFailure | Self::SettledPostEffectFailure => false,
        }
    }
}

impl TryFrom<&str> for PaymentDisposition {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: &str) -> PaymentDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentDisposition {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: u8) -> PaymentDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentReceiptSlot {
    /// Complete ordered slice of all closed [`PaymentReceiptSlot`] variants.
    pub const ALL: [Self; 12] = [
        Self::InputForm,
        Self::OutputForm,
        Self::PaymentAsset,
        Self::BuyerPrincipal,
        Self::SellerPrincipal,
        Self::Entitlement,
        Self::Deployment,
        Self::IntervalTransition,
        Self::DeliveryStatement,
        Self::DeliveryProof,
        Self::SignedIntent,
        Self::OutcomeEnvelope,
    ];

    /// Total canonical lowercase snake-case spelling for this receipt slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InputForm => "input_form",
            Self::OutputForm => "output_form",
            Self::PaymentAsset => "payment_asset",
            Self::BuyerPrincipal => "buyer_principal",
            Self::SellerPrincipal => "seller_principal",
            Self::Entitlement => "entitlement",
            Self::Deployment => "deployment",
            Self::IntervalTransition => "interval_transition",
            Self::DeliveryStatement => "delivery_statement",
            Self::DeliveryProof => "delivery_proof",
            Self::SignedIntent => "signed_intent",
            Self::OutcomeEnvelope => "outcome_envelope",
        }
    }

    /// Admits canonical boundary text into [`PaymentReceiptSlot`].
    pub fn try_from_name(name: &str) -> PaymentReceiptSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentErrorDomain::ReceiptSlot,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=12_u8`) for this receipt slot.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InputForm => 1_u8,
            Self::OutputForm => 2_u8,
            Self::PaymentAsset => 3_u8,
            Self::BuyerPrincipal => 4_u8,
            Self::SellerPrincipal => 5_u8,
            Self::Entitlement => 6_u8,
            Self::Deployment => 7_u8,
            Self::IntervalTransition => 8_u8,
            Self::DeliveryStatement => 9_u8,
            Self::DeliveryProof => 10_u8,
            Self::SignedIntent => 11_u8,
            Self::OutcomeEnvelope => 12_u8,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentReceiptSlot`].
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentReceiptSlotAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::InputForm),
            2_u8 => Ok(Self::OutputForm),
            3_u8 => Ok(Self::PaymentAsset),
            4_u8 => Ok(Self::BuyerPrincipal),
            5_u8 => Ok(Self::SellerPrincipal),
            6_u8 => Ok(Self::Entitlement),
            7_u8 => Ok(Self::Deployment),
            8_u8 => Ok(Self::IntervalTransition),
            9_u8 => Ok(Self::DeliveryStatement),
            10_u8 => Ok(Self::DeliveryProof),
            11_u8 => Ok(Self::SignedIntent),
            12_u8 => Ok(Self::OutcomeEnvelope),
            0_u8 | 13_u8..=u8::MAX => Err(PaymentErrorIdentifierError::InvalidWireCode {
                domain: PaymentErrorDomain::ReceiptSlot,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymentReceiptSlot {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: &str) -> PaymentReceiptSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentReceiptSlot {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: u8) -> PaymentReceiptSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentRefusalDetailKind {
    /// Complete ordered slice of all closed [`PaymentRefusalDetailKind`] variants.
    pub const ALL: [Self; 7] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
        Self::Declaration,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal detail kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
            Self::Declaration => "declaration",
        }
    }

    /// Admits canonical boundary text into [`PaymentRefusalDetailKind`].
    pub fn try_from_name(name: &str) -> PaymentRefusalDetailKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentErrorDomain::RefusalDetailKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`) for this refusal detail kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReceiptFormRefusal => 1_u8,
            Self::UnselectedIdentifier => 2_u8,
            Self::ReplayedFailure => 3_u8,
            Self::LiveLeaseConflict => 4_u8,
            Self::KeyPayloadMismatch => 5_u8,
            Self::AlreadyClaimedSingleUseOutput => 6_u8,
            Self::Declaration => 7_u8,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentRefusalDetailKind`].
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentRefusalDetailKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ReceiptFormRefusal),
            2_u8 => Ok(Self::UnselectedIdentifier),
            3_u8 => Ok(Self::ReplayedFailure),
            4_u8 => Ok(Self::LiveLeaseConflict),
            5_u8 => Ok(Self::KeyPayloadMismatch),
            6_u8 => Ok(Self::AlreadyClaimedSingleUseOutput),
            7_u8 => Ok(Self::Declaration),
            0_u8 | 8_u8..=u8::MAX => Err(PaymentErrorIdentifierError::InvalidWireCode {
                domain: PaymentErrorDomain::RefusalDetailKind,
                wire_code,
            }),
        }
    }

    /// Returns `true` when `disposition` is structurally valid for this refusal detail kind.
    #[must_use]
    pub const fn admits_disposition(self, disposition: PaymentDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal => match disposition {
                PaymentDisposition::ValueRefusal
                | PaymentDisposition::PreEffectFailure
                | PaymentDisposition::SettledPostEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure => true,
            },
            Self::UnselectedIdentifier | Self::LiveLeaseConflict => match disposition {
                PaymentDisposition::PreEffectFailure => true,
                PaymentDisposition::ValueRefusal
                | PaymentDisposition::SettledPostEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure => false,
            },
            Self::KeyPayloadMismatch | Self::Declaration => match disposition {
                PaymentDisposition::ValueRefusal | PaymentDisposition::PreEffectFailure => true,
                PaymentDisposition::SettledPostEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure => false,
            },
            Self::ReplayedFailure | Self::AlreadyClaimedSingleUseOutput => match disposition {
                PaymentDisposition::SettledPostEffectFailure => true,
                PaymentDisposition::ValueRefusal
                | PaymentDisposition::PreEffectFailure
                | PaymentDisposition::AmbiguousInFlightFailure => false,
            },
        }
    }
}

impl TryFrom<&str> for PaymentRefusalDetailKind {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: &str) -> PaymentRefusalDetailKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentRefusalDetailKind {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: u8) -> PaymentRefusalDetailKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentRecoveryAction {
    /// Complete ordered slice of all closed [`PaymentRecoveryAction`] variants.
    pub const ALL: [Self; 7] = [
        Self::FixInputForm,
        Self::VerifyMemberSelection,
        Self::InspectSettledOutcome,
        Self::WaitForActiveLease,
        Self::UseFreshIdempotencyKey,
        Self::ReconcileInFlightLease,
        Self::RecoverInputAndRetry,
    ];

    /// Total canonical lowercase snake-case spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FixInputForm => "fix_input_form",
            Self::VerifyMemberSelection => "verify_member_selection",
            Self::InspectSettledOutcome => "inspect_settled_outcome",
            Self::WaitForActiveLease => "wait_for_active_lease",
            Self::UseFreshIdempotencyKey => "use_fresh_idempotency_key",
            Self::ReconcileInFlightLease => "reconcile_in_flight_lease",
            Self::RecoverInputAndRetry => "recover_input_and_retry",
        }
    }

    /// Admits canonical boundary text into [`PaymentRecoveryAction`].
    pub fn try_from_name(name: &str) -> PaymentRecoveryActionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentErrorDomain::RecoveryAction,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`) for this recovery action.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FixInputForm => 1_u8,
            Self::VerifyMemberSelection => 2_u8,
            Self::InspectSettledOutcome => 3_u8,
            Self::WaitForActiveLease => 4_u8,
            Self::UseFreshIdempotencyKey => 5_u8,
            Self::ReconcileInFlightLease => 6_u8,
            Self::RecoverInputAndRetry => 7_u8,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentRecoveryAction`].
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentRecoveryActionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::FixInputForm),
            2_u8 => Ok(Self::VerifyMemberSelection),
            3_u8 => Ok(Self::InspectSettledOutcome),
            4_u8 => Ok(Self::WaitForActiveLease),
            5_u8 => Ok(Self::UseFreshIdempotencyKey),
            6_u8 => Ok(Self::ReconcileInFlightLease),
            7_u8 => Ok(Self::RecoverInputAndRetry),
            0_u8 | 8_u8..=u8::MAX => Err(PaymentErrorIdentifierError::InvalidWireCode {
                domain: PaymentErrorDomain::RecoveryAction,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymentRecoveryAction {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: &str) -> PaymentRecoveryActionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentRecoveryAction {
    type Error = PaymentErrorIdentifierError;

    fn try_from(value: u8) -> PaymentRecoveryActionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentRefusalDetail {
    /// Projects this refusal detail variant to its closed [`PaymentRefusalDetailKind`].
    #[must_use]
    pub const fn kind(&self) -> PaymentRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => PaymentRefusalDetailKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => PaymentRefusalDetailKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => PaymentRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict => PaymentRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => PaymentRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                PaymentRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
            Self::Declaration(_) => PaymentRefusalDetailKind::Declaration,
        }
    }

    /// Returns `true` when `disposition` is structurally valid for this refusal detail.
    #[must_use]
    pub const fn admits_disposition(&self, disposition: PaymentDisposition) -> bool {
        self.kind().admits_disposition(disposition)
    }
}
