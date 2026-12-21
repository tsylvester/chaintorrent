//! Closed-set `ALL` tables, snake-case spellings, nonzero wire codes, boundary admissions, and policy methods for `PaymentFundingMode`, `ExpiryRefundTrigger`, `PaymentLockLifecycleState`, and `PaymentCrashRepetitionPolicy` in [`super`].

use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, ExpiryRefundTrigger,
    ExpiryRefundTriggerAdmissionReturn, PaymentCrashRepetitionPolicy,
    PaymentCrashRepetitionPolicyAdmissionReturn, PaymentDeclarationDomain, PaymentDeclarationError,
    PaymentFundingMode, PaymentFundingModeAdmissionReturn, PaymentFundingValidationReturn,
    PaymentLockLifecycleState, PaymentLockLifecycleStateAdmissionReturn,
};

impl PaymentFundingMode {
    /// Complete ordered slice of both closed [`PaymentFundingMode`] variants.
    pub const ALL: [Self; 2] = [Self::BuyerSelfFunded, Self::SponsoredSubsidy];

    /// Total canonical lowercase snake-case spelling for this funding mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BuyerSelfFunded => "buyer_self_funded",
            Self::SponsoredSubsidy => "sponsored_subsidy",
        }
    }

    /// Admits canonical boundary text into [`PaymentFundingMode`].
    pub fn try_from_name(name: &str) -> PaymentFundingModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentDeclarationDomain::FundingMode,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this funding mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BuyerSelfFunded => 1,
            Self::SponsoredSubsidy => 2,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentFundingMode`].
    pub fn try_from_wire_code(wire_code: u8) -> PaymentFundingModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PaymentDeclarationDomain::FundingMode,
            wire_code,
        )
    }

    /// Returns `true` solely for [`Self::BuyerSelfFunded`] under `RO-02`.
    #[must_use]
    pub const fn is_admitted_for_nonzero_payment(self) -> bool {
        match self {
            Self::BuyerSelfFunded => true,
            Self::SponsoredSubsidy => false,
        }
    }

    /// Validates positive amount via [`CheckedPaymentAmount::try_new`] and enforces buyer-funded nonzero settlement (`RO-02`, `LC-10`).
    pub fn validate_for_amount(self, amount_minor_units: u128) -> PaymentFundingValidationReturn {
        let checked = CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams {
            minor_units: amount_minor_units,
        })?;
        match self {
            Self::BuyerSelfFunded => Ok(checked),
            Self::SponsoredSubsidy => {
                Err(PaymentDeclarationError::SponsoredPaidAcquisitionRefused { funding_mode: self })
            }
        }
    }
}

impl TryFrom<&str> for PaymentFundingMode {
    type Error = PaymentDeclarationError;

    fn try_from(value: &str) -> PaymentFundingModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentFundingMode {
    type Error = PaymentDeclarationError;

    fn try_from(value: u8) -> PaymentFundingModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ExpiryRefundTrigger {
    /// Complete ordered slice of both closed [`ExpiryRefundTrigger`] variants.
    pub const ALL: [Self; 2] = [Self::DeadlineLapsed, Self::FreezeCutover];

    /// Total canonical lowercase snake-case spelling for this expiry refund trigger.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeadlineLapsed => "deadline_lapsed",
            Self::FreezeCutover => "freeze_cutover",
        }
    }

    /// Admits canonical boundary text into [`ExpiryRefundTrigger`].
    pub fn try_from_name(name: &str) -> ExpiryRefundTriggerAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentDeclarationDomain::ExpiryRefundTrigger,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this expiry refund trigger.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeadlineLapsed => 1,
            Self::FreezeCutover => 2,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`ExpiryRefundTrigger`].
    pub fn try_from_wire_code(wire_code: u8) -> ExpiryRefundTriggerAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PaymentDeclarationDomain::ExpiryRefundTrigger,
            wire_code,
        )
    }

    /// Returns `true` when this expiry trigger is admitted on `chain_namespace` (`FreezeCutover` is supported solely on `Eip155`).
    #[must_use]
    pub const fn is_supported_on_namespace(self, chain_namespace: Caip2ChainNamespace) -> bool {
        match (self, chain_namespace) {
            (Self::DeadlineLapsed, Caip2ChainNamespace::Eip155 | Caip2ChainNamespace::ChainPq)
            | (Self::FreezeCutover, Caip2ChainNamespace::Eip155) => true,
            (Self::FreezeCutover, Caip2ChainNamespace::ChainPq) => false,
        }
    }
}

impl TryFrom<&str> for ExpiryRefundTrigger {
    type Error = PaymentDeclarationError;

    fn try_from(value: &str) -> ExpiryRefundTriggerAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ExpiryRefundTrigger {
    type Error = PaymentDeclarationError;

    fn try_from(value: u8) -> ExpiryRefundTriggerAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentLockLifecycleState {
    /// Complete ordered slice of all four closed [`PaymentLockLifecycleState`] variants.
    pub const ALL: [Self; 4] = [
        Self::Absent,
        Self::ProvisionalLocked,
        Self::ReleasedToSeller,
        Self::RefundedToBuyer,
    ];

    /// Total canonical lowercase snake-case spelling for this lock lifecycle state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::ProvisionalLocked => "provisional_locked",
            Self::ReleasedToSeller => "released_to_seller",
            Self::RefundedToBuyer => "refunded_to_buyer",
        }
    }

    /// Admits canonical boundary text into [`PaymentLockLifecycleState`].
    pub fn try_from_name(name: &str) -> PaymentLockLifecycleStateAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentDeclarationDomain::LockLifecycleState,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this lock lifecycle state.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Absent => 1,
            Self::ProvisionalLocked => 2,
            Self::ReleasedToSeller => 3,
            Self::RefundedToBuyer => 4,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentLockLifecycleState`].
    pub fn try_from_wire_code(wire_code: u8) -> PaymentLockLifecycleStateAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PaymentDeclarationDomain::LockLifecycleState,
            wire_code,
        )
    }

    /// Returns `true` for terminal settlement states (`ReleasedToSeller` and `RefundedToBuyer`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        match self {
            Self::Absent | Self::ProvisionalLocked => false,
            Self::ReleasedToSeller | Self::RefundedToBuyer => true,
        }
    }
}

impl TryFrom<&str> for PaymentLockLifecycleState {
    type Error = PaymentDeclarationError;

    fn try_from(value: &str) -> PaymentLockLifecycleStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentLockLifecycleState {
    type Error = PaymentDeclarationError;

    fn try_from(value: u8) -> PaymentLockLifecycleStateAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentCrashRepetitionPolicy {
    /// Complete ordered slice of both closed [`PaymentCrashRepetitionPolicy`] variants.
    pub const ALL: [Self; 2] = [Self::ReconcileByKey, Self::IdempotentReplayOnly];

    /// Total canonical lowercase snake-case spelling for this crash-repetition policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReconcileByKey => "reconcile_by_key",
            Self::IdempotentReplayOnly => "idempotent_replay_only",
        }
    }

    /// Admits canonical boundary text into [`PaymentCrashRepetitionPolicy`].
    pub fn try_from_name(name: &str) -> PaymentCrashRepetitionPolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentDeclarationDomain::CrashRepetitionPolicy,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this crash-repetition policy.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReconcileByKey => 1,
            Self::IdempotentReplayOnly => 2,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentCrashRepetitionPolicy`].
    pub fn try_from_wire_code(wire_code: u8) -> PaymentCrashRepetitionPolicyAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PaymentDeclarationDomain::CrashRepetitionPolicy,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PaymentCrashRepetitionPolicy {
    type Error = PaymentDeclarationError;

    fn try_from(value: &str) -> PaymentCrashRepetitionPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentCrashRepetitionPolicy {
    type Error = PaymentDeclarationError;

    fn try_from(value: u8) -> PaymentCrashRepetitionPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
