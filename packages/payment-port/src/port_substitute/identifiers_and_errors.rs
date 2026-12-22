//! Closed-set identifier methods, `TryFrom` boundary admissions, secret-free `Debug`/`Display` formatting, and `std::error::Error` source delegation for [`super`].

use std::fmt::{Debug, Formatter};

use super::interface::{
    PaymentPortContractCheck, PaymentPortContractCheckAdmissionReturn,
    PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams, PaymentPortSubstitute,
    PaymentPortSubstituteConstructorParams, PaymentSubstituteDomain,
    PaymentSubstituteDomainAdmissionReturn, PaymentSubstituteServiceState,
    PaymentSubstituteServiceStateAdmissionReturn, PaymentSubstituteSetupError,
    PaymentSubstituteSubjectFactory, PaymentSubstituteSubjectFactoryConstructorParams,
    PreparedPaymentPortContractSubject,
};

impl PaymentSubstituteDomain {
    /// All closed [`PaymentSubstituteDomain`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Domain, Self::ServiceState, Self::ContractCheck];

    /// Total canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ServiceState => "service_state",
            Self::ContractCheck => "contract_check",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`, with `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ServiceState => 2_u8,
            Self::ContractCheck => 3_u8,
        }
    }

    /// Admits a canonical snake-case boundary spelling or fails closed with [`PaymentSubstituteSetupError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> PaymentSubstituteDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymentSubstituteSetupError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary wire code (`1_u8..=3_u8`) or fails closed with [`PaymentSubstituteSetupError::UnknownWireCode`].
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentSubstituteDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::ServiceState),
            3_u8 => Ok(Self::ContractCheck),
            _ => Err(PaymentSubstituteSetupError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymentSubstituteDomain {
    type Error = PaymentSubstituteSetupError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentSubstituteDomain {
    type Error = PaymentSubstituteSetupError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl PaymentSubstituteServiceState {
    /// All closed [`PaymentSubstituteServiceState`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::Healthy,
        Self::BackendOffline,
        Self::PolicyRefused,
        Self::InFlightTimedOut,
        Self::NotificationDropped,
        Self::FreezeCutoverActive,
    ];

    /// Total canonical lowercase snake-case spelling for this service state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::BackendOffline => "backend_offline",
            Self::PolicyRefused => "policy_refused",
            Self::InFlightTimedOut => "in_flight_timed_out",
            Self::NotificationDropped => "notification_dropped",
            Self::FreezeCutoverActive => "freeze_cutover_active",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=6_u8`, with `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Healthy => 1_u8,
            Self::BackendOffline => 2_u8,
            Self::PolicyRefused => 3_u8,
            Self::InFlightTimedOut => 4_u8,
            Self::NotificationDropped => 5_u8,
            Self::FreezeCutoverActive => 6_u8,
        }
    }

    /// Admits a canonical snake-case boundary spelling or fails closed with [`PaymentSubstituteSetupError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> PaymentSubstituteServiceStateAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymentSubstituteSetupError::UnknownIdentifierName {
            domain: PaymentSubstituteDomain::ServiceState,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary wire code (`1_u8..=6_u8`) or fails closed with [`PaymentSubstituteSetupError::UnknownWireCode`].
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentSubstituteServiceStateAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Healthy),
            2_u8 => Ok(Self::BackendOffline),
            3_u8 => Ok(Self::PolicyRefused),
            4_u8 => Ok(Self::InFlightTimedOut),
            5_u8 => Ok(Self::NotificationDropped),
            6_u8 => Ok(Self::FreezeCutoverActive),
            _ => Err(PaymentSubstituteSetupError::UnknownWireCode {
                domain: PaymentSubstituteDomain::ServiceState,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymentSubstituteServiceState {
    type Error = PaymentSubstituteSetupError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentSubstituteServiceState {
    type Error = PaymentSubstituteSetupError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl PaymentPortContractCheck {
    /// All closed [`PaymentPortContractCheck`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=8_u8`).
    pub const ALL: [Self; 8] = [
        Self::BaselineProducerAndConsumer,
        Self::InsufficientBalanceAndFunding,
        Self::DeliveryGatedReleaseAndReplay,
        Self::LapsedDeadlineExpiryRefund,
        Self::FreezeCutoverRefundPolicy,
        Self::UnboundPaymentAssetRefusal,
        Self::LockStatusAndKeyOnlyResume,
        Self::LapsedLeaseReconciliation,
    ];

    /// Total canonical lowercase snake-case spelling for this contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BaselineProducerAndConsumer => "baseline_producer_and_consumer",
            Self::InsufficientBalanceAndFunding => "insufficient_balance_and_funding",
            Self::DeliveryGatedReleaseAndReplay => "delivery_gated_release_and_replay",
            Self::LapsedDeadlineExpiryRefund => "lapsed_deadline_expiry_refund",
            Self::FreezeCutoverRefundPolicy => "freeze_cutover_refund_policy",
            Self::UnboundPaymentAssetRefusal => "unbound_payment_asset_refusal",
            Self::LockStatusAndKeyOnlyResume => "lock_status_and_key_only_resume",
            Self::LapsedLeaseReconciliation => "lapsed_lease_reconciliation",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=8_u8`, with `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BaselineProducerAndConsumer => 1_u8,
            Self::InsufficientBalanceAndFunding => 2_u8,
            Self::DeliveryGatedReleaseAndReplay => 3_u8,
            Self::LapsedDeadlineExpiryRefund => 4_u8,
            Self::FreezeCutoverRefundPolicy => 5_u8,
            Self::UnboundPaymentAssetRefusal => 6_u8,
            Self::LockStatusAndKeyOnlyResume => 7_u8,
            Self::LapsedLeaseReconciliation => 8_u8,
        }
    }

    /// Admits a canonical snake-case boundary spelling or fails closed with [`PaymentSubstituteSetupError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> PaymentPortContractCheckAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymentSubstituteSetupError::UnknownIdentifierName {
            domain: PaymentSubstituteDomain::ContractCheck,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary wire code (`1_u8..=8_u8`) or fails closed with [`PaymentSubstituteSetupError::UnknownWireCode`].
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentPortContractCheckAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::BaselineProducerAndConsumer),
            2_u8 => Ok(Self::InsufficientBalanceAndFunding),
            3_u8 => Ok(Self::DeliveryGatedReleaseAndReplay),
            4_u8 => Ok(Self::LapsedDeadlineExpiryRefund),
            5_u8 => Ok(Self::FreezeCutoverRefundPolicy),
            6_u8 => Ok(Self::UnboundPaymentAssetRefusal),
            7_u8 => Ok(Self::LockStatusAndKeyOnlyResume),
            8_u8 => Ok(Self::LapsedLeaseReconciliation),
            _ => Err(PaymentSubstituteSetupError::UnknownWireCode {
                domain: PaymentSubstituteDomain::ContractCheck,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for PaymentPortContractCheck {
    type Error = PaymentSubstituteSetupError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentPortContractCheck {
    type Error = PaymentSubstituteSetupError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl Debug for PaymentPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentPortSubstituteConstructorParams")
            .field("member_id", &self.declaration.member_id)
            .field("initial_state", &self.initial_state)
            .field("initial_unix_seconds", &self.initial_unix_seconds)
            .field("observed_settlement_tier", &self.observed_settlement_tier)
            .field(
                "default_unseeded_buyer_balance",
                &self.default_unseeded_buyer_balance,
            )
            .field("initial_balance_count", &self.initial_balances.len())
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .finish()
    }
}

impl Debug for PaymentPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        f.debug_struct("PaymentPortSubstitute")
            .field("member_id", &self.declaration.member_id)
            .field("active_state", &guard.active_state)
            .field("current_unix_seconds", &guard.current_unix_seconds)
            .field("observed_settlement_tier", &guard.observed_settlement_tier)
            .field(
                "default_unseeded_buyer_balance",
                &self.default_unseeded_buyer_balance,
            )
            .field("tracked_account_count", &guard.balances.len())
            .field("tracked_lock_count", &guard.locks.len())
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .finish()
    }
}

impl Debug for PaymentSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentSubstituteSubjectFactoryConstructorParams")
            .field("member_id", &self.declaration.member_id)
            .field("chain_namespace_count", &self.chain_ids_by_namespace.len())
            .field("min_payment_amount", &self.min_payment_amount)
            .field("max_payment_amount", &self.max_payment_amount)
            .field("observed_settlement_tier", &self.observed_settlement_tier)
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .finish()
    }
}

impl Debug for PaymentSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentSubstituteSubjectFactory")
            .field("member_id", &self.declaration.member_id)
            .field("chain_namespace_count", &self.chain_ids_by_namespace.len())
            .field("min_payment_amount", &self.min_payment_amount)
            .field("max_payment_amount", &self.max_payment_amount)
            .field("observed_settlement_tier", &self.observed_settlement_tier)
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .finish()
    }
}

impl Debug for PreparedPaymentPortContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedPaymentPortContractSubject")
            .field("member_id", &self.declaration.member_id)
            .field("chain_ids_by_namespace", &self.chain_ids_by_namespace)
            .field("min_payment_amount", &self.min_payment_amount)
            .field("max_payment_amount", &self.max_payment_amount)
            .field("current_unix_seconds", &self.current_unix_seconds)
            .finish()
    }
}

impl Debug for PaymentPortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentPortContractRunnerDeps")
            .field(
                "subject_factory",
                &"<dyn IPaymentPortContractSubjectFactory>",
            )
            .finish()
    }
}

impl Debug for PaymentPortContractRunnerParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentPortContractRunnerParams")
            .field("sample_seed", &self.sample_seed)
            .field("initial_unix_seconds", &self.initial_unix_seconds)
            .field(
                "idempotency_wrapping_key_form",
                &self.idempotency_wrapping_key.form_descriptor(),
            )
            .finish()
    }
}
