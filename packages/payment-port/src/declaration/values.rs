//! Bounded value-object constructors, checked arithmetic, expiry-window checks, and accessors for [`super`].

use super::interface::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, CheckedPaymentAmountReturn,
    MAX_LOCK_EXPIRY_WINDOW_SECONDS, MIN_LOCK_EXPIRY_WINDOW_SECONDS, MIN_PAYMENT_AMOUNT_MINOR_UNITS,
    PAYMENT_LOCK_ID_BYTES, PaymentDeclarationError, PaymentLockId, PaymentLockIdConstructorParams,
    PaymentLockIdReturn, PublishedLockExpiryWindow, PublishedLockExpiryWindowConstructorParams,
    PublishedLockExpiryWindowReturn, RemainingPaymentBalanceReturn,
};

impl CheckedPaymentAmount {
    /// Admits a strictly positive minor-unit payment amount (`>= MIN_PAYMENT_AMOUNT_MINOR_UNITS`).
    pub fn try_new(params: CheckedPaymentAmountConstructorParams) -> CheckedPaymentAmountReturn {
        if params.minor_units < MIN_PAYMENT_AMOUNT_MINOR_UNITS {
            return Err(PaymentDeclarationError::ZeroPaymentAmount);
        }
        Ok(Self {
            minor_units: params.minor_units,
        })
    }

    /// Returns the validated positive payment amount in minor units.
    #[must_use]
    pub const fn minor_units(self) -> u128 {
        self.minor_units
    }

    /// Adds `rhs` with explicit overflow checking (`AmountArithmeticOverflow`).
    pub fn checked_add(self, rhs: Self) -> CheckedPaymentAmountReturn {
        let sum = self
            .minor_units
            .checked_add(rhs.minor_units)
            .ok_or(PaymentDeclarationError::AmountArithmeticOverflow)?;
        Ok(Self { minor_units: sum })
    }

    /// Subtracts `rhs` with explicit underflow and positive-remainder checks.
    pub fn checked_sub(self, rhs: Self) -> CheckedPaymentAmountReturn {
        let diff = self
            .minor_units
            .checked_sub(rhs.minor_units)
            .ok_or(PaymentDeclarationError::AmountArithmeticUnderflow)?;
        Self::try_new(CheckedPaymentAmountConstructorParams { minor_units: diff })
    }

    /// Subtracts `debit` from this balance, admitting an exact `0` remainder without underflow (`RO-02`, `LC-10`).
    pub fn checked_remaining_after_debit(self, debit: Self) -> RemainingPaymentBalanceReturn {
        self.minor_units
            .checked_sub(debit.minor_units)
            .ok_or(PaymentDeclarationError::AmountArithmeticUnderflow)
    }
}

impl PublishedLockExpiryWindow {
    /// Validates nonzero timestamps and bounded lock expiry duration `[MIN_LOCK_EXPIRY_WINDOW_SECONDS, MAX_LOCK_EXPIRY_WINDOW_SECONDS]`.
    pub fn try_new(
        params: PublishedLockExpiryWindowConstructorParams,
    ) -> PublishedLockExpiryWindowReturn {
        if params.created_at_unix_seconds == 0 || params.expires_at_unix_seconds == 0 {
            return Err(PaymentDeclarationError::ZeroExpiryTimestamp);
        }
        let duration_seconds = match params
            .expires_at_unix_seconds
            .checked_sub(params.created_at_unix_seconds)
        {
            None | Some(0) => {
                return Err(PaymentDeclarationError::ExpiryNotAfterCreation {
                    created_at_unix_seconds: params.created_at_unix_seconds,
                    expires_at_unix_seconds: params.expires_at_unix_seconds,
                });
            }
            Some(duration) => duration,
        };
        if duration_seconds < MIN_LOCK_EXPIRY_WINDOW_SECONDS {
            return Err(PaymentDeclarationError::ExpiryWindowBelowMinimum {
                duration_seconds,
                min_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            });
        }
        if duration_seconds > MAX_LOCK_EXPIRY_WINDOW_SECONDS {
            return Err(PaymentDeclarationError::ExpiryWindowExceedsMaximum {
                duration_seconds,
                max_seconds: MAX_LOCK_EXPIRY_WINDOW_SECONDS,
            });
        }
        Ok(Self {
            created_at_unix_seconds: params.created_at_unix_seconds,
            expires_at_unix_seconds: params.expires_at_unix_seconds,
        })
    }

    /// Returns the lock creation timestamp in Unix seconds.
    #[must_use]
    pub const fn created_at_unix_seconds(self) -> u64 {
        self.created_at_unix_seconds
    }

    /// Returns the published lock expiry timestamp in Unix seconds.
    #[must_use]
    pub const fn expires_at_unix_seconds(self) -> u64 {
        self.expires_at_unix_seconds
    }

    /// Returns the validated expiry window duration in seconds.
    #[must_use]
    pub const fn duration_seconds(self) -> u64 {
        self.expires_at_unix_seconds
            .saturating_sub(self.created_at_unix_seconds)
    }

    /// Returns `true` when `observed_at_unix_seconds` has reached or passed `expires_at_unix_seconds`.
    #[must_use]
    pub const fn is_lapsed_at(self, observed_at_unix_seconds: u64) -> bool {
        observed_at_unix_seconds >= self.expires_at_unix_seconds
    }
}

impl PaymentLockId {
    /// Admits a non-zero `bytes64` payment lock identifier, refusing `[0_u8; PAYMENT_LOCK_ID_BYTES]`.
    pub fn try_new(params: PaymentLockIdConstructorParams) -> PaymentLockIdReturn {
        if params.bytes == [0_u8; PAYMENT_LOCK_ID_BYTES] {
            return Err(PaymentDeclarationError::ZeroPaymentLockId);
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Borrows the validated non-zero `bytes64` payment lock identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PAYMENT_LOCK_ID_BYTES] {
        &self.bytes
    }
}
