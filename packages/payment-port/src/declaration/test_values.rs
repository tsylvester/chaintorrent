//! Unit tests for `CheckedPaymentAmount`, `PublishedLockExpiryWindow`, and `PaymentLockId` bounded value objects in [`super`].

#![allow(clippy::expect_used)]

use super::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParamsOverrides,
    MAX_LOCK_EXPIRY_WINDOW_SECONDS, MIN_LOCK_EXPIRY_WINDOW_SECONDS, MIN_PAYMENT_AMOUNT_MINOR_UNITS,
    PAYMENT_LOCK_ID_BYTES, PaymentDeclarationError, PaymentLockId,
    PaymentLockIdConstructorParamsOverrides, PublishedLockExpiryWindow,
    PublishedLockExpiryWindowConstructorParamsOverrides, build_checked_payment_amount,
    build_checked_payment_amount_constructor_params, build_payment_lock_id,
    build_payment_lock_id_constructor_params, build_published_lock_expiry_window,
    build_published_lock_expiry_window_constructor_params,
};

/// Covers: LC-10, RO-02, BRANCH-AMOUNT-TRY-NEW-ZERO, BRANCH-AMOUNT-TRY-NEW-VALID
/// Contract: CheckedPaymentAmount::try_new refuses 0 minor units with ZeroPaymentAmount and admits values >= MIN_PAYMENT_AMOUNT_MINOR_UNITS.
/// Arrange: zero constructor params and positive constructor params at boundary 1.
/// Act: invoke CheckedPaymentAmount::try_new on zero and positive params.
/// Assert: zero fails with ZeroPaymentAmount; positive params succeed and minor_units() returns the exact input.
#[test]
fn checked_payment_amount_try_new_refuses_zero_and_admits_positive() {
    // Arrange
    let zero_params = build_checked_payment_amount_constructor_params(
        CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(0),
        },
    );
    let min_params = build_checked_payment_amount_constructor_params(
        CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(MIN_PAYMENT_AMOUNT_MINOR_UNITS),
        },
    );

    // Act
    let zero_outcome = CheckedPaymentAmount::try_new(zero_params);
    let min_outcome = CheckedPaymentAmount::try_new(min_params);

    // Assert
    assert_eq!(
        zero_outcome,
        Err(PaymentDeclarationError::ZeroPaymentAmount)
    );
    let admitted = min_outcome.expect("minimum positive minor_units succeeds");
    assert_eq!(admitted.minor_units(), MIN_PAYMENT_AMOUNT_MINOR_UNITS);
} // checked_payment_amount_try_new_refuses_zero_and_admits_positive

/// Covers: LC-10, BRANCH-AMOUNT-CHECKED-ADD-OVERFLOW, BRANCH-AMOUNT-CHECKED-ADD-VALID
/// Contract: CheckedPaymentAmount::checked_add traps u128 overflow with AmountArithmeticOverflow and preserves valid nonzero sums.
/// Arrange: amounts (u128::MAX, 1) for overflow and (400, 250) for valid sum.
/// Act: call checked_add on both pairs.
/// Assert: overflow pair returns AmountArithmeticOverflow; valid pair returns CheckedPaymentAmount(650).
#[test]
fn checked_payment_amount_checked_add_traps_overflow_and_returns_valid_sum() {
    // Arrange
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(u128::MAX),
    });
    let one = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1),
    });
    let left = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(400),
    });
    let right = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(250),
    });

    // Act
    let overflow_outcome = max_amount.checked_add(one);
    let valid_outcome = left.checked_add(right);

    // Assert
    assert_eq!(
        overflow_outcome,
        Err(PaymentDeclarationError::AmountArithmeticOverflow)
    );
    let sum = valid_outcome.expect("non-overflowing addition succeeds");
    assert_eq!(sum.minor_units(), 650);
} // checked_payment_amount_checked_add_traps_overflow_and_returns_valid_sum

/// Covers: LC-10, RO-02, BRANCH-AMOUNT-CHECKED-SUB-UNDERFLOW, BRANCH-AMOUNT-CHECKED-SUB-ZERO-REMAINDER, BRANCH-AMOUNT-CHECKED-SUB-VALID
/// Contract: CheckedPaymentAmount::checked_sub returns AmountArithmeticUnderflow when lhs < rhs, ZeroPaymentAmount when lhs == rhs, and positive CheckedPaymentAmount when lhs > rhs.
/// Arrange: CheckedPaymentAmount values 100 and 250.
/// Act: evaluate 100 - 250, 250 - 250, and 250 - 100 via checked_sub.
/// Assert: outcomes match Err(AmountArithmeticUnderflow), Err(ZeroPaymentAmount), and Ok(CheckedPaymentAmount(150)).
#[test]
fn checked_payment_amount_checked_sub_handles_underflow_zero_and_positive_difference() {
    // Arrange
    let smaller = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(100),
    });
    let larger = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(250),
    });

    // Act
    let underflow = smaller.checked_sub(larger);
    let zero_rem = larger.checked_sub(larger);
    let positive = larger.checked_sub(smaller);

    // Assert
    assert_eq!(
        underflow,
        Err(PaymentDeclarationError::AmountArithmeticUnderflow)
    );
    assert_eq!(zero_rem, Err(PaymentDeclarationError::ZeroPaymentAmount));
    let diff = positive.expect("positive difference succeeds");
    assert_eq!(diff.minor_units(), 150);
} // checked_payment_amount_checked_sub_handles_underflow_zero_and_positive_difference

/// Covers: LC-10, RO-02, BRANCH-AMOUNT-REMAINING-AFTER-DEBIT-UNDERFLOW, BRANCH-AMOUNT-REMAINING-AFTER-DEBIT-VALID
/// Contract: checked_remaining_after_debit returns AmountArithmeticUnderflow when balance < debit and returns Ok(remaining) including exact 0 remainder when balance >= debit.
/// Arrange: balance 1000 with debits 1001, 1000, and 350.
/// Act: invoke checked_remaining_after_debit across all three debits.
/// Assert: 1001 fails with AmountArithmeticUnderflow, 1000 returns Ok(0), and 350 returns Ok(650).
#[test]
fn checked_payment_amount_remaining_after_debit_admits_zero_and_traps_underflow() {
    // Arrange
    let balance = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let too_large = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_001),
    });
    let exact = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let partial = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(350),
    });

    // Act
    let underflow = balance.checked_remaining_after_debit(too_large);
    let exact_zero = balance.checked_remaining_after_debit(exact);
    let leftover = balance.checked_remaining_after_debit(partial);

    // Assert
    assert_eq!(
        underflow,
        Err(PaymentDeclarationError::AmountArithmeticUnderflow)
    );
    assert_eq!(exact_zero, Ok(0));
    assert_eq!(leftover, Ok(650));
} // checked_payment_amount_remaining_after_debit_admits_zero_and_traps_underflow

/// Covers: LC-05, LC-10, BRANCH-EXPIRY-TRY-NEW-ZERO-TIMESTAMP, BRANCH-EXPIRY-TRY-NEW-NOT-AFTER-CREATION, BRANCH-EXPIRY-TRY-NEW-BELOW-MINIMUM, BRANCH-EXPIRY-TRY-NEW-EXCEEDS-MAXIMUM, BRANCH-EXPIRY-TRY-NEW-VALID, BRANCH-EXPIRY-IS-LAPSED-AT
/// Contract: PublishedLockExpiryWindow::try_new enforces nonzero timestamps, expires > created, duration in [60, 2_592_000], and is_lapsed_at returns true iff observed >= expires.
/// Arrange: zero-created, zero-expires, equal, reversed, below-min (59s), above-max (2_592_001s), and valid min/max boundary constructor params.
/// Act: construct PublishedLockExpiryWindow across all cases and probe is_lapsed_at before, at, and after expiry.
/// Assert: each invalid case returns its exact typed error; valid windows project exact timestamps and durations, and is_lapsed_at transitions from false to true at expires_at_unix_seconds.
#[test]
fn published_lock_expiry_window_enforces_bounds_and_lapse_threshold() {
    // Arrange
    let base = 1_700_000_000_u64;
    let zero_created = build_published_lock_expiry_window_constructor_params(
        PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(0),
            expires_at_unix_seconds: Some(base),
        },
    );
    let zero_expires = build_published_lock_expiry_window_constructor_params(
        PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(base),
            expires_at_unix_seconds: Some(0),
        },
    );
    let equal_timestamps = build_published_lock_expiry_window_constructor_params(
        PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(base),
            expires_at_unix_seconds: Some(base),
        },
    );
    let reversed_timestamps = build_published_lock_expiry_window_constructor_params(
        PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(base),
            expires_at_unix_seconds: Some(base.checked_sub(1).expect("base > 1")),
        },
    );
    let below_min = build_published_lock_expiry_window_constructor_params(
        PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(base),
            expires_at_unix_seconds: Some(
                base.checked_add(MIN_LOCK_EXPIRY_WINDOW_SECONDS)
                    .and_then(|v| v.checked_sub(1))
                    .expect("below-min timestamp fits"),
            ),
        },
    );
    let above_max = build_published_lock_expiry_window_constructor_params(
        PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(base),
            expires_at_unix_seconds: Some(
                base.checked_add(MAX_LOCK_EXPIRY_WINDOW_SECONDS)
                    .and_then(|v| v.checked_add(1))
                    .expect("above-max timestamp fits"),
            ),
        },
    );
    let valid_min_expires = base
        .checked_add(MIN_LOCK_EXPIRY_WINDOW_SECONDS)
        .expect("min expiry fits");
    let valid_max_expires = base
        .checked_add(MAX_LOCK_EXPIRY_WINDOW_SECONDS)
        .expect("max expiry fits");

    // Act
    let zero_created_err = PublishedLockExpiryWindow::try_new(zero_created);
    let zero_expires_err = PublishedLockExpiryWindow::try_new(zero_expires);
    let equal_err = PublishedLockExpiryWindow::try_new(equal_timestamps);
    let reversed_err = PublishedLockExpiryWindow::try_new(reversed_timestamps);
    let below_min_err = PublishedLockExpiryWindow::try_new(below_min);
    let above_max_err = PublishedLockExpiryWindow::try_new(above_max);
    let min_window =
        build_published_lock_expiry_window(PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(base),
            expires_at_unix_seconds: Some(valid_min_expires),
        });
    let max_window =
        build_published_lock_expiry_window(PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(base),
            expires_at_unix_seconds: Some(valid_max_expires),
        });

    // Assert
    assert_eq!(
        zero_created_err,
        Err(PaymentDeclarationError::ZeroExpiryTimestamp)
    );
    assert_eq!(
        zero_expires_err,
        Err(PaymentDeclarationError::ZeroExpiryTimestamp)
    );
    assert_eq!(
        equal_err,
        Err(PaymentDeclarationError::ExpiryNotAfterCreation {
            created_at_unix_seconds: base,
            expires_at_unix_seconds: base,
        })
    );
    assert_eq!(
        reversed_err,
        Err(PaymentDeclarationError::ExpiryNotAfterCreation {
            created_at_unix_seconds: base,
            expires_at_unix_seconds: base.checked_sub(1).expect("base > 1"),
        })
    );
    assert_eq!(
        below_min_err,
        Err(PaymentDeclarationError::ExpiryWindowBelowMinimum {
            duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS
                .checked_sub(1)
                .expect("min > 1"),
            min_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        above_max_err,
        Err(PaymentDeclarationError::ExpiryWindowExceedsMaximum {
            duration_seconds: MAX_LOCK_EXPIRY_WINDOW_SECONDS
                .checked_add(1)
                .expect("max + 1 fits"),
            max_seconds: MAX_LOCK_EXPIRY_WINDOW_SECONDS,
        })
    );
    assert_eq!(min_window.created_at_unix_seconds(), base);
    assert_eq!(min_window.expires_at_unix_seconds(), valid_min_expires);
    assert_eq!(
        min_window.duration_seconds(),
        MIN_LOCK_EXPIRY_WINDOW_SECONDS
    );
    assert_eq!(
        max_window.duration_seconds(),
        MAX_LOCK_EXPIRY_WINDOW_SECONDS
    );
    assert!(!min_window.is_lapsed_at(valid_min_expires.checked_sub(1).expect("expires > 1")));
    assert!(min_window.is_lapsed_at(valid_min_expires));
    assert!(
        min_window.is_lapsed_at(
            valid_min_expires
                .checked_add(10)
                .expect("expires + 10 fits")
        )
    );
} // published_lock_expiry_window_enforces_bounds_and_lapse_threshold

/// Covers: LC-05, LC-10, BRANCH-LOCK-ID-TRY-NEW-ZERO, BRANCH-LOCK-ID-TRY-NEW-VALID
/// Contract: PaymentLockId::try_new refuses all-zero 64-byte arrays with ZeroPaymentLockId and admits non-zero bytes64 identifiers.
/// Arrange: all-zero PaymentLockIdConstructorParams and a non-zero [0x9A; 64] PaymentLockIdConstructorParams.
/// Act: call PaymentLockId::try_new on both parameter values and inspect as_bytes().
/// Assert: all-zero returns Err(ZeroPaymentLockId) and non-zero succeeds returning &[0x9A; 64].
#[test]
fn payment_lock_id_refuses_all_zero_and_admits_nonzero_bytes64() {
    // Arrange
    let zero_params =
        build_payment_lock_id_constructor_params(PaymentLockIdConstructorParamsOverrides {
            bytes: Some([0_u8; PAYMENT_LOCK_ID_BYTES]),
        });
    let expected_bytes = [0x9A_u8; PAYMENT_LOCK_ID_BYTES];
    let valid_params =
        build_payment_lock_id_constructor_params(PaymentLockIdConstructorParamsOverrides {
            bytes: Some(expected_bytes),
        });

    // Act
    let zero_outcome = PaymentLockId::try_new(zero_params);
    let valid_outcome = PaymentLockId::try_new(valid_params);
    let built_default = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());

    // Assert
    assert_eq!(
        zero_outcome,
        Err(PaymentDeclarationError::ZeroPaymentLockId)
    );
    let admitted = valid_outcome.expect("non-zero bytes64 lock ID succeeds");
    assert_eq!(admitted.as_bytes(), &expected_bytes);
    assert_ne!(built_default.as_bytes(), &[0_u8; PAYMENT_LOCK_ID_BYTES]);
} // payment_lock_id_refuses_all_zero_and_admits_nonzero_bytes64
