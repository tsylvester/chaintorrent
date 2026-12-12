//! Unit tests proving [`FencingTokenComparison`] and [`FencingToken`] monotonicity, grant ordering, and rendering branches of [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    FencingToken, FencingTokenComparison, INITIAL_FENCING_TOKEN_VALUE, IdempotencyPrimitiveError,
};
use super::mock::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
    build_fencing_token_constructor_params,
};

/// Covers: XA-03, BRANCH-FENCING-COMPARISON-SPELLING, BRANCH-FENCING-COMPARISON-TAG
/// Contract: FencingTokenComparison::name and FencingTokenComparison::tag map all three variants to distinct canonical spellings and nonzero tags.
/// Arrange: Superseded, Current, and AheadOfGrant in declaration order.
/// Act: evaluate name() and tag() on all three variants.
/// Assert: spellings equal ["superseded", "current", "ahead_of_grant"] and tags equal [1_u8, 2_u8, 3_u8] with all entries distinct.
#[test]
fn fencing_token_comparison_name_and_tag_cover_all_variants() {
    // Arrange
    let variants = [
        FencingTokenComparison::Superseded,
        FencingTokenComparison::Current,
        FencingTokenComparison::AheadOfGrant,
    ];

    // Act
    let spellings = variants.map(FencingTokenComparison::name);
    let tags = variants.map(FencingTokenComparison::tag);

    // Assert
    assert_eq!(spellings, ["superseded", "current", "ahead_of_grant"]);
    assert_eq!(tags, [1_u8, 2_u8, 3_u8]);
    let unique_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    let unique_tags: BTreeSet<u8> = tags.into_iter().collect();
    assert_eq!(unique_spellings.len(), 3);
    assert_eq!(unique_tags.len(), 3);
} // fencing_token_comparison_name_and_tag_cover_all_variants

/// Covers: XA-03, BRANCH-FENCING-TOKEN-INITIAL, BRANCH-FENCING-TOKEN-SEQUENCE
/// Contract: FencingToken::initial constructs the starting grant sequence INITIAL_FENCING_TOKEN_VALUE (1_u64).
/// Arrange: INITIAL_FENCING_TOKEN_VALUE constant.
/// Act: invoke FencingToken::initial() and read sequence().
/// Assert: sequence() equals 1_u64 and INITIAL_FENCING_TOKEN_VALUE.
#[test]
fn fencing_token_initial_and_sequence_return_unit_start_value() {
    // Arrange
    let expected_initial = INITIAL_FENCING_TOKEN_VALUE;

    // Act
    let initial_token = FencingToken::initial();
    let sequence = initial_token.sequence();

    // Assert
    assert_eq!(sequence, 1_u64);
    assert_eq!(sequence, expected_initial);
} // fencing_token_initial_and_sequence_return_unit_start_value

/// Covers: XA-03, BRANCH-FENCING-TOKEN-TRY-NEW-ZERO
/// Contract: FencingToken::try_new refuses sequence 0_u64 with IdempotencyPrimitiveError::ZeroFencingToken.
/// Arrange: FencingTokenConstructorParams built with sequence overridden to 0_u64.
/// Act: call FencingToken::try_new.
/// Assert: returns Err(IdempotencyPrimitiveError::ZeroFencingToken).
#[test]
fn fencing_token_try_new_refuses_zero_sequence() {
    // Arrange
    let params = build_fencing_token_constructor_params(FencingTokenConstructorParamsOverrides {
        sequence: Some(0_u64),
    });

    // Act
    let outcome = FencingToken::try_new(params);

    // Assert
    assert_eq!(outcome, Err(IdempotencyPrimitiveError::ZeroFencingToken));
} // fencing_token_try_new_refuses_zero_sequence

/// Covers: XA-03, BRANCH-FENCING-TOKEN-TRY-NEW-VALID, BRANCH-FENCING-TOKEN-DISPLAY
/// Contract: FencingToken::try_new admits nonzero sequences and Display formats FencingToken(<sequence>).
/// Arrange: FencingTokenConstructorParams built with sequence overridden to 42_u64.
/// Act: construct FencingToken via try_new and format via std::fmt::Display.
/// Assert: sequence() equals 42_u64 and Display text equals "FencingToken(42)".
#[test]
fn fencing_token_try_new_admits_nonzero_sequences_and_formats_display() {
    // Arrange
    let params = build_fencing_token_constructor_params(FencingTokenConstructorParamsOverrides {
        sequence: Some(42_u64),
    });

    // Act
    let token = FencingToken::try_new(params).expect("nonzero sequence 42 is admitted");
    let rendered = token.to_string();

    // Assert
    assert_eq!(token.sequence(), 42_u64);
    assert_eq!(rendered, "FencingToken(42)");
} // fencing_token_try_new_admits_nonzero_sequences_and_formats_display

/// Covers: XA-03, BRANCH-FENCING-TOKEN-ADVANCE-SUCCESS, BRANCH-FENCING-TOKEN-ADVANCE-OVERFLOW
/// Contract: FencingToken::advance increments below u64::MAX and refuses wrap-around at u64::MAX with FencingTokenOverflow.
/// Arrange: one token at sequence 9_u64 and one saturated token at u64::MAX.
/// Act: call advance() on both tokens.
/// Assert: sequence 9_u64 advances to 10_u64 while u64::MAX returns Err(IdempotencyPrimitiveError::FencingTokenOverflow).
#[test]
fn fencing_token_advance_increments_monotonically_and_refuses_u64_max_overflow() {
    // Arrange
    let active = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(9_u64),
    });
    let saturated = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(u64::MAX),
    });

    // Act
    let next = active
        .advance()
        .expect("sequence 9 advances without overflow");
    let overflow = saturated.advance();

    // Assert
    assert_eq!(next.sequence(), 10_u64);
    assert_eq!(
        overflow,
        Err(IdempotencyPrimitiveError::FencingTokenOverflow)
    );
} // fencing_token_advance_increments_monotonically_and_refuses_u64_max_overflow

/// Covers: XA-03, BRANCH-FENCING-TOKEN-COMPARE-SUPERSEDED, BRANCH-FENCING-TOKEN-COMPARE-CURRENT, BRANCH-FENCING-TOKEN-COMPARE-AHEAD, BRANCH-FENCING-TOKEN-IS-SUPERSEDED-TRUE, BRANCH-FENCING-TOKEN-IS-SUPERSEDED-FALSE
/// Contract: compare_to_grant and is_superseded_by classify tokens below, equal to, and above current_grant.
/// Arrange: current_grant at sequence 5_u64 alongside presented tokens at 4_u64, 5_u64, and 6_u64.
/// Act: evaluate compare_to_grant(current_grant) and is_superseded_by(current_grant) for all three tokens.
/// Assert: 4 is Superseded (true), 5 is Current (false), and 6 is AheadOfGrant (false).
#[test]
fn fencing_token_compare_and_is_superseded_classify_grant_ordering() {
    // Arrange
    let current_grant = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(5_u64),
    });
    let stale = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(4_u64),
    });
    let matching = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(5_u64),
    });
    let ahead = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(6_u64),
    });

    // Act
    let stale_cmp = stale.compare_to_grant(current_grant);
    let matching_cmp = matching.compare_to_grant(current_grant);
    let ahead_cmp = ahead.compare_to_grant(current_grant);

    // Assert
    assert_eq!(stale_cmp, FencingTokenComparison::Superseded);
    assert!(stale.is_superseded_by(current_grant));
    assert_eq!(matching_cmp, FencingTokenComparison::Current);
    assert!(!matching.is_superseded_by(current_grant));
    assert_eq!(ahead_cmp, FencingTokenComparison::AheadOfGrant);
    assert!(!ahead.is_superseded_by(current_grant));
} // fencing_token_compare_and_is_superseded_classify_grant_ordering

/// Covers: XA-03, BRANCH-FENCING-TOKEN-VERIFY-SUPERSEDED, BRANCH-FENCING-TOKEN-VERIFY-UNISSUED, BRANCH-FENCING-TOKEN-VERIFY-ACTIVE
/// Contract: verify_active_grant admits only current_grant and refuses superseded or unissued ahead-of-grant tokens.
/// Arrange: current_grant at sequence 5_u64 alongside presented tokens at 4_u64, 5_u64, and 6_u64.
/// Act: invoke verify_active_grant(current_grant) on each presented token.
/// Assert: 4 returns Err(SupersededFencingToken), 6 returns Err(UnissuedFencingToken), and 5 returns Ok(token_5).
#[test]
fn fencing_token_verify_active_grant_enforces_exact_active_grant() {
    // Arrange
    let current_grant = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(5_u64),
    });
    let stale = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(4_u64),
    });
    let matching = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(5_u64),
    });
    let ahead = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(6_u64),
    });

    // Act
    let stale_result = stale.verify_active_grant(current_grant);
    let ahead_result = ahead.verify_active_grant(current_grant);
    let active_result = matching.verify_active_grant(current_grant);

    // Assert
    assert_eq!(
        stale_result,
        Err(IdempotencyPrimitiveError::SupersededFencingToken {
            presented: stale,
            current_grant,
        })
    );
    assert_eq!(
        ahead_result,
        Err(IdempotencyPrimitiveError::UnissuedFencingToken {
            presented: ahead,
            current_grant,
        })
    );
    assert_eq!(active_result, Ok(matching));
} // fencing_token_verify_active_grant_enforces_exact_active_grant
