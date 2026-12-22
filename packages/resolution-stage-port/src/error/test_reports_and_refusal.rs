//! Unit tests proving `SourceExhaustionReport`, `CompetingRootsReport`, and `SetMatchMismatchReport` validation and accessors for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_deployment_id, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    build_ct_merkle_512_root,
};

use crate::declaration::{
    MAX_COMPETING_ROOTS_REPORTED, MAX_GRANT_WAIT_BUDGET_MILLIS, MAX_HEDGE_DELAY_MILLIS,
    MIN_GRANT_WAIT_BUDGET_MILLIS, MIN_HEDGE_DELAY_MILLIS, ResolutionOperatingMode,
    ResolutionSourceStage,
};

use super::interface::{
    CompetingRootsReport, MIN_COMPETING_ROOTS_REPORTED, ResolutionStageErrorValidationError,
    SetMatchMismatchReport, SourceExhaustionReport,
};
use super::mock::{
    CompetingRootsReportParamsOverrides, SetMatchMismatchReportParamsOverrides,
    SourceExhaustionReportParamsOverrides, build_competing_roots_report,
    build_competing_roots_report_params, build_set_match_mismatch_report,
    build_set_match_mismatch_report_params, build_source_exhaustion_report,
    build_source_exhaustion_report_params,
};

/// Covers: PR-03, BRANCH-EXHAUSTION-HEDGE-DELAY-OUT-OF-BOUNDS
/// Contract: `SourceExhaustionReport::try_new` refuses hedge delays below `MIN_HEDGE_DELAY_MILLIS` or above `MAX_HEDGE_DELAY_MILLIS` with exact `HedgeDelayOutOfBounds`.
/// Arrange: `SourceExhaustionReportParams` with `hedge_delay_millis = 0` and `hedge_delay_millis = MAX_HEDGE_DELAY_MILLIS + 1`.
/// Act: invoke `SourceExhaustionReport::try_new` on both out-of-bounds delays.
/// Assert: both calls return `Err(HedgeDelayOutOfBounds { actual_millis, min_millis: MIN_HEDGE_DELAY_MILLIS, max_millis: MAX_HEDGE_DELAY_MILLIS })`.
#[test]
fn source_exhaustion_report_rejects_hedge_delay_out_of_bounds() {
    // Arrange
    let cases = [0_u64, MAX_HEDGE_DELAY_MILLIS + 1];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|actual_millis| {
            let params =
                build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
                    hedge_delay_millis: Some(actual_millis),
                    ..Default::default()
                });
            (actual_millis, SourceExhaustionReport::try_new(params))
        })
        .collect();

    // Assert
    for (actual_millis, result) in results {
        assert_eq!(
            result,
            Err(ResolutionStageErrorValidationError::HedgeDelayOutOfBounds {
                actual_millis,
                min_millis: MIN_HEDGE_DELAY_MILLIS,
                max_millis: MAX_HEDGE_DELAY_MILLIS,
            })
        );
    }
} // source_exhaustion_report_rejects_hedge_delay_out_of_bounds

/// Covers: PR-03, BRANCH-EXHAUSTION-GRANT-WAIT-OUT-OF-BOUNDS
/// Contract: `SourceExhaustionReport::try_new` refuses `DefaultHedged` `Some(wait)` grant-wait budgets outside `MIN_GRANT_WAIT_BUDGET_MILLIS..=MAX_GRANT_WAIT_BUDGET_MILLIS` with exact `GrantWaitBudgetOutOfBounds`.
/// Arrange: `DefaultHedged` params with in-bounds hedge delay and `bounded_grant_wait_millis` set to `Some(0)` and `Some(MAX_GRANT_WAIT_BUDGET_MILLIS + 1)`.
/// Act: invoke `SourceExhaustionReport::try_new` on both out-of-bounds wait budgets.
/// Assert: both calls return `Err(GrantWaitBudgetOutOfBounds { actual_millis, min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS, max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS })`.
#[test]
fn source_exhaustion_report_rejects_default_hedged_grant_wait_out_of_bounds() {
    // Arrange
    let cases = [0_u64, MAX_GRANT_WAIT_BUDGET_MILLIS + 1];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|actual_millis| {
            let params =
                build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                    bounded_grant_wait_millis: Some(Some(actual_millis)),
                    ..Default::default()
                });
            (actual_millis, SourceExhaustionReport::try_new(params))
        })
        .collect();

    // Assert
    for (actual_millis, result) in results {
        assert_eq!(
            result,
            Err(
                ResolutionStageErrorValidationError::GrantWaitBudgetOutOfBounds {
                    actual_millis,
                    min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS,
                    max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS,
                }
            )
        );
    }
} // source_exhaustion_report_rejects_default_hedged_grant_wait_out_of_bounds

/// Covers: PR-03, SI-20, BRANCH-EXHAUSTION-INVALID-MODE-STATE
/// Contract: `SourceExhaustionReport::try_new` refuses mode-invariant violations in `CacheOnly` (non-`IngestSource` stage, `Some(wait)`, pending request, or running acquisition) and `DefaultHedged` (non-`SwarmCiphertextBoundedWaitGrant` stage, `None` wait, non-pending request, or stopped acquisition) with `InvalidSourceExhaustionState`.
/// Arrange: four invalid `CacheOnly` states and four invalid `DefaultHedged` states with in-bounds hedge delays.
/// Act: invoke `SourceExhaustionReport::try_new` on each invalid state.
/// Assert: every call returns `Err(InvalidSourceExhaustionState { operating_mode })` matching its mode.
#[test]
fn source_exhaustion_report_rejects_invalid_mode_states() {
    // Arrange
    let invalid_cases = [
        build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            last_attempted_stage: Some(ResolutionSourceStage::LocalPlaintextCas),
            bounded_grant_wait_millis: Some(None),
            request_left_pending: Some(false),
            acquisition_running: Some(false),
            ..Default::default()
        }),
        build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            last_attempted_stage: Some(ResolutionSourceStage::IngestSource),
            bounded_grant_wait_millis: Some(Some(MIN_GRANT_WAIT_BUDGET_MILLIS)),
            request_left_pending: Some(false),
            acquisition_running: Some(false),
            ..Default::default()
        }),
        build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            last_attempted_stage: Some(ResolutionSourceStage::IngestSource),
            bounded_grant_wait_millis: Some(None),
            request_left_pending: Some(true),
            acquisition_running: Some(false),
            ..Default::default()
        }),
        build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            last_attempted_stage: Some(ResolutionSourceStage::IngestSource),
            bounded_grant_wait_millis: Some(None),
            request_left_pending: Some(false),
            acquisition_running: Some(true),
            ..Default::default()
        }),
        build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
            last_attempted_stage: Some(ResolutionSourceStage::IngestSource),
            ..Default::default()
        }),
        build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
            bounded_grant_wait_millis: Some(None),
            ..Default::default()
        }),
        build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
            request_left_pending: Some(false),
            ..Default::default()
        }),
        build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
            acquisition_running: Some(false),
            ..Default::default()
        }),
    ];

    // Act
    let results: Vec<_> = invalid_cases
        .into_iter()
        .map(|params| {
            (
                params.operating_mode,
                SourceExhaustionReport::try_new(params),
            )
        })
        .collect();

    // Assert
    for (expected_mode, result) in results {
        assert_eq!(
            result,
            Err(
                ResolutionStageErrorValidationError::InvalidSourceExhaustionState {
                    operating_mode: expected_mode,
                }
            )
        );
    }
} // source_exhaustion_report_rejects_invalid_mode_states

/// Covers: PR-03, SI-20, BRANCH-EXHAUSTION-REPORT-VALID
/// Contract: `SourceExhaustionReport::try_new` admits valid `DefaultHedged` and `CacheOnly` states across inclusive min/max bounds and exposes all six validated fields via getters.
/// Arrange: boundary `DefaultHedged` (min and max bounds), boundary `CacheOnly`, and builder default report.
/// Act: construct each `SourceExhaustionReport` and query all six getters.
/// Assert: every report succeeds and returns the exact operating mode, last attempted stage, hedge delay, grant wait budget, pending flag, and acquisition flag.
#[test]
fn source_exhaustion_report_admits_valid_default_hedged_and_cache_only_states() {
    // Arrange
    let hedged_min = build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
        hedge_delay_millis: Some(MIN_HEDGE_DELAY_MILLIS),
        bounded_grant_wait_millis: Some(Some(MIN_GRANT_WAIT_BUDGET_MILLIS)),
        ..Default::default()
    });
    let hedged_max = build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
        hedge_delay_millis: Some(MAX_HEDGE_DELAY_MILLIS),
        bounded_grant_wait_millis: Some(Some(MAX_GRANT_WAIT_BUDGET_MILLIS)),
        ..Default::default()
    });
    let cache_only = build_source_exhaustion_report_params(SourceExhaustionReportParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        last_attempted_stage: Some(ResolutionSourceStage::IngestSource),
        hedge_delay_millis: Some(MAX_HEDGE_DELAY_MILLIS),
        bounded_grant_wait_millis: Some(None),
        request_left_pending: Some(false),
        acquisition_running: Some(false),
    });

    // Act
    let r_min = SourceExhaustionReport::try_new(hedged_min).expect("min hedged bounds valid");
    let r_max = SourceExhaustionReport::try_new(hedged_max).expect("max hedged bounds valid");
    let r_cache = SourceExhaustionReport::try_new(cache_only).expect("cache-only state valid");
    let built = build_source_exhaustion_report(SourceExhaustionReportParamsOverrides::default());

    // Assert
    assert_eq!(
        r_min.operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert_eq!(
        r_min.last_attempted_stage(),
        ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant
    );
    assert_eq!(r_min.hedge_delay_millis(), MIN_HEDGE_DELAY_MILLIS);
    assert_eq!(
        r_min.bounded_grant_wait_millis(),
        Some(MIN_GRANT_WAIT_BUDGET_MILLIS)
    );
    assert!(r_min.request_left_pending());
    assert!(r_min.acquisition_running());

    assert_eq!(r_max.hedge_delay_millis(), MAX_HEDGE_DELAY_MILLIS);
    assert_eq!(
        r_max.bounded_grant_wait_millis(),
        Some(MAX_GRANT_WAIT_BUDGET_MILLIS)
    );

    assert_eq!(r_cache.operating_mode(), ResolutionOperatingMode::CacheOnly);
    assert_eq!(
        r_cache.last_attempted_stage(),
        ResolutionSourceStage::IngestSource
    );
    assert_eq!(r_cache.hedge_delay_millis(), MAX_HEDGE_DELAY_MILLIS);
    assert_eq!(r_cache.bounded_grant_wait_millis(), None);
    assert!(!r_cache.request_left_pending());
    assert!(!r_cache.acquisition_running());

    assert_eq!(
        built.operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert!(built.request_left_pending());
    assert!(built.acquisition_running());
} // source_exhaustion_report_admits_valid_default_hedged_and_cache_only_states

/// Covers: PR-09, BRANCH-COMPETING-ROOTS-COUNT-OUT-OF-BOUNDS
/// Contract: `CompetingRootsReport::try_new` rejects fewer than `MIN_COMPETING_ROOTS_REPORTED` (`2`) or more than `MAX_COMPETING_ROOTS_REPORTED` (`32`) roots with exact `CompetingRootsCountOutOfBounds`.
/// Arrange: competing root lists of length `0`, `1`, and `33`.
/// Act: invoke `CompetingRootsReport::try_new` on each list.
/// Assert: every call returns `Err(CompetingRootsCountOutOfBounds { actual_count, min_count: 2, max_count: 32 })`.
#[test]
fn competing_roots_report_rejects_count_out_of_bounds() {
    // Arrange
    let max_count = usize::from(MAX_COMPETING_ROOTS_REPORTED);
    let oversized: Vec<CtMerkle512Root> = (1_u8..=u8::try_from(max_count + 1).expect("fits u8"))
        .map(|tag| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([tag; MERKLE_ROOT_BYTE_LENGTH]),
            })
        })
        .collect();
    let cases = [
        vec![],
        vec![build_ct_merkle_512_root(
            CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
            },
        )],
        oversized,
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|roots| {
            let actual_count = roots.len();
            let params = build_competing_roots_report_params(CompetingRootsReportParamsOverrides {
                competing_roots: Some(roots),
            });
            (actual_count, CompetingRootsReport::try_new(params))
        })
        .collect();

    // Assert
    for (actual_count, result) in results {
        assert_eq!(
            result,
            Err(
                ResolutionStageErrorValidationError::CompetingRootsCountOutOfBounds {
                    actual_count,
                    min_count: MIN_COMPETING_ROOTS_REPORTED,
                    max_count,
                }
            )
        );
    }
} // competing_roots_report_rejects_count_out_of_bounds

/// Covers: PR-09, BRANCH-COMPETING-ROOTS-DUPLICATE-REFUSED
/// Contract: `CompetingRootsReport::try_new` refuses duplicate `CtMerkle512Root` entries within `[2, 32]` with `DuplicateCompetingRoot`.
/// Arrange: a 3-element competing root list containing a repeated root.
/// Act: invoke `CompetingRootsReport::try_new`.
/// Assert: returns `Err(ResolutionStageErrorValidationError::DuplicateCompetingRoot)`.
#[test]
fn competing_roots_report_rejects_duplicate_roots() {
    // Arrange
    let dup = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x21_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let distinct = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x22_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let params = build_competing_roots_report_params(CompetingRootsReportParamsOverrides {
        competing_roots: Some(vec![dup, distinct, dup]),
    });

    // Act
    let result = CompetingRootsReport::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(ResolutionStageErrorValidationError::DuplicateCompetingRoot)
    );
} // competing_roots_report_rejects_duplicate_roots

/// Covers: PR-09, BRANCH-COMPETING-ROOTS-VALID
/// Contract: `CompetingRootsReport::try_new` admits `2..=32` pairwise distinct roots preserving alias presentation order and exposes `competing_roots()` and `count()`.
/// Arrange: a 2-root list in non-sorted presentation order, a 32-root distinct list, and the builder default report.
/// Act: construct each `CompetingRootsReport` and inspect `competing_roots()` and `count()`.
/// Assert: presentation order and exact counts are preserved across all reports.
#[test]
fn competing_roots_report_admits_distinct_roots_preserving_presentation_order() {
    // Arrange
    let r_high = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xAA_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let r_low = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let max_count = usize::from(MAX_COMPETING_ROOTS_REPORTED);
    let max_roots: Vec<CtMerkle512Root> = (1_u8..=u8::try_from(max_count).expect("fits u8"))
        .map(|tag| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([tag; MERKLE_ROOT_BYTE_LENGTH]),
            })
        })
        .collect();
    let two_params = build_competing_roots_report_params(CompetingRootsReportParamsOverrides {
        competing_roots: Some(vec![r_high, r_low]),
    });
    let thirty_two_params =
        build_competing_roots_report_params(CompetingRootsReportParamsOverrides {
            competing_roots: Some(max_roots.clone()),
        });

    // Act
    let two = CompetingRootsReport::try_new(two_params).expect("two distinct roots valid");
    let thirty_two =
        CompetingRootsReport::try_new(thirty_two_params).expect("thirty-two distinct roots valid");
    let built = build_competing_roots_report(CompetingRootsReportParamsOverrides::default());

    // Assert
    assert_eq!(two.count(), 2);
    assert_eq!(two.competing_roots(), &[r_high, r_low]);
    assert_eq!(thirty_two.count(), max_count);
    assert_eq!(thirty_two.competing_roots(), max_roots.as_slice());
    assert_eq!(built.count(), 2);
} // competing_roots_report_admits_distinct_roots_preserving_presentation_order

/// Covers: PR-11, BRANCH-SET-MATCH-IDENTICAL-DIGESTS-REFUSED, BRANCH-SET-MATCH-MISMATCH-VALID
/// Contract: `SetMatchMismatchReport::try_new` refuses identical held and granted parameter set digests with `IdenticalParameterSetsNotAMismatch` and admits distinct digests exposing all four validated fields.
/// Arrange: one `SetMatchMismatchReportParams` with identical digests and one with distinct digests plus the builder default.
/// Act: invoke `SetMatchMismatchReport::try_new` on both and inspect all getters on the valid report.
/// Assert: identical digests return `Err(IdenticalParameterSetsNotAMismatch)`; distinct digests return `Ok` with exact `asset_root`, `held_deployment_id`, `held_parameter_set`, and `granted_parameter_set`.
#[test]
fn set_match_mismatch_report_refuses_identical_digests_and_admits_distinct_digests() {
    // Arrange
    let asset_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x31_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let held_deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let digest_a = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0x41_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let digest_b = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let identical_params =
        build_set_match_mismatch_report_params(SetMatchMismatchReportParamsOverrides {
            held_parameter_set: Some(digest_a.clone()),
            granted_parameter_set: Some(digest_a.clone()),
            ..Default::default()
        });
    let valid_params =
        build_set_match_mismatch_report_params(SetMatchMismatchReportParamsOverrides {
            asset_root: Some(asset_root),
            held_deployment_id: Some(held_deployment_id.clone()),
            held_parameter_set: Some(digest_a.clone()),
            granted_parameter_set: Some(digest_b.clone()),
        });

    // Act
    let identical_res = SetMatchMismatchReport::try_new(identical_params);
    let valid = SetMatchMismatchReport::try_new(valid_params)
        .expect("distinct parameter set digests construct valid SetMatchMismatchReport");
    let built = build_set_match_mismatch_report(SetMatchMismatchReportParamsOverrides::default());

    // Assert
    assert_eq!(
        identical_res,
        Err(ResolutionStageErrorValidationError::IdenticalParameterSetsNotAMismatch)
    );
    assert_eq!(valid.asset_root(), asset_root);
    assert_eq!(valid.held_deployment_id(), &held_deployment_id);
    assert_eq!(valid.held_parameter_set(), &digest_a);
    assert_eq!(valid.granted_parameter_set(), &digest_b);
    assert_ne!(built.held_parameter_set(), built.granted_parameter_set());
} // set_match_mismatch_report_refuses_identical_digests_and_admits_distinct_digests
