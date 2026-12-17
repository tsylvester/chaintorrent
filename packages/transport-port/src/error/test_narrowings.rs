//! Unit tests for distinctness narrowings, `TransportResumableWindowProgress::from_initial_geometry`, `VerifiedWindowPieceCount::piece_count`, and `TransportResumableWindowProgress::from_window_state`.

#![allow(clippy::expect_used)]

use protocol_products::piece_geometry::{
    MAX_PIECE_INDEX, PieceIndexConstructorParamsOverrides, build_piece_index,
};

use super::{
    CompareInputEnvelopeFormsParamsOverrides, CompareInputFingerprintsParamsOverrides,
    CompareOutputEnvelopeFormsParamsOverrides, DistinctInputEnvelopeForms,
    DistinctInputFingerprints, DistinctOutputEnvelopeForms, InitialWindowGeometry,
    InitialWindowProgressParamsOverrides, InputEnvelopeFormComparison, InputFingerprintComparison,
    OutputEnvelopeFormComparison, TransportErrorValidationError, TransportResumableWindowProgress,
    TransportResumableWindowProgressConstructorParamsOverrides,
    TransportWindowProgressParamsOverrides, TransportWindowProgressState, VerifiedWindowPieceCount,
    build_compare_input_envelope_forms_params, build_compare_input_fingerprints_params,
    build_compare_output_envelope_forms_params, build_initial_window_progress_params,
    build_transport_resumable_window_progress, build_transport_window_progress_params,
};

/// Covers: SW-01@v2, BRANCH-NARROW-DISTINCT-INPUT-ENVELOPE-FORMS
/// Contract: DistinctInputEnvelopeForms::compare and try_new return Identical / Err(IdenticalInputEnvelopeForms) on equal input forms and Distinct / Ok(DistinctInputEnvelopeForms) exposing expected_form and actual_form on unequal forms.
/// Arrange: default distinct CompareInputEnvelopeFormsParams and an identical CompareInputEnvelopeFormsParams carrying expected_form on both sides.
/// Act: evaluate DistinctInputEnvelopeForms::compare and DistinctInputEnvelopeForms::try_new on both parameter records and read expected_form and actual_form.
/// Assert: identical forms yield Identical { form } and Err(IdenticalInputEnvelopeForms { form }), while distinct forms yield Distinct(distinct) and Ok(distinct) with matching expected_form and actual_form.
#[test]
fn distinct_input_envelope_forms_compare_and_try_new_partition_identical_and_distinct_forms() {
    // Arrange
    let distinct_params = build_compare_input_envelope_forms_params(
        CompareInputEnvelopeFormsParamsOverrides::default(),
    );
    let shared_form = distinct_params.expected_form;
    let identical_params =
        build_compare_input_envelope_forms_params(CompareInputEnvelopeFormsParamsOverrides {
            expected_form: Some(shared_form),
            actual_form: Some(shared_form),
        });

    // Act
    let identical_cmp = DistinctInputEnvelopeForms::compare(identical_params);
    let identical_try = DistinctInputEnvelopeForms::try_new(identical_params);
    let distinct_cmp = DistinctInputEnvelopeForms::compare(distinct_params);
    let distinct_try = DistinctInputEnvelopeForms::try_new(distinct_params);

    // Assert
    assert_eq!(
        identical_cmp,
        InputEnvelopeFormComparison::Identical { form: shared_form }
    );
    assert_eq!(
        identical_try,
        Err(TransportErrorValidationError::IdenticalInputEnvelopeForms { form: shared_form })
    );
    let admitted = distinct_try.expect("unequal input envelope forms construct cleanly");
    assert_eq!(
        distinct_cmp,
        InputEnvelopeFormComparison::Distinct(admitted)
    );
    assert_eq!(admitted.expected_form(), distinct_params.expected_form);
    assert_eq!(admitted.actual_form(), distinct_params.actual_form);
} // distinct_input_envelope_forms_compare_and_try_new_partition_identical_and_distinct_forms

/// Covers: SW-01@v2, BRANCH-NARROW-DISTINCT-OUTPUT-ENVELOPE-FORMS
/// Contract: DistinctOutputEnvelopeForms::compare and try_new return Identical / Err(IdenticalOutputEnvelopeForms) on equal output forms and Distinct / Ok(DistinctOutputEnvelopeForms) exposing expected_form and actual_form on unequal forms.
/// Arrange: default distinct CompareOutputEnvelopeFormsParams and an identical CompareOutputEnvelopeFormsParams carrying expected_form on both sides.
/// Act: evaluate DistinctOutputEnvelopeForms::compare and DistinctOutputEnvelopeForms::try_new on both parameter records and read expected_form and actual_form.
/// Assert: identical forms yield Identical { form } and Err(IdenticalOutputEnvelopeForms { form }), while distinct forms yield Distinct(distinct) and Ok(distinct) with matching expected_form and actual_form.
#[test]
fn distinct_output_envelope_forms_compare_and_try_new_partition_identical_and_distinct_forms() {
    // Arrange
    let distinct_params = build_compare_output_envelope_forms_params(
        CompareOutputEnvelopeFormsParamsOverrides::default(),
    );
    let shared_form = distinct_params.expected_form;
    let identical_params =
        build_compare_output_envelope_forms_params(CompareOutputEnvelopeFormsParamsOverrides {
            expected_form: Some(shared_form),
            actual_form: Some(shared_form),
        });

    // Act
    let identical_cmp = DistinctOutputEnvelopeForms::compare(identical_params);
    let identical_try = DistinctOutputEnvelopeForms::try_new(identical_params);
    let distinct_cmp = DistinctOutputEnvelopeForms::compare(distinct_params);
    let distinct_try = DistinctOutputEnvelopeForms::try_new(distinct_params);

    // Assert
    assert_eq!(
        identical_cmp,
        OutputEnvelopeFormComparison::Identical { form: shared_form }
    );
    assert_eq!(
        identical_try,
        Err(TransportErrorValidationError::IdenticalOutputEnvelopeForms { form: shared_form })
    );
    let admitted = distinct_try.expect("unequal output envelope forms construct cleanly");
    assert_eq!(
        distinct_cmp,
        OutputEnvelopeFormComparison::Distinct(admitted)
    );
    assert_eq!(admitted.expected_form(), distinct_params.expected_form);
    assert_eq!(admitted.actual_form(), distinct_params.actual_form);
} // distinct_output_envelope_forms_compare_and_try_new_partition_identical_and_distinct_forms

/// Covers: SW-01@v2, SW-06@v3, BRANCH-NARROW-DISTINCT-INPUT-FINGERPRINTS
/// Contract: DistinctInputFingerprints::compare and try_new return Identical / Err(IdenticalKeyPayloadFingerprints) on equal fingerprints and Distinct / Ok(DistinctInputFingerprints) exposing expected_fingerprint and actual_fingerprint on unequal fingerprints.
/// Arrange: default distinct CompareInputFingerprintsParams and an identical CompareInputFingerprintsParams carrying expected_fingerprint on both sides.
/// Act: evaluate DistinctInputFingerprints::compare and DistinctInputFingerprints::try_new on both parameter records and read expected_fingerprint and actual_fingerprint.
/// Assert: identical fingerprints yield Identical { fingerprint } and Err(IdenticalKeyPayloadFingerprints), while distinct fingerprints yield Distinct(distinct) and Ok(distinct) with matching expected_fingerprint and actual_fingerprint.
#[test]
fn distinct_input_fingerprints_compare_and_try_new_partition_identical_and_distinct_fingerprints() {
    // Arrange
    let distinct_params =
        build_compare_input_fingerprints_params(CompareInputFingerprintsParamsOverrides::default());
    let shared_fp = distinct_params.expected_fingerprint;
    let identical_params =
        build_compare_input_fingerprints_params(CompareInputFingerprintsParamsOverrides {
            expected_fingerprint: Some(shared_fp),
            actual_fingerprint: Some(shared_fp),
        });

    // Act
    let identical_cmp = DistinctInputFingerprints::compare(identical_params);
    let identical_try = DistinctInputFingerprints::try_new(identical_params);
    let distinct_cmp = DistinctInputFingerprints::compare(distinct_params);
    let distinct_try = DistinctInputFingerprints::try_new(distinct_params);

    // Assert
    assert_eq!(
        identical_cmp,
        InputFingerprintComparison::Identical {
            fingerprint: shared_fp,
        }
    );
    assert_eq!(
        identical_try,
        Err(TransportErrorValidationError::IdenticalKeyPayloadFingerprints)
    );
    let admitted = distinct_try.expect("unequal input fingerprints construct cleanly");
    assert_eq!(distinct_cmp, InputFingerprintComparison::Distinct(admitted));
    assert_eq!(
        admitted.expected_fingerprint(),
        distinct_params.expected_fingerprint
    );
    assert_eq!(
        admitted.actual_fingerprint(),
        distinct_params.actual_fingerprint
    );
} // distinct_input_fingerprints_compare_and_try_new_partition_identical_and_distinct_fingerprints

/// Covers: SW-06@v3, BRANCH-PROGRESS-FROM-INITIAL-GEOMETRY
/// Contract: TransportResumableWindowProgress::from_initial_geometry constructs 0-verified-piece progress for EmptyObject, regular NonEmpty windows, and u64::MAX-saturating NonEmpty windows matching TransportResumableWindowProgress::try_new.
/// Arrange: EmptyObject InitialWindowProgressParams, a NonEmpty InitialWindowProgressParams starting at PieceIndex(3) with 4 additional pieces, and a saturating NonEmpty window at MAX_PIECE_INDEX with u64::MAX additional pieces.
/// Act: construct TransportResumableWindowProgress via from_initial_geometry for all three initial windows.
/// Assert: EmptyObject yields (total 0, verified 0, remaining 0, None), NonEmpty(3, 4) yields (total 8, verified 0, remaining 8, Some(PieceIndex(3))), saturating NonEmpty yields (total u64::MAX, verified 0, remaining u64::MAX, Some(MAX_PIECE_INDEX)), and all three equal their try_new counterparts.
#[test]
fn resumable_window_progress_from_initial_geometry_constructs_empty_and_non_empty_zero_verified_windows()
 {
    // Arrange
    let empty_params = build_initial_window_progress_params(InitialWindowProgressParamsOverrides {
        window: Some(InitialWindowGeometry::EmptyObject),
        ..Default::default()
    });
    let piece_three = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(3) });
    let non_empty_params =
        build_initial_window_progress_params(InitialWindowProgressParamsOverrides {
            window: Some(InitialWindowGeometry::NonEmpty {
                first_missing_piece_index: piece_three,
                additional_pieces_after_first: 4,
            }),
            ..Default::default()
        });
    let max_piece = build_piece_index(PieceIndexConstructorParamsOverrides {
        index: Some(MAX_PIECE_INDEX),
    });
    let saturating_params =
        build_initial_window_progress_params(InitialWindowProgressParamsOverrides {
            window: Some(InitialWindowGeometry::NonEmpty {
                first_missing_piece_index: max_piece,
                additional_pieces_after_first: u64::MAX,
            }),
            ..Default::default()
        });

    // Act
    let empty_progress = TransportResumableWindowProgress::from_initial_geometry(empty_params);
    let non_empty_progress =
        TransportResumableWindowProgress::from_initial_geometry(non_empty_params);
    let saturating_progress =
        TransportResumableWindowProgress::from_initial_geometry(saturating_params);

    // Assert
    let expected_empty = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            geometry_form: Some(empty_params.geometry_form),
            total_piece_count: Some(0),
            verified_piece_count: Some(0),
            next_missing_piece_index: Some(None),
        },
    );
    let expected_non_empty = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            geometry_form: Some(non_empty_params.geometry_form),
            total_piece_count: Some(8),
            verified_piece_count: Some(0),
            next_missing_piece_index: Some(Some(piece_three)),
        },
    );
    let expected_saturating = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            geometry_form: Some(saturating_params.geometry_form),
            total_piece_count: Some(u64::MAX),
            verified_piece_count: Some(0),
            next_missing_piece_index: Some(Some(max_piece)),
        },
    );
    assert_eq!(empty_progress, expected_empty);
    assert_eq!(non_empty_progress, expected_non_empty);
    assert_eq!(saturating_progress, expected_saturating);
} // resumable_window_progress_from_initial_geometry_constructs_empty_and_non_empty_zero_verified_windows

/// Covers: SW-06@v3, BRANCH-PROGRESS-FROM-WINDOW-STATE-COMPLETE
/// Contract: TransportResumableWindowProgress::from_window_state constructs completed windows from AllPiecesVerified for 0-piece empty objects and non-empty completed windows matching TransportResumableWindowProgress::try_new with zero runtime checks.
/// Arrange: TransportWindowProgressParams with AllPiecesVerified { verified_piece_count: 0 }, AllPiecesVerified { verified_piece_count: 7 }, and AllPiecesVerified { verified_piece_count: u64::MAX }.
/// Act: construct TransportResumableWindowProgress via from_window_state for all three completed window parameter records.
/// Assert: each result sets total_piece_count == verified_piece_count, remaining_piece_count == 0, and next_missing_piece_index == None, and equals the Ok value produced by TransportResumableWindowProgress::try_new.
#[test]
fn resumable_window_progress_from_window_state_constructs_complete_empty_and_non_empty_windows() {
    // Arrange
    let empty_params =
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            state: Some(TransportWindowProgressState::AllPiecesVerified {
                verified_piece_count: 0,
            }),
            ..Default::default()
        });
    let completed_seven_params =
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            state: Some(TransportWindowProgressState::AllPiecesVerified {
                verified_piece_count: 7,
            }),
            ..Default::default()
        });
    let completed_max_params =
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            state: Some(TransportWindowProgressState::AllPiecesVerified {
                verified_piece_count: u64::MAX,
            }),
            ..Default::default()
        });

    // Act
    let empty_progress = TransportResumableWindowProgress::from_window_state(empty_params);
    let completed_seven =
        TransportResumableWindowProgress::from_window_state(completed_seven_params);
    let completed_max = TransportResumableWindowProgress::from_window_state(completed_max_params);

    // Assert
    let expected_empty = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            geometry_form: Some(empty_params.geometry_form),
            total_piece_count: Some(0),
            verified_piece_count: Some(0),
            next_missing_piece_index: Some(None),
        },
    );
    let expected_seven = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            geometry_form: Some(completed_seven_params.geometry_form),
            total_piece_count: Some(7),
            verified_piece_count: Some(7),
            next_missing_piece_index: Some(None),
        },
    );
    let expected_max = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            geometry_form: Some(completed_max_params.geometry_form),
            total_piece_count: Some(u64::MAX),
            verified_piece_count: Some(u64::MAX),
            next_missing_piece_index: Some(None),
        },
    );
    assert_eq!(empty_progress, expected_empty);
    assert_eq!(completed_seven, expected_seven);
    assert_eq!(completed_max, expected_max);
} // resumable_window_progress_from_window_state_constructs_complete_empty_and_non_empty_windows

/// Covers: SW-06@v3, BRANCH-PROGRESS-FROM-WINDOW-STATE-INCOMPLETE
/// Contract: VerifiedWindowPieceCount::piece_count projects exact verified piece counts across WindowCount and ThroughPiece, and TransportResumableWindowProgress::from_window_state constructs incomplete windows across zero, contiguous non-zero, out-of-order non-zero, and saturating states matching TransportResumableWindowProgress::try_new.
/// Arrange: WindowCount and ThroughPiece witnesses at lower and upper bounds, plus MissingPiecesRemain parameter records for 0 verified pieces, contiguous 2 verified pieces, out-of-order 5 verified pieces with cursor PieceIndex(1), and MAX_PIECE_INDEX + 1 verified pieces saturating at u64::MAX.
/// Act: evaluate VerifiedWindowPieceCount::piece_count on all four witnesses and TransportResumableWindowProgress::from_window_state on all four incomplete parameter records.
/// Assert: piece_count returns 0, u64::from(u32::MAX), 1, and MAX_PIECE_INDEX + 1, and every from_window_state progress snapshot equals its validated TransportResumableWindowProgress::try_new counterpart.
#[test]
fn resumable_window_progress_from_window_state_constructs_incomplete_windows_across_zero_and_nonzero_verified_counts()
 {
    // Arrange
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let piece_one = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let piece_two = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(2) });
    let piece_four = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(4) });
    let max_piece = build_piece_index(PieceIndexConstructorParamsOverrides {
        index: Some(MAX_PIECE_INDEX),
    });

    let zero_verified_params =
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            state: Some(TransportWindowProgressState::MissingPiecesRemain {
                verified_pieces: VerifiedWindowPieceCount::WindowCount(0),
                next_missing_piece_index: piece_zero,
                additional_pieces_beyond_floor: 3,
            }),
            ..Default::default()
        });
    let contiguous_nonzero_params =
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides::default());
    let out_of_order_nonzero_params =
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            state: Some(TransportWindowProgressState::MissingPiecesRemain {
                verified_pieces: VerifiedWindowPieceCount::ThroughPiece(piece_four),
                next_missing_piece_index: piece_one,
                additional_pieces_beyond_floor: 2,
            }),
            ..Default::default()
        });
    let saturating_nonzero_params =
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            state: Some(TransportWindowProgressState::MissingPiecesRemain {
                verified_pieces: VerifiedWindowPieceCount::ThroughPiece(max_piece),
                next_missing_piece_index: piece_zero,
                additional_pieces_beyond_floor: u64::MAX,
            }),
            ..Default::default()
        });

    // Act
    let witness_counts = [
        VerifiedWindowPieceCount::WindowCount(0).piece_count(),
        VerifiedWindowPieceCount::WindowCount(u32::MAX).piece_count(),
        VerifiedWindowPieceCount::ThroughPiece(piece_zero).piece_count(),
        VerifiedWindowPieceCount::ThroughPiece(max_piece).piece_count(),
    ];
    let zero_verified = TransportResumableWindowProgress::from_window_state(zero_verified_params);
    let contiguous_nonzero =
        TransportResumableWindowProgress::from_window_state(contiguous_nonzero_params);
    let out_of_order_nonzero =
        TransportResumableWindowProgress::from_window_state(out_of_order_nonzero_params);
    let saturating_nonzero =
        TransportResumableWindowProgress::from_window_state(saturating_nonzero_params);

    // Assert
    let max_verified_count = MAX_PIECE_INDEX.saturating_add(1_u64);
    assert_eq!(
        witness_counts,
        [0_u64, u64::from(u32::MAX), 1_u64, max_verified_count]
    );
    assert_eq!(
        zero_verified,
        build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides {
                geometry_form: Some(zero_verified_params.geometry_form),
                total_piece_count: Some(4),
                verified_piece_count: Some(0),
                next_missing_piece_index: Some(Some(piece_zero)),
            },
        )
    );
    assert_eq!(
        contiguous_nonzero,
        build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides {
                geometry_form: Some(contiguous_nonzero_params.geometry_form),
                total_piece_count: Some(4),
                verified_piece_count: Some(2),
                next_missing_piece_index: Some(Some(piece_two)),
            },
        )
    );
    assert_eq!(
        out_of_order_nonzero,
        build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides {
                geometry_form: Some(out_of_order_nonzero_params.geometry_form),
                total_piece_count: Some(8),
                verified_piece_count: Some(5),
                next_missing_piece_index: Some(Some(piece_one)),
            },
        )
    );
    assert_eq!(
        saturating_nonzero,
        build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides {
                geometry_form: Some(saturating_nonzero_params.geometry_form),
                total_piece_count: Some(u64::MAX),
                verified_piece_count: Some(max_verified_count),
                next_missing_piece_index: Some(Some(piece_zero)),
            },
        )
    );
} // resumable_window_progress_from_window_state_constructs_incomplete_windows_across_zero_and_nonzero_verified_counts
