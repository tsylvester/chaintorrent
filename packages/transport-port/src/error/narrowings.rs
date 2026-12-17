//! Total non-panicking distinctness narrowings, [`VerifiedWindowPieceCount::piece_count`], [`TransportResumableWindowProgress::from_initial_geometry`], and [`TransportResumableWindowProgress::from_window_state`] for [`super`].

use boundary_wrappers::idempotency_primitives::InputFingerprint;

use crate::declaration::{TransportTransferEnvelopeForm, TransportVerifiedOutputForm};

use super::interface::{TransportErrorValidationError, TransportResumableWindowProgress};
use super::interface_narrowings_and_params::{
    CompareInputEnvelopeFormsParams, CompareInputFingerprintsParams,
    CompareOutputEnvelopeFormsParams, DistinctInputEnvelopeForms,
    DistinctInputEnvelopeFormsTryNewReturn, DistinctInputFingerprints,
    DistinctInputFingerprintsTryNewReturn, DistinctOutputEnvelopeForms,
    DistinctOutputEnvelopeFormsTryNewReturn, InitialWindowGeometry, InitialWindowProgressParams,
    InputEnvelopeFormComparison, InputFingerprintComparison, OutputEnvelopeFormComparison,
    TransportWindowProgressParams, TransportWindowProgressState, VerifiedWindowPieceCount,
};

impl DistinctInputEnvelopeForms {
    /// Totally partitions equal versus distinct [`TransportTransferEnvelopeForm`] values (`SW-01@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-01@v2, BRANCH-NARROW-DISTINCT-INPUT-ENVELOPE-FORMS
    /// // Contract: DistinctInputEnvelopeForms::compare partitions equal forms into Identical and unequal forms into Distinct preserving expected_form and actual_form.
    /// // Arrange: two distinct TransportTransferEnvelopeForm values (AcquireVerifiedPieces and TranslateRootToLocator) over a shared TransportObjectTargetForm.
    /// // Act: compare an identical pair and a distinct pair via DistinctInputEnvelopeForms::compare.
    /// // Assert: equal forms yield Identical { form } and unequal forms yield Distinct(forms) with matching expected_form and actual_form.
    /// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
    /// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
    /// use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};
    /// use transport_port::declaration::{
    ///     TransportObjectKind, TransportObjectTargetForm, TransportTransferEnvelopeForm,
    /// };
    /// use transport_port::error::{
    ///     CompareInputEnvelopeFormsParams, DistinctInputEnvelopeForms, InputEnvelopeFormComparison,
    /// };
    ///
    /// // Arrange
    /// let target_form = TransportObjectTargetForm {
    ///     object_kind: TransportObjectKind::DeploymentCiphertext,
    ///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    ///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
    ///     geometry_form: PieceGeometryForm::FieldFrame {
    ///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    ///         extent_width: ExtentWireWidth::SixtyFour,
    ///     },
    /// };
    /// let expected_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
    ///     target_form,
    ///     accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
    ///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
    ///     candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    /// };
    /// let actual_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
    ///     target_form,
    ///     emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
    ///     emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    /// };
    ///
    /// // Act
    /// let same = DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams {
    ///     expected_form,
    ///     actual_form: expected_form,
    /// });
    /// let distinct = DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams {
    ///     expected_form,
    ///     actual_form,
    /// });
    ///
    /// // Assert
    /// assert_eq!(same, InputEnvelopeFormComparison::Identical { form: expected_form });
    /// match distinct {
    ///     InputEnvelopeFormComparison::Distinct(forms) => {
    ///         assert_eq!(forms.expected_form(), expected_form);
    ///         assert_eq!(forms.actual_form(), actual_form);
    ///     }
    ///     InputEnvelopeFormComparison::Identical { .. } => {
    ///         panic!("distinct envelope forms must narrow to Distinct");
    ///     }
    /// }
    /// ```
    #[must_use]
    pub fn compare(params: CompareInputEnvelopeFormsParams) -> InputEnvelopeFormComparison {
        if params.expected_form == params.actual_form {
            InputEnvelopeFormComparison::Identical {
                form: params.expected_form,
            }
        } else {
            InputEnvelopeFormComparison::Distinct(Self {
                expected_form: params.expected_form,
                actual_form: params.actual_form,
            })
        }
    }

    /// Admits distinct [`TransportTransferEnvelopeForm`] values at an unvalidated boundary (`SW-01@v2`).
    pub fn try_new(
        params: CompareInputEnvelopeFormsParams,
    ) -> DistinctInputEnvelopeFormsTryNewReturn {
        match Self::compare(params) {
            InputEnvelopeFormComparison::Identical { form } => {
                Err(TransportErrorValidationError::IdenticalInputEnvelopeForms { form })
            }
            InputEnvelopeFormComparison::Distinct(distinct) => Ok(distinct),
        }
    }

    /// Copies the expected [`TransportTransferEnvelopeForm`].
    #[must_use]
    pub const fn expected_form(self) -> TransportTransferEnvelopeForm {
        self.expected_form
    }

    /// Copies the distinct actual [`TransportTransferEnvelopeForm`].
    #[must_use]
    pub const fn actual_form(self) -> TransportTransferEnvelopeForm {
        self.actual_form
    }
}

impl DistinctOutputEnvelopeForms {
    /// Totally partitions equal versus distinct [`TransportVerifiedOutputForm`] values (`SW-01@v2`).
    #[must_use]
    pub fn compare(params: CompareOutputEnvelopeFormsParams) -> OutputEnvelopeFormComparison {
        if params.expected_form == params.actual_form {
            OutputEnvelopeFormComparison::Identical {
                form: params.expected_form,
            }
        } else {
            OutputEnvelopeFormComparison::Distinct(Self {
                expected_form: params.expected_form,
                actual_form: params.actual_form,
            })
        }
    }

    /// Admits distinct [`TransportVerifiedOutputForm`] values at an unvalidated boundary (`SW-01@v2`).
    pub fn try_new(
        params: CompareOutputEnvelopeFormsParams,
    ) -> DistinctOutputEnvelopeFormsTryNewReturn {
        match Self::compare(params) {
            OutputEnvelopeFormComparison::Identical { form } => {
                Err(TransportErrorValidationError::IdenticalOutputEnvelopeForms { form })
            }
            OutputEnvelopeFormComparison::Distinct(distinct) => Ok(distinct),
        }
    }

    /// Copies the expected [`TransportVerifiedOutputForm`].
    #[must_use]
    pub const fn expected_form(self) -> TransportVerifiedOutputForm {
        self.expected_form
    }

    /// Copies the distinct actual [`TransportVerifiedOutputForm`].
    #[must_use]
    pub const fn actual_form(self) -> TransportVerifiedOutputForm {
        self.actual_form
    }
}

impl DistinctInputFingerprints {
    /// Totally partitions equal versus distinct [`InputFingerprint`] values.
    #[must_use]
    pub fn compare(params: CompareInputFingerprintsParams) -> InputFingerprintComparison {
        if params.expected_fingerprint == params.actual_fingerprint {
            InputFingerprintComparison::Identical {
                fingerprint: params.expected_fingerprint,
            }
        } else {
            InputFingerprintComparison::Distinct(Self {
                expected_fingerprint: params.expected_fingerprint,
                actual_fingerprint: params.actual_fingerprint,
            })
        }
    }

    /// Admits distinct [`InputFingerprint`] values at an unvalidated boundary.
    pub fn try_new(
        params: CompareInputFingerprintsParams,
    ) -> DistinctInputFingerprintsTryNewReturn {
        match Self::compare(params) {
            InputFingerprintComparison::Identical { .. } => {
                Err(TransportErrorValidationError::IdenticalKeyPayloadFingerprints)
            }
            InputFingerprintComparison::Distinct(distinct) => Ok(distinct),
        }
    }

    /// Copies the expected [`InputFingerprint`].
    #[must_use]
    pub const fn expected_fingerprint(&self) -> InputFingerprint {
        self.expected_fingerprint
    }

    /// Copies the distinct actual [`InputFingerprint`].
    #[must_use]
    pub const fn actual_fingerprint(&self) -> InputFingerprint {
        self.actual_fingerprint
    }
}

impl VerifiedWindowPieceCount {
    /// Projects the bounded verified piece count (`0..=u64::from(u32::MAX)` or `1..=MAX_PIECE_INDEX + 1`) (`SW-06@v3`).
    #[must_use]
    pub fn piece_count(self) -> u64 {
        match self {
            Self::WindowCount(count) => u64::from(count),
            Self::ThroughPiece(piece_index) => piece_index.index().saturating_add(1_u64),
        }
    }
}

impl TransportResumableWindowProgress {
    /// Constructs initial `0`-verified-piece progress from [`InitialWindowProgressParams`] with zero runtime checks (`SW-06@v3`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-06@v3, BRANCH-PROGRESS-FROM-INITIAL-GEOMETRY
    /// // Contract: TransportResumableWindowProgress::from_initial_geometry constructs 0-verified-piece progress for EmptyObject and NonEmpty windows without runtime checks.
    /// // Arrange: a FieldFrame PieceGeometryForm and a NonEmpty initial window starting at PieceIndex(0) with 3 additional pieces.
    /// // Act: construct initial progress via TransportResumableWindowProgress::from_initial_geometry.
    /// // Assert: total_piece_count and remaining_piece_count equal 4, verified_piece_count equals 0, and next_missing_piece_index is Some(PieceIndex(0)).
    /// use protocol_products::piece_geometry::{
    ///     CounterLayout, ExtentWireWidth, PieceGeometryError, PieceGeometryForm, PieceIndex,
    ///     PieceIndexConstructorParams,
    /// };
    /// use transport_port::error::{
    ///     InitialWindowGeometry, InitialWindowProgressParams, TransportResumableWindowProgress,
    /// };
    ///
    /// // Arrange
    /// let geometry_form = PieceGeometryForm::FieldFrame {
    ///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    ///     extent_width: ExtentWireWidth::SixtyFour,
    /// };
    /// let first_piece = PieceIndex::try_new(PieceIndexConstructorParams { index: 0 })?;
    ///
    /// // Act
    /// let progress = TransportResumableWindowProgress::from_initial_geometry(
    ///     InitialWindowProgressParams {
    ///         geometry_form,
    ///         window: InitialWindowGeometry::NonEmpty {
    ///             first_missing_piece_index: first_piece,
    ///             additional_pieces_after_first: 3,
    ///         },
    ///     },
    /// );
    ///
    /// // Assert
    /// assert_eq!(progress.total_piece_count(), 4);
    /// assert_eq!(progress.verified_piece_count(), 0);
    /// assert_eq!(progress.remaining_piece_count(), 4);
    /// assert_eq!(progress.next_missing_piece_index(), Some(first_piece));
    /// # Ok::<(), PieceGeometryError>(())
    /// ```
    #[must_use]
    pub const fn from_initial_geometry(params: InitialWindowProgressParams) -> Self {
        match params.window {
            InitialWindowGeometry::EmptyObject => Self {
                geometry_form: params.geometry_form,
                total_piece_count: 0,
                verified_piece_count: 0,
                remaining_piece_count: 0,
                next_missing_piece_index: None,
            },
            InitialWindowGeometry::NonEmpty {
                first_missing_piece_index,
                additional_pieces_after_first,
            } => {
                let total_piece_count = first_missing_piece_index
                    .index()
                    .saturating_add(1_u64)
                    .saturating_add(additional_pieces_after_first);
                Self {
                    geometry_form: params.geometry_form,
                    total_piece_count,
                    verified_piece_count: 0,
                    remaining_piece_count: total_piece_count,
                    next_missing_piece_index: Some(first_missing_piece_index),
                }
            }
        }
    }

    /// Constructs completed or incomplete resumable window progress across zero and non-zero `verified_piece_count <= total_piece_count` states with zero runtime checks (`SW-06@v3`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-06@v3, BRANCH-PROGRESS-FROM-WINDOW-STATE-COMPLETE, BRANCH-PROGRESS-FROM-WINDOW-STATE-INCOMPLETE
    /// // Contract: TransportResumableWindowProgress::from_window_state constructs completed and non-zero incomplete resumable windows infallibly with zero runtime checks, and VerifiedWindowPieceCount::piece_count projects exact verified piece counts.
    /// // Arrange: a FieldFrame PieceGeometryForm, PieceIndex(2) for ThroughPiece(1) verified prefix with 2 trailing pieces, and an AllPiecesVerified(4) state.
    /// // Act: construct both incomplete and complete TransportResumableWindowProgress snapshots via from_window_state and read VerifiedWindowPieceCount::piece_count.
    /// // Assert: incomplete snapshot reports 2 verified of 5 total (3 remaining, cursor Some(PieceIndex(2))) and complete snapshot reports 4 verified of 4 total (0 remaining, cursor None).
    /// use protocol_products::piece_geometry::{
    ///     CounterLayout, ExtentWireWidth, PieceGeometryError, PieceGeometryForm, PieceIndex,
    ///     PieceIndexConstructorParams,
    /// };
    /// use transport_port::error::{
    ///     TransportResumableWindowProgress, TransportWindowProgressParams,
    ///     TransportWindowProgressState, VerifiedWindowPieceCount,
    /// };
    ///
    /// // Arrange
    /// let geometry_form = PieceGeometryForm::FieldFrame {
    ///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    ///     extent_width: ExtentWireWidth::SixtyFour,
    /// };
    /// let piece_one = PieceIndex::try_new(PieceIndexConstructorParams { index: 1 })?;
    /// let next_missing = PieceIndex::try_new(PieceIndexConstructorParams { index: 2 })?;
    /// let verified_witness = VerifiedWindowPieceCount::ThroughPiece(piece_one);
    ///
    /// // Act
    /// let verified_count = verified_witness.piece_count();
    /// let incomplete = TransportResumableWindowProgress::from_window_state(
    ///     TransportWindowProgressParams {
    ///         geometry_form,
    ///         state: TransportWindowProgressState::MissingPiecesRemain {
    ///             verified_pieces: verified_witness,
    ///             next_missing_piece_index: next_missing,
    ///             additional_pieces_beyond_floor: 2,
    ///         },
    ///     },
    /// );
    /// let complete = TransportResumableWindowProgress::from_window_state(
    ///     TransportWindowProgressParams {
    ///         geometry_form,
    ///         state: TransportWindowProgressState::AllPiecesVerified {
    ///             verified_piece_count: 4,
    ///         },
    ///     },
    /// );
    ///
    /// // Assert
    /// assert_eq!(verified_count, 2);
    /// assert_eq!(incomplete.total_piece_count(), 5);
    /// assert_eq!(incomplete.verified_piece_count(), 2);
    /// assert_eq!(incomplete.remaining_piece_count(), 3);
    /// assert_eq!(incomplete.next_missing_piece_index(), Some(next_missing));
    /// assert_eq!(complete.total_piece_count(), 4);
    /// assert_eq!(complete.verified_piece_count(), 4);
    /// assert_eq!(complete.remaining_piece_count(), 0);
    /// assert_eq!(complete.next_missing_piece_index(), None);
    /// # Ok::<(), PieceGeometryError>(())
    /// ```
    #[must_use]
    pub fn from_window_state(params: TransportWindowProgressParams) -> Self {
        match params.state {
            TransportWindowProgressState::AllPiecesVerified {
                verified_piece_count,
            } => Self {
                geometry_form: params.geometry_form,
                total_piece_count: verified_piece_count,
                verified_piece_count,
                remaining_piece_count: 0_u64,
                next_missing_piece_index: None,
            },
            TransportWindowProgressState::MissingPiecesRemain {
                verified_pieces,
                next_missing_piece_index,
                additional_pieces_beyond_floor,
            } => {
                let verified_piece_count = verified_pieces.piece_count();
                let highest_occupied_bound = verified_piece_count.saturating_add(
                    next_missing_piece_index
                        .index()
                        .saturating_sub(verified_piece_count),
                );
                let minimum_total_piece_count = highest_occupied_bound.saturating_add(1_u64);
                let total_piece_count =
                    minimum_total_piece_count.saturating_add(additional_pieces_beyond_floor);
                let remaining_piece_count = total_piece_count.saturating_sub(verified_piece_count);
                Self {
                    geometry_form: params.geometry_form,
                    total_piece_count,
                    verified_piece_count,
                    remaining_piece_count,
                    next_missing_piece_index: Some(next_missing_piece_index),
                }
            }
        }
    }
}
