//! Additive-versioned, data-only settlement outcome-record implementations for [`super`].

use super::interface::{
    FencingToken, IdempotencyPrimitiveError, MAX_OBSERVED_FACT_BYTE_LENGTH,
    MAX_OUTCOME_PAYLOAD_BYTE_LENGTH, MAX_SETTLED_OUTPUT_SLOTS, MIN_ISSUED_AT_UNIX_MILLIS,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedServiceSettlementReturn, ObservedSettlementFactKind, ObservedSettlementFactKindReturn,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    ObservedSettlementOutcomeReturn, OutputSlotCustodyMode, OutputSlotCustodyModeReturn,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettledOutputSlotReturn,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeEnvelopeReturn, SettlementOutcomeKind, SettlementOutcomeKindReturn,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    SettlementOutcomeRecordVersionReturn,
};

impl SettlementOutcomeRecordVersion {
    /// All closed [`SettlementOutcomeRecordVersion`] variants in canonical ascending `tag` and `Ord` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the total canonical snake-case spelling for this settlement outcome-record version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag for this settlement outcome-record version.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits every retained nonzero record-version framing tag into [`SettlementOutcomeRecordVersion`] at a decode boundary.
    pub const fn from_tag(tag: u8) -> SettlementOutcomeRecordVersionReturn {
        match tag {
            1_u8 => Ok(Self::V1),
            0_u8 | 2_u8..=u8::MAX => {
                Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeRecordVersionTag { tag })
            }
        }
    }
}

impl SettlementOutcomeKind {
    /// All closed [`SettlementOutcomeKind`] variants in canonical ascending `tag` (`1_u8..=2_u8`) and `Ord` order.
    pub const ALL: [Self; 2] = [Self::OutputProducts, Self::ObservedServiceSettlement];

    /// Returns the total canonical snake-case spelling for this settlement outcome kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutputProducts => "output_products",
            Self::ObservedServiceSettlement => "observed_service_settlement",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8` or `2_u8`) for this settlement outcome kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::OutputProducts => 1_u8,
            Self::ObservedServiceSettlement => 2_u8,
        }
    }

    /// Admits a nonzero framing tag (`1_u8..=2_u8`) into [`SettlementOutcomeKind`] at a decode boundary.
    pub const fn from_tag(tag: u8) -> SettlementOutcomeKindReturn {
        match tag {
            1_u8 => Ok(Self::OutputProducts),
            2_u8 => Ok(Self::ObservedServiceSettlement),
            0_u8 | 3_u8..=u8::MAX => {
                Err(IdempotencyPrimitiveError::UnknownSettlementOutcomeKindTag { tag })
            }
        }
    }
}

impl OutputSlotCustodyMode {
    /// All closed [`OutputSlotCustodyMode`] variants in canonical ascending `tag` (`1_u8..=4_u8`) and `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::PublicMultiUse,
        Self::EncryptedMultiUse,
        Self::PublicSingleUseClaimOnce,
        Self::EncryptedSingleUseClaimOnce,
    ];

    /// Returns the total canonical snake-case spelling for this output-slot custody mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicMultiUse => "public_multi_use",
            Self::EncryptedMultiUse => "encrypted_multi_use",
            Self::PublicSingleUseClaimOnce => "public_single_use_claim_once",
            Self::EncryptedSingleUseClaimOnce => "encrypted_single_use_claim_once",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=4_u8`) for this output-slot custody mode.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::PublicMultiUse => 1_u8,
            Self::EncryptedMultiUse => 2_u8,
            Self::PublicSingleUseClaimOnce => 3_u8,
            Self::EncryptedSingleUseClaimOnce => 4_u8,
        }
    }

    /// Admits a nonzero framing tag (`1_u8..=4_u8`) into [`OutputSlotCustodyMode`] at a decode boundary.
    pub const fn from_tag(tag: u8) -> OutputSlotCustodyModeReturn {
        match tag {
            1_u8 => Ok(Self::PublicMultiUse),
            2_u8 => Ok(Self::EncryptedMultiUse),
            3_u8 => Ok(Self::PublicSingleUseClaimOnce),
            4_u8 => Ok(Self::EncryptedSingleUseClaimOnce),
            0_u8 | 5_u8..=u8::MAX => {
                Err(IdempotencyPrimitiveError::UnknownOutputSlotCustodyModeTag { tag })
            }
        }
    }

    /// Returns `true` when this output slot requires single-use claim-once delivery and immediate erasure.
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::PublicSingleUseClaimOnce | Self::EncryptedSingleUseClaimOnce => true,
            Self::PublicMultiUse | Self::EncryptedMultiUse => false,
        }
    }

    /// Returns `true` when this output slot holds at-rest authenticated ciphertext rather than plain public bytes.
    #[must_use]
    pub const fn is_encrypted_at_rest(self) -> bool {
        match self {
            Self::EncryptedMultiUse | Self::EncryptedSingleUseClaimOnce => true,
            Self::PublicMultiUse | Self::PublicSingleUseClaimOnce => false,
        }
    }
}

impl ObservedSettlementFactKind {
    /// All closed [`ObservedSettlementFactKind`] variants in canonical ascending `tag` (`1_u8..=4_u8`) and `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::NoEffectObserved,
        Self::CounterpartyStateOccupied,
        Self::DeadlineElapsedUnfulfilled,
        Self::RevertedOnServiceState,
    ];

    /// Returns the total canonical snake-case spelling for this observed external-service settlement fact kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoEffectObserved => "no_effect_observed",
            Self::CounterpartyStateOccupied => "counterparty_state_occupied",
            Self::DeadlineElapsedUnfulfilled => "deadline_elapsed_unfulfilled",
            Self::RevertedOnServiceState => "reverted_on_service_state",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=4_u8`) for this observed settlement fact kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::NoEffectObserved => 1_u8,
            Self::CounterpartyStateOccupied => 2_u8,
            Self::DeadlineElapsedUnfulfilled => 3_u8,
            Self::RevertedOnServiceState => 4_u8,
        }
    }

    /// Admits a nonzero framing tag (`1_u8..=4_u8`) into [`ObservedSettlementFactKind`] at a decode boundary.
    pub const fn from_tag(tag: u8) -> ObservedSettlementFactKindReturn {
        match tag {
            1_u8 => Ok(Self::NoEffectObserved),
            2_u8 => Ok(Self::CounterpartyStateOccupied),
            3_u8 => Ok(Self::DeadlineElapsedUnfulfilled),
            4_u8 => Ok(Self::RevertedOnServiceState),
            0_u8 | 5_u8..=u8::MAX => {
                Err(IdempotencyPrimitiveError::UnknownObservedSettlementFactKindTag { tag })
            }
        }
    }
}

impl SettledOutputSlot {
    /// Validates payload length bounds (`1..=MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`) and moves data-only bytes into [`SettledOutputSlot`].
    pub fn try_new(params: SettledOutputSlotConstructorParams) -> SettledOutputSlotReturn {
        if params.encoded_bytes.is_empty() {
            return Err(IdempotencyPrimitiveError::EmptyOutcomePayload);
        }
        if params.encoded_bytes.len() > MAX_OUTCOME_PAYLOAD_BYTE_LENGTH {
            return Err(IdempotencyPrimitiveError::OutcomePayloadExceedsMaximum {
                actual_byte_length: params.encoded_bytes.len(),
                max_byte_length: MAX_OUTCOME_PAYLOAD_BYTE_LENGTH,
            });
        }
        Ok(Self {
            slot_index: params.slot_index,
            custody_mode: params.custody_mode,
            encoded_bytes: params.encoded_bytes,
        })
    }

    /// Returns the zero-based canonical output slot index.
    #[must_use]
    pub const fn slot_index(&self) -> u16 {
        self.slot_index
    }

    /// Returns the [`OutputSlotCustodyMode`] governing at-rest encryption and single-use delivery for this slot.
    #[must_use]
    pub const fn custody_mode(&self) -> OutputSlotCustodyMode {
        self.custody_mode
    }

    /// Borrows the private data-only canonical product or ciphertext byte slice in place.
    #[must_use]
    pub fn encoded_bytes(&self) -> &[u8] {
        &self.encoded_bytes
    }
}

impl ObservedServiceSettlement {
    /// Validates observation timestamp and payload bounds (`0..=MAX_OBSERVED_FACT_BYTE_LENGTH`) and constructs [`ObservedServiceSettlement`].
    pub fn try_new(
        params: ObservedServiceSettlementConstructorParams,
    ) -> ObservedServiceSettlementReturn {
        if params.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IdempotencyPrimitiveError::ZeroObservationTimestamp);
        }
        if params.observed_fact_bytes.len() > MAX_OBSERVED_FACT_BYTE_LENGTH {
            return Err(IdempotencyPrimitiveError::ObservedFactExceedsMaximum {
                actual_byte_length: params.observed_fact_bytes.len(),
                max_byte_length: MAX_OBSERVED_FACT_BYTE_LENGTH,
            });
        }
        Ok(Self {
            fact_kind: params.fact_kind,
            observed_at_unix_millis: params.observed_at_unix_millis,
            observed_fact_bytes: params.observed_fact_bytes,
        })
    }

    /// Returns the closed [`ObservedSettlementFactKind`] classification.
    #[must_use]
    pub const fn fact_kind(&self) -> ObservedSettlementFactKind {
        self.fact_kind
    }

    /// Returns the Unix timestamp in milliseconds when the external service state was observed.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }

    /// Borrows the private non-secret canonical service-fact byte slice in place.
    #[must_use]
    pub fn observed_fact_bytes(&self) -> &[u8] {
        &self.observed_fact_bytes
    }
}

impl SettlementOutcomeEnvelope {
    /// Validates settlement timestamp, slot count, strict ascending slot ordering, or observation causality and constructs [`SettlementOutcomeEnvelope`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-03@v4, BRANCH-OUTCOME-VERSION-FROM-TAG-VALID, BRANCH-OUTPUT-SLOT-TRY-NEW-VALID, BRANCH-ENVELOPE-TRY-NEW-OUTPUT-PRODUCTS-VALID@v2, BRANCH-ENVELOPE-INSPECT-RECORD-VERSION, BRANCH-ENVELOPE-KIND-OUTPUT-PRODUCTS
    /// // Contract: SettlementOutcomeEnvelope::try_new admits explicit record_version and non-empty strictly ascending output slots under a valid FencingToken.
    /// // Arrange: decode SettlementOutcomeRecordVersion::V1 from tag 1_u8 and construct one SettledOutputSlot at slot_index 0.
    /// // Act: construct SettlementOutcomeEnvelope via try_new and inspect record_version(), outcome_kind(), and settled_at_unix_millis().
    /// // Assert: record_version equals SettlementOutcomeRecordVersion::V1, outcome_kind equals SettlementOutcomeKind::OutputProducts, and settled_at_unix_millis matches 1_700_000_005_000.
    /// use ct_boundary_wrappers::idempotency_primitives::{
    ///     FencingToken, IdempotencyPrimitiveError, OutputSlotCustodyMode, SettledOutputSlot,
    ///     SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    ///     SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeKind,
    ///     SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    /// };
    ///
    /// // Arrange
    /// let record_version = SettlementOutcomeRecordVersion::from_tag(1_u8)?;
    /// let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
    ///     slot_index: 0,
    ///     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
    ///     encoded_bytes: vec![0xCA, 0xFE],
    /// })?;
    ///
    /// // Act
    /// let envelope = SettlementOutcomeEnvelope::try_new(
    ///     SettlementOutcomeEnvelopeConstructorParams {
    ///         record_version,
    ///         fencing_token: FencingToken::initial(),
    ///         settled_at_unix_millis: 1_700_000_005_000,
    ///         payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
    ///     },
    /// )?;
    ///
    /// // Assert
    /// assert_eq!(envelope.record_version(), SettlementOutcomeRecordVersion::V1);
    /// assert_eq!(envelope.outcome_kind(), SettlementOutcomeKind::OutputProducts);
    /// assert_eq!(envelope.settled_at_unix_millis(), 1_700_000_005_000);
    /// Ok::<(), IdempotencyPrimitiveError>(())
    /// ```
    pub fn try_new(
        params: SettlementOutcomeEnvelopeConstructorParams,
    ) -> SettlementOutcomeEnvelopeReturn {
        if params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IdempotencyPrimitiveError::ZeroSettlementTimestamp);
        }
        match &params.payload {
            SettlementOutcomePayload::OutputProducts { slots } => {
                if slots.is_empty() {
                    return Err(IdempotencyPrimitiveError::EmptyOutputSlotList);
                }
                if slots.len() > MAX_SETTLED_OUTPUT_SLOTS {
                    return Err(IdempotencyPrimitiveError::OutputSlotCountExceedsMaximum {
                        actual_count: slots.len(),
                        max_count: MAX_SETTLED_OUTPUT_SLOTS,
                    });
                }
                for pair in slots.windows(2) {
                    if let [previous, current] = pair {
                        let previous_slot_index = previous.slot_index();
                        let offending_slot_index = current.slot_index();
                        if previous_slot_index >= offending_slot_index {
                            return Err(IdempotencyPrimitiveError::NonAscendingOutputSlotOrder {
                                previous_slot_index,
                                offending_slot_index,
                            });
                        }
                    }
                }
            }
            SettlementOutcomePayload::ObservedSettlement(observed) => {
                let observed_at_unix_millis = observed.observed_at_unix_millis();
                if params.settled_at_unix_millis < observed_at_unix_millis {
                    return Err(
                        IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation {
                            observed_at_unix_millis,
                            settled_at_unix_millis: params.settled_at_unix_millis,
                        },
                    );
                }
            }
        }
        Ok(Self {
            record_version: params.record_version,
            fencing_token: params.fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
            payload: params.payload,
        })
    }

    /// Returns the explicit additive [`SettlementOutcomeRecordVersion`] under which this outcome settled.
    #[must_use]
    pub const fn record_version(&self) -> SettlementOutcomeRecordVersion {
        self.record_version
    }

    /// Classifies which data-only arm this settlement outcome envelope carries.
    #[must_use]
    pub const fn outcome_kind(&self) -> SettlementOutcomeKind {
        match &self.payload {
            SettlementOutcomePayload::OutputProducts { .. } => {
                SettlementOutcomeKind::OutputProducts
            }
            SettlementOutcomePayload::ObservedSettlement(_) => {
                SettlementOutcomeKind::ObservedServiceSettlement
            }
        }
    }

    /// Returns the authoritative [`FencingToken`] under which this outcome settled.
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.fencing_token
    }

    /// Returns the Unix timestamp in milliseconds when this outcome envelope settled.
    #[must_use]
    pub const fn settled_at_unix_millis(&self) -> u64 {
        self.settled_at_unix_millis
    }

    /// Borrows the private data-only [`SettlementOutcomePayload`] in place.
    #[must_use]
    pub const fn payload(&self) -> &SettlementOutcomePayload {
        &self.payload
    }

    /// Consumes this validated [`SettlementOutcomeEnvelope`] and narrows its [`SettlementOutcomePayload`] arm into [`SettlementOutcomeNarrowing`] without re-checking invariants.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-03@v4, BRANCH-ENVELOPE-TRY-NEW-OBSERVED-SETTLEMENT-VALID@v2, BRANCH-ENVELOPE-NARROW-OUTPUT-PRODUCTS, BRANCH-ENVELOPE-NARROW-OBSERVED-SETTLEMENT
    /// // Contract: SettlementOutcomeEnvelope::into_narrowing partitions validated OutputProducts and ObservedSettlement envelopes into SettlementOutcomeNarrowing without fallible re-validation.
    /// // Arrange: one validated OutputProducts envelope at 1_700_000_005_000 and one validated ObservedSettlement envelope observing NoEffectObserved at 1_700_000_004_000 and settling at 1_700_000_006_000.
    /// // Act: consume both envelopes via SettlementOutcomeEnvelope::into_narrowing.
    /// // Assert: the output envelope narrows to OutputProducts with outcome_kind OutputProducts and timestamp 1_700_000_005_000, and the observed envelope narrows to ObservedSettlement with NoEffectObserved, b"dedup-absent", and timestamp 1_700_000_006_000.
    /// use ct_boundary_wrappers::idempotency_primitives::{
    ///     FencingToken, IdempotencyPrimitiveError, ObservedServiceSettlement,
    ///     ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ///     OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
    ///     SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    ///     SettlementOutcomeKind, SettlementOutcomeNarrowing, SettlementOutcomePayload,
    ///     SettlementOutcomeRecordVersion,
    /// };
    ///
    /// // Arrange
    /// let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
    ///     slot_index: 0,
    ///     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
    ///     encoded_bytes: vec![0xAA, 0xBB],
    /// })?;
    /// let output_envelope = SettlementOutcomeEnvelope::try_new(
    ///     SettlementOutcomeEnvelopeConstructorParams {
    ///         record_version: SettlementOutcomeRecordVersion::V1,
    ///         fencing_token: FencingToken::initial(),
    ///         settled_at_unix_millis: 1_700_000_005_000,
    ///         payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
    ///     },
    /// )?;
    /// let observation = ObservedServiceSettlement::try_new(
    ///     ObservedServiceSettlementConstructorParams {
    ///         fact_kind: ObservedSettlementFactKind::NoEffectObserved,
    ///         observed_at_unix_millis: 1_700_000_004_000,
    ///         observed_fact_bytes: b"dedup-absent".to_vec(),
    ///     },
    /// )?;
    /// let observed_envelope = SettlementOutcomeEnvelope::try_new(
    ///     SettlementOutcomeEnvelopeConstructorParams {
    ///         record_version: SettlementOutcomeRecordVersion::V1,
    ///         fencing_token: FencingToken::initial(),
    ///         settled_at_unix_millis: 1_700_000_006_000,
    ///         payload: SettlementOutcomePayload::ObservedSettlement(observation),
    ///     },
    /// )?;
    ///
    /// // Act
    /// let narrowed_output = output_envelope.into_narrowing();
    /// let narrowed_observed = observed_envelope.into_narrowing();
    ///
    /// // Assert
    /// match narrowed_output {
    ///     SettlementOutcomeNarrowing::OutputProducts(returned) => {
    ///         assert_eq!(returned.outcome_kind(), SettlementOutcomeKind::OutputProducts);
    ///         assert_eq!(returned.settled_at_unix_millis(), 1_700_000_005_000);
    ///     }
    ///     SettlementOutcomeNarrowing::ObservedSettlement(_) => {
    ///         return Err(IdempotencyPrimitiveError::EmptyOutputSlotList);
    ///     }
    /// }
    /// match narrowed_observed {
    ///     SettlementOutcomeNarrowing::ObservedSettlement(outcome) => {
    ///         assert_eq!(outcome.settled_at_unix_millis(), 1_700_000_006_000);
    ///         assert_eq!(
    ///             outcome.observation().fact_kind(),
    ///             ObservedSettlementFactKind::NoEffectObserved
    ///         );
    ///         assert_eq!(outcome.observation().observed_fact_bytes(), b"dedup-absent");
    ///     }
    ///     SettlementOutcomeNarrowing::OutputProducts(_) => {
    ///         return Err(IdempotencyPrimitiveError::EmptyOutputSlotList);
    ///     }
    /// }
    /// Ok::<(), IdempotencyPrimitiveError>(())
    /// ```
    #[must_use]
    pub fn into_narrowing(self) -> SettlementOutcomeNarrowing {
        match self {
            envelope @ Self {
                payload: SettlementOutcomePayload::OutputProducts { .. },
                ..
            } => SettlementOutcomeNarrowing::OutputProducts(envelope),
            Self {
                record_version,
                fencing_token,
                settled_at_unix_millis,
                payload: SettlementOutcomePayload::ObservedSettlement(observation),
            } => SettlementOutcomeNarrowing::ObservedSettlement(ObservedSettlementOutcome {
                record_version,
                fencing_token,
                settled_at_unix_millis,
                observation,
            }),
        }
    }
}

impl ObservedSettlementOutcome {
    /// Validates settlement timestamp and settlement-after-observation causality and constructs [`ObservedSettlementOutcome`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-03@v4, BRANCH-OBSERVED-SETTLEMENT-TRY-NEW-VALID, BRANCH-OBSERVED-OUTCOME-TRY-NEW-VALID
    /// // Contract: ObservedSettlementOutcome::try_new admits causal settlement timestamps and exposes record_version, fencing_token, settled_at_unix_millis, and observation.
    /// // Arrange: construct an ObservedServiceSettlement at 1_700_000_003_000 with CounterpartyStateOccupied and advance FencingToken::initial() once.
    /// // Act: construct ObservedSettlementOutcome via try_new at 1_700_000_004_000 and read all four accessors.
    /// // Assert: record_version equals V1, fencing_token().sequence() equals 2_u64, settled_at_unix_millis equals 1_700_000_004_000, and observation().fact_kind() equals CounterpartyStateOccupied.
    /// use ct_boundary_wrappers::idempotency_primitives::{
    ///     FencingToken, IdempotencyPrimitiveError, ObservedServiceSettlement,
    ///     ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ///     ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    ///     SettlementOutcomeRecordVersion,
    /// };
    ///
    /// // Arrange
    /// let grant = FencingToken::initial().advance()?;
    /// let observation = ObservedServiceSettlement::try_new(
    ///     ObservedServiceSettlementConstructorParams {
    ///         fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
    ///         observed_at_unix_millis: 1_700_000_003_000,
    ///         observed_fact_bytes: b"slot-already-claimed".to_vec(),
    ///     },
    /// )?;
    ///
    /// // Act
    /// let outcome = ObservedSettlementOutcome::try_new(
    ///     ObservedSettlementOutcomeConstructorParams {
    ///         record_version: SettlementOutcomeRecordVersion::V1,
    ///         fencing_token: grant,
    ///         settled_at_unix_millis: 1_700_000_004_000,
    ///         observation,
    ///     },
    /// )?;
    ///
    /// // Assert
    /// assert_eq!(outcome.record_version(), SettlementOutcomeRecordVersion::V1);
    /// assert_eq!(outcome.fencing_token().sequence(), 2_u64);
    /// assert_eq!(outcome.settled_at_unix_millis(), 1_700_000_004_000);
    /// assert_eq!(
    ///     outcome.observation().fact_kind(),
    ///     ObservedSettlementFactKind::CounterpartyStateOccupied
    /// );
    /// Ok::<(), IdempotencyPrimitiveError>(())
    /// ```
    pub fn try_new(
        params: ObservedSettlementOutcomeConstructorParams,
    ) -> ObservedSettlementOutcomeReturn {
        if params.settled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IdempotencyPrimitiveError::ZeroSettlementTimestamp);
        }
        let observed_at_unix_millis = params.observation.observed_at_unix_millis();
        if params.settled_at_unix_millis < observed_at_unix_millis {
            return Err(
                IdempotencyPrimitiveError::SettlementTimestampPrecedesObservation {
                    observed_at_unix_millis,
                    settled_at_unix_millis: params.settled_at_unix_millis,
                },
            );
        }
        Ok(Self {
            record_version: params.record_version,
            fencing_token: params.fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
            observation: params.observation,
        })
    }

    /// Returns the explicit additive [`SettlementOutcomeRecordVersion`] under which this observed failure settled.
    #[must_use]
    pub const fn record_version(&self) -> SettlementOutcomeRecordVersion {
        self.record_version
    }

    /// Returns the authoritative [`FencingToken`] under which this observed failure settled.
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        self.fencing_token
    }

    /// Returns the Unix timestamp in milliseconds when this observed failure settled.
    #[must_use]
    pub const fn settled_at_unix_millis(&self) -> u64 {
        self.settled_at_unix_millis
    }

    /// Borrows the private data-only [`ObservedServiceSettlement`] in place.
    #[must_use]
    pub const fn observation(&self) -> &ObservedServiceSettlement {
        &self.observation
    }
}
