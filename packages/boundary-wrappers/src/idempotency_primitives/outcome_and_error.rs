//! Data-only settlement outcome-record and secret-free error trait implementations for [`super`].

use super::interface::{
    FencingToken, INITIAL_FENCING_TOKEN_VALUE, IdempotencyPrimitiveError,
    MAX_OBSERVED_FACT_BYTE_LENGTH, MAX_OUTCOME_PAYLOAD_BYTE_LENGTH, MAX_SETTLED_OUTPUT_SLOTS,
    MIN_ISSUED_AT_UNIX_MILLIS, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedServiceSettlementReturn,
    ObservedSettlementFactKind, ObservedSettlementFactKindReturn, OutputSlotCustodyMode,
    OutputSlotCustodyModeReturn, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettledOutputSlotReturn, SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeEnvelopeReturn, SettlementOutcomeKind, SettlementOutcomeKindReturn,
    SettlementOutcomePayload,
};

impl SettlementOutcomeKind {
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
    /// // Covers: XA-03, BRANCH-OUTPUT-SLOT-TRY-NEW-VALID, BRANCH-ENVELOPE-TRY-NEW-OUTPUT-PRODUCTS-VALID, BRANCH-ENVELOPE-KIND-OUTPUT-PRODUCTS
    /// // Contract: SettlementOutcomeEnvelope::try_new admits non-empty strictly ascending output slots under a valid FencingToken.
    /// // Arrange: construct one SettledOutputSlot at slot_index 0 and wrap it in SettlementOutcomePayload::OutputProducts.
    /// // Act: construct SettlementOutcomeEnvelope via try_new and inspect outcome_kind().
    /// // Assert: outcome_kind equals SettlementOutcomeKind::OutputProducts and settled_at_unix_millis matches input.
    /// use boundary_wrappers::idempotency_primitives::{
    ///     FencingToken, IdempotencyPrimitiveError, OutputSlotCustodyMode, SettledOutputSlot,
    ///     SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    ///     SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeKind,
    ///     SettlementOutcomePayload,
    /// };
    ///
    /// // Arrange
    /// let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
    ///     slot_index: 0,
    ///     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
    ///     encoded_bytes: vec![0xCA, 0xFE],
    /// })?;
    ///
    /// // Act
    /// let envelope = SettlementOutcomeEnvelope::try_new(
    ///     SettlementOutcomeEnvelopeConstructorParams {
    ///         fencing_token: FencingToken::initial(),
    ///         settled_at_unix_millis: 1_700_000_005_000,
    ///         payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
    ///     },
    /// )?;
    ///
    /// // Assert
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
            fencing_token: params.fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
            payload: params.payload,
        })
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
}

impl std::fmt::Display for IdempotencyPrimitiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownScopeKindTag { tag } => {
                write!(f, "unknown idempotency scope kind framing tag {tag}")
            }
            Self::ZeroCorrelationId => {
                write!(
                    f,
                    "stage idempotency key correlation identifier must not be all zeros"
                )
            }
            Self::ZeroStageIdentityDigest => {
                write!(
                    f,
                    "stage idempotency key stage identity digest must not be all zeros"
                )
            }
            Self::ZeroIssueTimestamp => write!(
                f,
                "stage idempotency key issue timestamp must be at least {MIN_ISSUED_AT_UNIX_MILLIS}"
            ),
            Self::InvalidChildScopeKind { scope_kind } => write!(
                f,
                "cannot derive child idempotency key with root scope kind {}",
                scope_kind.name()
            ),
            Self::EmptyChildIdentityLabel => {
                write!(f, "child idempotency key identity label must not be empty")
            }
            Self::ChildIdentityLabelExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "child idempotency key identity label byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ChildTimestampPrecedesParent {
                parent_issued_at_unix_millis,
                child_issued_at_unix_millis,
            } => write!(
                f,
                "child idempotency key timestamp {child_issued_at_unix_millis} precedes parent timestamp {parent_issued_at_unix_millis}"
            ),
            Self::ZeroFencingToken => write!(
                f,
                "fencing token sequence must be at least {INITIAL_FENCING_TOKEN_VALUE}"
            ),
            Self::FencingTokenOverflow => {
                write!(f, "fencing token sequence overflowed u64::MAX")
            }
            Self::SupersededFencingToken {
                presented,
                current_grant,
            } => write!(
                f,
                "presented {presented} is superseded by current grant {current_grant}"
            ),
            Self::UnissuedFencingToken {
                presented,
                current_grant,
            } => write!(
                f,
                "presented {presented} exceeds highest issued current grant {current_grant}"
            ),
            Self::ZeroInputFingerprintDigest => {
                write!(f, "input fingerprint digest must not be all zeros")
            }
            Self::EmptyFingerprintDigestKey => {
                write!(
                    f,
                    "composite input fingerprint digest key must not be empty"
                )
            }
            Self::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "composite input fingerprint digest key byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::EmptyFingerprintCustomization => write!(
                f,
                "composite input fingerprint customization domain tag must not be empty"
            ),
            Self::FingerprintCustomizationExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "composite input fingerprint customization byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::EmptyFingerprintInput => write!(
                f,
                "composite input fingerprint requires public input bytes or secret digests"
            ),
            Self::FingerprintPublicInputExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "composite input fingerprint public input byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::FingerprintSecretDigestCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "composite input fingerprint secret digest count {actual_count} exceeds maximum {max_count}"
            ),
            Self::InputFingerprintMismatch => {
                write!(
                    f,
                    "candidate input fingerprint mismatch against recorded stage fingerprint"
                )
            }
            Self::SecretWrapper(error) => write!(f, "{error}"),
            Self::UnknownSettlementOutcomeKindTag { tag } => {
                write!(f, "unknown settlement outcome kind framing tag {tag}")
            }
            Self::UnknownOutputSlotCustodyModeTag { tag } => {
                write!(f, "unknown output slot custody mode framing tag {tag}")
            }
            Self::UnknownObservedSettlementFactKindTag { tag } => {
                write!(f, "unknown observed settlement fact kind framing tag {tag}")
            }
            Self::EmptyOutcomePayload => {
                write!(f, "settled output slot payload must not be empty")
            }
            Self::OutcomePayloadExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "settled output slot payload byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ZeroObservationTimestamp => write!(
                f,
                "observed service settlement observation timestamp must be at least {MIN_ISSUED_AT_UNIX_MILLIS}"
            ),
            Self::ObservedFactExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "observed service settlement fact byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ZeroSettlementTimestamp => write!(
                f,
                "settlement outcome envelope settlement timestamp must be at least {MIN_ISSUED_AT_UNIX_MILLIS}"
            ),
            Self::EmptyOutputSlotList => {
                write!(
                    f,
                    "settlement outcome envelope output slot list must not be empty"
                )
            }
            Self::OutputSlotCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "settlement outcome envelope output slot count {actual_count} exceeds maximum {max_count}"
            ),
            Self::NonAscendingOutputSlotOrder {
                previous_slot_index,
                offending_slot_index,
            } => write!(
                f,
                "settled output slots must be strictly ascending: slot {previous_slot_index} followed by {offending_slot_index}"
            ),
            Self::SettlementTimestampPrecedesObservation {
                observed_at_unix_millis,
                settled_at_unix_millis,
            } => write!(
                f,
                "settlement timestamp {settled_at_unix_millis} precedes service observation timestamp {observed_at_unix_millis}"
            ),
        }
    }
}

impl std::error::Error for IdempotencyPrimitiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SecretWrapper(error) => Some(error),
            Self::UnknownScopeKindTag { .. }
            | Self::ZeroCorrelationId
            | Self::ZeroStageIdentityDigest
            | Self::ZeroIssueTimestamp
            | Self::InvalidChildScopeKind { .. }
            | Self::EmptyChildIdentityLabel
            | Self::ChildIdentityLabelExceedsMaximum { .. }
            | Self::ChildTimestampPrecedesParent { .. }
            | Self::ZeroFencingToken
            | Self::FencingTokenOverflow
            | Self::SupersededFencingToken { .. }
            | Self::UnissuedFencingToken { .. }
            | Self::ZeroInputFingerprintDigest
            | Self::EmptyFingerprintDigestKey
            | Self::FingerprintDigestKeyExceedsMaximum { .. }
            | Self::EmptyFingerprintCustomization
            | Self::FingerprintCustomizationExceedsMaximum { .. }
            | Self::EmptyFingerprintInput
            | Self::FingerprintPublicInputExceedsMaximum { .. }
            | Self::FingerprintSecretDigestCountExceedsMaximum { .. }
            | Self::InputFingerprintMismatch
            | Self::UnknownSettlementOutcomeKindTag { .. }
            | Self::UnknownOutputSlotCustodyModeTag { .. }
            | Self::UnknownObservedSettlementFactKindTag { .. }
            | Self::EmptyOutcomePayload
            | Self::OutcomePayloadExceedsMaximum { .. }
            | Self::ZeroObservationTimestamp
            | Self::ObservedFactExceedsMaximum { .. }
            | Self::ZeroSettlementTimestamp
            | Self::EmptyOutputSlotList
            | Self::OutputSlotCountExceedsMaximum { .. }
            | Self::NonAscendingOutputSlotOrder { .. }
            | Self::SettlementTimestampPrecedesObservation { .. } => None,
        }
    }
}
