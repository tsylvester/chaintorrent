//! Form encoder, receipt decoder, output-slot conversion, and `KMAC256` fingerprinting for [`SubmissionReceipt`], plus additive-versioned data-only [`SubmissionOutcomeRecord`] (`LC-13`, `RO-01`, `RO-02`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, FencingTokenConstructorParams, InputFingerprint,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeKind, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::codec::{BinaryCursor, PRODUCT_TAG_SUBMISSION_RECEIPT, compute_product_keyed_digest};
use super::interface::{
    BASE_SUBMISSION_RECEIPT_ENCODED_BYTES, MAX_SPONSOR_UNITS,
    MAX_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES, MIN_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES,
    PQ_SUBMISSION_RECEIPT_ENCODED_BYTES, ReceiptOutputSlotParams,
    SUBMISSION_OUTCOME_FINGERPRINT_CUSTOMIZATION, SettledOutputSlotReturn,
    SubmissionCanonicalBytesReturn, SubmissionDeclarationError, SubmissionDeduplicationKey,
    SubmissionEncodingVersion, SubmissionFinalityMode, SubmissionFingerprintParams,
    SubmissionFingerprintReturn, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionKeyedDigestReturn, SubmissionOutcomeFromEnvelopeParams, SubmissionOutcomePayload,
    SubmissionOutcomeRecord, SubmissionOutcomeRecordConstructorParams,
    SubmissionOutcomeRecordTryNewReturn, SubmissionReceipt, SubmissionReceiptConstructorParams,
    SubmissionReceiptDecodeReceiptReturn, SubmissionReceiptFormDescriptor,
    SubmissionReceiptReceiptParams, SubmissionReceiptTryNewReturn, SubmissionReceiptView,
    SubmissionSettlementStatus,
};

impl SubmissionReceipt {
    /// Validates and canonically encodes a positive-settlement [`SubmissionReceiptView`].
    pub fn try_new(params: SubmissionReceiptConstructorParams) -> SubmissionReceiptTryNewReturn {
        let form = params.form_descriptor;
        let view = &params.view;
        let expected_finality = form.finality_mode();
        if view.finality_mode != expected_finality {
            return Err(SubmissionDeclarationError::ReceiptFinalityMismatch {
                expected_mode: expected_finality,
                actual_mode: view.finality_mode,
            });
        }
        if !form.admits_settlement_status(view.settlement_status) {
            return Err(SubmissionDeclarationError::ReceiptStatusDisallowedForForm {
                form_descriptor: form,
                status: view.settlement_status,
            });
        }
        if view.tx_or_operation_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SubmissionDeclarationError::ZeroTxOrOperationId);
        }
        if view.settled_at_unix_millis == 0 {
            return Err(SubmissionDeclarationError::ZeroSettlementTimestamp);
        }
        match view.funding_mode {
            SubmissionFundingMode::SelfFunded => {
                if view.sponsorship_units_consumed != 0 {
                    return Err(
                        SubmissionDeclarationError::SelfFundedSponsorshipUnitsNonzero {
                            actual_units: view.sponsorship_units_consumed,
                        },
                    );
                }
            }
            SubmissionFundingMode::Sponsored => {
                if view.sponsorship_units_consumed > MAX_SPONSOR_UNITS {
                    return Err(SubmissionDeclarationError::SponsorUnitsOutOfBounds {
                        actual_units: view.sponsorship_units_consumed,
                        min_units: 0,
                        max_units: MAX_SPONSOR_UNITS,
                    });
                }
            }
        }
        let dedup_bytes = view.deduplication_key.encode_canonical()?;
        let expected_len = match view.deduplication_key.chain_id().namespace() {
            Caip2ChainNamespace::Eip155 => BASE_SUBMISSION_RECEIPT_ENCODED_BYTES,
            Caip2ChainNamespace::ChainPq => PQ_SUBMISSION_RECEIPT_ENCODED_BYTES,
        };
        let mut out = Vec::with_capacity(expected_len);
        out.push(SubmissionEncodingVersion::V1.wire_code());
        out.push(form.wire_code());
        out.push(view.identifier.wire_code());
        out.push(view.funding_mode.wire_code());
        out.push(view.finality_mode.wire_code());
        out.push(view.settlement_status.wire_code());
        out.push(view.settlement_tier.wire_code());
        out.extend_from_slice(&dedup_bytes);
        out.extend_from_slice(&view.tx_or_operation_id);
        out.extend_from_slice(&view.settled_at_unix_millis.to_be_bytes());
        out.extend_from_slice(&view.sponsorship_units_consumed.to_be_bytes());
        if out.len() != expected_len {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(Self {
            form_descriptor: form,
            encoding: out,
        })
    }

    /// Returns the closed [`SubmissionReceiptFormDescriptor`] governing this receipt.
    #[must_use]
    pub const fn form_descriptor(&self) -> SubmissionReceiptFormDescriptor {
        self.form_descriptor
    }

    /// Verifies form conformance, canonical wire framing, domain invariants, and re-encoding equality.
    pub fn decode_receipt(
        &self,
        params: SubmissionReceiptReceiptParams,
    ) -> SubmissionReceiptDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(SubmissionDeclarationError::ReceiptFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let mut cursor = BinaryCursor::new(&self.encoding)?;
        let _version = cursor.read_version()?;
        let wire_form = SubmissionReceiptFormDescriptor::try_from_wire_code(cursor.read_u8()?)?;
        if wire_form != params.accepted_form {
            return Err(SubmissionDeclarationError::ReceiptFormMismatch {
                expected_form: params.accepted_form,
                actual_form: wire_form,
            });
        }
        let identifier = SubmissionIdentifier::try_from_wire_code(cursor.read_u8()?)?;
        let funding_mode = SubmissionFundingMode::try_from_wire_code(cursor.read_u8()?)?;
        let finality_mode = SubmissionFinalityMode::try_from_wire_code(cursor.read_u8()?)?;
        let settlement_status = SubmissionSettlementStatus::try_from_wire_code(cursor.read_u8()?)?;
        let settlement_tier = SettlementTierIdentifier::try_from_wire_code(cursor.read_u8()?)
            .map_err(SubmissionDeclarationError::DeploymentIdentity)?;
        let deduplication_key = SubmissionDeduplicationKey::decode_from_cursor(&mut cursor)?;
        let tx_or_operation_id = cursor.read_bytes64()?;
        let settled_at_unix_millis = cursor.read_u64_be()?;
        let sponsorship_units_consumed = cursor.read_u64_be()?;
        cursor.ensure_eof()?;

        let view = SubmissionReceiptView {
            identifier,
            funding_mode,
            finality_mode,
            settlement_status,
            settlement_tier,
            deduplication_key,
            tx_or_operation_id,
            settled_at_unix_millis,
            sponsorship_units_consumed,
        };
        let reencoded = Self::try_new(SubmissionReceiptConstructorParams {
            form_descriptor: wire_form,
            view: view.clone(),
        })?;
        if reencoded.encoding != self.encoding {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Wraps this receipt's canonical bytes into a `PublicMultiUse` [`SettledOutputSlot`].
    pub fn to_settled_output_slot(
        &self,
        params: ReceiptOutputSlotParams,
    ) -> SettledOutputSlotReturn {
        SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: params.slot_index,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes: self.encoding.clone(),
        })
        .map_err(SubmissionDeclarationError::IdempotencyPrimitive)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` digest over this submission receipt (`PRODUCT_TAG_SUBMISSION_RECEIPT = 3`).
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> SubmissionKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_SUBMISSION_RECEIPT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl SubmissionOutcomeRecord {
    /// Validates additive record-version, route-identifier, and `X33` deduplication-key consistency across data-only outcomes.
    pub fn try_new(
        params: SubmissionOutcomeRecordConstructorParams,
    ) -> SubmissionOutcomeRecordTryNewReturn {
        match &params.payload {
            SubmissionOutcomePayload::SettledReceipt(receipt) => {
                let decoded = receipt.decode_receipt(SubmissionReceiptReceiptParams {
                    accepted_form: receipt.form_descriptor(),
                })?;
                if decoded.identifier != params.identifier {
                    return Err(SubmissionDeclarationError::OutcomeIdentifierMismatch {
                        expected_identifier: params.identifier,
                        actual_identifier: decoded.identifier,
                    });
                }
                if decoded.deduplication_key != params.deduplication_key {
                    return Err(SubmissionDeclarationError::OutcomeDeduplicationKeyMismatch);
                }
            }
            SubmissionOutcomePayload::ObservedSettlement(observed) => {
                let actual_version = observed.record_version();
                if actual_version != params.record_version {
                    return Err(SubmissionDeclarationError::OutcomeRecordVersionMismatch {
                        expected_version: params.record_version,
                        actual_version,
                    });
                }
            }
        }
        Ok(Self {
            record_version: params.record_version,
            identifier: params.identifier,
            deduplication_key: params.deduplication_key,
            payload: params.payload,
        })
    }

    /// Narrows a validated durable [`boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope`] into a [`SubmissionOutcomeRecord`].
    pub fn from_outcome_envelope(
        params: SubmissionOutcomeFromEnvelopeParams,
    ) -> SubmissionOutcomeRecordTryNewReturn {
        let record_version = params.envelope.record_version();
        match params.envelope.into_narrowing() {
            SettlementOutcomeNarrowing::OutputProducts(envelope) => {
                let SettlementOutcomePayload::OutputProducts { slots } = envelope.payload() else {
                    return Err(
                        SubmissionDeclarationError::OutcomeEnvelopeSlotCountInvalid {
                            actual_count: 0,
                        },
                    );
                };
                if slots.len() != 1 {
                    return Err(
                        SubmissionDeclarationError::OutcomeEnvelopeSlotCountInvalid {
                            actual_count: slots.len(),
                        },
                    );
                }
                let Some(slot) = slots.first() else {
                    return Err(
                        SubmissionDeclarationError::OutcomeEnvelopeSlotCountInvalid {
                            actual_count: 0,
                        },
                    );
                };
                if slot.slot_index() != 0 {
                    return Err(
                        SubmissionDeclarationError::OutcomeEnvelopeSlotIndexInvalid {
                            actual_slot_index: slot.slot_index(),
                        },
                    );
                }
                if slot.custody_mode() != OutputSlotCustodyMode::PublicMultiUse {
                    return Err(
                        SubmissionDeclarationError::OutcomeEnvelopeSlotCustodyInvalid {
                            actual_mode: slot.custody_mode(),
                        },
                    );
                }
                let receipt = SubmissionReceipt {
                    form_descriptor: params.receipt_form,
                    encoding: slot.encoded_bytes().to_vec(),
                };
                let _view = receipt.decode_receipt(SubmissionReceiptReceiptParams {
                    accepted_form: params.receipt_form,
                })?;
                Self::try_new(SubmissionOutcomeRecordConstructorParams {
                    record_version,
                    identifier: params.identifier,
                    deduplication_key: params.deduplication_key,
                    payload: SubmissionOutcomePayload::SettledReceipt(receipt),
                })
            }
            SettlementOutcomeNarrowing::ObservedSettlement(observed) => {
                Self::try_new(SubmissionOutcomeRecordConstructorParams {
                    record_version,
                    identifier: params.identifier,
                    deduplication_key: params.deduplication_key,
                    payload: SubmissionOutcomePayload::ObservedSettlement(observed),
                })
            }
        }
    }

    /// Returns the additive [`SettlementOutcomeRecordVersion`].
    #[must_use]
    pub const fn record_version(&self) -> SettlementOutcomeRecordVersion {
        self.record_version
    }

    /// Returns the selected [`SubmissionIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> SubmissionIdentifier {
        self.identifier
    }

    /// Borrows the signature-byte-independent [`SubmissionDeduplicationKey`].
    #[must_use]
    pub const fn deduplication_key(&self) -> &SubmissionDeduplicationKey {
        &self.deduplication_key
    }

    /// Borrows the strictly data-only [`SubmissionOutcomePayload`].
    #[must_use]
    pub const fn payload(&self) -> &SubmissionOutcomePayload {
        &self.payload
    }

    /// Serializes this outcome record into its canonical additive-versioned binary frame (`164..=65_788` bytes).
    pub fn encode_canonical(&self) -> SubmissionCanonicalBytesReturn {
        let dedup_bytes = self.deduplication_key.encode_canonical()?;
        let mut out = Vec::with_capacity(
            3_usize
                .checked_add(dedup_bytes.len())
                .ok_or(SubmissionDeclarationError::NonCanonicalReencoding)?,
        );
        out.push(self.record_version.tag());
        match &self.payload {
            SubmissionOutcomePayload::SettledReceipt(receipt) => {
                out.push(SettlementOutcomeKind::OutputProducts.tag());
                out.push(self.identifier.wire_code());
                out.extend_from_slice(&dedup_bytes);
                out.push(receipt.form_descriptor().wire_code());
                let receipt_len_u32 = u32::try_from(receipt.encoding.len())
                    .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
                out.extend_from_slice(&receipt_len_u32.to_be_bytes());
                out.extend_from_slice(&receipt.encoding);
            }
            SubmissionOutcomePayload::ObservedSettlement(observed) => {
                out.push(SettlementOutcomeKind::ObservedServiceSettlement.tag());
                out.push(self.identifier.wire_code());
                out.extend_from_slice(&dedup_bytes);
                out.extend_from_slice(&observed.fencing_token().sequence().to_be_bytes());
                out.extend_from_slice(&observed.settled_at_unix_millis().to_be_bytes());
                let obs = observed.observation();
                out.push(obs.fact_kind().tag());
                out.extend_from_slice(&obs.observed_at_unix_millis().to_be_bytes());
                let fact_bytes = obs.observed_fact_bytes();
                let fact_len_u32 = u32::try_from(fact_bytes.len())
                    .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
                out.extend_from_slice(&fact_len_u32.to_be_bytes());
                out.extend_from_slice(fact_bytes);
            }
        }
        if !(MIN_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES
            ..=MAX_SUBMISSION_OUTCOME_RECORD_ENCODED_BYTES)
            .contains(&out.len())
        {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(out)
    }

    /// Decodes and validates a canonical additive-versioned [`SubmissionOutcomeRecord`] with zero trailing bytes and canonical re-encoding check.
    pub fn decode_canonical(bytes: &[u8]) -> SubmissionOutcomeRecordTryNewReturn {
        let mut cursor = BinaryCursor::new(bytes)?;
        let version_tag = cursor.read_u8()?;
        let record_version = SettlementOutcomeRecordVersion::from_tag(version_tag)
            .map_err(SubmissionDeclarationError::IdempotencyPrimitive)?;
        let arm_tag = cursor.read_u8()?;
        let outcome_kind = SettlementOutcomeKind::from_tag(arm_tag)
            .map_err(SubmissionDeclarationError::IdempotencyPrimitive)?;
        let identifier = SubmissionIdentifier::try_from_wire_code(cursor.read_u8()?)?;
        let deduplication_key = SubmissionDeduplicationKey::decode_from_cursor(&mut cursor)?;
        let payload = match outcome_kind {
            SettlementOutcomeKind::OutputProducts => {
                let form_descriptor =
                    SubmissionReceiptFormDescriptor::try_from_wire_code(cursor.read_u8()?)?;
                let receipt_len_u32 = cursor.read_u32_be()?;
                let receipt_len = usize::try_from(receipt_len_u32)
                    .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
                let encoding = cursor.read_slice(receipt_len)?.to_vec();
                let receipt = SubmissionReceipt {
                    form_descriptor,
                    encoding,
                };
                let _view = receipt.decode_receipt(SubmissionReceiptReceiptParams {
                    accepted_form: form_descriptor,
                })?;
                SubmissionOutcomePayload::SettledReceipt(receipt)
            }
            SettlementOutcomeKind::ObservedServiceSettlement => {
                let fencing_seq = cursor.read_u64_be()?;
                let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
                    sequence: fencing_seq,
                })
                .map_err(SubmissionDeclarationError::IdempotencyPrimitive)?;
                let settled_at_unix_millis = cursor.read_u64_be()?;
                let fact_kind = ObservedSettlementFactKind::from_tag(cursor.read_u8()?)
                    .map_err(SubmissionDeclarationError::IdempotencyPrimitive)?;
                let observed_at_unix_millis = cursor.read_u64_be()?;
                let fact_len_u32 = cursor.read_u32_be()?;
                let fact_len = usize::try_from(fact_len_u32)
                    .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
                let observed_fact_bytes = cursor.read_slice(fact_len)?.to_vec();
                let observation = ObservedServiceSettlement::try_new(
                    ObservedServiceSettlementConstructorParams {
                        fact_kind,
                        observed_at_unix_millis,
                        observed_fact_bytes,
                    },
                )
                .map_err(SubmissionDeclarationError::IdempotencyPrimitive)?;
                let observed = ObservedSettlementOutcome::try_new(
                    ObservedSettlementOutcomeConstructorParams {
                        record_version,
                        fencing_token,
                        settled_at_unix_millis,
                        observation,
                    },
                )
                .map_err(SubmissionDeclarationError::IdempotencyPrimitive)?;
                SubmissionOutcomePayload::ObservedSettlement(observed)
            }
        };
        cursor.ensure_eof()?;
        let record = Self::try_new(SubmissionOutcomeRecordConstructorParams {
            record_version,
            identifier,
            deduplication_key,
            payload,
        })?;
        let reencoded = record.encode_canonical()?;
        if reencoded != bytes {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(record)
    }

    /// Derives a domain-separated `KMAC256` [`InputFingerprint`] over this outcome record's canonical bytes.
    pub fn input_fingerprint(
        &self,
        params: SubmissionFingerprintParams<'_>,
    ) -> SubmissionFingerprintReturn {
        let encoded = self.encode_canonical()?;
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: SUBMISSION_OUTCOME_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &encoded,
            secret_digests: &[],
        })
        .map_err(SubmissionDeclarationError::IdempotencyPrimitive)
    }
}
