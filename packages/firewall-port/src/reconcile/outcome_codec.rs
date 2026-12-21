//! Additive-versioned data-only V1 outcome-slot and observed-fact codecs for [`super::FirewallSettledOutcomeSlot`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomePayload,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, ObservedSettlementOutcomeRecord,
};
use protocol_products::deployment_identity::{PrincipalIdReceiptParams, PrincipalIdView};

use crate::declaration::{
    FirewallInterfaceTargetKind, FirewallOutputFormDescriptor, FirewallPortRange,
    FirewallPortRangeConstructorParams, FirewallRuleBaseForm, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams,
};
use crate::port::{
    FIREWALL_RULE_OUTCOME_CUSTODY_MODE, FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallOutput,
    FirewallOutputConstructorParams, FirewallPortConstructionError,
};

use super::interface::{
    EncodedOutcomeFrameReturn, FirewallObservedFactEncodeParams, FirewallObservedFactEncodeReturn,
    FirewallOutcomeCodecError, FirewallOutcomeEncodingVersion, FirewallReconcileDomain,
    FirewallSettledOutcomeSlot, FirewallSettledOutcomeSlotConstructorParams,
    FirewallSettledRecordDecodeParams, FirewallSettledSlotDecodeParams,
    FirewallSettledSlotDecodeReturn, FirewallSettledSlotEncodeReturn,
    MAX_FIREWALL_OBSERVED_FACT_BYTES, MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
    MIN_FIREWALL_OBSERVED_FACT_BYTES, MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
};
use super::outcome_codec_tags::{
    TAG_COMMITTED_RULE_ACTIVE, TAG_COMPENSATED_RULE_REMOVED, TAG_PROVISIONAL_RULE_APPLIED,
    decode_active_consent, decode_applied_status, decode_consent_policy, decode_consent_trace,
    decode_interface_scope, decode_interface_target, decode_platform, decode_port_mapping_policy,
    decode_port_mapping_status, decode_port_selection_mode, decode_principal,
    decode_principal_form, decode_privilege_scope, decode_protocol, encode_applied_status,
    encode_consent_policy, encode_consent_trace, encode_finality_mode, encode_interface_scope,
    encode_operation, encode_platform, encode_port_mapping_policy, encode_port_mapping_status,
    encode_port_selection_mode, encode_principal_form, encode_privilege_scope, encode_protocol,
    read_byte, read_exact_slice, read_u16_le, read_u64_le,
};

fn encode_v1_bytes(output: &FirewallOutput) -> EncodedOutcomeFrameReturn {
    let (form_tag, consent_policy) = match output.output_form() {
        FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => {
            return Err(FirewallOutcomeCodecError::ReadOnlyOutputForbiddenInSettlement);
        }
        FirewallOutputFormDescriptor::ProvisionalRuleApplied { consent_policy, .. } => (
            TAG_PROVISIONAL_RULE_APPLIED,
            consent_policy.into_consent_policy(),
        ),
        FirewallOutputFormDescriptor::CommittedRuleActive { consent_policy, .. } => (
            TAG_COMMITTED_RULE_ACTIVE,
            consent_policy.into_consent_policy(),
        ),
        FirewallOutputFormDescriptor::CompensatedRuleRemoved { consent_policy, .. } => {
            (TAG_COMPENSATED_RULE_REMOVED, consent_policy)
        }
    };
    let Some(settled_fencing_token) = output.settled_fencing_token() else {
        return Err(FirewallOutcomeCodecError::ReadOnlyOutputForbiddenInSettlement);
    };
    let base = output.output_form().base();
    let principal_view = output
        .authorizing_principal()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: base.principal_form,
        })
        .map_err(|err| FirewallOutcomeCodecError::DeploymentIdentity(Box::new(err)))?;
    let label_bytes = output.rule_label().as_str().as_bytes();
    let label_len = u16::try_from(label_bytes.len()).map_err(|_| {
        FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
            actual_bytes: label_bytes.len(),
            min_bytes: MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
            max_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        }
    })?;

    let mut frame = Vec::with_capacity(MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES);
    frame.push(FirewallOutcomeEncodingVersion::V1.wire_code());
    frame.push(form_tag);
    frame.push(encode_platform(base.platform));
    frame.push(encode_protocol(base.protocol));
    frame.push(encode_port_selection_mode(base.port_selection_mode));
    frame.push(encode_interface_scope(base.interface_scope));
    frame.push(encode_port_mapping_policy(base.port_mapping));
    frame.push(encode_privilege_scope(base.privilege_scope));
    frame.push(encode_principal_form(base.principal_form));
    frame.push(encode_consent_policy(consent_policy));
    frame.push(encode_applied_status(output.applied_status()));
    frame.push(encode_port_mapping_status(output.port_mapping_status()));
    frame.push(encode_consent_trace(output.consent_trace_disposition()));
    frame.extend_from_slice(&output.effective_port_range().start_port().to_le_bytes());
    frame.extend_from_slice(&output.effective_port_range().end_port().to_le_bytes());
    frame.extend_from_slice(&settled_fencing_token.sequence().to_le_bytes());
    match output.effective_interface_target().kind() {
        FirewallInterfaceTargetKind::AllInterfaces => frame.push(1_u8),
        FirewallInterfaceTargetKind::LoopbackOnly => frame.push(2_u8),
        FirewallInterfaceTargetKind::LocalNetworkOnly => frame.push(3_u8),
        FirewallInterfaceTargetKind::GlobalUnicastOnly => frame.push(4_u8),
        FirewallInterfaceTargetKind::SpecificIpv4(ep) => {
            frame.push(5_u8);
            frame.extend_from_slice(&ep.octets);
            frame.extend_from_slice(&ep.port.to_le_bytes());
        }
        FirewallInterfaceTargetKind::SpecificIpv6(ep) => {
            frame.push(6_u8);
            frame.extend_from_slice(&ep.octets);
            frame.extend_from_slice(&ep.port.to_le_bytes());
        }
    }
    frame.extend_from_slice(&label_len.to_le_bytes());
    frame.extend_from_slice(label_bytes);
    match principal_view {
        PrincipalIdView::EvmBytes20(view) => frame.extend_from_slice(&view.bytes),
        PrincipalIdView::ProtocolBytes64(view) => frame.extend_from_slice(&view.bytes),
    }

    if frame.len() < MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES
        || frame.len() > MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES
    {
        return Err(FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
            actual_bytes: frame.len(),
            min_bytes: MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
            max_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        });
    }
    Ok(frame)
}

impl FirewallSettledOutcomeSlot {
    /// Encodes a validated mutating [`FirewallOutput`] into a canonical `V1`-prefixed durable [`SettledOutputSlot`].
    pub fn try_new(
        params: FirewallSettledOutcomeSlotConstructorParams,
    ) -> FirewallSettledSlotEncodeReturn {
        let encoded_bytes = encode_v1_bytes(&params.output)?;
        let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
            custody_mode: FIREWALL_RULE_OUTCOME_CUSTODY_MODE,
            encoded_bytes,
        })
        .map_err(FirewallOutcomeCodecError::IdempotencyPrimitive)?;
        Ok(Self {
            encoding_version: FirewallOutcomeEncodingVersion::V1,
            slot,
        })
    }

    /// Returns the additive wire [`FirewallOutcomeEncodingVersion`] prepended on this slot.
    #[must_use]
    pub const fn encoding_version(&self) -> FirewallOutcomeEncodingVersion {
        self.encoding_version
    }

    /// Borrows the underlying sealed [`SettledOutputSlot`].
    #[must_use]
    pub const fn slot(&self) -> &SettledOutputSlot {
        &self.slot
    }

    /// Consumes `self` by value, returning the sealed [`SettledOutputSlot`].
    #[must_use]
    pub fn into_slot(self) -> SettledOutputSlot {
        self.slot
    }

    /// Validates slot metadata, outer bounds, additive version, owning constructors, exact consumption, canonical re-encoding parity, and expected output form.
    pub fn decode_slot(
        params: FirewallSettledSlotDecodeParams<'_>,
    ) -> FirewallSettledSlotDecodeReturn {
        if params.slot.slot_index() != FIREWALL_RULE_OUTCOME_SLOT_INDEX {
            return Err(FirewallOutcomeCodecError::UnexpectedOutputSlotIndex {
                expected_slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
                actual_slot_index: params.slot.slot_index(),
            });
        }
        if params.slot.custody_mode() != FIREWALL_RULE_OUTCOME_CUSTODY_MODE {
            return Err(FirewallOutcomeCodecError::UnexpectedOutputCustodyMode {
                expected_mode: FIREWALL_RULE_OUTCOME_CUSTODY_MODE,
                actual_mode: params.slot.custody_mode(),
            });
        }
        let bytes = params.slot.encoded_bytes();
        if bytes.len() < MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES
            || bytes.len() > MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES
        {
            return Err(FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
                actual_bytes: bytes.len(),
                min_bytes: MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
                max_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
            });
        }

        let mut cursor = 0_usize;
        let version_byte = read_byte(bytes, &mut cursor)?;
        let FirewallOutcomeEncodingVersion::V1 =
            FirewallOutcomeEncodingVersion::try_from_wire_code(version_byte)?;

        let form_tag = read_byte(bytes, &mut cursor)?;
        let base = FirewallRuleBaseForm {
            platform: decode_platform(read_byte(bytes, &mut cursor)?)?,
            protocol: decode_protocol(read_byte(bytes, &mut cursor)?)?,
            port_selection_mode: decode_port_selection_mode(read_byte(bytes, &mut cursor)?)?,
            interface_scope: decode_interface_scope(read_byte(bytes, &mut cursor)?)?,
            port_mapping: decode_port_mapping_policy(read_byte(bytes, &mut cursor)?)?,
            privilege_scope: decode_privilege_scope(read_byte(bytes, &mut cursor)?)?,
            principal_form: decode_principal_form(read_byte(bytes, &mut cursor)?)?,
        };
        let consent_policy = decode_consent_policy(read_byte(bytes, &mut cursor)?)?;
        let output_form = match form_tag {
            TAG_PROVISIONAL_RULE_APPLIED => {
                let active = decode_active_consent(consent_policy, form_tag)?;
                FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                    base,
                    consent_policy: active,
                }
            }
            TAG_COMMITTED_RULE_ACTIVE => {
                let active = decode_active_consent(consent_policy, form_tag)?;
                FirewallOutputFormDescriptor::CommittedRuleActive {
                    base,
                    consent_policy: active,
                }
            }
            TAG_COMPENSATED_RULE_REMOVED => FirewallOutputFormDescriptor::CompensatedRuleRemoved {
                base,
                consent_policy,
            },
            wire_code => {
                return Err(FirewallOutcomeCodecError::UnknownWireCode {
                    domain: FirewallReconcileDomain::OutcomeEncodingVersion,
                    wire_code,
                });
            }
        };
        let applied_status = decode_applied_status(read_byte(bytes, &mut cursor)?)?;
        let port_mapping_status = decode_port_mapping_status(read_byte(bytes, &mut cursor)?)?;
        let consent_trace_disposition = decode_consent_trace(read_byte(bytes, &mut cursor)?)?;

        let start_port = read_u16_le(bytes, &mut cursor)?;
        let end_port = read_u16_le(bytes, &mut cursor)?;
        let effective_port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
            start_port,
            end_port,
        })
        .map_err(|err| FirewallOutcomeCodecError::Declaration(Box::new(err)))?;
        let token_seq = read_u64_le(bytes, &mut cursor)?;
        let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
            sequence: token_seq,
        })
        .map_err(FirewallOutcomeCodecError::IdempotencyPrimitive)?;
        let effective_interface_target = decode_interface_target(bytes, &mut cursor)?;

        let label_len = usize::from(read_u16_le(bytes, &mut cursor)?);
        let label_slice = read_exact_slice(bytes, &mut cursor, label_len)?;
        let label_str = std::str::from_utf8(label_slice)
            .map_err(|_| FirewallOutcomeCodecError::InvalidUtf8RuleLabel)?;
        let rule_label = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
            label: label_str.to_owned(),
        })
        .map_err(|err| FirewallOutcomeCodecError::Declaration(Box::new(err)))?;
        let authorizing_principal = decode_principal(bytes, &mut cursor, base.principal_form)?;

        if cursor != bytes.len() {
            return Err(FirewallOutcomeCodecError::TrailingEncodedBytes {
                consumed_bytes: cursor,
                total_bytes: bytes.len(),
            });
        }

        let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
            rule_label,
            output_form,
            applied_status,
            effective_port_range,
            effective_interface_target,
            port_mapping_status,
            consent_trace_disposition,
            authorizing_principal,
            settled_fencing_token: Some(fencing_token),
        })
        .map_err(|err| FirewallOutcomeCodecError::PortConstruction(Box::new(err)))?;

        let reencoded = encode_v1_bytes(&output)?;
        if reencoded.as_slice() != bytes {
            return Err(FirewallOutcomeCodecError::NonCanonicalReencoding);
        }
        if output.output_form() != params.expected_output_form {
            return Err(FirewallOutcomeCodecError::PortConstruction(Box::new(
                FirewallPortConstructionError::OutputFormMismatch {
                    expected_form: params.expected_output_form,
                    actual_form: output.output_form(),
                },
            )));
        }
        Ok(output)
    }

    /// Narrows a persisted [`idempotency_store_port::declaration::IdempotencyOutcomeRecord`] via [`ObservedSettlementOutcomeRecord::classify`] and decodes its single `SettledOutputSlot`.
    pub fn decode_outcome_record(
        params: FirewallSettledRecordDecodeParams<'_>,
    ) -> FirewallSettledSlotDecodeReturn {
        match ObservedSettlementOutcomeRecord::classify(params.outcome_record.clone()) {
            ClassifiedOutcomeRecord::ObservedSettlement(observed) => Err(
                FirewallOutcomeCodecError::ObservedSettlementCannotDecodeAsOutput {
                    fact_kind: observed.fact_kind(),
                },
            ),
            ClassifiedOutcomeRecord::OutputProducts(record) => match record.envelope().payload() {
                SettlementOutcomePayload::OutputProducts { slots } => {
                    let [single_slot] = slots.as_slice() else {
                        return Err(FirewallOutcomeCodecError::UnexpectedSlotCount {
                            actual_count: slots.len(),
                        });
                    };
                    Self::decode_slot(FirewallSettledSlotDecodeParams {
                        slot: single_slot,
                        expected_output_form: params.expected_output_form,
                    })
                }
                SettlementOutcomePayload::ObservedSettlement(observed) => Err(
                    FirewallOutcomeCodecError::ObservedSettlementCannotDecodeAsOutput {
                        fact_kind: observed.fact_kind(),
                    },
                ),
            },
        }
    }

    /// Serializes a strictly data-only `V1` service-state observation fact with zero error codes or secret bytes.
    pub fn encode_observed_fact(
        params: FirewallObservedFactEncodeParams,
    ) -> FirewallObservedFactEncodeReturn {
        if !params.planned_operation.performs_irreversible_effect() {
            return Err(FirewallOutcomeCodecError::ReadOnlyOutputForbiddenInSettlement);
        }
        let label_bytes = params.rule_label.as_str().as_bytes();
        let label_len = u16::try_from(label_bytes.len()).map_err(|_| {
            FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
                actual_bytes: label_bytes.len(),
                min_bytes: MIN_FIREWALL_OBSERVED_FACT_BYTES,
                max_bytes: MAX_FIREWALL_OBSERVED_FACT_BYTES,
            }
        })?;
        let mut frame = Vec::with_capacity(10_usize.saturating_add(label_bytes.len()));
        frame.push(FirewallOutcomeEncodingVersion::V1.wire_code());
        frame.push(encode_operation(params.planned_operation));
        frame.push(encode_finality_mode(params.finality_mode));
        frame.push(encode_applied_status(params.observed_status));
        frame.extend_from_slice(&params.port_range.start_port().to_le_bytes());
        frame.extend_from_slice(&params.port_range.end_port().to_le_bytes());
        frame.extend_from_slice(&label_len.to_le_bytes());
        frame.extend_from_slice(label_bytes);

        if frame.len() < MIN_FIREWALL_OBSERVED_FACT_BYTES
            || frame.len() > MAX_FIREWALL_OBSERVED_FACT_BYTES
        {
            return Err(FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
                actual_bytes: frame.len(),
                min_bytes: MIN_FIREWALL_OBSERVED_FACT_BYTES,
                max_bytes: MAX_FIREWALL_OBSERVED_FACT_BYTES,
            });
        }
        Ok(frame)
    }
}
