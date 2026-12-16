//! Domain validation, fixed `193`-byte `V1` canonical form encoding (`try_new`), form-descriptor inspection (`form_descriptor`), receipt-decoder conformance checks (`decode_receipt`), and `KMAC256` fingerprinting (`keyed_digest`) for [`super::OperatorEscalationReceiptProduct`].

use protocol_products::deployment_identity::ProductKeyedDigestParams;

use super::canonical_wire::{
    CanonicalFrameReader, CanonicalFrameWriter, compute_operator_escalation_keyed_digest,
    read_fencing_token, read_input_fingerprint, read_stage_key, write_fencing_token,
    write_input_fingerprint, write_stage_key,
};
use super::interface::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationRecordDisposition,
    MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES, OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
    OperatorEscalationEncodingVersion, OperatorRecoveryAction, RECEIPT_PRODUCT_DIGEST_TAG,
};
use super::interface_error::{InternalUnitReturn, OperatorEscalationDeclarationError};
use super::interface_forms_and_products::OperatorEscalationReceiptFormDescriptor;
use super::interface_products::{
    OperatorEscalationKeyedDigestReturn, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductDecodeReceiptReturn,
    OperatorEscalationReceiptProductReceiptParams, OperatorEscalationReceiptProductTryNewReturn,
    OperatorEscalationReceiptView,
};

fn validate_receipt_view(
    form_descriptor: OperatorEscalationReceiptFormDescriptor,
    view: &OperatorEscalationReceiptView,
) -> InternalUnitReturn {
    let incident_kind = form_descriptor.incident_kind();
    let scope_kind = view.idempotency_key.scope_kind();
    if !incident_kind.admits_idempotency_scope(scope_kind) {
        return Err(
            OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
                incident_kind,
                scope_kind,
            },
        );
    }
    let issued_at_unix_millis = view.idempotency_key.issued_at_unix_millis();
    if view.recorded_at_unix_millis < issued_at_unix_millis {
        return Err(
            OperatorEscalationDeclarationError::EscalationTimestampPrecedesIssueTime {
                issued_at_unix_millis,
                actual_unix_millis: view.recorded_at_unix_millis,
            },
        );
    }
    if !view
        .durable_job_state
        .is_admitted_for_incident(incident_kind)
    {
        return Err(
            OperatorEscalationDeclarationError::IncompatibleDurableJobStateForIncident {
                incident_kind,
                durable_job_state: view.durable_job_state,
            },
        );
    }
    Ok(())
}

impl OperatorEscalationReceiptProduct {
    /// Validates scope, causal timestamp, and durable-job-state invariants and frames the fixed `193`-byte `V1` canonical acknowledgement receipt encoding.
    pub fn try_new(
        params: OperatorEscalationReceiptProductConstructorParams,
    ) -> OperatorEscalationReceiptProductTryNewReturn {
        validate_receipt_view(params.form_descriptor, &params.view)?;
        let mut writer = CanonicalFrameWriter::new_with_ceiling(
            OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
            MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES,
        );
        writer.push_byte(OperatorEscalationEncodingVersion::V1.wire_code())?;
        writer.push_byte(params.form_descriptor.wire_code())?;
        write_stage_key(&mut writer, &params.view.idempotency_key)?;
        write_fencing_token(&mut writer, params.view.fencing_token)?;
        write_input_fingerprint(&mut writer, &params.view.alert_fingerprint)?;
        writer.push_byte(params.view.failed_capability.wire_code())?;
        writer.push_byte(params.view.degraded_dependency.wire_code())?;
        writer.push_byte(params.view.compatibility_status.wire_code())?;
        writer.push_byte(params.view.durable_job_state.wire_code())?;
        writer.push_byte(params.view.recovery_action.wire_code())?;
        writer.push_byte(params.view.record_disposition.wire_code())?;
        writer.push_u64_le(params.view.recorded_at_unix_millis)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding: writer.into_bytes(),
        })
    }

    /// Returns this acknowledgement receipt product's closed [`OperatorEscalationReceiptFormDescriptor`] without decoding payload bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> OperatorEscalationReceiptFormDescriptor {
        self.form_descriptor
    }

    /// Validates `params.accepted_form` and decodes the fixed `193`-byte `V1` canonical byte frame fail-closed into [`OperatorEscalationReceiptView`].
    pub fn decode_receipt(
        &self,
        params: OperatorEscalationReceiptProductReceiptParams,
    ) -> OperatorEscalationReceiptProductDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(
                OperatorEscalationDeclarationError::AcknowledgementReceiptFormMismatch {
                    accepted_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        if self.encoding.is_empty() {
            return Err(OperatorEscalationDeclarationError::EmptyProductEncoding);
        }
        if self.encoding.len() > MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES {
            return Err(
                OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                    actual_bytes: self.encoding.len(),
                    max_bytes: MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES,
                },
            );
        }
        let mut reader = CanonicalFrameReader::new(&self.encoding);
        let version_wire = reader.read_byte()?;
        let version =
            OperatorEscalationEncodingVersion::try_from_wire_code(version_wire).map_err(|_| {
                OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                    wire_code: version_wire,
                }
            })?;
        match version {
            OperatorEscalationEncodingVersion::V1 => {
                let embedded_form = OperatorEscalationReceiptFormDescriptor::try_from_wire_code(
                    reader.read_byte()?,
                )?;
                if embedded_form != self.form_descriptor {
                    return Err(
                        OperatorEscalationDeclarationError::AcknowledgementReceiptFormMismatch {
                            accepted_form: params.accepted_form,
                            actual_form: embedded_form,
                        },
                    );
                }
                let idempotency_key = read_stage_key(&mut reader)?;
                let fencing_token = read_fencing_token(&mut reader)?;
                let alert_fingerprint = read_input_fingerprint(&mut reader)?;
                let failed_capability =
                    EscalatedCapabilityKind::try_from_wire_code(reader.read_byte()?)?;
                let degraded_dependency =
                    DegradedDependencyKind::try_from_wire_code(reader.read_byte()?)?;
                let compatibility_status =
                    EscalationCompatibilityStatus::try_from_wire_code(reader.read_byte()?)?;
                let durable_job_state =
                    EscalatedDurableJobState::try_from_wire_code(reader.read_byte()?)?;
                let recovery_action =
                    OperatorRecoveryAction::try_from_wire_code(reader.read_byte()?)?;
                let record_disposition =
                    EscalationRecordDisposition::try_from_wire_code(reader.read_byte()?)?;
                let recorded_at_unix_millis = reader.read_u64_le()?;
                reader.ensure_eof()?;
                let view = OperatorEscalationReceiptView {
                    idempotency_key,
                    fencing_token,
                    alert_fingerprint,
                    failed_capability,
                    degraded_dependency,
                    compatibility_status,
                    durable_job_state,
                    recovery_action,
                    record_disposition,
                    recorded_at_unix_millis,
                };
                validate_receipt_view(params.accepted_form, &view)?;
                Ok(view)
            }
        }
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` fingerprint under [`RECEIPT_PRODUCT_DIGEST_TAG`] (`2_u8`).
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> OperatorEscalationKeyedDigestReturn {
        compute_operator_escalation_keyed_digest(
            RECEIPT_PRODUCT_DIGEST_TAG,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
