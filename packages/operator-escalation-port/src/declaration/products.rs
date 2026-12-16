//! Domain validation, `V1` canonical form encoding (`try_new`), form-descriptor inspection (`form_descriptor`), receipt-decoder conformance checks (`decode_receipt`), and `KMAC256` fingerprinting (`keyed_digest`) for [`super::OperatorEscalationAlertProduct`] and [`super::OperatorEscalationReceiptProduct`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdReceiptParams, DeploymentIdReceiptParams, EntitlementIdReceiptParams,
    IntervalIndexReceiptParams, ParameterSetDigestReceiptParams, PaymentAssetIdReceiptParams,
    PrincipalIdReceiptParams, ProductKeyedDigestParams,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainId;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, ReplayKeyingModeIdentifier,
};
use protocol_products::merkle_commitment::{MerkleRoot, MerkleRootConstructorParams};

use super::canonical_wire::{
    CanonicalFrameReader, CanonicalFrameWriter, compute_operator_escalation_keyed_digest,
};
use super::canonical_wire_anchor::{read_protocol_anchor, write_protocol_anchor};
use super::canonical_wire_diagnostic::{
    read_compensation_steps, read_diagnostic_context, write_compensation_steps,
    write_diagnostic_context,
};
use super::interface::{
    ALERT_PRODUCT_DIGEST_TAG, CORRELATION_ID_BYTE_LENGTH, EscalationProtocolProfile,
    MAX_COMPENSATION_TRAIL_STEPS, MAX_ESCALATION_ATTEMPT_COUNT,
    MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, MAX_SECRET_BYTE_LENGTH,
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_COMPENSATION_TRAIL_STEPS, MIN_ESCALATION_ATTEMPT_COUNT,
    MIN_SECRET_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, OperatorEscalationEncodingVersion,
    OperatorEscalationIncidentKind,
};
use super::interface_error::{InternalUnitReturn, OperatorEscalationDeclarationError};
use super::interface_forms_and_products::{
    CompensationStepSummary, CustodiedMaterialSummary, EscalationDiagnosticContext,
    EscalationReplayWitness, OperatorEscalationAlertFormDescriptor, ProtocolEscalationAnchor,
};
use super::interface_products::{
    HostCompensationAlertView, HostUnresolvableLeaseAlertView, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParams,
    OperatorEscalationAlertProductDecodeReceiptReturn, OperatorEscalationAlertProductReceiptParams,
    OperatorEscalationAlertProductTryNewReturn, OperatorEscalationAlertView,
    OperatorEscalationKeyedDigestReturn, ProtocolCompensationAlertView,
    ProtocolUnresolvableLeaseAlertView,
};

fn validate_custodied_material(summary: &CustodiedMaterialSummary) -> InternalUnitReturn {
    if let Some(secret_form) = summary.custodied_secret_form {
        if secret_form.custody_class() == SecretCustodyClass::MemoryOnly {
            return Err(
                OperatorEscalationDeclarationError::MemoryOnlyCustodySecretForbidden {
                    material_kind: secret_form.material_kind(),
                },
            );
        }
        let declared_byte_length = secret_form.declared_byte_length();
        if !(MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH).contains(&declared_byte_length) {
            return Err(
                OperatorEscalationDeclarationError::CustodiedSecretByteLengthOutOfBounds {
                    declared_byte_length,
                    min_bytes: MIN_SECRET_BYTE_LENGTH,
                    max_bytes: MAX_SECRET_BYTE_LENGTH,
                },
            );
        }
    }
    if let Some(single_use_form) = summary.custodied_single_use_form {
        if single_use_form.custody_class() == Some(SecretCustodyClass::MemoryOnly)
            && let Some(material_kind) = single_use_form.material_kind()
        {
            return Err(
                OperatorEscalationDeclarationError::MemoryOnlyCustodySecretForbidden {
                    material_kind,
                },
            );
        }
        let declared_byte_length = single_use_form.declared_byte_length();
        if !(MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH)
            .contains(&declared_byte_length)
        {
            return Err(
                OperatorEscalationDeclarationError::CustodiedSingleUseByteLengthOutOfBounds {
                    declared_byte_length,
                    min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                    max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                },
            );
        }
    }
    if let Some(commitment) = summary.content_commitment {
        let _ = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: commitment.merkle_root.scheme_id(),
            bytes: *commitment.merkle_root.as_bytes(),
        })
        .map_err(OperatorEscalationDeclarationError::MerkleCommitment)?;
    }
    Ok(())
}

fn validate_diagnostic_context(
    incident_kind: OperatorEscalationIncidentKind,
    diagnostic: &EscalationDiagnosticContext,
) -> InternalUnitReturn {
    let scope_kind = diagnostic.idempotency_key.scope_kind();
    if !incident_kind.admits_idempotency_scope(scope_kind) {
        return Err(
            OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
                incident_kind,
                scope_kind,
            },
        );
    }
    let issued_at_unix_millis = diagnostic.idempotency_key.issued_at_unix_millis();
    if diagnostic.escalated_at_unix_millis < issued_at_unix_millis {
        return Err(
            OperatorEscalationDeclarationError::EscalationTimestampPrecedesIssueTime {
                issued_at_unix_millis,
                actual_unix_millis: diagnostic.escalated_at_unix_millis,
            },
        );
    }
    if !(MIN_ESCALATION_ATTEMPT_COUNT..=MAX_ESCALATION_ATTEMPT_COUNT)
        .contains(&diagnostic.attempt_count)
    {
        return Err(
            OperatorEscalationDeclarationError::AttemptCountOutOfBounds {
                attempt_count: diagnostic.attempt_count,
                min_attempts: MIN_ESCALATION_ATTEMPT_COUNT,
                max_attempts: MAX_ESCALATION_ATTEMPT_COUNT,
            },
        );
    }
    if !diagnostic
        .durable_job_state
        .is_admitted_for_incident(incident_kind)
    {
        return Err(
            OperatorEscalationDeclarationError::IncompatibleDurableJobStateForIncident {
                incident_kind,
                durable_job_state: diagnostic.durable_job_state,
            },
        );
    }
    validate_custodied_material(&diagnostic.custodied_material)
}

fn validate_protocol_anchor(
    profile: EscalationProtocolProfile,
    anchor: &ProtocolEscalationAnchor,
) -> InternalUnitReturn {
    let _ = Caip2ChainId::try_from_caip2_text(anchor.caip2_chain_id.as_caip2_text())
        .map_err(OperatorEscalationDeclarationError::IntentAndVoucherForms)?;
    if let Some(expected_namespace) = profile.expected_caip2_namespace() {
        let actual_namespace = anchor.caip2_chain_id.namespace();
        if actual_namespace != expected_namespace {
            return Err(
                OperatorEscalationDeclarationError::ProtocolChainNamespaceMismatch {
                    expected_namespace,
                    actual_namespace,
                },
            );
        }
    }
    if let Some(ref dep) = anchor.deployment_id {
        let _ = dep
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep.form_descriptor(),
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
    }
    if let Some(ref suite) = anchor.compatibility_suite_id {
        let _ = suite
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: suite.form_descriptor(),
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
    }
    if let Some(ref digest) = anchor.parameter_set_digest {
        let _ = digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: digest.form_descriptor(),
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
    }
    if let Some(ref principal) = anchor.principal_id {
        let actual_form = principal.form_descriptor();
        if let Some(expected_form) = profile.expected_principal_form()
            && actual_form != expected_form
        {
            return Err(
                OperatorEscalationDeclarationError::ProtocolPrincipalFormMismatch {
                    expected_form,
                    actual_form,
                },
            );
        }
        let _ = principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: actual_form,
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
    }
    if let Some(ref entitlement) = anchor.entitlement_id {
        let actual_form = entitlement.form_descriptor();
        if let Some(expected_form) = profile.expected_entitlement_form()
            && actual_form != expected_form
        {
            return Err(
                OperatorEscalationDeclarationError::ProtocolEntitlementFormMismatch {
                    expected_form,
                    actual_form,
                },
            );
        }
        let _ = entitlement
            .decode_receipt(EntitlementIdReceiptParams {
                accepted_form: actual_form,
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
    }
    if let Some(ref interval) = anchor.interval_index {
        let _ = interval
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: interval.form_descriptor(),
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
    }
    if let Some(ref asset) = anchor.payment_asset_id {
        let _ = asset
            .decode_receipt(PaymentAssetIdReceiptParams {
                accepted_form: asset.form_descriptor(),
            })
            .map_err(OperatorEscalationDeclarationError::DeploymentIdentity)?;
    }
    if let Some(ref hk) = anchor.handshake_key_commitment {
        let _ = hk
            .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: hk.form_descriptor(),
            })
            .map_err(OperatorEscalationDeclarationError::KeyCommitment)?;
    }
    if let Some(EscalationReplayWitness::AnchorKeyRotation {
        rotation_counter,
        replay_mode,
    }) = anchor.replay_witness
        && (replay_mode != ReplayKeyingModeIdentifier::RotationCounter || rotation_counter == 0)
    {
        return Err(
            OperatorEscalationDeclarationError::InvalidRotationReplayWitness {
                replay_mode,
                rotation_counter,
            },
        );
    }
    Ok(())
}

fn validate_compensation_steps(
    expected_correlation_id: &[u8; CORRELATION_ID_BYTE_LENGTH],
    steps: &[CompensationStepSummary],
) -> InternalUnitReturn {
    if steps.len() < MIN_COMPENSATION_TRAIL_STEPS {
        return Err(OperatorEscalationDeclarationError::EmptyCompensationTrail);
    }
    if steps.len() > MAX_COMPENSATION_TRAIL_STEPS {
        return Err(
            OperatorEscalationDeclarationError::CompensationTrailExceedsMaximum {
                actual_steps: steps.len(),
                max_steps: MAX_COMPENSATION_TRAIL_STEPS,
            },
        );
    }
    for step in steps {
        let scope_kind = step.step_key.scope_kind();
        if scope_kind != IdempotencyScopeKind::SagaCompensation {
            return Err(
                OperatorEscalationDeclarationError::InvalidCompensationStepScope { scope_kind },
            );
        }
        if step.step_key.correlation_id() != expected_correlation_id {
            return Err(OperatorEscalationDeclarationError::CompensationStepCorrelationMismatch);
        }
    }
    Ok(())
}

impl OperatorEscalationAlertProduct {
    /// Validates form-view agreement, scope/timestamp/attempt/job-state invariants, secret-free custody, protocol-anchor conformance, and compensation-trail invariants, then frames a `V1` canonical encoding bounded to `1..=MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES`.
    pub fn try_new(
        params: OperatorEscalationAlertProductConstructorParams,
    ) -> OperatorEscalationAlertProductTryNewReturn {
        let view_form = params.view.form_descriptor();
        if params.form_descriptor != view_form {
            return Err(OperatorEscalationDeclarationError::AlertFormViewMismatch {
                declared_form: params.form_descriptor,
                view_form,
            });
        }
        let incident_kind = params.form_descriptor.incident_kind();
        let profile = params.form_descriptor.protocol_profile();
        let diagnostic = params.view.diagnostic();
        validate_diagnostic_context(incident_kind, diagnostic)?;

        let mut writer = CanonicalFrameWriter::new_with_ceiling(
            512,
            MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
        );
        writer.push_byte(OperatorEscalationEncodingVersion::V1.wire_code())?;
        writer.push_byte(params.form_descriptor.wire_code())?;
        write_diagnostic_context(&mut writer, diagnostic)?;

        match params.view {
            OperatorEscalationAlertView::HostProcessUnresolvableLease(_) => {}
            OperatorEscalationAlertView::EvmProtocolUnresolvableLease(ref v)
            | OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(ref v) => {
                validate_protocol_anchor(profile, &v.protocol_anchor)?;
                write_protocol_anchor(&mut writer, &v.protocol_anchor)?;
            }
            OperatorEscalationAlertView::HostProcessCompensationAlert(ref v) => {
                validate_compensation_steps(
                    v.diagnostic.idempotency_key.correlation_id(),
                    &v.compensation_steps,
                )?;
                write_compensation_steps(&mut writer, &v.compensation_steps)?;
            }
            OperatorEscalationAlertView::EvmProtocolCompensationAlert(ref v)
            | OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(ref v) => {
                validate_protocol_anchor(profile, &v.protocol_anchor)?;
                validate_compensation_steps(
                    v.diagnostic.idempotency_key.correlation_id(),
                    &v.compensation_steps,
                )?;
                write_protocol_anchor(&mut writer, &v.protocol_anchor)?;
                write_compensation_steps(&mut writer, &v.compensation_steps)?;
            }
        }

        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding: writer.into_bytes(),
        })
    }

    /// Returns this alert product's closed [`OperatorEscalationAlertFormDescriptor`] without decoding payload bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> OperatorEscalationAlertFormDescriptor {
        self.form_descriptor
    }

    /// Validates `params.accepted_form` and decodes the private `V1` canonical byte frame fail-closed into [`OperatorEscalationAlertView`].
    pub fn decode_receipt(
        &self,
        params: OperatorEscalationAlertProductReceiptParams,
    ) -> OperatorEscalationAlertProductDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(
                OperatorEscalationDeclarationError::AlertReceiptFormMismatch {
                    accepted_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        if self.encoding.is_empty() {
            return Err(OperatorEscalationDeclarationError::EmptyProductEncoding);
        }
        if self.encoding.len() > MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES {
            return Err(
                OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                    actual_bytes: self.encoding.len(),
                    max_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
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
                let embedded_form =
                    OperatorEscalationAlertFormDescriptor::try_from_wire_code(reader.read_byte()?)?;
                if embedded_form != self.form_descriptor {
                    return Err(
                        OperatorEscalationDeclarationError::AlertReceiptFormMismatch {
                            accepted_form: params.accepted_form,
                            actual_form: embedded_form,
                        },
                    );
                }
                let incident_kind = params.accepted_form.incident_kind();
                let profile = params.accepted_form.protocol_profile();
                let diagnostic = read_diagnostic_context(&mut reader)?;
                validate_diagnostic_context(incident_kind, &diagnostic)?;
                let view = match params.accepted_form {
                    OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease => {
                        OperatorEscalationAlertView::HostProcessUnresolvableLease(
                            HostUnresolvableLeaseAlertView { diagnostic },
                        )
                    }
                    OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease => {
                        let protocol_anchor = read_protocol_anchor(&mut reader, profile)?;
                        validate_protocol_anchor(profile, &protocol_anchor)?;
                        OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                            ProtocolUnresolvableLeaseAlertView {
                                diagnostic,
                                protocol_anchor,
                            },
                        )
                    }
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease => {
                        let protocol_anchor = read_protocol_anchor(&mut reader, profile)?;
                        validate_protocol_anchor(profile, &protocol_anchor)?;
                        OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(
                            ProtocolUnresolvableLeaseAlertView {
                                diagnostic,
                                protocol_anchor,
                            },
                        )
                    }
                    OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert => {
                        let compensation_steps = read_compensation_steps(&mut reader)?;
                        validate_compensation_steps(
                            diagnostic.idempotency_key.correlation_id(),
                            &compensation_steps,
                        )?;
                        OperatorEscalationAlertView::HostProcessCompensationAlert(
                            HostCompensationAlertView {
                                diagnostic,
                                compensation_steps,
                            },
                        )
                    }
                    OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert => {
                        let protocol_anchor = read_protocol_anchor(&mut reader, profile)?;
                        validate_protocol_anchor(profile, &protocol_anchor)?;
                        let compensation_steps = read_compensation_steps(&mut reader)?;
                        validate_compensation_steps(
                            diagnostic.idempotency_key.correlation_id(),
                            &compensation_steps,
                        )?;
                        OperatorEscalationAlertView::EvmProtocolCompensationAlert(
                            ProtocolCompensationAlertView {
                                diagnostic,
                                protocol_anchor,
                                compensation_steps,
                            },
                        )
                    }
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert => {
                        let protocol_anchor = read_protocol_anchor(&mut reader, profile)?;
                        validate_protocol_anchor(profile, &protocol_anchor)?;
                        let compensation_steps = read_compensation_steps(&mut reader)?;
                        validate_compensation_steps(
                            diagnostic.idempotency_key.correlation_id(),
                            &compensation_steps,
                        )?;
                        OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(
                            ProtocolCompensationAlertView {
                                diagnostic,
                                protocol_anchor,
                                compensation_steps,
                            },
                        )
                    }
                };
                reader.ensure_eof()?;
                Ok(view)
            }
        }
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` fingerprint under [`ALERT_PRODUCT_DIGEST_TAG`] (`1_u8`).
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> OperatorEscalationKeyedDigestReturn {
        compute_operator_escalation_keyed_digest(
            ALERT_PRODUCT_DIGEST_TAG,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
