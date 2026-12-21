//! Shared subject-preparation, deterministic alert/key construction, receipt-verification, and error-classification helpers for [`super::run_operator_escalation_port_contract`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use protocol_products::deployment_identity::ProductKeyedDigestParams;

use crate::call::{OperatorEscalationCallDeps, OperatorEscalationMemberMap};
use crate::declaration::{
    CompensationStepSummaryOverrides, EscalatedDurableJobState,
    EscalationDiagnosticContextOverrides, EscalationRecordDisposition,
    HostCompensationAlertViewOverrides, HostUnresolvableLeaseAlertViewOverrides,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParams, OperatorEscalationAlertView,
    OperatorEscalationIncidentKind, OperatorEscalationMemberDeclaration,
    OperatorEscalationPlanParams, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProduct, OperatorEscalationReceiptProductReceiptParams,
    OperatorEscalationReceiptView, ProtocolCompensationAlertViewOverrides,
    ProtocolUnresolvableLeaseAlertViewOverrides, build_chain_pq_protocol_escalation_anchor,
    build_compensation_step_summary, build_escalation_diagnostic_context,
    build_evm_protocol_escalation_anchor, build_host_compensation_alert_view,
    build_host_unresolvable_lease_alert_view, build_protocol_compensation_alert_view,
    build_protocol_unresolvable_lease_alert_view,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationRefusalKind,
};
use crate::reconcile::EscalationDigestKeyMaterial;

use super::interface::{
    IOperatorEscalationPortContractSubjectFactory, OperatorEscalationPortContractCheck,
    OperatorEscalationPortContractViolation, PrepareEscalationPortContractSubjectParams,
    PrepareEscalationPortContractSubjectPayload, PreparedEscalationPortContractSubject,
};
use super::interface_contract::{
    InternalAlertFingerprintReturn, InternalAlertProductReturn, InternalCheckUnitReturn,
    InternalPreparedSubjectReturn, InternalStageKeyReturn,
};

pub(super) async fn prepare_subject(
    subject_factory: &dyn IOperatorEscalationPortContractSubjectFactory,
    check: OperatorEscalationPortContractCheck,
    declaration_override: Option<OperatorEscalationMemberDeclaration>,
    initial_unix_millis: u64,
) -> InternalPreparedSubjectReturn {
    subject_factory
        .prepare_port_contract_subject(
            PrepareEscalationPortContractSubjectParams {
                declaration_override,
                initial_unix_millis,
            },
            PrepareEscalationPortContractSubjectPayload,
        )
        .await
        .map_err(|source| {
            Box::new(
                OperatorEscalationPortContractViolation::SubjectPreparation {
                    check,
                    source: Box::new(source),
                },
            )
        })
}

pub(super) fn call_deps_for_subject(
    prepared: &PreparedEscalationPortContractSubject,
) -> OperatorEscalationCallDeps {
    let mut members = OperatorEscalationMemberMap::new();
    let _ = members.insert(prepared.declaration.identifier(), prepared.port.clone());
    OperatorEscalationCallDeps { members }
}

pub(super) fn plan_params_for_alert_form(
    form: OperatorEscalationAlertFormDescriptor,
) -> OperatorEscalationPlanParams {
    OperatorEscalationPlanParams {
        expected_incident_kind: form.incident_kind(),
        expected_protocol_profile: form.protocol_profile(),
    }
}

pub(super) fn alternate_alert_form(
    form: OperatorEscalationAlertFormDescriptor,
) -> OperatorEscalationAlertFormDescriptor {
    match form {
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease => {
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease => {
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease
        }
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease => {
            OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert
        }
        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert => {
            OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert => {
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert
        }
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert => {
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease
        }
    }
}

pub(super) fn build_deterministic_stage_key(
    check: OperatorEscalationPortContractCheck,
    scope_kind: IdempotencyScopeKind,
    seed: u64,
    ordinal: u64,
    issued_at_unix_millis: u64,
) -> InternalStageKeyReturn {
    let mixed = seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15_u64)
        .wrapping_add(ordinal);
    let seed_bytes = mixed.to_le_bytes();
    let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    for (idx, byte) in correlation_id.iter_mut().enumerate() {
        let low = u8::try_from(idx.rem_euclid(8)).unwrap_or(0_u8);
        let lane = usize::from(low);
        let shift = u8::try_from(idx.rem_euclid(251)).unwrap_or(1_u8);
        *byte = seed_bytes[lane].wrapping_add(shift).max(1_u8);
    }
    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    for (idx, byte) in stage_identity_digest.iter_mut().enumerate() {
        let low = u8::try_from(idx.rem_euclid(8)).unwrap_or(0_u8);
        let lane = usize::from(low);
        let shift = u8::try_from(idx.rem_euclid(241)).unwrap_or(1_u8);
        *byte = (seed_bytes[lane] ^ shift).max(1_u8);
    }
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::IdempotencyPrimitiveInvariant {
                check,
                source,
            },
        )
    })
}

pub(super) fn build_deterministic_alert(
    check: OperatorEscalationPortContractCheck,
    form: OperatorEscalationAlertFormDescriptor,
    stage_key: StageIdempotencyKey,
    attempt_count: u32,
) -> InternalAlertProductReturn {
    let durable_job_state = match form.incident_kind() {
        OperatorEscalationIncidentKind::UnresolvableLease => {
            EscalatedDurableJobState::LapsedInFlightUnresolvable
        }
        OperatorEscalationIncidentKind::CompensationFailure => {
            EscalatedDurableJobState::CompensationHalted
        }
    };
    let diagnostic = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        idempotency_key: Some(stage_key),
        escalated_at_unix_millis: Some(stage_key.issued_at_unix_millis().saturating_add(50_u64)),
        attempt_count: Some(attempt_count),
        durable_job_state: Some(durable_job_state),
        ..Default::default()
    });
    let comp_step_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaCompensation,
        correlation_id: *stage_key.correlation_id(),
        stage_identity_digest: *stage_key.stage_identity_digest(),
        issued_at_unix_millis: stage_key.issued_at_unix_millis(),
    })
    .map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::IdempotencyPrimitiveInvariant {
                check,
                source,
            },
        )
    })?;
    let step = build_compensation_step_summary(CompensationStepSummaryOverrides {
        step_key: Some(comp_step_key),
        ..Default::default()
    });
    let view = match form {
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease => {
            OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(diagnostic),
                }),
            )
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease => {
            OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                build_protocol_unresolvable_lease_alert_view(
                    ProtocolUnresolvableLeaseAlertViewOverrides {
                        diagnostic: Some(diagnostic),
                        protocol_anchor: Some(build_evm_protocol_escalation_anchor(
                            Default::default(),
                        )),
                    },
                ),
            )
        }
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease => {
            OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(
                build_protocol_unresolvable_lease_alert_view(
                    ProtocolUnresolvableLeaseAlertViewOverrides {
                        diagnostic: Some(diagnostic),
                        protocol_anchor: Some(build_chain_pq_protocol_escalation_anchor(
                            Default::default(),
                        )),
                    },
                ),
            )
        }
        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert => {
            OperatorEscalationAlertView::HostProcessCompensationAlert(
                build_host_compensation_alert_view(HostCompensationAlertViewOverrides {
                    diagnostic: Some(diagnostic),
                    compensation_steps: Some(vec![step]),
                }),
            )
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert => {
            OperatorEscalationAlertView::EvmProtocolCompensationAlert(
                build_protocol_compensation_alert_view(ProtocolCompensationAlertViewOverrides {
                    diagnostic: Some(diagnostic),
                    protocol_anchor: Some(build_evm_protocol_escalation_anchor(Default::default())),
                    compensation_steps: Some(vec![step]),
                }),
            )
        }
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert => {
            OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(
                build_protocol_compensation_alert_view(ProtocolCompensationAlertViewOverrides {
                    diagnostic: Some(diagnostic),
                    protocol_anchor: Some(build_chain_pq_protocol_escalation_anchor(
                        Default::default(),
                    )),
                    compensation_steps: Some(vec![step]),
                }),
            )
        }
    };
    OperatorEscalationAlertProduct::try_new(OperatorEscalationAlertProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::DeclarationInvariant {
                check,
                source: Box::new(source),
            },
        )
    })
}

pub(super) fn compute_alert_fingerprint_checked(
    check: OperatorEscalationPortContractCheck,
    alert: &OperatorEscalationAlertProduct,
    witness: &EscalationDigestKeyMaterial,
) -> InternalAlertFingerprintReturn {
    let digest = alert
        .keyed_digest(ProductKeyedDigestParams {
            secret: &witness.key_secret,
            digest_key: &witness.digest_key,
            context: &witness.transcript_context,
        })
        .map_err(|source| {
            Box::new(
                OperatorEscalationPortContractViolation::DeclarationInvariant {
                    check,
                    source: Box::new(source),
                },
            )
        })?;
    InputFingerprint::try_new(InputFingerprintConstructorParams { digest }).map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::IdempotencyPrimitiveInvariant {
                check,
                source,
            },
        )
    })
}

pub(super) fn decode_and_verify_receipt(
    check: OperatorEscalationPortContractCheck,
    receipt: &OperatorEscalationReceiptProduct,
    expected_form: OperatorEscalationReceiptFormDescriptor,
    expected_disposition: EscalationRecordDisposition,
) -> Result<OperatorEscalationReceiptView, Box<OperatorEscalationPortContractViolation>> {
    if receipt.form_descriptor() != expected_form {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        ));
    }
    let decoded = receipt
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(|source| {
            Box::new(
                OperatorEscalationPortContractViolation::DeclarationInvariant {
                    check,
                    source: Box::new(source),
                },
            )
        })?;
    if decoded.record_disposition != expected_disposition {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        ));
    }
    Ok(decoded)
}

pub(super) fn assert_error_classification(
    check: OperatorEscalationPortContractCheck,
    error: &OperatorEscalationError,
    expected_disposition: OperatorEscalationDisposition,
    expected_refusal: Option<OperatorEscalationRefusalKind>,
) -> InternalCheckUnitReturn {
    let actual_disposition = error.disposition();
    let actual_refusal = error.refusal_kind();
    if actual_disposition != expected_disposition || actual_refusal != expected_refusal {
        return Err(Box::new(
            OperatorEscalationPortContractViolation::ErrorClassificationMismatch {
                check,
                expected_disposition,
                actual_disposition,
                expected_refusal,
                actual_refusal,
            },
        ));
    }
    Ok(())
}

pub(super) fn scope_kind_for_form(
    form: OperatorEscalationAlertFormDescriptor,
) -> IdempotencyScopeKind {
    match form.incident_kind() {
        OperatorEscalationIncidentKind::UnresolvableLease => IdempotencyScopeKind::StageExecution,
        OperatorEscalationIncidentKind::CompensationFailure => {
            IdempotencyScopeKind::SagaCompensation
        }
    }
}

pub(super) fn single_member_map_for_subject(
    prepared: &PreparedEscalationPortContractSubject,
) -> BTreeMap<
    crate::declaration::OperatorEscalationIdentifier,
    crate::reconcile::OperatorEscalationReconcileMember,
> {
    BTreeMap::from([(
        prepared.declaration.identifier(),
        crate::reconcile::OperatorEscalationReconcileMember {
            declaration: prepared.declaration.clone(),
            port: prepared.port.clone(),
        },
    )])
}
