//! Reusable `test-support` `Overrides` and `build_*` builders for per-form alert views, [`super::OperatorEscalationAlertProduct`], [`super::OperatorEscalationReceiptView`], and [`super::OperatorEscalationReceiptProduct`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};

use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, DegradedDependencyKind, EscalatedCapabilityKind,
    EscalatedDurableJobState, EscalationCompatibilityStatus, EscalationProtocolProfile,
    EscalationRecordDisposition, OperatorEscalationIncidentKind, OperatorRecoveryAction,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use super::interface_forms_and_products::{
    CompensationStepSummary, EscalationDiagnosticContext, HostCompensationAlertView,
    HostUnresolvableLeaseAlertView, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProduct, OperatorEscalationAlertProductConstructorParams,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationAlertView,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductReceiptParams, OperatorEscalationReceiptView,
    ProtocolCompensationAlertView, ProtocolEscalationAnchor, ProtocolUnresolvableLeaseAlertView,
};
use super::mock::{
    CompensationStepSummaryOverrides, DEFAULT_CORRELATION_ID_BYTE, DEFAULT_ISSUED_AT_UNIX_MILLIS,
    DEFAULT_RECORDED_AT_UNIX_MILLIS, DEFAULT_STAGE_DIGEST_BYTE,
    EscalationDiagnosticContextOverrides, ProtocolEscalationAnchorOverrides,
    build_chain_pq_protocol_escalation_anchor, build_compensation_step_summary,
    build_escalation_diagnostic_context, build_evm_protocol_escalation_anchor,
};

pub(super) fn build_compensation_compatible_diagnostic() -> EscalationDiagnosticContext {
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        correlation_id: Some([DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([DEFAULT_STAGE_DIGEST_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(DEFAULT_ISSUED_AT_UNIX_MILLIS),
    });
    build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        idempotency_key: Some(comp_key),
        durable_job_state: Some(EscalatedDurableJobState::CompensationHalted),
        ..EscalationDiagnosticContextOverrides::default()
    })
}

/// Optional field overrides for [`build_host_unresolvable_lease_alert_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HostUnresolvableLeaseAlertViewOverrides {
    /// Optional replacement [`EscalationDiagnosticContext`].
    pub diagnostic: Option<EscalationDiagnosticContext>,
}

/// Builds a valid [`HostUnresolvableLeaseAlertView`].
#[must_use]
pub fn build_host_unresolvable_lease_alert_view(
    overrides: HostUnresolvableLeaseAlertViewOverrides,
) -> HostUnresolvableLeaseAlertView {
    HostUnresolvableLeaseAlertView {
        diagnostic: overrides.diagnostic.unwrap_or_else(|| {
            build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_protocol_unresolvable_lease_alert_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtocolUnresolvableLeaseAlertViewOverrides {
    /// Optional replacement [`EscalationDiagnosticContext`].
    pub diagnostic: Option<EscalationDiagnosticContext>,
    /// Optional replacement [`ProtocolEscalationAnchor`] (`BaseEvm` by default).
    pub protocol_anchor: Option<ProtocolEscalationAnchor>,
}

/// Builds a valid [`ProtocolUnresolvableLeaseAlertView`] (`BaseEvm` anchor by default).
#[must_use]
pub fn build_protocol_unresolvable_lease_alert_view(
    overrides: ProtocolUnresolvableLeaseAlertViewOverrides,
) -> ProtocolUnresolvableLeaseAlertView {
    ProtocolUnresolvableLeaseAlertView {
        diagnostic: overrides.diagnostic.unwrap_or_else(|| {
            build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides::default())
        }),
        protocol_anchor: overrides.protocol_anchor.unwrap_or_else(|| {
            build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_host_compensation_alert_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HostCompensationAlertViewOverrides {
    /// Optional replacement [`EscalationDiagnosticContext`] (`SagaCompensation` + `CompensationHalted` by default).
    pub diagnostic: Option<EscalationDiagnosticContext>,
    /// Optional replacement `compensation_steps` vector.
    pub compensation_steps: Option<Vec<CompensationStepSummary>>,
}

/// Builds a valid [`HostCompensationAlertView`] with matching saga `correlation_id` compensation step defaults.
#[must_use]
pub fn build_host_compensation_alert_view(
    overrides: HostCompensationAlertViewOverrides,
) -> HostCompensationAlertView {
    let diagnostic = overrides
        .diagnostic
        .unwrap_or_else(build_compensation_compatible_diagnostic);
    let default_corr = *diagnostic.idempotency_key.correlation_id();
    let compensation_steps = overrides.compensation_steps.unwrap_or_else(|| {
        let step_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
            correlation_id: Some(default_corr),
            stage_identity_digest: None,
            issued_at_unix_millis: Some(diagnostic.idempotency_key.issued_at_unix_millis()),
        });
        vec![build_compensation_step_summary(
            CompensationStepSummaryOverrides {
                step_key: Some(step_key),
                ..CompensationStepSummaryOverrides::default()
            },
        )]
    });
    HostCompensationAlertView {
        diagnostic,
        compensation_steps,
    }
}

/// Optional field overrides for [`build_protocol_compensation_alert_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtocolCompensationAlertViewOverrides {
    /// Optional replacement [`EscalationDiagnosticContext`] (`SagaCompensation` + `CompensationHalted` by default).
    pub diagnostic: Option<EscalationDiagnosticContext>,
    /// Optional replacement [`ProtocolEscalationAnchor`] (`BaseEvm` by default).
    pub protocol_anchor: Option<ProtocolEscalationAnchor>,
    /// Optional replacement `compensation_steps` vector.
    pub compensation_steps: Option<Vec<CompensationStepSummary>>,
}

/// Builds a valid [`ProtocolCompensationAlertView`] (`BaseEvm` anchor by default).
#[must_use]
pub fn build_protocol_compensation_alert_view(
    overrides: ProtocolCompensationAlertViewOverrides,
) -> ProtocolCompensationAlertView {
    let diagnostic = overrides
        .diagnostic
        .unwrap_or_else(build_compensation_compatible_diagnostic);
    let default_corr = *diagnostic.idempotency_key.correlation_id();
    let compensation_steps = overrides.compensation_steps.unwrap_or_else(|| {
        let step_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
            correlation_id: Some(default_corr),
            stage_identity_digest: None,
            issued_at_unix_millis: Some(diagnostic.idempotency_key.issued_at_unix_millis()),
        });
        vec![build_compensation_step_summary(
            CompensationStepSummaryOverrides {
                step_key: Some(step_key),
                ..CompensationStepSummaryOverrides::default()
            },
        )]
    });
    ProtocolCompensationAlertView {
        diagnostic,
        protocol_anchor: overrides.protocol_anchor.unwrap_or_else(|| {
            build_evm_protocol_escalation_anchor(ProtocolEscalationAnchorOverrides::default())
        }),
        compensation_steps,
    }
}

fn default_alert_view_for_form(
    form: OperatorEscalationAlertFormDescriptor,
) -> OperatorEscalationAlertView {
    match form {
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease => {
            OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(
                    HostUnresolvableLeaseAlertViewOverrides::default(),
                ),
            )
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease => {
            OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                build_protocol_unresolvable_lease_alert_view(
                    ProtocolUnresolvableLeaseAlertViewOverrides::default(),
                ),
            )
        }
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease => {
            OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(
                build_protocol_unresolvable_lease_alert_view(
                    ProtocolUnresolvableLeaseAlertViewOverrides {
                        protocol_anchor: Some(build_chain_pq_protocol_escalation_anchor(
                            ProtocolEscalationAnchorOverrides::default(),
                        )),
                        ..ProtocolUnresolvableLeaseAlertViewOverrides::default()
                    },
                ),
            )
        }
        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert => {
            OperatorEscalationAlertView::HostProcessCompensationAlert(
                build_host_compensation_alert_view(HostCompensationAlertViewOverrides::default()),
            )
        }
        OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert => {
            OperatorEscalationAlertView::EvmProtocolCompensationAlert(
                build_protocol_compensation_alert_view(
                    ProtocolCompensationAlertViewOverrides::default(),
                ),
            )
        }
        OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert => {
            OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(
                build_protocol_compensation_alert_view(ProtocolCompensationAlertViewOverrides {
                    protocol_anchor: Some(build_chain_pq_protocol_escalation_anchor(
                        ProtocolEscalationAnchorOverrides::default(),
                    )),
                    ..ProtocolCompensationAlertViewOverrides::default()
                }),
            )
        }
    }
}

/// Optional field overrides for [`build_operator_escalation_alert_product_constructor_params`] and [`build_operator_escalation_alert_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationAlertProductConstructorParamsOverrides {
    /// Optional replacement [`OperatorEscalationAlertFormDescriptor`].
    pub form_descriptor: Option<OperatorEscalationAlertFormDescriptor>,
    /// Optional replacement [`OperatorEscalationAlertView`].
    pub view: Option<OperatorEscalationAlertView>,
}

/// Builds valid [`OperatorEscalationAlertProductConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
#[must_use]
pub fn build_operator_escalation_alert_product_constructor_params(
    overrides: OperatorEscalationAlertProductConstructorParamsOverrides,
) -> OperatorEscalationAlertProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (form, default_alert_view_for_form(form)),
        (None, None) => (
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            default_alert_view_for_form(
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ),
        ),
    };
    OperatorEscalationAlertProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`OperatorEscalationAlertProduct`] via [`OperatorEscalationAlertProduct::try_new`].
#[must_use]
pub fn build_operator_escalation_alert_product(
    overrides: OperatorEscalationAlertProductConstructorParamsOverrides,
) -> OperatorEscalationAlertProduct {
    OperatorEscalationAlertProduct::try_new(
        build_operator_escalation_alert_product_constructor_params(overrides),
    )
    .expect("built OperatorEscalationAlertProductConstructorParams satisfy alert invariants")
}

/// Optional field overrides for [`build_operator_escalation_alert_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationAlertProductReceiptParamsOverrides {
    /// Optional replacement accepted [`OperatorEscalationAlertFormDescriptor`].
    pub accepted_form: Option<OperatorEscalationAlertFormDescriptor>,
}

/// Builds [`OperatorEscalationAlertProductReceiptParams`].
#[must_use]
pub fn build_operator_escalation_alert_product_receipt_params(
    overrides: OperatorEscalationAlertProductReceiptParamsOverrides,
) -> OperatorEscalationAlertProductReceiptParams {
    OperatorEscalationAlertProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease),
    }
}

/// Optional field overrides for [`build_operator_escalation_receipt_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationReceiptViewOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `alert_fingerprint`.
    pub alert_fingerprint: Option<InputFingerprint>,
    /// Optional replacement [`EscalatedCapabilityKind`].
    pub failed_capability: Option<EscalatedCapabilityKind>,
    /// Optional replacement [`DegradedDependencyKind`].
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional replacement [`EscalationCompatibilityStatus`].
    pub compatibility_status: Option<EscalationCompatibilityStatus>,
    /// Optional replacement [`EscalatedDurableJobState`].
    pub durable_job_state: Option<EscalatedDurableJobState>,
    /// Optional replacement [`OperatorRecoveryAction`].
    pub recovery_action: Option<OperatorRecoveryAction>,
    /// Optional replacement [`EscalationRecordDisposition`].
    pub record_disposition: Option<EscalationRecordDisposition>,
    /// Optional replacement `recorded_at_unix_millis`.
    pub recorded_at_unix_millis: Option<u64>,
}

/// Builds a valid [`OperatorEscalationReceiptView`] (`UnresolvableLease`-compatible defaults).
#[must_use]
pub fn build_operator_escalation_receipt_view(
    overrides: OperatorEscalationReceiptViewOverrides,
) -> OperatorEscalationReceiptView {
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some(
                [DEFAULT_STAGE_DIGEST_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            ),
            issued_at_unix_millis: Some(DEFAULT_ISSUED_AT_UNIX_MILLIS),
        })
    });
    let default_recorded = idempotency_key
        .issued_at_unix_millis()
        .max(DEFAULT_RECORDED_AT_UNIX_MILLIS);
    OperatorEscalationReceiptView {
        idempotency_key,
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        alert_fingerprint: overrides.alert_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(EscalatedCapabilityKind::FilesystemCommit),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalFilesystem),
        compatibility_status: overrides
            .compatibility_status
            .unwrap_or(EscalationCompatibilityStatus::SuiteAdmitted),
        durable_job_state: overrides
            .durable_job_state
            .unwrap_or(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::RunGuidedRepair),
        record_disposition: overrides
            .record_disposition
            .unwrap_or(EscalationRecordDisposition::NewlyRecorded),
        recorded_at_unix_millis: overrides
            .recorded_at_unix_millis
            .unwrap_or(default_recorded),
    }
}

/// Optional field overrides for [`build_operator_escalation_receipt_product_constructor_params`] and [`build_operator_escalation_receipt_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationReceiptProductConstructorParamsOverrides {
    /// Optional replacement [`OperatorEscalationReceiptFormDescriptor`].
    pub form_descriptor: Option<OperatorEscalationReceiptFormDescriptor>,
    /// Optional replacement [`OperatorEscalationReceiptView`].
    pub view: Option<OperatorEscalationReceiptView>,
}

/// Builds valid [`OperatorEscalationReceiptProductConstructorParams`], aligning default `view` scope and job state when `form_descriptor` is a compensation form.
#[must_use]
pub fn build_operator_escalation_receipt_product_constructor_params(
    overrides: OperatorEscalationReceiptProductConstructorParamsOverrides,
) -> OperatorEscalationReceiptProductConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded);
    let view = overrides
        .view
        .unwrap_or_else(|| match form_descriptor.incident_kind() {
            OperatorEscalationIncidentKind::UnresolvableLease => {
                build_operator_escalation_receipt_view(
                    OperatorEscalationReceiptViewOverrides::default(),
                )
            }
            OperatorEscalationIncidentKind::CompensationFailure => {
                let comp_key =
                    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                        correlation_id: Some(
                            [DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH],
                        ),
                        stage_identity_digest: Some(
                            [DEFAULT_STAGE_DIGEST_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                        ),
                        issued_at_unix_millis: Some(DEFAULT_ISSUED_AT_UNIX_MILLIS),
                    });
                build_operator_escalation_receipt_view(OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(comp_key),
                    durable_job_state: Some(EscalatedDurableJobState::CompensationHalted),
                    ..OperatorEscalationReceiptViewOverrides::default()
                })
            }
        });
    let aligned_form = if overrides.form_descriptor.is_none()
        && view.durable_job_state == EscalatedDurableJobState::CompensationHalted
    {
        OperatorEscalationReceiptFormDescriptor::from_alert_form(
            OperatorEscalationAlertFormDescriptor::resolve(
                OperatorEscalationIncidentKind::CompensationFailure,
                EscalationProtocolProfile::HostOnly,
            ),
        )
    } else {
        form_descriptor
    };
    OperatorEscalationReceiptProductConstructorParams {
        form_descriptor: aligned_form,
        view,
    }
}

/// Builds a real [`OperatorEscalationReceiptProduct`] via [`OperatorEscalationReceiptProduct::try_new`].
#[must_use]
pub fn build_operator_escalation_receipt_product(
    overrides: OperatorEscalationReceiptProductConstructorParamsOverrides,
) -> OperatorEscalationReceiptProduct {
    OperatorEscalationReceiptProduct::try_new(
        build_operator_escalation_receipt_product_constructor_params(overrides),
    )
    .expect("built OperatorEscalationReceiptProductConstructorParams satisfy receipt invariants")
}

/// Optional field overrides for [`build_operator_escalation_receipt_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationReceiptProductReceiptParamsOverrides {
    /// Optional replacement accepted [`OperatorEscalationReceiptFormDescriptor`].
    pub accepted_form: Option<OperatorEscalationReceiptFormDescriptor>,
}

/// Builds [`OperatorEscalationReceiptProductReceiptParams`].
#[must_use]
pub fn build_operator_escalation_receipt_product_receipt_params(
    overrides: OperatorEscalationReceiptProductReceiptParamsOverrides,
) -> OperatorEscalationReceiptProductReceiptParams {
    OperatorEscalationReceiptProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded),
    }
}

/// Wraps raw untrusted canonical wire bytes under `form_descriptor` for `test-support` receipt-decoder and fuzz verification.
#[must_use]
pub fn build_raw_operator_escalation_alert_product(
    form_descriptor: OperatorEscalationAlertFormDescriptor,
    encoding: Vec<u8>,
) -> OperatorEscalationAlertProduct {
    OperatorEscalationAlertProduct {
        form_descriptor,
        encoding,
    }
}

/// Wraps raw untrusted canonical wire bytes under `form_descriptor` for `test-support` receipt-decoder and fuzz verification.
#[must_use]
pub fn build_raw_operator_escalation_receipt_product(
    form_descriptor: OperatorEscalationReceiptFormDescriptor,
    encoding: Vec<u8>,
) -> OperatorEscalationReceiptProduct {
    OperatorEscalationReceiptProduct {
        form_descriptor,
        encoding,
    }
}
