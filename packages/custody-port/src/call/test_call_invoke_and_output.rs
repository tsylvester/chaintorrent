//! Unit tests covering port error propagation, emitted output verification, and Fresh/ResumeByKey success paths of [`super::call_custody`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    CustodyIdentifier, CustodyOperationKind, CustodyOutputSlot, CustodyStagePlanParamsOverrides,
    DeviceRole, build_custody_stage_plan_params,
};
use crate::error::{
    CustodyCause, CustodyDisposition, CustodyErrorConstructorParamsOverrides,
    CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetail, CustodyRefusedSlot,
    CustodyUnconsumedInputsOverrides, SampleCustodyMemberError, SampleCustodyMemberErrorOverrides,
    build_custody_error, build_custody_unconsumed_inputs, build_sample_custody_member_error,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, ProvisionRootAuthorityRequestOverrides,
    ReadCustodiedMaterialRequestOverrides, build_provision_root_authority_request,
    build_read_custodied_material_request,
};

use super::call_custody;
use super::mock::{
    CustodyCallDepsOverrides, CustodyCallMemberOverrides, CustodyCallParamsOverrides,
    CustodyCallPayloadOverrides, build_custody_call_deps, build_custody_call_member,
    build_custody_call_params, build_custody_call_payload,
};
use super::test_support_port::{ConfigurableTestCustodyPort, TestPortMode, poll_ready};

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-CALL-PROPAGATE-PORT-ERROR-INTACT
/// Contract: call_custody propagates Err(port_error) unchanged, preserving whole outer CustodyError equality, downcast_member_source::<SampleCustodyMemberError>(), and moved unconsumed wrappers.
/// Arrange: a registered member port configured with TestPortMode::OpaquePreEffectMemberError { generation: 4242 } and a Fresh ProvisionRootAuthority call.
/// Act: invoke call_custody and inspect the whole returned error, downcast opaque source, and moved unconsumed inputs.
/// Assert: matches the whole expected outer CustodyError, downcast_member_source::<SampleCustodyMemberError>() returns Some(&expected_member_error), and HolderSeed wrapper returns intact.
#[test]
fn call_custody_propagates_port_error_and_opaque_member_source_intact() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::OpaquePreEffectMemberError { generation: 4242 },
    ));
    let member = build_custody_call_member(port.clone(), CustodyCallMemberOverrides::default());
    let deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    });
    let expected_member_error =
        build_sample_custody_member_error(SampleCustodyMemberErrorOverrides {
            capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
            generation: Some(4242),
        });
    let expected_unconsumed = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![
            build_provision_root_authority_request(
                ProvisionRootAuthorityRequestOverrides::default(),
            )
            .holder_seed,
        ]),
        ..Default::default()
    });
    let expected_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::PreEffectFailure),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: Some(CustodyCause::MemberSource {
            failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            source: Box::new(expected_member_error),
        }),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![
                    build_provision_root_authority_request(
                        ProvisionRootAuthorityRequestOverrides::default(),
                    )
                    .holder_seed,
                ]),
                ..Default::default()
            },
        )),
    });

    // Act
    let err = poll_ready(call_custody(
        &deps,
        build_custody_call_params(CustodyCallParamsOverrides::default()),
        build_custody_call_payload(CustodyCallPayloadOverrides::default()),
    ))
    .expect_err("opaque member error must propagate");

    // Assert
    assert_eq!(port.invoke_count(), 1);
    assert_eq!(&err, &expected_err);
    assert_eq!(
        err.downcast_member_source::<SampleCustodyMemberError>(),
        Some(&expected_member_error)
    );
    assert_eq!(err.into_unconsumed_inputs(), expected_unconsumed);
} // call_custody_propagates_port_error_and_opaque_member_source_intact

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-CALL-REFUSE-MALFORMED-OR-MISMATCHED-EMITTED-OUTPUT
/// Contract: call_custody refuses malformed or contract-drifted port outputs fail-closed, using ValueRefusal on read-only ReadCustodiedMaterial and SettledPostEffectFailure on irreversible Fresh and ResumeByKey operations with empty unconsumed inputs.
/// Arrange: (1) MalformedWrongOutputVariant port on ReadCustodiedMaterial, (2) MismatchedOutputPrincipalForm port on Fresh ProvisionRootAuthority, (3) MalformedWrongOutputVariant port on ResumeByKey FinalizeVerifiedUpgrade.
/// Act: invoke call_custody on all three cases.
/// Assert: each case matches its whole expected CustodyError (ValueRefusal on read-only; SettledPostEffectFailure on irreversible Fresh and ResumeByKey) with empty unconsumed inputs.
#[test]
fn call_custody_refuses_malformed_or_mismatched_emitted_output_with_effect_aware_disposition() {
    // Arrange
    let read_port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::MalformedWrongOutputVariant,
    ));
    let read_deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CustodyIdentifier::Keyring,
            build_custody_call_member(read_port, CustodyCallMemberOverrides::default()),
        )])),
    });
    let read_params = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let read_payload = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_request(
                    ReadCustodiedMaterialRequestOverrides::default(),
                ),
            )),
        ))),
        ..Default::default()
    });
    let expected_read_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ReadCustodiedMaterial)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Output(CustodyOutputSlot::CustodiedMaterialView),
                operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides::default(),
        )),
    });

    let drift_port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::MismatchedOutputPrincipalForm,
    ));
    let drift_deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CustodyIdentifier::Keyring,
            build_custody_call_member(drift_port, CustodyCallMemberOverrides::default()),
        )])),
    });
    let expected_drift_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::SettledPostEffectFailure),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Output(CustodyOutputSlot::BlobHeader),
                operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides::default(),
        )),
    });

    let resume_port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::MalformedWrongOutputVariant,
    ));
    let resume_deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CustodyIdentifier::Keyring,
            build_custody_call_member(resume_port, CustodyCallMemberOverrides::default()),
        )])),
    });
    let resume_params = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let expected_resume_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::SettledPostEffectFailure),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::FinalizeVerifiedUpgrade)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot: CustodyRefusedSlot::Output(
                    CustodyOutputSlot::UpgradeOrLifecycleReceipt,
                ),
                operation_kind: CustodyOperationKind::FinalizeVerifiedUpgrade,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides::default(),
        )),
    });

    // Act
    let err_read = poll_ready(call_custody(&read_deps, read_params, read_payload))
        .expect_err("malformed read output must fail");
    let err_drift = poll_ready(call_custody(
        &drift_deps,
        build_custody_call_params(CustodyCallParamsOverrides::default()),
        build_custody_call_payload(CustodyCallPayloadOverrides::default()),
    ))
    .expect_err("drifted output form must fail closed");
    let err_resume = poll_ready(call_custody(
        &resume_deps,
        resume_params,
        build_custody_call_payload(CustodyCallPayloadOverrides {
            envelope: Some(CustodyInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect_err("wrong operation variant on ResumeByKey must fail closed");

    // Assert
    assert_eq!(&err_read, &expected_read_err);
    assert!(err_read.into_unconsumed_inputs().is_empty());
    assert_eq!(&err_drift, &expected_drift_err);
    assert!(err_drift.into_unconsumed_inputs().is_empty());
    assert_eq!(&err_resume, &expected_resume_err);
    assert!(err_resume.into_unconsumed_inputs().is_empty());
} // call_custody_refuses_malformed_or_mismatched_emitted_output_with_effect_aware_disposition

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-CALL-FRESH-AND-RESUME-SUCCESS
/// Contract: call_custody admits conforming CustodyFamilyOutput on both Fresh and ResumeByKey envelopes when pre-invoke and post-invoke verification pass.
/// Arrange: a Conforming ConfigurableTestCustodyPort registered under Keyring, one Fresh ProvisionRootAuthority call, and one ResumeByKey PurgeRevokedDeviceCustody call.
/// Act: invoke call_custody on both envelopes.
/// Assert: both return Ok with exact expected operation kinds and 2 total port invocations.
#[test]
fn call_custody_admits_verified_fresh_and_resume_outputs_intact() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let member = build_custody_call_member(port.clone(), CustodyCallMemberOverrides::default());
    let deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(CustodyIdentifier::Keyring, member)])),
    });
    let resume_params = build_custody_call_params(CustodyCallParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let fresh_out = poll_ready(call_custody(
        &deps,
        build_custody_call_params(CustodyCallParamsOverrides::default()),
        build_custody_call_payload(CustodyCallPayloadOverrides::default()),
    ))
    .expect("conforming Fresh call must succeed");
    let resume_out = poll_ready(call_custody(
        &deps,
        resume_params,
        build_custody_call_payload(CustodyCallPayloadOverrides {
            envelope: Some(CustodyInvocationEnvelope::ResumeByKey),
            ..Default::default()
        }),
    ))
    .expect("conforming ResumeByKey call must succeed");

    // Assert
    assert_eq!(
        fresh_out.operation_kind(),
        CustodyOperationKind::ProvisionRootAuthority
    );
    assert_eq!(
        resume_out.operation_kind(),
        CustodyOperationKind::PurgeRevokedDeviceCustody
    );
    assert_eq!(port.invoke_count(), 2);
} // call_custody_admits_verified_fresh_and_resume_outputs_intact

struct RecordedField {
    name: String,
    value: String,
}

struct RecordedSpan {
    name: String,
    fields: Vec<RecordedField>,
}

#[derive(Default)]
struct FieldCollector {
    fields: Vec<RecordedField>,
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value: value.to_owned(),
        });
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value: value.to_string(),
        });
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value: value.to_string(),
        });
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value: format!("{value:?}"),
        });
    }
}

#[derive(Default)]
struct TelemetryStore {
    spans: Vec<RecordedSpan>,
    events: Vec<Vec<RecordedField>>,
}

struct RecordingTelemetrySubscriber {
    next_id: AtomicU64,
    store: Arc<Mutex<TelemetryStore>>,
}

impl Subscriber for RecordingTelemetrySubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut collector = FieldCollector::default();
        span.record(&mut collector);
        self.store
            .lock()
            .expect("telemetry store mutex unpoisoned")
            .spans
            .push(RecordedSpan {
                name: span.metadata().name().to_owned(),
                fields: collector.fields,
            });
        Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector::default();
        event.record(&mut collector);
        self.store
            .lock()
            .expect("telemetry store mutex unpoisoned")
            .events
            .push(collector.fields);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Covers: IW-02, CR-07, BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER, BRANCH-CALL-FRESH-AND-RESUME-SUCCESS
/// Contract: call_custody runs inside a span carrying run_key, stage_identifier, and member_identifier, and emits secret-free structured outcome events carrying duration_micros and, on error, disposition and refusal_detail.
/// Arrange: a scoped thread-local RecordingTelemetrySubscriber, an unregistered-member call carrying secret marker bytes, and a registered Conforming Fresh call.
/// Act: execute both call_custody futures inside tracing::subscriber::with_default.
/// Assert: unregistered call matches whole expected CustodyError; both spans carry 64-hex run_key, 128-hex stage_identifier, and member_identifier == "keyring"; error event carries duration_micros, disposition == "value_refusal", refusal_detail_kind == "unselected_identifier", and refusal_detail; success event carries duration_micros; zero raw secret bytes appear.
#[test]
fn call_custody_emits_required_span_keys_duration_and_secret_free_refusal_detail() {
    // Arrange
    let store = Arc::new(Mutex::new(TelemetryStore::default()));
    let subscriber = RecordingTelemetrySubscriber {
        next_id: AtomicU64::new(1),
        store: store.clone(),
    };
    let empty_deps = build_custody_call_deps(CustodyCallDepsOverrides::default());
    let port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let ok_deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CustodyIdentifier::Keyring,
            build_custody_call_member(port, CustodyCallMemberOverrides::default()),
        )])),
    });
    let err_payload = build_custody_call_payload(CustodyCallPayloadOverrides {
        envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_request(ProvisionRootAuthorityRequestOverrides {
                    holder_seed: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: Some(b"TELEMETRY_SECRET_DO_NOT_LEAK_123".to_vec()),
                        },
                    )),
                    ..Default::default()
                }),
            )),
        ))),
        ..Default::default()
    });
    let expected_err = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(Some(CustodyIdentifier::Keyring)),
        operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::UnselectedIdentifier {
                identifier: CustodyIdentifier::Keyring,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: 32,
                        }),
                        secret_bytes: Some(b"TELEMETRY_SECRET_DO_NOT_LEAK_123".to_vec()),
                    },
                )]),
                ..Default::default()
            },
        )),
    });
    let ok_payload = build_custody_call_payload(CustodyCallPayloadOverrides::default());

    // Act
    let (err_res, ok_res) = tracing::subscriber::with_default(subscriber, || {
        let e = poll_ready(call_custody(
            &empty_deps,
            build_custody_call_params(CustodyCallParamsOverrides::default()),
            err_payload,
        ));
        let o = poll_ready(call_custody(
            &ok_deps,
            build_custody_call_params(CustodyCallParamsOverrides::default()),
            ok_payload,
        ));
        (e, o)
    });

    // Assert
    let actual_err = err_res.expect_err("unselected member must fail");
    let actual_ok = ok_res.expect("registered conforming call must succeed");
    assert_eq!(actual_err, expected_err);
    assert_eq!(
        actual_ok.operation_kind(),
        CustodyOperationKind::ProvisionRootAuthority
    );
    let recorded = store.lock().expect("telemetry store mutex unpoisoned");
    assert_eq!(recorded.spans.len(), 2);
    for span in &recorded.spans {
        assert_eq!(span.name, "custody_port.call_custody");
        let run_key = span
            .fields
            .iter()
            .find(|f| f.name == "run_key")
            .map(|f| f.value.as_str())
            .expect("run_key recorded on span");
        let stage_id = span
            .fields
            .iter()
            .find(|f| f.name == "stage_identifier")
            .map(|f| f.value.as_str())
            .expect("stage_identifier recorded on span");
        let member_id = span
            .fields
            .iter()
            .find(|f| f.name == "member_identifier")
            .map(|f| f.value.as_str())
            .expect("member_identifier recorded on span");
        assert_eq!(run_key.len(), 64);
        assert_eq!(stage_id.len(), 128);
        assert_eq!(member_id, "keyring");
        assert!(
            span.fields
                .iter()
                .all(|f| !f.value.contains("TELEMETRY_SECRET_DO_NOT_LEAK"))
        );
    }
    assert_eq!(recorded.events.len(), 2);
    let err_fields = &recorded.events[0];
    assert!(err_fields.iter().any(|f| f.name == "duration_micros"));
    assert!(
        err_fields
            .iter()
            .any(|f| f.name == "disposition" && f.value == "value_refusal")
    );
    assert!(
        err_fields
            .iter()
            .any(|f| f.name == "refusal_detail_kind" && f.value == "unselected_identifier")
    );
    assert!(
        err_fields
            .iter()
            .any(|f| f.name == "refusal_detail" && f.value.contains("keyring"))
    );
    assert!(
        err_fields
            .iter()
            .all(|f| !f.value.contains("TELEMETRY_SECRET_DO_NOT_LEAK"))
    );
    let ok_fields = &recorded.events[1];
    assert!(ok_fields.iter().any(|f| f.name == "duration_micros"));
} // call_custody_emits_required_span_keys_duration_and_secret_free_refusal_detail
