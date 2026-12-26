//! Unit tests covering the Fresh and ResumeByKey dispatch branches of [`call_submission`] (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).

use std::collections::BTreeMap;

use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use crate::declaration::{
    SponsorshipEnvelopeConstructorParamsOverrides, SponsorshipEnvelopeFormDescriptor,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptFormDescriptor, SubmissionReceiptReceiptParams, build_sponsorship_envelope,
    build_submission_member_declaration, build_submission_plan_parameters,
};
use crate::error::{
    SampleSubmissionMemberError, SampleSubmissionMemberErrorOverrides, SubmissionError,
    SubmissionMemberErrorOutcome, TypedSubmissionMemberErrorParams, ValueRefusalRecoveryAction,
    build_sample_submission_member_error,
};
use crate::port::{
    ISubmissionPort, SubmissionFreshInputOverrides, SubmissionInvocationEnvelope,
    SubmissionKeyedRequestOverrides, SubmissionOutput, SubmissionPortPayloadOverrides,
    build_submission_fresh_input, build_submission_keyed_request, build_submission_port_payload,
};

use super::test_harness::{TestAdapterBehavior, TestSubmissionAdapter, poll_ready};
use super::{
    SubmissionCallDepsOverrides, SubmissionCallParamsOverrides, build_submission_call_deps,
    build_submission_call_params, call_submission,
};

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CALL-DISPATCH-FRESH@v2
/// Contract: call_submission dispatches aligned Fresh SubmitIntent payloads directly to the bound ISubmissionPort without branching on SubmissionIdentifier, returning Ok(SubmissionOutput::Receipt) or propagating whole SubmissionError with opaque member source and recovered SignedIntentProduct intact.
/// Arrange: a conforming SelfFunded adapter and a fault-injecting Relayer adapter bound into SubmissionCallDeps, plus matching Fresh payloads.
/// Act: invoke call_submission against both SelfFunded (conforming) and Relayer (member error).
/// Assert: SelfFunded invokes the adapter once and returns a decodable OnChainCommit receipt; Relayer equals expected whole SubmissionError, downcasts to expected SampleSubmissionMemberError, and recovers the exact SignedIntentProduct by value.
#[test]
fn call_submission_dispatches_fresh_and_preserves_output_and_member_source() {
    // Arrange
    let sf_decl = build_submission_member_declaration(Default::default());
    let rel_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Relayer),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            ..Default::default()
        },
    );
    let sf_adapter = TestSubmissionAdapter::new(sf_decl, TestAdapterBehavior::Conforming);
    let rel_adapter = TestSubmissionAdapter::new(rel_decl, TestAdapterBehavior::AlwaysMemberError);
    let sf_port: &dyn ISubmissionPort = &sf_adapter;
    let rel_port: &dyn ISubmissionPort = &rel_adapter;
    let deps = build_submission_call_deps(
        BTreeMap::from([
            (SubmissionIdentifier::SelfFunded, sf_port),
            (SubmissionIdentifier::Relayer, rel_port),
        ]),
        SubmissionCallDepsOverrides,
    );
    let sf_params = build_submission_call_params(SubmissionCallParamsOverrides::default());
    let sf_payload = build_submission_port_payload(SubmissionPortPayloadOverrides::default());

    let rel_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
            sponsorship_envelope_form: Some(Some(
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            )),
            ..Default::default()
        });
    let rel_params = build_submission_call_params(SubmissionCallParamsOverrides {
        identifier: Some(SubmissionIdentifier::Relayer),
        plan_params: Some(rel_plan),
    });
    let expected_rel_member =
        build_sample_submission_member_error(SampleSubmissionMemberErrorOverrides {
            label: Some("injected-member-failure".to_owned()),
        });
    let expected_rel_err =
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::Relayer,
            member_source: Box::new(build_sample_submission_member_error(
                SampleSubmissionMemberErrorOverrides {
                    label: Some("injected-member-failure".to_owned()),
                },
            )),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            },
        });
    let rel_expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let rel_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::Fresh(
            build_submission_fresh_input(SubmissionFreshInputOverrides {
                sponsorship_envelope: Some(Some(build_sponsorship_envelope(
                    SponsorshipEnvelopeConstructorParamsOverrides {
                        form_descriptor: Some(
                            SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                        ),
                        view: None,
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let sf_output = poll_ready(call_submission(&deps, sf_params, sf_payload))
        .expect("conforming Fresh dispatch must succeed");
    let rel_err: SubmissionError = poll_ready(call_submission(&deps, rel_params, rel_payload))
        .expect_err("member error must propagate unchanged");

    // Assert
    assert_eq!(sf_adapter.invocation_count(), 1);
    assert_eq!(rel_adapter.invocation_count(), 1);
    let receipt = match sf_output {
        SubmissionOutput::Receipt(r) => r,
        SubmissionOutput::Pending(_)
        | SubmissionOutput::Absent(_)
        | SubmissionOutput::ObservedRefusal(_) => panic!("expected Receipt output"),
    };
    let decoded = receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::OnChainCommit,
        })
        .expect("receipt decodes cleanly");
    assert_eq!(decoded.identifier, SubmissionIdentifier::SelfFunded);
    assert_eq!(decoded.sponsorship_units_consumed, 0);

    assert_eq!(rel_err, expected_rel_err);
    assert_eq!(
        rel_err.downcast_member_source::<SampleSubmissionMemberError>(),
        Some(&expected_rel_member)
    );
    assert_eq!(
        rel_err.into_unconsumed_signed_intent(),
        Some(rel_expected_intent)
    );
} // call_submission_dispatches_fresh_and_preserves_output_and_member_source

/// Covers: LC-13@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CALL-DISPATCH-RESUME-BY-KEY@v2
/// Contract: call_submission dispatches aligned ResumeByKey envelopes across SubmitIntent custody resume, QueryReceipt, CompensateProvisional, and FinalizeProvisional directly to the bound adapter and propagates outputs and member errors unchanged.
/// Arrange: a conforming Compensable SelfFunded adapter and a fault-injecting Paymaster adapter bound in SubmissionCallDeps, with aligned ResumeByKey payloads across all four operation kinds.
/// Act: invoke call_submission for SubmitIntent resume, QueryReceipt, CompensateProvisional, FinalizeProvisional, and Paymaster member-error propagation.
/// Assert: all four conforming operations invoke the adapter and return Receipt outputs matching their finality forms, while Paymaster equals expected whole SubmissionError, downcasts to expected SampleSubmissionMemberError, and returns None unconsumed_signed_intent.
#[test]
fn call_submission_dispatches_resume_by_key_across_all_operations() {
    // Arrange
    let sf_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            ..Default::default()
        },
    );
    let pm_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Paymaster),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            ..Default::default()
        },
    );
    let sf_adapter = TestSubmissionAdapter::new(sf_decl, TestAdapterBehavior::Conforming);
    let pm_adapter = TestSubmissionAdapter::new(pm_decl, TestAdapterBehavior::AlwaysMemberError);
    let sf_port: &dyn ISubmissionPort = &sf_adapter;
    let pm_port: &dyn ISubmissionPort = &pm_adapter;
    let deps = build_submission_call_deps(
        BTreeMap::from([
            (SubmissionIdentifier::SelfFunded, sf_port),
            (SubmissionIdentifier::Paymaster, pm_port),
        ]),
        SubmissionCallDepsOverrides,
    );
    let ops = [
        (
            SubmissionOperationKind::SubmitIntent,
            SubmissionFinalityMode::Compensable,
            SubmissionReceiptFormDescriptor::ProvisionalReservation,
        ),
        (
            SubmissionOperationKind::QueryReceipt,
            SubmissionFinalityMode::Resumable,
            SubmissionReceiptFormDescriptor::ConfirmedSettlement,
        ),
        (
            SubmissionOperationKind::CompensateProvisional,
            SubmissionFinalityMode::Compensable,
            SubmissionReceiptFormDescriptor::ProvisionalReservation,
        ),
        (
            SubmissionOperationKind::FinalizeProvisional,
            SubmissionFinalityMode::Compensable,
            SubmissionReceiptFormDescriptor::ProvisionalReservation,
        ),
    ];
    let pm_call_params = build_submission_call_params(SubmissionCallParamsOverrides {
        identifier: Some(SubmissionIdentifier::Paymaster),
        plan_params: Some(build_submission_plan_parameters(
            SubmissionPlanParametersConstructorParamsOverrides {
                funding_mode: Some(SubmissionFundingMode::Sponsored),
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                finality_mode: Some(SubmissionFinalityMode::Resumable),
                ..Default::default()
            },
        )),
    });
    let pm_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        fencing_token: Some(None),
        envelope: Some(SubmissionInvocationEnvelope::ResumeByKey(
            build_submission_keyed_request(SubmissionKeyedRequestOverrides::default()),
        )),
        ..Default::default()
    });
    let expected_pm_member =
        build_sample_submission_member_error(SampleSubmissionMemberErrorOverrides {
            label: Some("injected-member-failure".to_owned()),
        });
    let expected_pm_err =
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::Paymaster,
            member_source: Box::new(build_sample_submission_member_error(
                SampleSubmissionMemberErrorOverrides {
                    label: Some("injected-member-failure".to_owned()),
                },
            )),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        });

    // Act
    let mut outputs = Vec::with_capacity(ops.len());
    for (op, finality, expected_receipt_form) in ops {
        let call_params = build_submission_call_params(SubmissionCallParamsOverrides {
            identifier: Some(SubmissionIdentifier::SelfFunded),
            plan_params: Some(build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(op),
                    finality_mode: Some(finality),
                    ..Default::default()
                },
            )),
        });
        let payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
            fencing_token: Some(None),
            envelope: Some(SubmissionInvocationEnvelope::ResumeByKey(
                build_submission_keyed_request(SubmissionKeyedRequestOverrides::default()),
            )),
            ..Default::default()
        });
        let output = poll_ready(call_submission(&deps, call_params, payload))
            .expect("conforming ResumeByKey dispatch must succeed");
        outputs.push((finality, expected_receipt_form, output));
    }
    let pm_err = poll_ready(call_submission(&deps, pm_call_params, pm_payload))
        .expect_err("Paymaster member error must propagate");

    // Assert
    for (finality, expected_receipt_form, output) in outputs {
        let receipt = match output {
            SubmissionOutput::Receipt(r) => r,
            SubmissionOutput::Pending(_)
            | SubmissionOutput::Absent(_)
            | SubmissionOutput::ObservedRefusal(_) => panic!("expected Receipt output"),
        };
        let decoded = receipt
            .decode_receipt(SubmissionReceiptReceiptParams {
                accepted_form: expected_receipt_form,
            })
            .expect("resumed receipt decodes under expected form");
        assert_eq!(decoded.finality_mode, finality);
    }
    assert_eq!(sf_adapter.invocation_count(), 4);
    assert_eq!(pm_err, expected_pm_err);
    assert_eq!(
        pm_err.downcast_member_source::<SampleSubmissionMemberError>(),
        Some(&expected_pm_member)
    );
    assert_eq!(pm_err.into_unconsumed_signed_intent(), None);
} // call_submission_dispatches_resume_by_key_across_all_operations
