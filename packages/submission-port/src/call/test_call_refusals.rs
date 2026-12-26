//! Unit tests covering the four pre-dispatch refusal branches of [`call_submission`] (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).

use std::collections::BTreeMap;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    build_tls_profile_descriptor,
};

use crate::declaration::{
    QuotaAllowanceConstructorParamsOverrides, QuotaAllowanceFormDescriptor,
    SponsorshipEnvelopeConstructorParamsOverrides, SponsorshipEnvelopeFormDescriptor,
    SubmissionDeduplicationKeyConstructorParamsOverrides, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionSlotIdentifier, build_quota_allowance, build_sponsorship_envelope,
    build_submission_deduplication_key, build_submission_member_declaration,
    build_submission_plan_parameters, signed_intent_single_use_form_descriptor,
};
use crate::error::{
    PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail, SubmissionError,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams, UnselectedIdentifierAttribution,
};
use crate::port::{
    ISubmissionPort, SubmissionFreshInputOverrides, SubmissionInvocationEnvelope,
    SubmissionKeyedRequestOverrides, SubmissionPortPayloadOverrides, build_submission_fresh_input,
    build_submission_keyed_request, build_submission_port_payload,
};

use super::test_harness::{TestAdapterBehavior, TestSubmissionAdapter, poll_ready};
use super::{
    SubmissionCallDepsOverrides, SubmissionCallFn, SubmissionCallParamsOverrides,
    build_submission_call_deps, build_submission_call_params, call_submission,
};

/// Covers: LC-13@v3, RO-01@v3, RO-02@v2, X33@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: call_submission refuses an unselected SubmissionIdentifier for both Fresh and ResumeByKey without calling any port, returning whole ValueRefusal UnselectedIdentifier with intact move-only SignedIntentProduct on Fresh and None on ResumeByKey.
/// Arrange: empty SubmissionCallDeps, Paymaster SubmissionCallParams, a Fresh payload with known SignedIntentProduct, and a ResumeByKey payload.
/// Act: invoke call_submission for both envelopes via the SubmissionCallFn pointer.
/// Assert: both equal their whole expected SubmissionError values, Fresh carries the expected unconsumed_single_use_form and recovers the exact constant-time-equal SignedIntentProduct by value, and ResumeByKey returns None.
#[test]
fn call_submission_refuses_unselected_identifier_with_single_use_recovery() {
    // Arrange
    let deps = build_submission_call_deps(BTreeMap::new(), SubmissionCallDepsOverrides);
    let params = build_submission_call_params(SubmissionCallParamsOverrides {
        identifier: Some(SubmissionIdentifier::Paymaster),
        ..Default::default()
    });
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_fresh_err =
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::UnselectedIdentifier {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: SubmissionIdentifier::Paymaster,
                attribution: UnselectedIdentifierAttribution::Matched,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            },
        });
    let expected_resume_err =
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::UnselectedIdentifier {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: SubmissionIdentifier::Paymaster,
                attribution: UnselectedIdentifierAttribution::Matched,
                unconsumed_signed_intent: None,
            },
        });
    let fresh_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::Fresh(
            build_submission_fresh_input(SubmissionFreshInputOverrides {
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let resume_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::ResumeByKey(
            build_submission_keyed_request(SubmissionKeyedRequestOverrides::default()),
        )),
        ..Default::default()
    });
    let call_fn: SubmissionCallFn = call_submission;

    // Act
    let fresh_err = poll_ready(call_fn(&deps, params.clone(), fresh_payload))
        .expect_err("unbound member must refuse Fresh");
    let resume_err = poll_ready(call_fn(&deps, params, resume_payload))
        .expect_err("unbound member must refuse ResumeByKey");

    // Assert
    assert_eq!(fresh_err, expected_fresh_err);
    assert_eq!(
        fresh_err.unconsumed_single_use_form(),
        Some(signed_intent_single_use_form_descriptor(
            SignedIntentFormDescriptor::EvmEip712
        ))
    );
    assert_eq!(
        fresh_err.into_unconsumed_signed_intent(),
        Some(expected_intent)
    );

    assert_eq!(resume_err, expected_resume_err);
    assert_eq!(resume_err.into_unconsumed_signed_intent(), None);
} // call_submission_refuses_unselected_identifier_with_single_use_recovery

/// Covers: LC-13@v3, RO-02@v2, X33@v3, BRANCH-CALL-FRESH-DISALLOWED-FOR-OPERATION
/// Contract: call_submission refuses Fresh envelopes on QueryReceipt, CompensateProvisional, and FinalizeProvisional ahead of port dispatch while recovering the move-only SignedIntentProduct intact.
/// Arrange: a bound conforming adapter and plans for QueryReceipt (Resumable), CompensateProvisional (Compensable), and FinalizeProvisional (Compensable) paired with Fresh payloads.
/// Act: invoke call_submission for all three non-SubmitIntent operations with Fresh envelopes.
/// Assert: each equals the whole expected ValueRefusal ReceiptFormRefusal { SignedIntent } SubmissionError, recovers intact constant-time-equal SignedIntentProduct by value, and makes zero adapter invocations.
#[test]
fn call_submission_refuses_fresh_envelope_on_non_submit_operations() {
    // Arrange
    let decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            ..Default::default()
        },
    );
    let adapter = TestSubmissionAdapter::new(decl, TestAdapterBehavior::Conforming);
    let port: &dyn ISubmissionPort = &adapter;
    let deps = build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::SelfFunded, port)]),
        SubmissionCallDepsOverrides,
    );
    let ops = [
        (
            SubmissionOperationKind::QueryReceipt,
            SubmissionFinalityMode::Resumable,
        ),
        (
            SubmissionOperationKind::CompensateProvisional,
            SubmissionFinalityMode::Compensable,
        ),
        (
            SubmissionOperationKind::FinalizeProvisional,
            SubmissionFinalityMode::Compensable,
        ),
    ];

    // Act
    let mut results = Vec::with_capacity(ops.len());
    for (op, finality) in ops {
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
        let payload = build_submission_port_payload(SubmissionPortPayloadOverrides::default());
        let err = poll_ready(call_submission(&deps, call_params, payload))
            .expect_err("Fresh must be refused for non-SubmitIntent operation");
        results.push(err);
    }

    // Assert
    for err in results {
        let expected_err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SignedIntent,
                },
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            },
        });
        let expected_intent =
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
        assert_eq!(err, expected_err);
        assert_eq!(err.into_unconsumed_signed_intent(), Some(expected_intent));
    }
    assert_eq!(adapter.invocation_count(), 0);
} // call_submission_refuses_fresh_envelope_on_non_submit_operations

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CALL-FRESH-SLOT-FORM-MISMATCH
/// Contract: call_submission checks Fresh slot form descriptors in deterministic slot order (SignedIntent, TlsProfile, SponsorshipEnvelope, QuotaAllowance) ahead of port dispatch and returns the move-only SignedIntentProduct intact on every mismatch.
/// Arrange: a Sponsored Paymaster Base plan expecting EvmEip712, PinnedMlDsa87Channel, Some(BaseErc4337Paymaster), and Some(AllowedActions), plus four mismatched Fresh payloads exercising each slot in order.
/// Act: invoke call_submission for each mismatched Fresh payload.
/// Assert: each fails ahead of dispatch (zero adapter invocations), equals its whole expected SubmissionError, and recovers the exact constant-time-equal SignedIntentProduct by value.
#[test]
fn call_submission_refuses_fresh_slot_form_mismatches_in_deterministic_order() {
    // Arrange
    let decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Paymaster),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            ..Default::default()
        },
    );
    let adapter = TestSubmissionAdapter::new(decl, TestAdapterBehavior::Conforming);
    let port: &dyn ISubmissionPort = &adapter;
    let deps = build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::Paymaster, port)]),
        SubmissionCallDepsOverrides,
    );
    let call_params = build_submission_call_params(SubmissionCallParamsOverrides {
        identifier: Some(SubmissionIdentifier::Paymaster),
        plan_params: Some(build_submission_plan_parameters(
            SubmissionPlanParametersConstructorParamsOverrides {
                funding_mode: Some(SubmissionFundingMode::Sponsored),
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                sponsorship_envelope_form: Some(Some(
                    SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                )),
                quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::AllowedActions)),
                tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                ..Default::default()
            },
        )),
    });

    let bad_intent_expected = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: None,
    });
    let payload_bad_intent = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::Fresh(
            build_submission_fresh_input(SubmissionFreshInputOverrides {
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: None,
                    },
                )),
                tls_profile: Some(build_tls_profile_descriptor(
                    TlsProfileDescriptorConstructorParamsOverrides {
                        form_descriptor: Some(
                            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                        ),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let valid_intent_tls =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let valid_intent_sponsorship =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let valid_intent_quota =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let payload_bad_tls = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::Fresh(
            build_submission_fresh_input(SubmissionFreshInputOverrides {
                tls_profile: Some(build_tls_profile_descriptor(
                    TlsProfileDescriptorConstructorParamsOverrides {
                        form_descriptor: Some(
                            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                        ),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let payload_bad_sponsorship = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::Fresh(
            build_submission_fresh_input(SubmissionFreshInputOverrides {
                sponsorship_envelope: Some(None),
                quota_allowance: Some(Some(build_quota_allowance(
                    QuotaAllowanceConstructorParamsOverrides {
                        form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
                        view: None,
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let payload_bad_quota = build_submission_port_payload(SubmissionPortPayloadOverrides {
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
                quota_allowance: Some(Some(build_quota_allowance(
                    QuotaAllowanceConstructorParamsOverrides {
                        form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                        view: None,
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let expected_intent_err =
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::Paymaster),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SignedIntent,
                },
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: None,
                    },
                )),
            },
        });
    let expected_tls_err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::PreEffect {
            disposition: PreEffectSubmissionDisposition::ValueRefusal,
            identifier: Some(SubmissionIdentifier::Paymaster),
            detail: PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            unconsumed_signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )),
        },
    });
    let expected_sponsorship_err =
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::Paymaster),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                },
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            },
        });
    let expected_quota_err =
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::Paymaster),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::QuotaAllowance,
                },
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            },
        });

    // Act
    let err_intent = poll_ready(call_submission(
        &deps,
        call_params.clone(),
        payload_bad_intent,
    ))
    .expect_err("signed_intent form mismatch must fail");
    let err_tls = poll_ready(call_submission(&deps, call_params.clone(), payload_bad_tls))
        .expect_err("tls_profile form mismatch must fail");
    let err_sponsorship = poll_ready(call_submission(
        &deps,
        call_params.clone(),
        payload_bad_sponsorship,
    ))
    .expect_err("sponsorship_envelope form mismatch must fail");
    let err_quota = poll_ready(call_submission(&deps, call_params, payload_bad_quota))
        .expect_err("quota_allowance form mismatch must fail");

    // Assert
    assert_eq!(adapter.invocation_count(), 0);
    assert_eq!(err_intent, expected_intent_err);
    assert_eq!(
        err_intent.into_unconsumed_signed_intent(),
        Some(bad_intent_expected)
    );
    assert_eq!(err_tls, expected_tls_err);
    assert_eq!(
        err_tls.into_unconsumed_signed_intent(),
        Some(valid_intent_tls)
    );
    assert_eq!(err_sponsorship, expected_sponsorship_err);
    assert_eq!(
        err_sponsorship.into_unconsumed_signed_intent(),
        Some(valid_intent_sponsorship)
    );
    assert_eq!(err_quota, expected_quota_err);
    assert_eq!(
        err_quota.into_unconsumed_signed_intent(),
        Some(valid_intent_quota)
    );
} // call_submission_refuses_fresh_slot_form_mismatches_in_deterministic_order

/// Covers: LC-13@v3, XA-11@v2, X33@v3, BRANCH-CALL-RESUME-HEADER-MISMATCH
/// Contract: call_submission checks ResumeByKey tls_profile form descriptor then deduplication_key.chain_id against plan_params ahead of dispatch, refusing mismatches with whole ValueRefusal SubmissionError and unconsumed_signed_intent None.
/// Arrange: a bound SelfFunded Base QueryReceipt plan plus two ResumeByKey payloads: one with mismatched WebPkiBrowserEndpoint TLS profile and one with mismatched ChainPq deduplication key chain ID.
/// Act: invoke call_submission for both ResumeByKey payloads.
/// Assert: both fail with zero adapter invocations, equal their whole expected SubmissionError values, and return None unconsumed_signed_intent.
#[test]
fn call_submission_refuses_resume_by_key_header_mismatches() {
    // Arrange
    let decl = build_submission_member_declaration(Default::default());
    let adapter = TestSubmissionAdapter::new(decl, TestAdapterBehavior::Conforming);
    let port: &dyn ISubmissionPort = &adapter;
    let deps = build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::SelfFunded, port)]),
        SubmissionCallDepsOverrides,
    );
    let call_params = build_submission_call_params(SubmissionCallParamsOverrides {
        identifier: Some(SubmissionIdentifier::SelfFunded),
        plan_params: Some(build_submission_plan_parameters(
            SubmissionPlanParametersConstructorParamsOverrides {
                operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                finality_mode: Some(SubmissionFinalityMode::Resumable),
                tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                ..Default::default()
            },
        )),
    });
    let bad_tls_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::ResumeByKey(
            build_submission_keyed_request(SubmissionKeyedRequestOverrides {
                tls_profile: Some(build_tls_profile_descriptor(
                    TlsProfileDescriptorConstructorParamsOverrides {
                        form_descriptor: Some(
                            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                        ),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let bad_chain_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::ResumeByKey(
            build_submission_keyed_request(SubmissionKeyedRequestOverrides {
                deduplication_key: Some(build_submission_deduplication_key(
                    SubmissionDeduplicationKeyConstructorParamsOverrides {
                        chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::ChainPq),
                                chain_id: Some(512_001),
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let expected_tls_err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::PreEffect {
            disposition: PreEffectSubmissionDisposition::ValueRefusal,
            identifier: Some(SubmissionIdentifier::SelfFunded),
            detail: PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            unconsumed_signed_intent: None,
        },
    });
    let expected_chain_err =
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SignedIntent,
                },
                unconsumed_signed_intent: None,
            },
        });

    // Act
    let tls_err = poll_ready(call_submission(&deps, call_params.clone(), bad_tls_payload))
        .expect_err("ResumeByKey TLS mismatch must fail");
    let chain_err = poll_ready(call_submission(&deps, call_params, bad_chain_payload))
        .expect_err("ResumeByKey chain mismatch must fail");

    // Assert
    assert_eq!(adapter.invocation_count(), 0);
    assert_eq!(tls_err, expected_tls_err);
    assert_eq!(tls_err.into_unconsumed_signed_intent(), None);

    assert_eq!(chain_err, expected_chain_err);
    assert_eq!(chain_err.into_unconsumed_signed_intent(), None);
} // call_submission_refuses_resume_by_key_header_mismatches
