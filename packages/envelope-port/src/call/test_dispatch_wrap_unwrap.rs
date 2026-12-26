//! Unit tests for [`call_envelope`] `Wrap` and `Unwrap` dispatch across `RecipientDelivery` and `PairwiseDevicePairing`, `ResumeByKey` refusal propagation, and single-use `WrapCoinsProduct` move recovery on member errors.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeOperation, EnvelopeStagePlanParams,
    PairwiseUnwrapPlanParamsOverrides, PairwiseWrapPlanParamsOverrides,
    RecipientUnwrapPlanParamsOverrides, RecipientWrapPlanParamsOverrides,
    build_pairwise_unwrap_plan_params, build_pairwise_wrap_plan_params,
    build_recipient_unwrap_plan_params, build_recipient_wrap_plan_params,
};
use crate::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs, SampleEnvelopeMemberError,
    SampleEnvelopeMemberErrorOverrides, build_sample_envelope_member_error,
};
use crate::port::{
    EnvelopeUnwrapInput, EnvelopeUnwrapOutput, EnvelopeWrapInput, EnvelopeWrapOutput,
    PairwiseUnwrapInputOverrides, PairwiseUnwrapOutputOverrides, PairwiseWrapInputOverrides,
    RecipientUnwrapInputOverrides, RecipientUnwrapOutputOverrides, RecipientWrapInputOverrides,
    build_pairwise_unwrap_input, build_pairwise_unwrap_output, build_pairwise_wrap_input,
    build_recipient_unwrap_input, build_recipient_unwrap_output, build_recipient_wrap_input,
};

use super::mock_runner_common::poll_call_future_bounded;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    EnvelopeCallDepsOverrides, EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeCallOutput,
    EnvelopeCallParamsOverrides, EnvelopeCallPayloadOverrides, EnvelopeMemberMap,
    build_envelope_call_deps, build_envelope_call_params, build_envelope_call_payload,
    call_envelope,
};

/// Covers: CR-04@v3, IW-05@v3, BRANCH-CALL-DISPATCH-WRAP@v3, BRANCH-CALL-DISPATCH-UNWRAP@v3
/// Contract: call_envelope dispatches Wrap (moving uncloned WrapCoinsProduct) and Unwrap across RecipientDelivery and PairwiseDevicePairing for Fresh and ResumeByKey invocations, wrapping Ok outputs in EnvelopeCallOutput::{Wrap, Unwrap} and surfacing Err(EnvelopeError) with intact opaque member sources and unconsumed WrapCoinsProduct move recovery.
/// Arrange: compliant and failing MlweCat5 and MlKem1024 member maps paired with Fresh RecipientDelivery, Fresh PairwiseDevicePairing, and ResumeByKey payloads for Wrap and Unwrap.
/// Act: poll call_envelope across recipient and pairwise Fresh calls, ResumeByKey calls, and member-error calls for Wrap and Unwrap.
/// Assert: Fresh Wrap commits single-use WrapCoinsProduct under OutputEmission with AssetScope/Unscoped receipts, failing Wrap recovers unconsumed WrapCoinsProduct by move alongside downcastable SampleEnvelopeMemberError, Fresh Unwrap emits the exact built recipient credential and pairwise synced secrets outputs, failing Unwrap propagates downcastable SampleEnvelopeMemberError, and ResumeByKey propagates UnsupportedKeyOnlyResume.
#[test]
fn call_envelope_dispatches_wrap_and_unwrap_across_roles_and_recovers_wrap_coins_on_member_error() {
    // Arrange
    let mut compliant_members = EnvelopeMemberMap::new();
    compliant_members.insert(
        EnvelopeIdentifier::MlweCat5,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::MlweCat5,
            TestPortFaultMode::Compliant,
        ),
    );
    compliant_members.insert(
        EnvelopeIdentifier::MlKem1024,
        TestConcreteEnvelopePort::new_handle(
            EnvelopeIdentifier::MlKem1024,
            TestPortFaultMode::Compliant,
        ),
    );
    let compliant_deps = build_envelope_call_deps(EnvelopeCallDepsOverrides {
        members: Some(compliant_members),
    });
    let failing_deps = TestConcreteEnvelopePort::build_deps_for(
        EnvelopeIdentifier::MlweCat5,
        TestPortFaultMode::FailAcceptedCall,
    );

    let rec_wrap_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlweCat5),
        plan_params: Some(EnvelopeStagePlanParams::RecipientWrap(
            build_recipient_wrap_plan_params(RecipientWrapPlanParamsOverrides::default()),
        )),
    });
    let rec_wrap_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::RecipientDelivery(
                build_recipient_wrap_input(RecipientWrapInputOverrides::default()),
            ))),
        ))),
    });
    let pw_wrap_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
            build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides::default()),
        )),
    });
    let pw_wrap_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
                build_pairwise_wrap_input(PairwiseWrapInputOverrides::default()),
            ))),
        ))),
    });

    let rec_unwrap_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlweCat5),
        plan_params: Some(EnvelopeStagePlanParams::RecipientUnwrap(
            build_recipient_unwrap_plan_params(RecipientUnwrapPlanParamsOverrides::default()),
        )),
    });
    let rec_unwrap_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
                build_recipient_unwrap_input(RecipientUnwrapInputOverrides::default()),
            )),
        ))),
    });
    let pw_unwrap_params = build_envelope_call_params(EnvelopeCallParamsOverrides {
        identifier: Some(EnvelopeIdentifier::MlKem1024),
        plan_params: Some(EnvelopeStagePlanParams::PairwiseUnwrap(
            build_pairwise_unwrap_plan_params(PairwiseUnwrapPlanParamsOverrides::default()),
        )),
    });
    let pw_unwrap_payload = build_envelope_call_payload(EnvelopeCallPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
            EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(
                build_pairwise_unwrap_input(PairwiseUnwrapInputOverrides::default()),
            )),
        ))),
    });

    // Act
    let rec_wrap_out = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        rec_wrap_params,
        rec_wrap_payload,
    ))
    .expect("ready")
    .expect("recipient wrap succeeds");
    let pw_wrap_out = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        pw_wrap_params,
        pw_wrap_payload,
    ))
    .expect("ready")
    .expect("pairwise wrap succeeds");
    let wrap_resume_err = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        rec_wrap_params,
        build_envelope_call_payload(EnvelopeCallPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeCallInvocation::ResumeByKey),
        }),
    ))
    .expect("ready")
    .expect_err("wrap ResumeByKey refused");
    let wrap_member_err = poll_call_future_bounded(call_envelope(
        &failing_deps,
        rec_wrap_params,
        build_envelope_call_payload(EnvelopeCallPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
                EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::RecipientDelivery(
                    build_recipient_wrap_input(RecipientWrapInputOverrides::default()),
                ))),
            ))),
        }),
    ))
    .expect("ready")
    .expect_err("wrap member error propagated");

    let rec_unwrap_out = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        rec_unwrap_params,
        rec_unwrap_payload,
    ))
    .expect("ready")
    .expect("recipient unwrap succeeds");
    let pw_unwrap_out = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        pw_unwrap_params,
        pw_unwrap_payload,
    ))
    .expect("ready")
    .expect("pairwise unwrap succeeds");
    let unwrap_resume_err = poll_call_future_bounded(call_envelope(
        &compliant_deps,
        rec_unwrap_params,
        build_envelope_call_payload(EnvelopeCallPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeCallInvocation::ResumeByKey),
        }),
    ))
    .expect("ready")
    .expect_err("unwrap ResumeByKey refused");
    let unwrap_member_err = poll_call_future_bounded(call_envelope(
        &failing_deps,
        rec_unwrap_params,
        build_envelope_call_payload(EnvelopeCallPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeCallInvocation::Fresh(Box::new(
                EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
                    build_recipient_unwrap_input(RecipientUnwrapInputOverrides::default()),
                )),
            ))),
        }),
    ))
    .expect("ready")
    .expect_err("unwrap member error propagated");

    // Assert
    if let EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::RecipientDelivery(rw)) = rec_wrap_out {
        assert_eq!(
            rw.wrapped_envelope.form_descriptor(),
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
        );
        assert_eq!(
            rw.wrap_coins_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            rw.wrap_coins_commit_receipt.form_descriptor.scope(),
            SingleUseScope::AssetScope
        );
    } else {
        panic!("expected RecipientDelivery Wrap output");
    }
    if let EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::PairwiseDevicePairing(pw)) = pw_wrap_out {
        assert_eq!(
            pw.wrapped_envelope.form_descriptor(),
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        );
        assert_eq!(
            pw.wrap_coins_commit_receipt.form_descriptor.scope(),
            SingleUseScope::Unscoped
        );
    } else {
        panic!("expected PairwiseDevicePairing Wrap output");
    }
    assert_eq!(
        wrap_resume_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Wrap,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    let expected_wrap_sample =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlweCat5),
            operation: Some(EnvelopeOperation::Wrap),
        });
    assert_eq!(
        wrap_member_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(
                expected_wrap_sample.clone()
            )),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
                build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                    view: None,
                })
            ),
        })
    );
    assert_eq!(
        wrap_member_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_wrap_sample)
    );
    assert_eq!(
        wrap_member_err.into_unconsumed_wrap_coins(),
        Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            }
        ))
    );

    assert_eq!(
        rec_unwrap_out,
        EnvelopeCallOutput::Unwrap(EnvelopeUnwrapOutput::RecipientDelivery(
            build_recipient_unwrap_output(RecipientUnwrapOutputOverrides::default()),
        ))
    );
    assert_eq!(
        pw_unwrap_out,
        EnvelopeCallOutput::Unwrap(EnvelopeUnwrapOutput::PairwiseDevicePairing(
            build_pairwise_unwrap_output(PairwiseUnwrapOutputOverrides::default()),
        ))
    );
    assert_eq!(
        unwrap_resume_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Unwrap,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    let expected_unwrap_sample =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlweCat5),
            operation: Some(EnvelopeOperation::Unwrap),
        });
    assert_eq!(
        unwrap_member_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(
                expected_unwrap_sample.clone()
            )),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        unwrap_member_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_unwrap_sample)
    );
} // call_envelope_dispatches_wrap_and_unwrap_across_roles_and_recovers_wrap_coins_on_member_error
