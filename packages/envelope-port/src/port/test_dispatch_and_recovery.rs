//! Shared yield-once `Send` future poll harness and deterministic four-operation [`IEnvelopePort`] test concrete for [`super`] dynamic-dispatch and single-use recovery unit tests.

#![allow(clippy::expect_used)]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyView,
    MlKem1024PairwisePublicKeyViewOverrides, MlweT1PopStatementViewOverrides,
    PopStatementFormDescriptor, PopStatementProduct, PopStatementProductConstructorParamsOverrides,
    PopStatementProductReceiptParams, PopStatementView, build_envelope_public_key_product,
    build_ml_kem_1024_pairwise_public_key_view, build_mlwe_t1_pop_statement_view,
    build_pop_statement_product,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation,
    VerifiedPopFormDescriptor,
};
use crate::error::{
    EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause, EnvelopeErrorConstructorParams,
    EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail, EnvelopeSlotFormDescriptor,
    EnvelopeUnconsumedSingleUseInputs, SampleEnvelopeMemberErrorOverrides,
    build_sample_envelope_member_error,
};

use super::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation,
    EnvelopeGenerateKeysOutput, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
    EnvelopeGenerateKeysPlanParams, EnvelopeUnwrapCallFuture, EnvelopeUnwrapInvocation,
    EnvelopeUnwrapParams, EnvelopeUnwrapPayload, EnvelopeVerifyPopCallFuture,
    EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation, EnvelopeVerifyPopOutput,
    EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload, EnvelopeVerifyPopPlanParams,
    EnvelopeWrapCallFuture, EnvelopeWrapInvocation, EnvelopeWrapParams, EnvelopeWrapPayload,
    IEnvelopePort, PairwiseGenerateKeysOutputOverrides, PairwiseVerifyPopInput,
    PairwiseVerifyPopOutput, RecipientGenerateKeysOutputOverrides, RecipientVerifyPopInput,
    RecipientVerifyPopOutput, build_pairwise_generate_keys_output,
    build_recipient_generate_keys_output,
};

struct YieldOnceFuture<T> {
    yielded_once: bool,
    outcome: Option<T>,
}

impl<T> YieldOnceFuture<T> {
    const fn new(outcome: T) -> Self {
        Self {
            yielded_once: false,
            outcome: Some(outcome),
        }
    }
}

impl<T: Unpin> Future for YieldOnceFuture<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !self.yielded_once {
            self.yielded_once = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(
            self.outcome
                .take()
                .expect("YieldOnceFuture polled after completion"),
        )
    }
}

pub(super) fn assert_send_future_and_poll_two_step<T: Send>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    let first_poll = future.as_mut().poll(&mut cx);
    assert!(
        matches!(first_poll, Poll::Pending),
        "expected first poll to suspend as Poll::Pending"
    );
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("expected second poll to resolve as Poll::Ready"),
    }
}

enum ExpectedPopBinding<'a> {
    Recipient(&'a RecipientVerifyPopInput),
    Pairwise(&'a PairwiseVerifyPopInput),
}

pub(super) struct DeterministicTestEnvelopePort {
    pub(super) member: EnvelopeIdentifier,
    pub(super) inject_pre_commit_member_failure_on_wrap: bool,
}

impl DeterministicTestEnvelopePort {
    pub(super) const fn new(member: EnvelopeIdentifier) -> Self {
        Self {
            member,
            inject_pre_commit_member_failure_on_wrap: false,
        }
    }

    pub(super) const fn with_pre_commit_wrap_failure(member: EnvelopeIdentifier) -> Self {
        Self {
            member,
            inject_pre_commit_member_failure_on_wrap: true,
        }
    }

    fn yield_once<'a, T: Unpin + Send + 'a>(
        outcome: Result<T, Box<EnvelopeError>>,
    ) -> Pin<Box<dyn Future<Output = Result<T, EnvelopeError>> + Send + 'a>> {
        Box::pin(YieldOnceFuture::new(outcome.map_err(|err| *err)))
    }

    pub(super) fn receipt_refusal(
        reason: EnvelopeReceiptRefusalReason,
        unconsumed: EnvelopeUnconsumedSingleUseInputs,
    ) -> Box<EnvelopeError> {
        Box::new(
            EnvelopeError::try_new(EnvelopeErrorConstructorParams {
                disposition: EnvelopeDisposition::ValueRefusal,
                cause: EnvelopeErrorCause::RefusalDetail(
                    EnvelopeRefusalDetail::ReceiptFormRefusal { reason },
                ),
                unconsumed_single_use_inputs: unconsumed,
            })
            .expect("receipt refusal parameters satisfy EnvelopeError invariants"),
        )
    }

    fn resume_refusal(operation: EnvelopeOperation) -> Box<EnvelopeError> {
        Self::receipt_refusal(
            EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation },
            EnvelopeUnconsumedSingleUseInputs::empty(),
        )
    }

    pub(super) fn member_refusal(
        &self,
        operation: EnvelopeOperation,
        unconsumed: EnvelopeUnconsumedSingleUseInputs,
    ) -> Box<EnvelopeError> {
        Box::new(
            EnvelopeError::try_new(EnvelopeErrorConstructorParams {
                disposition: EnvelopeDisposition::ValueRefusal,
                cause: EnvelopeErrorCause::from_member_error(build_sample_envelope_member_error(
                    SampleEnvelopeMemberErrorOverrides {
                        member: Some(self.member),
                        operation: Some(operation),
                    },
                )),
                unconsumed_single_use_inputs: unconsumed,
            })
            .expect("member refusal parameters satisfy EnvelopeError invariants"),
        )
    }

    fn role_mismatch(
        &self,
        expected_role: EnvelopeChannelRole,
        received_role: EnvelopeChannelRole,
        unconsumed: EnvelopeUnconsumedSingleUseInputs,
    ) -> Box<EnvelopeError> {
        Self::receipt_refusal(
            EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
                member: self.member,
                expected_role,
                received_role,
            },
            unconsumed,
        )
    }

    pub(super) fn expected_recipient_mismatch(
        &self,
        unconsumed: EnvelopeUnconsumedSingleUseInputs,
    ) -> Box<EnvelopeError> {
        self.role_mismatch(
            EnvelopeChannelRole::RecipientDelivery,
            EnvelopeChannelRole::PairwiseDevicePairing,
            unconsumed,
        )
    }

    pub(super) fn expected_pairwise_mismatch(
        &self,
        unconsumed: EnvelopeUnconsumedSingleUseInputs,
    ) -> Box<EnvelopeError> {
        self.role_mismatch(
            EnvelopeChannelRole::PairwiseDevicePairing,
            EnvelopeChannelRole::RecipientDelivery,
            unconsumed,
        )
    }

    fn validate_keygen_seed(seed_form: SecretFormDescriptor) -> Result<(), Box<EnvelopeError>> {
        if seed_form.material_kind() == SecretMaterialKind::HolderSeed {
            return Err(Self::receipt_refusal(
                EnvelopeReceiptRefusalReason::SlotFormMismatch {
                    expected_slot: EnvelopeInputSlot::KeyGenerationSeed,
                    received_form: EnvelopeSlotFormDescriptor::Secret(seed_form),
                    violated_relation: None,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ));
        }
        Ok(())
    }

    fn eval_fresh_generate_keys(
        &self,
        plan_params: EnvelopeGenerateKeysPlanParams,
        input: EnvelopeGenerateKeysInput,
    ) -> Result<EnvelopeGenerateKeysOutput, Box<EnvelopeError>> {
        match (plan_params, input) {
            (
                EnvelopeGenerateKeysPlanParams::RecipientDelivery(_plan),
                EnvelopeGenerateKeysInput::RecipientDelivery(rec_in),
            ) => {
                Self::validate_keygen_seed(rec_in.key_generation_seed.form_descriptor())?;
                let registration_pop =
                    build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                        form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
                        view: Some(PopStatementView::MlweCat5T1ShortKeyPop(
                            build_mlwe_t1_pop_statement_view(MlweT1PopStatementViewOverrides {
                                suite_id: Some(rec_in.compatibility_suite),
                                recipient_principal: Some(rec_in.recipient_principal),
                                signer_key_commitment: Some(rec_in.signer_key_commitment),
                                ..MlweT1PopStatementViewOverrides::default()
                            }),
                        )),
                    });
                Ok(EnvelopeGenerateKeysOutput::RecipientDelivery(
                    build_recipient_generate_keys_output(RecipientGenerateKeysOutputOverrides {
                        registration_pop: Some(registration_pop),
                        ..RecipientGenerateKeysOutputOverrides::default()
                    }),
                ))
            }
            (
                EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(_plan),
                EnvelopeGenerateKeysInput::PairwiseDevicePairing(pair_in),
            ) => {
                Self::validate_keygen_seed(pair_in.key_generation_seed.form_descriptor())?;
                let generated_public_key = build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                        ),
                        view: Some(EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                            build_ml_kem_1024_pairwise_public_key_view(
                                MlKem1024PairwisePublicKeyViewOverrides {
                                    reader_pq_key_commitment: Some(pair_in.reader_pq_anchor),
                                    encapsulation_key_ek: None,
                                },
                            ),
                        )),
                    },
                );
                Ok(EnvelopeGenerateKeysOutput::PairwiseDevicePairing(
                    build_pairwise_generate_keys_output(PairwiseGenerateKeysOutputOverrides {
                        generated_public_key: Some(generated_public_key),
                        generated_secret_key: None,
                    }),
                ))
            }
            (
                EnvelopeGenerateKeysPlanParams::RecipientDelivery(_),
                EnvelopeGenerateKeysInput::PairwiseDevicePairing(_),
            ) => Err(self.expected_recipient_mismatch(EnvelopeUnconsumedSingleUseInputs::empty())),
            (
                EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(_),
                EnvelopeGenerateKeysInput::RecipientDelivery(_),
            ) => Err(self.expected_pairwise_mismatch(EnvelopeUnconsumedSingleUseInputs::empty())),
        }
    }

    fn verify_pop_binding(
        &self,
        pop_statement: &PopStatementProduct,
        accepted_form: PopStatementFormDescriptor,
        expected: ExpectedPopBinding<'_>,
    ) -> Result<(), Box<EnvelopeError>> {
        let decoded = pop_statement
            .decode_receipt(PopStatementProductReceiptParams { accepted_form })
            .map_err(|_| {
                self.member_refusal(
                    EnvelopeOperation::VerifyPop,
                    EnvelopeUnconsumedSingleUseInputs::empty(),
                )
            })?;
        match (expected, decoded) {
            (
                ExpectedPopBinding::Recipient(rec_in),
                PopStatementView::MlweCat5T1ShortKeyPop(view),
            ) if view.suite_id == rec_in.compatibility_suite
                && view.recipient_principal == rec_in.recipient_principal
                && view.signer_key_commitment == rec_in.signer_key_commitment =>
            {
                Ok(())
            }
            (
                ExpectedPopBinding::Pairwise(pair_in),
                PopStatementView::MlKem1024PairwiseDeviceBinding(view),
            ) if view.reader_pq_key_commitment == pair_in.reader_pq_anchor => Ok(()),
            (
                ExpectedPopBinding::Recipient(_) | ExpectedPopBinding::Pairwise(_),
                PopStatementView::MlweCat5T1ShortKeyPop(_)
                | PopStatementView::MlweCat3T1ShortKeyPop(_)
                | PopStatementView::SchnorrBls12_381Pop(_)
                | PopStatementView::SchnorrBn254Pop(_)
                | PopStatementView::AlternativeDDualPop(_)
                | PopStatementView::MlKem1024PairwiseDeviceBinding(_)
                | PopStatementView::MlKem1024P384PairwiseDeviceBinding(_),
            ) => Err(self.member_refusal(
                EnvelopeOperation::VerifyPop,
                EnvelopeUnconsumedSingleUseInputs::empty(),
            )),
        }
    }

    fn eval_fresh_verify_pop(
        &self,
        plan_params: EnvelopeVerifyPopPlanParams,
        input: EnvelopeVerifyPopInput,
    ) -> Result<EnvelopeVerifyPopOutput, Box<EnvelopeError>> {
        match (plan_params, input) {
            (
                EnvelopeVerifyPopPlanParams::RecipientDelivery(plan),
                EnvelopeVerifyPopInput::RecipientDelivery(rec_in),
            ) => {
                self.verify_pop_binding(
                    &rec_in.pop_statement,
                    PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                    ExpectedPopBinding::Recipient(&rec_in),
                )?;
                Ok(EnvelopeVerifyPopOutput::RecipientDelivery(
                    RecipientVerifyPopOutput {
                        verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                            algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                            principal_form: rec_in.recipient_principal.form_descriptor(),
                            signer_commitment_form: plan.signer_commitment_form,
                        },
                        recipient_public_key: rec_in.recipient_public_key,
                        compatibility_suite: rec_in.compatibility_suite,
                        recipient_principal: rec_in.recipient_principal,
                        signer_key_commitment: rec_in.signer_key_commitment,
                    },
                ))
            }
            (
                EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(plan),
                EnvelopeVerifyPopInput::PairwiseDevicePairing(pair_in),
            ) => {
                self.verify_pop_binding(
                    &pair_in.pop_statement,
                    PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                    ExpectedPopBinding::Pairwise(&pair_in),
                )?;
                Ok(EnvelopeVerifyPopOutput::PairwiseDevicePairing(
                    PairwiseVerifyPopOutput {
                        verified_pop_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                            hpke_kem_id: plan.hpke_kem_id,
                            reader_anchor_form: pair_in.reader_pq_anchor.form_descriptor(),
                        },
                        recipient_public_key: pair_in.recipient_public_key,
                        reader_pq_anchor: pair_in.reader_pq_anchor,
                    },
                ))
            }
            (
                EnvelopeVerifyPopPlanParams::RecipientDelivery(_),
                EnvelopeVerifyPopInput::PairwiseDevicePairing(_),
            ) => Err(self.expected_recipient_mismatch(EnvelopeUnconsumedSingleUseInputs::empty())),
            (
                EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(_),
                EnvelopeVerifyPopInput::RecipientDelivery(_),
            ) => Err(self.expected_pairwise_mismatch(EnvelopeUnconsumedSingleUseInputs::empty())),
        }
    }
}

impl IEnvelopePort for DeterministicTestEnvelopePort {
    fn generate_keys<'a>(
        &'a self,
        params: EnvelopeGenerateKeysParams,
        payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        let outcome = match payload.invocation {
            EnvelopeGenerateKeysInvocation::ResumeByKey => {
                Err(Self::resume_refusal(EnvelopeOperation::GenerateKeys))
            }
            EnvelopeGenerateKeysInvocation::Fresh(input) => {
                self.eval_fresh_generate_keys(params.plan_params, input)
            }
        };
        Self::yield_once(outcome)
    }

    fn verify_pop<'a>(
        &'a self,
        params: EnvelopeVerifyPopParams,
        payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        let outcome = match payload.invocation {
            EnvelopeVerifyPopInvocation::ResumeByKey => {
                Err(Self::resume_refusal(EnvelopeOperation::VerifyPop))
            }
            EnvelopeVerifyPopInvocation::Fresh(input) => {
                self.eval_fresh_verify_pop(params.plan_params, input)
            }
        };
        Self::yield_once(outcome)
    }

    fn wrap<'a>(
        &'a self,
        params: EnvelopeWrapParams,
        payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        let outcome = match payload.invocation {
            EnvelopeWrapInvocation::ResumeByKey => {
                Err(Self::resume_refusal(EnvelopeOperation::Wrap))
            }
            EnvelopeWrapInvocation::Fresh(boxed_input) => {
                self.eval_fresh_wrap(params.plan_params, *boxed_input)
            }
        };
        Self::yield_once(outcome)
    }

    fn unwrap<'a>(
        &'a self,
        params: EnvelopeUnwrapParams,
        payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        let outcome = match payload.invocation {
            EnvelopeUnwrapInvocation::ResumeByKey => {
                Err(Self::resume_refusal(EnvelopeOperation::Unwrap))
            }
            EnvelopeUnwrapInvocation::Fresh(input) => {
                self.eval_fresh_unwrap(params.plan_params, input)
            }
        };
        Self::yield_once(outcome)
    }
}
