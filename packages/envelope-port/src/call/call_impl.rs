//! Secret-free [`std::fmt::Debug`] implementation for [`EnvelopeCallDeps`], borrow-only operation/role/input-form projections on [`EnvelopeCallInput`] and [`EnvelopeCallOutput`], and move-only single-use `WrapCoinsProduct` extractors (`CR-04`, `IW-05`).

use std::fmt;
use std::future::ready;

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeOperation,
    EnvelopeStagePlanParams, PairwiseGenerateKeysInputForms, PairwiseUnwrapInputForms,
    PairwiseVerifyPopInputForms, PairwiseWrapInputForms, RecipientGenerateKeysInputForms,
    RecipientUnwrapInputForms, RecipientVerifyPopInputForms, RecipientWrapInputForms,
};
use crate::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
};
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams,
    EnvelopeUnwrapInput, EnvelopeUnwrapInvocation, EnvelopeUnwrapOutput, EnvelopeUnwrapParams,
    EnvelopeUnwrapPayload, EnvelopeUnwrapPlanParams, EnvelopeVerifyPopInput,
    EnvelopeVerifyPopInvocation, EnvelopeVerifyPopOutput, EnvelopeVerifyPopParams,
    EnvelopeVerifyPopPayload, EnvelopeVerifyPopPlanParams, EnvelopeWrapInput,
    EnvelopeWrapInvocation, EnvelopeWrapOutput, EnvelopeWrapParams, EnvelopeWrapPayload,
    EnvelopeWrapPlanParams,
};

use super::interface::{
    EnvelopeCallDeps, EnvelopeCallFuture, EnvelopeCallInput, EnvelopeCallInvocation,
    EnvelopeCallOutput, EnvelopeCallPayload, EnvelopePortHandle,
};

impl fmt::Debug for EnvelopeCallDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(EnvelopeIdentifier::name)
            .collect();
        f.debug_struct("EnvelopeCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

impl EnvelopeCallInput {
    /// Projects the cohesive [`EnvelopeOperation`] selected by this input without consuming single-use custody.
    #[must_use]
    pub const fn operation(&self) -> EnvelopeOperation {
        match self {
            Self::GenerateKeys(_) => EnvelopeOperation::GenerateKeys,
            Self::VerifyPop(_) => EnvelopeOperation::VerifyPop,
            Self::Wrap(_) => EnvelopeOperation::Wrap,
            Self::Unwrap(_) => EnvelopeOperation::Unwrap,
        }
    }

    /// Projects the [`EnvelopeChannelRole`] (`RecipientDelivery` vs `PairwiseDevicePairing`) without consuming single-use custody.
    #[must_use]
    pub const fn channel_role(&self) -> EnvelopeChannelRole {
        match self {
            Self::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(_))
            | Self::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(_))
            | Self::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(_)) => {
                EnvelopeChannelRole::RecipientDelivery
            }
            Self::GenerateKeys(EnvelopeGenerateKeysInput::PairwiseDevicePairing(_))
            | Self::VerifyPop(EnvelopeVerifyPopInput::PairwiseDevicePairing(_))
            | Self::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(_)) => {
                EnvelopeChannelRole::PairwiseDevicePairing
            }
            Self::Wrap(boxed_wrap) => match &**boxed_wrap {
                EnvelopeWrapInput::RecipientDelivery(_) => EnvelopeChannelRole::RecipientDelivery,
                EnvelopeWrapInput::PairwiseDevicePairing(_) => {
                    EnvelopeChannelRole::PairwiseDevicePairing
                }
            },
        }
    }

    /// Borrows `.form_descriptor()` across every slot product or `SecretWrapper` to assemble [`EnvelopeInputForms`] without decoding payload bytes or consuming single-use `WrapCoinsProduct`.
    #[must_use]
    pub fn input_forms(&self) -> EnvelopeInputForms {
        match self {
            Self::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(input)) => {
                EnvelopeInputForms::RecipientGenerateKeys(RecipientGenerateKeysInputForms {
                    key_generation_seed_form: input.key_generation_seed.form_descriptor(),
                    compatibility_suite_form: input.compatibility_suite.form_descriptor(),
                    recipient_principal_form: input.recipient_principal.form_descriptor(),
                    signer_key_commitment_form: input.signer_key_commitment.form_descriptor(),
                })
            }
            Self::GenerateKeys(EnvelopeGenerateKeysInput::PairwiseDevicePairing(input)) => {
                EnvelopeInputForms::PairwiseGenerateKeys(PairwiseGenerateKeysInputForms {
                    key_generation_seed_form: input.key_generation_seed.form_descriptor(),
                    reader_pq_anchor_form: input.reader_pq_anchor.form_descriptor(),
                })
            }
            Self::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(input)) => {
                EnvelopeInputForms::RecipientVerifyPop(RecipientVerifyPopInputForms {
                    recipient_public_key_form: input.recipient_public_key.form_descriptor(),
                    pop_statement_form: input.pop_statement.form_descriptor(),
                    compatibility_suite_form: input.compatibility_suite.form_descriptor(),
                    recipient_principal_form: input.recipient_principal.form_descriptor(),
                    signer_key_commitment_form: input.signer_key_commitment.form_descriptor(),
                })
            }
            Self::VerifyPop(EnvelopeVerifyPopInput::PairwiseDevicePairing(input)) => {
                EnvelopeInputForms::PairwiseVerifyPop(PairwiseVerifyPopInputForms {
                    recipient_public_key_form: input.recipient_public_key.form_descriptor(),
                    pop_statement_form: input.pop_statement.form_descriptor(),
                    reader_pq_anchor_form: input.reader_pq_anchor.form_descriptor(),
                })
            }
            Self::Wrap(boxed_wrap) => match &**boxed_wrap {
                EnvelopeWrapInput::RecipientDelivery(input) => {
                    EnvelopeInputForms::RecipientWrap(RecipientWrapInputForms {
                        recipient_public_key_form: input.recipient_public_key.form_descriptor(),
                        parameter_set_digest_form: input.parameter_set_digest.form_descriptor(),
                        credential_payload_form: input.credential_payload.form_descriptor(),
                        wrap_coins_form: input.wrap_coins.form_descriptor(),
                    })
                }
                EnvelopeWrapInput::PairwiseDevicePairing(input) => {
                    EnvelopeInputForms::PairwiseWrap(PairwiseWrapInputForms {
                        recipient_public_key_form: input.recipient_public_key.form_descriptor(),
                        root_pq_anchor_form: input.root_pq_anchor.form_descriptor(),
                        reader_pq_anchor_form: input.reader_pq_anchor.form_descriptor(),
                        pairwise_secrets_form: input.pairwise_secrets_payload.form_descriptor(),
                        wrap_coins_form: input.wrap_coins.form_descriptor(),
                    })
                }
            },
            Self::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(input)) => {
                EnvelopeInputForms::RecipientUnwrap(RecipientUnwrapInputForms {
                    recipient_secret_key_form: input.recipient_secret_key.form_descriptor(),
                    recipient_public_key_form: input.recipient_public_key.form_descriptor(),
                    parameter_set_digest_form: input.parameter_set_digest.form_descriptor(),
                    wrapped_envelope_form: input.wrapped_envelope.form_descriptor(),
                })
            }
            Self::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(input)) => {
                EnvelopeInputForms::PairwiseUnwrap(PairwiseUnwrapInputForms {
                    recipient_secret_key_form: input.recipient_secret_key.form_descriptor(),
                    recipient_public_key_form: input.recipient_public_key.form_descriptor(),
                    root_pq_anchor_form: input.root_pq_anchor.form_descriptor(),
                    reader_pq_anchor_form: input.reader_pq_anchor.form_descriptor(),
                    wrapped_envelope_form: input.wrapped_envelope.form_descriptor(),
                })
            }
        }
    }

    /// Consumes `self` by value, moving single-use `WrapCoinsProduct` into [`EnvelopeUnconsumedSingleUseInputs::from_wrap_coins`] on `Wrap` and returning [`EnvelopeUnconsumedSingleUseInputs::empty`] on `GenerateKeys`, `VerifyPop`, and `Unwrap` (`CR-04`, `IW-05`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs {
        match self {
            Self::Wrap(boxed_wrap) => match *boxed_wrap {
                EnvelopeWrapInput::RecipientDelivery(input) => {
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(input.wrap_coins)
                }
                EnvelopeWrapInput::PairwiseDevicePairing(input) => {
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(input.wrap_coins)
                }
            },
            Self::GenerateKeys(_) | Self::VerifyPop(_) | Self::Unwrap(_) => {
                EnvelopeUnconsumedSingleUseInputs::empty()
            }
        }
    }
}

impl EnvelopeCallInvocation {
    /// Consumes `self` by value, recovering any unconsumed single-use `WrapCoinsProduct` from `Fresh(Wrap)` and returning [`EnvelopeUnconsumedSingleUseInputs::empty`] on non-single-use and `ResumeByKey` invocations (`CR-04`, `IW-05`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs {
        match self {
            Self::Fresh(boxed_input) => (*boxed_input).into_unconsumed_single_use_inputs(),
            Self::ResumeByKey => EnvelopeUnconsumedSingleUseInputs::empty(),
        }
    }
}

impl EnvelopeCallOutput {
    /// Projects the cohesive [`EnvelopeOperation`] that produced this output.
    #[must_use]
    pub const fn operation(&self) -> EnvelopeOperation {
        match self {
            Self::GenerateKeys(_) => EnvelopeOperation::GenerateKeys,
            Self::VerifyPop(_) => EnvelopeOperation::VerifyPop,
            Self::Wrap(_) => EnvelopeOperation::Wrap,
            Self::Unwrap(_) => EnvelopeOperation::Unwrap,
        }
    }

    /// Projects the [`EnvelopeChannelRole`] (`RecipientDelivery` vs `PairwiseDevicePairing`) of this output.
    #[must_use]
    pub const fn channel_role(&self) -> EnvelopeChannelRole {
        match self {
            Self::GenerateKeys(EnvelopeGenerateKeysOutput::RecipientDelivery(_))
            | Self::VerifyPop(EnvelopeVerifyPopOutput::RecipientDelivery(_))
            | Self::Wrap(EnvelopeWrapOutput::RecipientDelivery(_))
            | Self::Unwrap(EnvelopeUnwrapOutput::RecipientDelivery(_)) => {
                EnvelopeChannelRole::RecipientDelivery
            }
            Self::GenerateKeys(EnvelopeGenerateKeysOutput::PairwiseDevicePairing(_))
            | Self::VerifyPop(EnvelopeVerifyPopOutput::PairwiseDevicePairing(_))
            | Self::Wrap(EnvelopeWrapOutput::PairwiseDevicePairing(_))
            | Self::Unwrap(EnvelopeUnwrapOutput::PairwiseDevicePairing(_)) => {
                EnvelopeChannelRole::PairwiseDevicePairing
            }
        }
    }
}

fn operation_mismatch_future<'a>(
    expected_operation: EnvelopeOperation,
    input: EnvelopeCallInput,
) -> EnvelopeCallFuture<'a> {
    let received_operation = input.operation();
    let unconsumed_single_use_inputs = input.into_unconsumed_single_use_inputs();
    let error = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
        cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
            reason: EnvelopeReceiptRefusalReason::OperationMismatch {
                expected_operation,
                received_operation,
            },
        },
        unconsumed_single_use_inputs,
    });
    Box::pin(ready(Err(error)))
}

fn dispatch_generate_keys<'a>(
    member: &'a EnvelopePortHandle,
    plan_params: EnvelopeGenerateKeysPlanParams,
    payload: EnvelopeCallPayload,
) -> EnvelopeCallFuture<'a> {
    let idempotency_key = payload.idempotency_key;
    let port_params = EnvelopeGenerateKeysParams { plan_params };
    let invocation = match payload.invocation {
        EnvelopeCallInvocation::ResumeByKey => EnvelopeGenerateKeysInvocation::ResumeByKey,
        EnvelopeCallInvocation::Fresh(boxed_input) => match *boxed_input {
            EnvelopeCallInput::GenerateKeys(gen_input) => {
                EnvelopeGenerateKeysInvocation::Fresh(gen_input)
            }
            other @ (EnvelopeCallInput::VerifyPop(_)
            | EnvelopeCallInput::Wrap(_)
            | EnvelopeCallInput::Unwrap(_)) => {
                return operation_mismatch_future(EnvelopeOperation::GenerateKeys, other);
            }
        },
    };
    Box::pin(async move {
        member
            .generate_keys(
                port_params,
                EnvelopeGenerateKeysPayload {
                    idempotency_key,
                    invocation,
                },
            )
            .await
            .map(EnvelopeCallOutput::GenerateKeys)
    })
}

fn dispatch_verify_pop<'a>(
    member: &'a EnvelopePortHandle,
    plan_params: EnvelopeVerifyPopPlanParams,
    payload: EnvelopeCallPayload,
) -> EnvelopeCallFuture<'a> {
    let idempotency_key = payload.idempotency_key;
    let port_params = EnvelopeVerifyPopParams { plan_params };
    let invocation = match payload.invocation {
        EnvelopeCallInvocation::ResumeByKey => EnvelopeVerifyPopInvocation::ResumeByKey,
        EnvelopeCallInvocation::Fresh(boxed_input) => match *boxed_input {
            EnvelopeCallInput::VerifyPop(pop_input) => {
                EnvelopeVerifyPopInvocation::Fresh(pop_input)
            }
            other @ (EnvelopeCallInput::GenerateKeys(_)
            | EnvelopeCallInput::Wrap(_)
            | EnvelopeCallInput::Unwrap(_)) => {
                return operation_mismatch_future(EnvelopeOperation::VerifyPop, other);
            }
        },
    };
    Box::pin(async move {
        member
            .verify_pop(
                port_params,
                EnvelopeVerifyPopPayload {
                    idempotency_key,
                    invocation,
                },
            )
            .await
            .map(EnvelopeCallOutput::VerifyPop)
    })
}

fn dispatch_wrap<'a>(
    member: &'a EnvelopePortHandle,
    plan_params: EnvelopeWrapPlanParams,
    payload: EnvelopeCallPayload,
) -> EnvelopeCallFuture<'a> {
    let idempotency_key = payload.idempotency_key;
    let port_params = EnvelopeWrapParams { plan_params };
    let invocation = match payload.invocation {
        EnvelopeCallInvocation::ResumeByKey => EnvelopeWrapInvocation::ResumeByKey,
        EnvelopeCallInvocation::Fresh(boxed_input) => match *boxed_input {
            EnvelopeCallInput::Wrap(boxed_wrap_input) => {
                EnvelopeWrapInvocation::Fresh(boxed_wrap_input)
            }
            other @ (EnvelopeCallInput::GenerateKeys(_)
            | EnvelopeCallInput::VerifyPop(_)
            | EnvelopeCallInput::Unwrap(_)) => {
                return operation_mismatch_future(EnvelopeOperation::Wrap, other);
            }
        },
    };
    Box::pin(async move {
        member
            .wrap(
                port_params,
                EnvelopeWrapPayload {
                    idempotency_key,
                    invocation,
                },
            )
            .await
            .map(EnvelopeCallOutput::Wrap)
    })
}

fn dispatch_unwrap<'a>(
    member: &'a EnvelopePortHandle,
    plan_params: EnvelopeUnwrapPlanParams,
    payload: EnvelopeCallPayload,
) -> EnvelopeCallFuture<'a> {
    let idempotency_key = payload.idempotency_key;
    let port_params = EnvelopeUnwrapParams { plan_params };
    let invocation = match payload.invocation {
        EnvelopeCallInvocation::ResumeByKey => EnvelopeUnwrapInvocation::ResumeByKey,
        EnvelopeCallInvocation::Fresh(boxed_input) => match *boxed_input {
            EnvelopeCallInput::Unwrap(unwrap_input) => {
                EnvelopeUnwrapInvocation::Fresh(unwrap_input)
            }
            other @ (EnvelopeCallInput::GenerateKeys(_)
            | EnvelopeCallInput::VerifyPop(_)
            | EnvelopeCallInput::Wrap(_)) => {
                return operation_mismatch_future(EnvelopeOperation::Unwrap, other);
            }
        },
    };
    Box::pin(async move {
        member
            .unwrap(
                port_params,
                EnvelopeUnwrapPayload {
                    idempotency_key,
                    invocation,
                },
            )
            .await
            .map(EnvelopeCallOutput::Unwrap)
    })
}

pub(super) fn dispatch_envelope_member<'a>(
    member: &'a EnvelopePortHandle,
    plan_params: EnvelopeStagePlanParams,
    payload: EnvelopeCallPayload,
) -> EnvelopeCallFuture<'a> {
    match plan_params {
        EnvelopeStagePlanParams::RecipientGenerateKeys(plan) => dispatch_generate_keys(
            member,
            EnvelopeGenerateKeysPlanParams::RecipientDelivery(plan),
            payload,
        ),
        EnvelopeStagePlanParams::PairwiseGenerateKeys(plan) => dispatch_generate_keys(
            member,
            EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(plan),
            payload,
        ),
        EnvelopeStagePlanParams::RecipientVerifyPop(plan) => dispatch_verify_pop(
            member,
            EnvelopeVerifyPopPlanParams::RecipientDelivery(plan),
            payload,
        ),
        EnvelopeStagePlanParams::PairwiseVerifyPop(plan) => dispatch_verify_pop(
            member,
            EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(plan),
            payload,
        ),
        EnvelopeStagePlanParams::RecipientWrap(plan) => dispatch_wrap(
            member,
            EnvelopeWrapPlanParams::RecipientDelivery(plan),
            payload,
        ),
        EnvelopeStagePlanParams::PairwiseWrap(plan) => dispatch_wrap(
            member,
            EnvelopeWrapPlanParams::PairwiseDevicePairing(plan),
            payload,
        ),
        EnvelopeStagePlanParams::RecipientUnwrap(plan) => dispatch_unwrap(
            member,
            EnvelopeUnwrapPlanParams::RecipientDelivery(plan),
            payload,
        ),
        EnvelopeStagePlanParams::PairwiseUnwrap(plan) => dispatch_unwrap(
            member,
            EnvelopeUnwrapPlanParams::PairwiseDevicePairing(plan),
            payload,
        ),
    }
}
