//! `execute_verify_pop` helper for [`super::test_support_port::TestConcreteEnvelopePort`].

use std::future::{pending, ready};

use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProductReceiptParams, PopStatementProductReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParams,
};

use crate::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use crate::declaration::{
    EnvelopeOperation, EnvelopeOutputForms, EnvelopeStagePlanParams, PairwiseHpkeKemId,
    VerifiedPopFormDescriptor,
};
use crate::error::{EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs};
use crate::port::{
    EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation,
    EnvelopeVerifyPopOutput, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
    EnvelopeVerifyPopPlanParams, PairwiseVerifyPopOutput, RecipientVerifyPopOutput,
};

use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};

impl TestConcreteEnvelopePort {
    pub(super) fn execute_verify_pop<'a>(
        &'a self,
        params: EnvelopeVerifyPopParams,
        payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        if self.fault_mode == TestPortFaultMode::NeverResolve {
            return Box::pin(pending());
        }
        if self.fault_mode == TestPortFaultMode::FailAcceptedCall {
            return Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::VerifyPop)
            )));
        }
        let stage_plan = match params.plan_params {
            EnvelopeVerifyPopPlanParams::RecipientDelivery(p) => {
                EnvelopeStagePlanParams::RecipientVerifyPop(p)
            }
            EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(p) => {
                EnvelopeStagePlanParams::PairwiseVerifyPop(p)
            }
        };
        let EnvelopeVerifyPopInvocation::Fresh(pop_input) = payload.invocation else {
            return Box::pin(ready(Err(self.receipt_refusal_err(
                EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::VerifyPop,
                },
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ))));
        };

        let call_in = super::EnvelopeCallInput::VerifyPop(pop_input);
        let Ok(output_forms) = accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: stage_plan,
            },
            EnvelopeAcceptancePayload {
                input_forms: call_in.input_forms(),
            },
        ) else {
            return Box::pin(ready(Err(self.receipt_refusal_err(
                self.refusal_reason_for_plan(EnvelopeOperation::VerifyPop),
                EnvelopeUnconsumedSingleUseInputs::empty(),
            ))));
        };
        let super::EnvelopeCallInput::VerifyPop(pop_input) = call_in else {
            return Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::VerifyPop)
            )));
        };

        match (stage_plan, pop_input, output_forms) {
            (
                EnvelopeStagePlanParams::RecipientVerifyPop(plan),
                EnvelopeVerifyPopInput::RecipientDelivery(rec),
                EnvelopeOutputForms::RecipientVerifyPop(forms),
            ) => {
                if let Err(e) =
                    rec.recipient_public_key
                        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                            accepted_form: self.declaration.public_key_form(),
                        })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) = rec
                    .pop_statement
                    .decode_receipt(PopStatementProductReceiptParams {
                        accepted_form: self.declaration.pop_statement_form(),
                    })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) =
                    rec.compatibility_suite
                        .decode_receipt(CompatibilitySuiteIdReceiptParams {
                            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                        })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) = rec
                    .recipient_principal
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: plan.chain_forms.principal_form(),
                    })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) =
                    rec.signer_key_commitment
                        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                            accepted_form: plan.signer_commitment_form,
                        })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                let verified_pop_form =
                    if self.fault_mode == TestPortFaultMode::WrongVerifiedPopDescriptor {
                        VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                            hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                            reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        }
                    } else {
                        forms.verified_pop_form
                    };
                Box::pin(ready(Ok(EnvelopeVerifyPopOutput::RecipientDelivery(
                    RecipientVerifyPopOutput {
                        verified_pop_form,
                        recipient_public_key: rec.recipient_public_key,
                        compatibility_suite: rec.compatibility_suite,
                        recipient_principal: rec.recipient_principal,
                        signer_key_commitment: rec.signer_key_commitment,
                    },
                ))))
            }
            (
                EnvelopeStagePlanParams::PairwiseVerifyPop(_plan),
                EnvelopeVerifyPopInput::PairwiseDevicePairing(pw),
                EnvelopeOutputForms::PairwiseVerifyPop(forms),
            ) => {
                if let Err(e) =
                    pw.recipient_public_key
                        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                            accepted_form: self.declaration.public_key_form(),
                        })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) = pw
                    .pop_statement
                    .decode_receipt(PopStatementProductReceiptParams {
                        accepted_form: self.declaration.pop_statement_form(),
                    })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) = pw
                    .reader_pq_anchor
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                Box::pin(ready(Ok(EnvelopeVerifyPopOutput::PairwiseDevicePairing(
                    PairwiseVerifyPopOutput {
                        verified_pop_form: forms.verified_pop_form,
                        recipient_public_key: pw.recipient_public_key,
                        reader_pq_anchor: pw.reader_pq_anchor,
                    },
                ))))
            }
            (
                EnvelopeStagePlanParams::RecipientGenerateKeys(_)
                | EnvelopeStagePlanParams::PairwiseGenerateKeys(_)
                | EnvelopeStagePlanParams::RecipientVerifyPop(_)
                | EnvelopeStagePlanParams::PairwiseVerifyPop(_)
                | EnvelopeStagePlanParams::RecipientWrap(_)
                | EnvelopeStagePlanParams::PairwiseWrap(_)
                | EnvelopeStagePlanParams::RecipientUnwrap(_)
                | EnvelopeStagePlanParams::PairwiseUnwrap(_),
                EnvelopeVerifyPopInput::RecipientDelivery(_)
                | EnvelopeVerifyPopInput::PairwiseDevicePairing(_),
                EnvelopeOutputForms::RecipientGenerateKeys(_)
                | EnvelopeOutputForms::PairwiseGenerateKeys(_)
                | EnvelopeOutputForms::RecipientVerifyPop(_)
                | EnvelopeOutputForms::PairwiseVerifyPop(_)
                | EnvelopeOutputForms::RecipientWrap(_)
                | EnvelopeOutputForms::PairwiseWrap(_)
                | EnvelopeOutputForms::RecipientUnwrap(_)
                | EnvelopeOutputForms::PairwiseUnwrap(_),
            ) => Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::VerifyPop)
            ))),
        }
    }
}
