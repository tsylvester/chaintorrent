//! `execute_admitted_wrap` and `execute_admitted_unwrap` helpers for [`super::test_support_port::TestConcreteEnvelopePort`].

#![allow(clippy::expect_used)]

use std::future::ready;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{
    CredentialProductConstructorParamsOverrides, CredentialProductReceiptParams,
    build_credential_product,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductReceiptParams,
    EnvelopePublicKeyProductReceiptParams, EnvelopeSecretKeyProductReceiptParams,
    WrapCoinsProductReceiptParams, build_envelope_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    EnvelopeOperation, EnvelopeOutputForms, EnvelopeStagePlanParams,
    MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseSyncedSecretsFormDescriptor,
};
use crate::error::EnvelopeUnconsumedSingleUseInputs;
use crate::port::{
    EnvelopeUnwrapCallFuture, EnvelopeUnwrapInput, EnvelopeUnwrapOutput, EnvelopeWrapCallFuture,
    EnvelopeWrapInput, EnvelopeWrapOutput, PairwiseUnwrapOutput, PairwiseWrapOutput,
    RecipientUnwrapOutput, RecipientWrapOutput,
};

use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};

impl TestConcreteEnvelopePort {
    pub(super) fn execute_admitted_wrap<'a>(
        &'a self,
        stage_plan: EnvelopeStagePlanParams,
        wrap_input: EnvelopeWrapInput,
        output_forms: EnvelopeOutputForms,
    ) -> EnvelopeWrapCallFuture<'a> {
        match (stage_plan, wrap_input, output_forms) {
            (
                EnvelopeStagePlanParams::RecipientWrap(plan),
                EnvelopeWrapInput::RecipientDelivery(rec),
                EnvelopeOutputForms::RecipientWrap(forms),
            ) => {
                if let Err(e) =
                    rec.recipient_public_key
                        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                            accepted_form: self.declaration.public_key_form(),
                        })
                {
                    return Box::pin(ready(Err(self.member_decode_err(
                        e,
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(rec.wrap_coins),
                    ))));
                }
                if let Err(e) =
                    rec.parameter_set_digest
                        .decode_receipt(ParameterSetDigestReceiptParams {
                            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        })
                {
                    return Box::pin(ready(Err(self.member_decode_err(
                        e,
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(rec.wrap_coins),
                    ))));
                }
                let expected_cred =
                    protocol_products::credential_forms::CredentialProductFormDescriptor::from_credential_form(
                        plan.credential_form,
                    );
                if let Err(e) =
                    rec.credential_payload
                        .decode_receipt(CredentialProductReceiptParams {
                            accepted_form: expected_cred,
                        })
                {
                    return Box::pin(ready(Err(self.member_decode_err(
                        e,
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(rec.wrap_coins),
                    ))));
                }
                let expected_coins =
                    protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor::from_envelope_form(
                        forms.envelope_form,
                    );
                if let Err(e) = rec
                    .wrap_coins
                    .decode_receipt(WrapCoinsProductReceiptParams {
                        accepted_form: expected_coins,
                    })
                {
                    return Box::pin(ready(Err(self.member_decode_err(
                        e,
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(rec.wrap_coins),
                    ))));
                }
                let mut receipt = match rec.wrap_coins.commit(SingleUseCommitParams {
                    mode: plan.commit_mode,
                }) {
                    Ok(r) => r,
                    Err(commit_err) => {
                        let reason = commit_err.reason().clone();
                        let unconsumed = commit_err.into_unconsumed();
                        return Box::pin(ready(Err(self.member_decode_err(
                            reason,
                            EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(unconsumed),
                        ))));
                    }
                };
                if self.fault_mode == TestPortFaultMode::WrongWrapCommitMode {
                    receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                        form_descriptor: Some(receipt.form_descriptor),
                        commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                    });
                }
                Box::pin(ready(Ok(EnvelopeWrapOutput::RecipientDelivery(
                    RecipientWrapOutput {
                        wrapped_envelope: build_envelope_product(
                            EnvelopeProductConstructorParamsOverrides {
                                form_descriptor: Some(forms.envelope_form),
                                view: None,
                            },
                        ),
                        wrap_coins_commit_receipt: receipt,
                    },
                ))))
            }
            (
                EnvelopeStagePlanParams::PairwiseWrap(plan),
                EnvelopeWrapInput::PairwiseDevicePairing(pw),
                EnvelopeOutputForms::PairwiseWrap(forms),
            ) => {
                if let Err(e) =
                    pw.recipient_public_key
                        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                            accepted_form: self.declaration.public_key_form(),
                        })
                {
                    return Box::pin(ready(Err(self.member_decode_err(
                        e,
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(pw.wrap_coins),
                    ))));
                }
                if let Err(e) = pw
                    .root_pq_anchor
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    })
                {
                    return Box::pin(ready(Err(self.member_decode_err(
                        e,
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(pw.wrap_coins),
                    ))));
                }
                if let Err(e) = pw
                    .reader_pq_anchor
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    })
                {
                    return Box::pin(ready(Err(self.member_decode_err(
                        e,
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(pw.wrap_coins),
                    ))));
                }
                let expected_coins =
                    protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor::from_envelope_form(
                        forms.envelope_form,
                    );
                if let Err(e) = pw.wrap_coins.decode_receipt(WrapCoinsProductReceiptParams {
                    accepted_form: expected_coins,
                }) {
                    return Box::pin(ready(Err(self.member_decode_err(
                        e,
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(pw.wrap_coins),
                    ))));
                }
                let receipt = match pw.wrap_coins.commit(SingleUseCommitParams {
                    mode: plan.commit_mode,
                }) {
                    Ok(r) => r,
                    Err(commit_err) => {
                        let reason = commit_err.reason().clone();
                        let unconsumed = commit_err.into_unconsumed();
                        return Box::pin(ready(Err(self.member_decode_err(
                            reason,
                            EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(unconsumed),
                        ))));
                    }
                };
                Box::pin(ready(Ok(EnvelopeWrapOutput::PairwiseDevicePairing(
                    PairwiseWrapOutput {
                        wrapped_envelope: build_envelope_product(
                            EnvelopeProductConstructorParamsOverrides {
                                form_descriptor: Some(forms.envelope_form),
                                view: None,
                            },
                        ),
                        wrap_coins_commit_receipt: receipt,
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
                EnvelopeWrapInput::RecipientDelivery(_)
                | EnvelopeWrapInput::PairwiseDevicePairing(_),
                EnvelopeOutputForms::RecipientGenerateKeys(_)
                | EnvelopeOutputForms::PairwiseGenerateKeys(_)
                | EnvelopeOutputForms::RecipientVerifyPop(_)
                | EnvelopeOutputForms::PairwiseVerifyPop(_)
                | EnvelopeOutputForms::RecipientWrap(_)
                | EnvelopeOutputForms::PairwiseWrap(_)
                | EnvelopeOutputForms::RecipientUnwrap(_)
                | EnvelopeOutputForms::PairwiseUnwrap(_),
            ) => Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::Wrap)
            ))),
        }
    }

    pub(super) fn execute_admitted_unwrap<'a>(
        &'a self,
        unwrap_input: EnvelopeUnwrapInput,
        output_forms: EnvelopeOutputForms,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        match (unwrap_input, output_forms) {
            (
                EnvelopeUnwrapInput::RecipientDelivery(rec),
                EnvelopeOutputForms::RecipientUnwrap(forms),
            ) => {
                if let Err(e) =
                    rec.recipient_secret_key
                        .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                            accepted_form: self.declaration.secret_key_form(),
                        })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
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
                if let Err(e) =
                    rec.parameter_set_digest
                        .decode_receipt(ParameterSetDigestReceiptParams {
                            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                if let Err(e) = rec
                    .wrapped_envelope
                    .decode_receipt(EnvelopeProductReceiptParams {
                        accepted_form: rec.wrapped_envelope.form_descriptor(),
                    })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                Box::pin(ready(Ok(EnvelopeUnwrapOutput::RecipientDelivery(
                    RecipientUnwrapOutput {
                        decrypted_credential: build_credential_product(
                            CredentialProductConstructorParamsOverrides {
                                form_descriptor: Some(forms.credential_form),
                                view: None,
                            },
                        ),
                    },
                ))))
            }
            (
                EnvelopeUnwrapInput::PairwiseDevicePairing(pw),
                EnvelopeOutputForms::PairwiseUnwrap(_forms),
            ) => {
                if let Err(e) =
                    pw.recipient_secret_key
                        .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                            accepted_form: self.declaration.secret_key_form(),
                        })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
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
                    .root_pq_anchor
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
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
                if let Err(e) = pw
                    .wrapped_envelope
                    .decode_receipt(EnvelopeProductReceiptParams {
                        accepted_form: pw.wrapped_envelope.form_descriptor(),
                    })
                {
                    return Box::pin(ready(Err(
                        self.member_decode_err(e, EnvelopeUnconsumedSingleUseInputs::empty())
                    )));
                }
                let form_descriptor = if self.fault_mode
                    == TestPortFaultMode::PairwiseUnwrapHolderSeedCustodyViolation
                {
                    SecretFormDescriptor::HolderSeed {
                        declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                    }
                } else {
                    SecretFormDescriptor::RecipientEnvelopeSecret {
                        declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                    }
                };
                Box::pin(ready(Ok(EnvelopeUnwrapOutput::PairwiseDevicePairing(
                    PairwiseUnwrapOutput {
                        synced_secrets_form:
                            PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle,
                        synced_envelope_secrets: build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(form_descriptor),
                                secret_bytes: None,
                            },
                        ),
                    },
                ))))
            }
            (
                EnvelopeUnwrapInput::RecipientDelivery(_)
                | EnvelopeUnwrapInput::PairwiseDevicePairing(_),
                EnvelopeOutputForms::RecipientGenerateKeys(_)
                | EnvelopeOutputForms::PairwiseGenerateKeys(_)
                | EnvelopeOutputForms::RecipientVerifyPop(_)
                | EnvelopeOutputForms::PairwiseVerifyPop(_)
                | EnvelopeOutputForms::RecipientWrap(_)
                | EnvelopeOutputForms::PairwiseWrap(_)
                | EnvelopeOutputForms::RecipientUnwrap(_)
                | EnvelopeOutputForms::PairwiseUnwrap(_),
            ) => Box::pin(ready(Err(
                self.forced_member_failure(EnvelopeOperation::Unwrap)
            ))),
        }
    }
}
