//! Private `wrap` and `unwrap` fresh-invocation evaluation and `WrapCoinsProduct` commit-recovery helpers for [`super::test_dispatch_and_recovery::DeterministicTestEnvelopePort`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt,
};
use protocol_products::credential_forms::{
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor,
    build_credential_product,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    WrapCoinsProduct, build_envelope_product,
};

use crate::declaration::{
    EnvelopeInputSlot, EnvelopeOperation, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    PairwiseSyncedSecretsFormDescriptor,
};
use crate::error::{
    EnvelopeError, EnvelopeReceiptRefusalReason, EnvelopeSlotFormDescriptor,
    EnvelopeUnconsumedSingleUseInputs,
};

use super::test_dispatch_and_recovery::DeterministicTestEnvelopePort;
use super::{
    EnvelopeUnwrapInput, EnvelopeUnwrapOutput, EnvelopeUnwrapPlanParams, EnvelopeWrapInput,
    EnvelopeWrapOutput, EnvelopeWrapPlanParams, PairwiseUnwrapOutput, PairwiseWrapOutput,
    RecipientUnwrapOutput, RecipientWrapOutput,
};

impl DeterministicTestEnvelopePort {
    fn commit_wrap_coins(
        &self,
        wrap_coins: WrapCoinsProduct,
        commit_mode: SingleUseCommitMode,
        envelope_form: EnvelopeProductFormDescriptor,
    ) -> Result<(EnvelopeProduct, SingleUseCommitReceipt), Box<EnvelopeError>> {
        if self.inject_pre_commit_member_failure_on_wrap {
            return Err(self.member_refusal(
                EnvelopeOperation::Wrap,
                EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(wrap_coins),
            ));
        }
        let wrap_coins_commit_receipt = wrap_coins
            .commit(SingleUseCommitParams { mode: commit_mode })
            .map_err(|commit_err| {
                let recovered = commit_err.into_unconsumed();
                Self::receipt_refusal(
                    EnvelopeReceiptRefusalReason::DisallowedWrapCommitMode {
                        member: self.member,
                        commit_mode,
                        wrap_coins_scope: recovered.form_descriptor().single_use_scope(),
                    },
                    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(recovered),
                )
            })?;
        let wrapped_envelope = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: Some(envelope_form),
            view: None,
        });
        Ok((wrapped_envelope, wrap_coins_commit_receipt))
    }

    pub(super) fn eval_fresh_wrap(
        &self,
        plan_params: EnvelopeWrapPlanParams,
        input: EnvelopeWrapInput,
    ) -> Result<EnvelopeWrapOutput, Box<EnvelopeError>> {
        match (plan_params, input) {
            (
                EnvelopeWrapPlanParams::RecipientDelivery(plan),
                EnvelopeWrapInput::RecipientDelivery(rec_in),
            ) => {
                let received_cred_form = rec_in
                    .credential_payload
                    .form_descriptor()
                    .credential_form();
                if !self.member.admits_credential_form(received_cred_form)
                    || received_cred_form != plan.credential_form
                {
                    return Err(Self::receipt_refusal(
                        EnvelopeReceiptRefusalReason::DisallowedCredentialForm {
                            member: self.member,
                            credential_form: received_cred_form,
                        },
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(rec_in.wrap_coins),
                    ));
                }
                let (wrapped_envelope, wrap_coins_commit_receipt) = self.commit_wrap_coins(
                    rec_in.wrap_coins,
                    plan.commit_mode,
                    EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form),
                )?;
                Ok(EnvelopeWrapOutput::RecipientDelivery(RecipientWrapOutput {
                    wrapped_envelope,
                    wrap_coins_commit_receipt,
                }))
            }
            (
                EnvelopeWrapPlanParams::PairwiseDevicePairing(plan),
                EnvelopeWrapInput::PairwiseDevicePairing(pair_in),
            ) => {
                let secret_form = pair_in.pairwise_secrets_payload.form_descriptor();
                if secret_form.material_kind() != SecretMaterialKind::RecipientEnvelopeSecret {
                    return Err(Self::receipt_refusal(
                        EnvelopeReceiptRefusalReason::SlotFormMismatch {
                            expected_slot: EnvelopeInputSlot::PairwiseSecretsPayload,
                            received_form: EnvelopeSlotFormDescriptor::Secret(secret_form),
                            violated_relation: None,
                        },
                        EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(pair_in.wrap_coins),
                    ));
                }
                let (wrapped_envelope, wrap_coins_commit_receipt) = self.commit_wrap_coins(
                    pair_in.wrap_coins,
                    plan.commit_mode,
                    EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                )?;
                Ok(EnvelopeWrapOutput::PairwiseDevicePairing(
                    PairwiseWrapOutput {
                        wrapped_envelope,
                        wrap_coins_commit_receipt,
                    },
                ))
            }
            (
                EnvelopeWrapPlanParams::RecipientDelivery(_),
                EnvelopeWrapInput::PairwiseDevicePairing(pair_in),
            ) => Err(self.expected_recipient_mismatch(
                EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(pair_in.wrap_coins),
            )),
            (
                EnvelopeWrapPlanParams::PairwiseDevicePairing(_),
                EnvelopeWrapInput::RecipientDelivery(rec_in),
            ) => Err(self.expected_pairwise_mismatch(
                EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(rec_in.wrap_coins),
            )),
        }
    }

    pub(super) fn eval_fresh_unwrap(
        &self,
        plan_params: EnvelopeUnwrapPlanParams,
        input: EnvelopeUnwrapInput,
    ) -> Result<EnvelopeUnwrapOutput, Box<EnvelopeError>> {
        match (plan_params, input) {
            (
                EnvelopeUnwrapPlanParams::RecipientDelivery(plan),
                EnvelopeUnwrapInput::RecipientDelivery(rec_in),
            ) => {
                if rec_in.wrapped_envelope.form_descriptor().credential_form()
                    != Some(plan.credential_form)
                {
                    return Err(self.member_refusal(
                        EnvelopeOperation::Unwrap,
                        EnvelopeUnconsumedSingleUseInputs::empty(),
                    ));
                }
                let form =
                    CredentialProductFormDescriptor::from_credential_form(plan.credential_form);
                Ok(EnvelopeUnwrapOutput::RecipientDelivery(
                    RecipientUnwrapOutput {
                        decrypted_credential: build_credential_product(
                            CredentialProductConstructorParamsOverrides {
                                form_descriptor: Some(form),
                                view: None,
                            },
                        ),
                    },
                ))
            }
            (
                EnvelopeUnwrapPlanParams::PairwiseDevicePairing(_plan),
                EnvelopeUnwrapInput::PairwiseDevicePairing(pair_in),
            ) => {
                if pair_in.root_pq_anchor == pair_in.reader_pq_anchor {
                    return Err(self.member_refusal(
                        EnvelopeOperation::Unwrap,
                        EnvelopeUnconsumedSingleUseInputs::empty(),
                    ));
                }
                Ok(EnvelopeUnwrapOutput::PairwiseDevicePairing(
                    PairwiseUnwrapOutput {
                        synced_secrets_form:
                            PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle,
                        synced_envelope_secrets: build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    SecretFormDescriptor::RecipientEnvelopeSecret {
                                        declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                                    },
                                ),
                                secret_bytes: None,
                            },
                        ),
                    },
                ))
            }
            (
                EnvelopeUnwrapPlanParams::RecipientDelivery(_),
                EnvelopeUnwrapInput::PairwiseDevicePairing(_),
            ) => Err(self.expected_recipient_mismatch(EnvelopeUnconsumedSingleUseInputs::empty())),
            (
                EnvelopeUnwrapPlanParams::PairwiseDevicePairing(_),
                EnvelopeUnwrapInput::RecipientDelivery(_),
            ) => Err(self.expected_pairwise_mismatch(EnvelopeUnconsumedSingleUseInputs::empty())),
        }
    }
}
