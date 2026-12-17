//! Shared `#[cfg(test)]` contract-checking [`ISignaturePort`] implementer and synchronous future-polling harness for [`super`] unit tests (`CR-03`).

use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::intent_and_voucher_forms::signature_byte_bounds_for_scheme;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureProduct, DigitalSignatureReceiptParams,
    DigitalSignatureView, SignatureCollaboratorSet, SignatureIdentifier, SignatureInputSlot,
    SignatureMemberDeclaration, SignatureMessageReceiptParams, SignatureOperationKind,
    SignatureVerificationConstructorParams, SignatureVerificationProduct,
    SignatureVerificationView, SigningKeyReceiptParams, SingleUseSigningMaterial,
    VerifyingKeyReceiptParams,
};
use crate::error::{
    SignatureDisposition, SignatureError, SignatureErrorCause, SignatureErrorConstructorParams,
    SignatureRefusalDetail,
};

use super::{
    ISignaturePort, SignatureSignFuture, SignatureSignInput, SignatureSignParams,
    SignatureSignPayload, SignatureVerifyFuture, SignatureVerifyInput, SignatureVerifyParams,
    SignatureVerifyPayload,
};

pub(super) fn assert_send_future<F: Future + Send>(future: F) -> F {
    future
}

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-process test future must resolve on first poll"),
    }
}

fn slot_receipt_refusal(
    member_identifier: SignatureIdentifier,
    operation: SignatureOperationKind,
    idempotency_key: StageIdempotencyKey,
    expected_slot: SignatureInputSlot,
    unconsumed_signing_material: Option<SingleUseSigningMaterial>,
) -> SignatureError {
    SignatureError::try_new(SignatureErrorConstructorParams {
        disposition: SignatureDisposition::ValueRefusal,
        member_identifier,
        operation,
        stage_idempotency_key: Some(idempotency_key),
        cause: SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::ReceiptFormRefusal {
            expected_slot,
        }),
        unconsumed_signing_material,
    })
    .expect("valid ReceiptFormRefusal SignatureError")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TestEntropyFailureError {
    pub(super) entropy_code: u16,
}

impl Display for TestEntropyFailureError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "simulated inner entropy-port refusal {}",
            self.entropy_code
        )
    }
}

impl Error for TestEntropyFailureError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TestConcreteSignatureMemberError {
    EntropyUnavailable(TestEntropyFailureError),
    CryptographicSignatureMismatch { scheme_id: SignatureSchemeId },
    DisallowedComponentCommitment,
}

impl Display for TestConcreteSignatureMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EntropyUnavailable(inner) => write!(f, "hedged entropy unavailable: {inner}"),
            Self::CryptographicSignatureMismatch { scheme_id } => {
                write!(f, "signature verification failed for {}", scheme_id.name())
            }
            Self::DisallowedComponentCommitment => {
                write!(f, "composite component commitment disallowed by stage plan")
            }
        }
    }
}

impl Error for TestConcreteSignatureMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::EntropyUnavailable(inner) => Some(inner),
            Self::CryptographicSignatureMismatch { .. } | Self::DisallowedComponentCommitment => {
                None
            }
        }
    }
}

pub(super) struct ContractCheckingSignaturePort {
    declaration: SignatureMemberDeclaration,
    fail_hedged_entropy_code: Option<u16>,
    derived_child_keys: Mutex<Vec<StageIdempotencyKey>>,
}

impl ContractCheckingSignaturePort {
    pub(super) fn new(
        declaration: SignatureMemberDeclaration,
        fail_hedged_entropy_code: Option<u16>,
    ) -> Self {
        Self {
            declaration,
            fail_hedged_entropy_code,
            derived_child_keys: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn recorded_child_keys(&self) -> Vec<StageIdempotencyKey> {
        self.derived_child_keys
            .lock()
            .expect("child-key recording mutex not poisoned")
            .clone()
    }
}

impl ISignaturePort for ContractCheckingSignaturePort {
    fn sign<'a>(
        &'a self,
        params: SignatureSignParams,
        payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a> {
        Box::pin(async move {
            let member_identifier = self.declaration.member_identifier();
            let SignatureSignPayload {
                idempotency_key,
                input:
                    SignatureSignInput {
                        signing_material,
                        message,
                    },
            } = payload;

            let key_form = signing_material.form_descriptor();
            if !self
                .declaration
                .accepted_signing_key_forms()
                .contains(&key_form)
                || key_form.material_kind()
                    != params
                        .plan_params
                        .layer_role()
                        .required_secret_material_kind()
            {
                return Err(slot_receipt_refusal(
                    member_identifier,
                    SignatureOperationKind::Sign,
                    idempotency_key,
                    SignatureInputSlot::SigningKey,
                    signing_material.into_single_use(),
                ));
            }

            let msg_form = message.form_descriptor();
            if !self
                .declaration
                .accepted_message_forms()
                .contains(&msg_form)
                || msg_form.layer_role() != params.plan_params.layer_role()
                || msg_form.context_policy() != params.plan_params.context_policy()
            {
                return Err(slot_receipt_refusal(
                    member_identifier,
                    SignatureOperationKind::Sign,
                    idempotency_key,
                    SignatureInputSlot::MessageTranscript,
                    signing_material.into_single_use(),
                ));
            }

            let key_view = signing_material
                .decode_receipt(SigningKeyReceiptParams {
                    accepted_form: key_form,
                })
                .expect("accepted signing key form decodes cleanly");
            let msg_view = message
                .decode_receipt(SignatureMessageReceiptParams {
                    accepted_form: msg_form,
                })
                .expect("accepted message form decodes cleanly");

            if params
                .plan_params
                .contains_disallowed_component_commitment(&key_view.public_key_commitment)
            {
                let unconsumed = signing_material.into_single_use();
                return Err(SignatureError::try_new(SignatureErrorConstructorParams {
                    disposition: SignatureDisposition::ValueRefusal,
                    member_identifier,
                    operation: SignatureOperationKind::Sign,
                    stage_idempotency_key: Some(idempotency_key),
                    cause: SignatureErrorCause::MemberSource(Box::new(
                        TestConcreteSignatureMemberError::DisallowedComponentCommitment,
                    )),
                    unconsumed_signing_material: unconsumed,
                })
                .expect("valid disallowed component commitment error"));
            }

            match self.declaration.collaborator_set() {
                SignatureCollaboratorSet::None => {}
                SignatureCollaboratorSet::RandomSource => {
                    let child_key = idempotency_key
                        .derive_child(ChildIdempotencyKeyParams {
                            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                            child_identity_label: b"entropy-port.hedged-sign",
                            issued_at_unix_millis: idempotency_key.issued_at_unix_millis(),
                        })
                        .expect("valid InnerFamilyCall child idempotency key");
                    self.derived_child_keys
                        .lock()
                        .expect("child-key recording mutex not poisoned")
                        .push(child_key);
                    if let Some(entropy_code) = self.fail_hedged_entropy_code {
                        let unconsumed = signing_material.into_single_use();
                        return Err(SignatureError::try_new(SignatureErrorConstructorParams {
                            disposition: SignatureDisposition::PreEffectFailure,
                            member_identifier,
                            operation: SignatureOperationKind::Sign,
                            stage_idempotency_key: Some(idempotency_key),
                            cause: SignatureErrorCause::MemberSource(Box::new(
                                TestConcreteSignatureMemberError::EntropyUnavailable(
                                    TestEntropyFailureError { entropy_code },
                                ),
                            )),
                            unconsumed_signing_material: unconsumed,
                        })
                        .expect("valid hedged PreEffectFailure"));
                    }
                }
            }

            let tag_byte = self
                .declaration
                .member_identifier()
                .wire_code()
                .wrapping_add(msg_view.message_bytes[0]);
            let sig_len = signature_byte_bounds_for_scheme(self.declaration.scheme_id()).min_bytes;
            let emitted = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
                form_descriptor: self.declaration.emitted_signature_form(),
                view: DigitalSignatureView {
                    scheme_id: key_view.scheme_id,
                    usage_isolation: key_view.usage_isolation,
                    layer_role: msg_view.layer_role,
                    context_policy: msg_view.context_policy,
                    signer_key_commitment: key_view.public_key_commitment,
                    signature_bytes: vec![tag_byte; sig_len],
                },
            })
            .expect("valid DigitalSignatureProduct");

            if let Some(single_use) = signing_material.into_single_use() {
                let _receipt = single_use
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    })
                    .expect("single-use signing material commits once on OutputEmission");
            }

            Ok(emitted)
        })
    }

    fn verify<'a>(
        &'a self,
        params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a> {
        Box::pin(async move {
            let member_identifier = self.declaration.member_identifier();
            let SignatureVerifyPayload {
                idempotency_key,
                input:
                    SignatureVerifyInput {
                        verifying_key,
                        message,
                        signature,
                    },
            } = payload;

            let vk_form = verifying_key.form_descriptor();
            if !self
                .declaration
                .accepted_verifying_key_forms()
                .contains(&vk_form)
            {
                return Err(slot_receipt_refusal(
                    member_identifier,
                    SignatureOperationKind::Verify,
                    idempotency_key,
                    SignatureInputSlot::VerifyingKey,
                    None,
                ));
            }

            let msg_form = message.form_descriptor();
            if !self
                .declaration
                .accepted_message_forms()
                .contains(&msg_form)
                || msg_form.layer_role() != params.plan_params.layer_role()
                || msg_form.context_policy() != params.plan_params.context_policy()
            {
                return Err(slot_receipt_refusal(
                    member_identifier,
                    SignatureOperationKind::Verify,
                    idempotency_key,
                    SignatureInputSlot::MessageTranscript,
                    None,
                ));
            }

            let sig_form = signature.form_descriptor();
            if !self
                .declaration
                .accepted_signature_forms()
                .contains(&sig_form)
            {
                return Err(slot_receipt_refusal(
                    member_identifier,
                    SignatureOperationKind::Verify,
                    idempotency_key,
                    SignatureInputSlot::DigitalSignature,
                    None,
                ));
            }

            let vk_view = verifying_key
                .decode_receipt(VerifyingKeyReceiptParams {
                    accepted_form: vk_form,
                })
                .expect("accepted verifying key form decodes cleanly");
            let msg_view = message
                .decode_receipt(SignatureMessageReceiptParams {
                    accepted_form: msg_form,
                })
                .expect("accepted message form decodes cleanly");
            let sig_view = signature
                .decode_receipt(DigitalSignatureReceiptParams {
                    accepted_form: sig_form,
                })
                .expect("accepted signature form decodes cleanly");

            let expected_tag_byte = self
                .declaration
                .member_identifier()
                .wire_code()
                .wrapping_add(msg_view.message_bytes[0]);
            if vk_view.key_commitment != sig_view.signer_key_commitment
                || sig_view.layer_role != msg_view.layer_role
                || sig_view.context_policy != msg_view.context_policy
                || sig_view
                    .signature_bytes
                    .iter()
                    .any(|&b| b != expected_tag_byte)
            {
                return Err(SignatureError::try_new(SignatureErrorConstructorParams {
                    disposition: SignatureDisposition::ValueRefusal,
                    member_identifier,
                    operation: SignatureOperationKind::Verify,
                    stage_idempotency_key: Some(idempotency_key),
                    cause: SignatureErrorCause::MemberSource(Box::new(
                        TestConcreteSignatureMemberError::CryptographicSignatureMismatch {
                            scheme_id: self.declaration.scheme_id(),
                        },
                    )),
                    unconsumed_signing_material: None,
                })
                .expect("valid Verify ValueRefusal"));
            }

            Ok(
                SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
                    form_descriptor: self.declaration.emitted_verification_form(),
                    view: SignatureVerificationView {
                        scheme_id: vk_view.scheme_id,
                        layer_role: msg_view.layer_role,
                        context_policy: msg_view.context_policy,
                        verified_key_commitment: vk_view.key_commitment,
                        replay_binding: msg_view.replay_binding,
                    },
                })
                .expect("valid SignatureVerificationProduct"),
            )
        })
    }
}
