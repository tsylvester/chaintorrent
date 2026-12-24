//! Private `ISignaturePort::verify` execution pipeline and helper routines for [`Secp256k1Concrete`] (`CR-03`, `IW-07`, `LC-13`, `X33`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use signature_port::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureInputForms, SignatureVerifyInputForms, accept_signature_forms,
};
use signature_port::declaration::{
    DigitalSignatureReceiptParams, DigitalSignatureView, SignatureLayerRole,
    SignatureMessageReceiptParams, SignatureMessageView, SignatureVerificationConstructorParams,
    SignatureVerificationProduct, SignatureVerificationView, VerifyingKeyReceiptParams,
};
use signature_port::error::SignatureError;
use signature_port::port::{SignatureVerifyParams, SignatureVerifyPayload};

use crate::declaration::{
    SECP256K1_COLLABORATOR_SET, SECP256K1_EMITTED_VERIFICATION_FORM, SECP256K1_SCHEME_ID,
};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorParams, Secp256k1FamilyErrorParams,
    Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParams, Secp256k1VerifyReason,
};

use super::crypto::{
    compute_key_commitment, ct_eq_bytes64, decode_secp256k1_verifying_key, derive_message_prehash,
    verify_signature_canonical_low_s,
};
use super::interface::{InternalVerifyBoxedReturn, Secp256k1Concrete};
use super::telemetry::{ConcreteElapsedTimer, emit_error_event, emit_verify_success_event};

fn lift_verify_error(
    reason: Secp256k1VerifyReason,
    stage_idempotency_key: StageIdempotencyKey,
    duration_micros: u128,
) -> Box<SignatureError> {
    let err = Secp256k1Error::new(Secp256k1ErrorParams {
        classification: Secp256k1ErrorClassification::Verify { reason },
    })
    .into_signature_error(Secp256k1FamilyErrorParams {
        stage_idempotency_key: Some(stage_idempotency_key),
    });
    emit_error_event(&err, duration_micros);
    Box::new(err)
}

impl Secp256k1Concrete {
    pub(super) fn check_verify_layer_and_context(
        &self,
        message_view: &SignatureMessageView,
        signature_view: &DigitalSignatureView,
    ) -> Result<(), Secp256k1VerifyReason> {
        if message_view.layer_role == SignatureLayerRole::PqAnchorRotationAndMigration
            || signature_view.layer_role == SignatureLayerRole::PqAnchorRotationAndMigration
        {
            return Err(
                Secp256k1VerifyReason::PqRotationAndMigrationAuthorityDenied {
                    layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                },
            );
        }
        if !self.declaration.admits_layer_role(message_view.layer_role)
            || !message_view
                .layer_role
                .admits_context_policy(SECP256K1_SCHEME_ID, message_view.context_policy)
        {
            return Err(Secp256k1VerifyReason::DisallowedLayerOrContextPolicy {
                layer_role: message_view.layer_role,
                context_policy: message_view.context_policy,
            });
        }
        if !self
            .declaration
            .admits_layer_role(signature_view.layer_role)
            || !signature_view
                .layer_role
                .admits_context_policy(SECP256K1_SCHEME_ID, signature_view.context_policy)
        {
            return Err(Secp256k1VerifyReason::DisallowedLayerOrContextPolicy {
                layer_role: signature_view.layer_role,
                context_policy: signature_view.context_policy,
            });
        }
        Ok(())
    }

    pub(super) fn finalize_verify_receipt(
        product_params: SignatureVerificationConstructorParams,
        stage_idempotency_key: StageIdempotencyKey,
        duration_micros: u128,
    ) -> InternalVerifyBoxedReturn {
        let layer_role = product_params.view.layer_role;
        let context_policy = product_params.view.context_policy;
        let replay_binding_kind = product_params.view.replay_binding.kind();
        let receipt = match SignatureVerificationProduct::try_new(product_params) {
            Ok(product) => product,
            Err(err) => {
                return Err(lift_verify_error(
                    Secp256k1VerifyReason::VerificationProduct(err),
                    stage_idempotency_key,
                    duration_micros,
                ));
            }
        };
        emit_verify_success_event(
            receipt.form_descriptor(),
            layer_role,
            context_policy,
            replay_binding_kind,
            duration_micros,
        );
        Ok(receipt)
    }

    pub(super) fn execute_verify(
        &self,
        params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> InternalVerifyBoxedReturn {
        let timer = ConcreteElapsedTimer::start();
        let stage_key = payload.idempotency_key;
        let verifying_key_product = payload.input.verifying_key;
        let message = payload.input.message;
        let signature_product = payload.input.signature;

        let verify_forms = SignatureVerifyInputForms {
            verifying_key_form: verifying_key_product.form_descriptor(),
            message_form: message.form_descriptor(),
            signature_form: signature_product.form_descriptor(),
        };
        if let Err(refusal) = accept_signature_forms(
            &SignatureAcceptanceDeps {},
            SignatureAcceptanceParams {
                declaration: self.declaration.member_declaration().clone(),
                plan_params: params.plan_params.clone(),
                collaborator_set: SECP256K1_COLLABORATOR_SET,
            },
            SignatureAcceptancePayload {
                input_forms: SignatureInputForms::Verify(verify_forms),
                protocol_binding: None,
                provenance: None,
            },
        ) {
            let err =
                Secp256k1Error::receipt_refusal_signature_error(Secp256k1ReceiptRefusalParams {
                    refusal,
                    stage_idempotency_key: Some(stage_key),
                    operation: Secp256k1ReceiptRefusalOperation::Verify,
                });
            emit_error_event(&err, timer.elapsed_micros());
            return Err(Box::new(err));
        }

        let verifying_key_view =
            match verifying_key_product.decode_receipt(VerifyingKeyReceiptParams {
                accepted_form: verifying_key_product.form_descriptor(),
            }) {
                Ok(view) => view,
                Err(err) => {
                    return Err(lift_verify_error(
                        Secp256k1VerifyReason::VerifyingKeyReceipt(err),
                        stage_key,
                        timer.elapsed_micros(),
                    ));
                }
            };
        let message_view = match message.decode_receipt(SignatureMessageReceiptParams {
            accepted_form: message.form_descriptor(),
        }) {
            Ok(view) => view,
            Err(err) => {
                return Err(lift_verify_error(
                    Secp256k1VerifyReason::MessageReceipt(err),
                    stage_key,
                    timer.elapsed_micros(),
                ));
            }
        };
        let signature_view = match signature_product.decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: signature_product.form_descriptor(),
        }) {
            Ok(view) => view,
            Err(err) => {
                return Err(lift_verify_error(
                    Secp256k1VerifyReason::DigitalSignatureReceipt(err),
                    stage_key,
                    timer.elapsed_micros(),
                ));
            }
        };

        if let Err(reason) = self.check_verify_layer_and_context(&message_view, &signature_view) {
            return Err(lift_verify_error(reason, stage_key, timer.elapsed_micros()));
        }

        let declared_bounds = params.plan_params.declared_context_bounds();
        let actual_context_bytes = message_view.domain_context.len();
        if !declared_bounds.contains(actual_context_bytes) {
            return Err(lift_verify_error(
                Secp256k1VerifyReason::DomainContextOutsideDeclaredBounds {
                    declared_bounds,
                    actual_bytes: actual_context_bytes,
                },
                stage_key,
                timer.elapsed_micros(),
            ));
        }
        if params
            .plan_params
            .contains_disallowed_component_commitment(&verifying_key_view.key_commitment)
            || params
                .plan_params
                .contains_disallowed_component_commitment(&signature_view.signer_key_commitment)
        {
            return Err(lift_verify_error(
                Secp256k1VerifyReason::DisallowedSignerKeyCommitment,
                stage_key,
                timer.elapsed_micros(),
            ));
        }
        if !ct_eq_bytes64(
            &signature_view.signer_key_commitment,
            &verifying_key_view.key_commitment,
        ) {
            return Err(lift_verify_error(
                Secp256k1VerifyReason::SignerKeyCommitmentMismatch,
                stage_key,
                timer.elapsed_micros(),
            ));
        }
        if signature_view.layer_role != message_view.layer_role
            || signature_view.context_policy != message_view.context_policy
        {
            return Err(lift_verify_error(
                Secp256k1VerifyReason::SignatureLayerOrContextMismatch {
                    message_layer_role: message_view.layer_role,
                    signature_layer_role: signature_view.layer_role,
                    message_context_policy: message_view.context_policy,
                    signature_context_policy: signature_view.context_policy,
                },
                stage_key,
                timer.elapsed_micros(),
            ));
        }

        let verifying_key =
            match decode_secp256k1_verifying_key(&verifying_key_view.public_key_bytes) {
                Ok(key) => key,
                Err(reason) => {
                    return Err(lift_verify_error(reason, stage_key, timer.elapsed_micros()));
                }
            };
        let Some(computed_commitment) =
            compute_key_commitment(&verifying_key_view.public_key_bytes)
        else {
            return Err(lift_verify_error(
                Secp256k1VerifyReason::InvalidVerifyingKeyEncoding {
                    actual_bytes: verifying_key_view.public_key_bytes.len(),
                },
                stage_key,
                timer.elapsed_micros(),
            ));
        };
        if !ct_eq_bytes64(&verifying_key_view.key_commitment, &computed_commitment) {
            return Err(lift_verify_error(
                Secp256k1VerifyReason::VerifyingKeyCommitmentMismatch,
                stage_key,
                timer.elapsed_micros(),
            ));
        }

        let Some(prehash) = derive_message_prehash(&message_view) else {
            return Err(lift_verify_error(
                Secp256k1VerifyReason::VerificationRejected,
                stage_key,
                timer.elapsed_micros(),
            ));
        };
        if let Err(reason) = verify_signature_canonical_low_s(
            &verifying_key,
            &prehash,
            &signature_view.signature_bytes,
        ) {
            return Err(lift_verify_error(reason, stage_key, timer.elapsed_micros()));
        }

        let product_params = SignatureVerificationConstructorParams {
            form_descriptor: SECP256K1_EMITTED_VERIFICATION_FORM,
            view: SignatureVerificationView {
                scheme_id: SECP256K1_SCHEME_ID,
                layer_role: message_view.layer_role,
                context_policy: message_view.context_policy,
                verified_key_commitment: verifying_key_view.key_commitment,
                replay_binding: message_view.replay_binding,
            },
        };
        Self::finalize_verify_receipt(product_params, stage_key, timer.elapsed_micros())
    }
}
