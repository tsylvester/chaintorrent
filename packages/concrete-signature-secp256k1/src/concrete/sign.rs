//! Private `ISignaturePort::sign` execution pipeline and helper routines for [`Secp256k1Concrete`] (`CR-03`, `IW-07`, `LC-13`, `X33`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use signature_port::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureInputForms, SignatureSignInputForms, SignatureSigningCustodyForm,
    accept_signature_forms,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureProduct, DigitalSignatureView,
    SignatureContextPolicy, SignatureLayerRole, SignatureMessageReceiptParams,
    SigningKeyReceiptParams, SigningMaterialSlot,
};
use signature_port::error::SignatureError;
use signature_port::port::{SignatureSignParams, SignatureSignPayload};

use crate::declaration::{
    SECP256K1_COLLABORATOR_SET, SECP256K1_EMITTED_SIGNATURE_FORM, SECP256K1_KEY_USAGE_ISOLATION,
    SECP256K1_SCHEME_ID,
};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorParams, Secp256k1FamilyErrorParams,
    Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParams, Secp256k1SignReason,
};

use super::crypto::{
    decode_secp256k1_signing_key, derive_message_prehash, sign_prehash_slice_canonical_low_s,
    verify_signing_key_commitment_three_widths,
};
use super::interface::{InternalSignBoxedReturn, Secp256k1Concrete};
use super::telemetry::{ConcreteElapsedTimer, emit_error_event, emit_sign_success_event};

pub(super) struct FinalizeSignParams {
    pub(super) product_params: DigitalSignatureConstructorParams,
    pub(super) signing_material: SigningMaterialSlot,
    pub(super) commit_mode: SingleUseCommitMode,
    pub(super) stage_idempotency_key: StageIdempotencyKey,
    pub(super) duration_micros: u128,
}

fn lift_sign_error(
    reason: Secp256k1SignReason,
    signing_material: SigningMaterialSlot,
    stage_idempotency_key: StageIdempotencyKey,
    duration_micros: u128,
) -> Box<SignatureError> {
    let err = Secp256k1Error::new(Secp256k1ErrorParams {
        classification: Secp256k1ErrorClassification::Sign {
            reason,
            unconsumed_signing_material: signing_material.into_single_use(),
        },
    })
    .into_signature_error(Secp256k1FamilyErrorParams {
        stage_idempotency_key: Some(stage_idempotency_key),
    });
    emit_error_event(&err, duration_micros);
    Box::new(err)
}

fn project_sign_custody_form(slot: &SigningMaterialSlot) -> SignatureSigningCustodyForm {
    match slot {
        SigningMaterialSlot::Persistent(key) => {
            SignatureSigningCustodyForm::for_persistent_key(key.form_descriptor())
        }
        SigningMaterialSlot::SingleUse(material) => SignatureSigningCustodyForm::SingleUse {
            single_use_form: material.single_use_form_descriptor(),
        },
    }
}

impl Secp256k1Concrete {
    pub(super) fn check_sign_layer_and_context(
        &self,
        layer_role: SignatureLayerRole,
        context_policy: SignatureContextPolicy,
    ) -> Result<(), Secp256k1SignReason> {
        if layer_role == SignatureLayerRole::PqAnchorRotationAndMigration {
            return Err(Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied { layer_role });
        }
        if !self.declaration.admits_layer_role(layer_role)
            || !layer_role.admits_context_policy(SECP256K1_SCHEME_ID, context_policy)
        {
            return Err(Secp256k1SignReason::DisallowedLayerOrContextPolicy {
                layer_role,
                context_policy,
            });
        }
        Ok(())
    }

    pub(super) fn finalize_sign_output_and_commit(
        params: FinalizeSignParams,
    ) -> InternalSignBoxedReturn {
        let layer_role = params.product_params.view.layer_role;
        let context_policy = params.product_params.view.context_policy;
        let digital_signature = match DigitalSignatureProduct::try_new(params.product_params) {
            Ok(product) => product,
            Err(err) => {
                return Err(lift_sign_error(
                    Secp256k1SignReason::SignatureProduct(err),
                    params.signing_material,
                    params.stage_idempotency_key,
                    params.duration_micros,
                ));
            }
        };

        if let Some(single_use) = params.signing_material.into_single_use()
            && let Err(commit_err) = single_use.commit(SingleUseCommitParams {
                mode: params.commit_mode,
            })
        {
            let reason = Secp256k1SignReason::SingleUseCustody(commit_err.reason().clone());
            let unconsumed = commit_err.into_unconsumed();
            let err = Secp256k1Error::new(Secp256k1ErrorParams {
                classification: Secp256k1ErrorClassification::Sign {
                    reason,
                    unconsumed_signing_material: Some(unconsumed),
                },
            })
            .into_signature_error(Secp256k1FamilyErrorParams {
                stage_idempotency_key: Some(params.stage_idempotency_key),
            });
            emit_error_event(&err, params.duration_micros);
            return Err(Box::new(err));
        }

        emit_sign_success_event(
            digital_signature.form_descriptor(),
            layer_role,
            context_policy,
            params.duration_micros,
        );
        Ok(digital_signature)
    }

    pub(super) fn execute_sign(
        &self,
        params: SignatureSignParams,
        payload: SignatureSignPayload,
    ) -> InternalSignBoxedReturn {
        let timer = ConcreteElapsedTimer::start();
        let stage_key = payload.idempotency_key;
        let signing_material = payload.input.signing_material;
        let message = payload.input.message;

        let sign_forms = SignatureSignInputForms {
            signing_key_form: signing_material.form_descriptor(),
            signing_custody_form: project_sign_custody_form(&signing_material),
            message_form: message.form_descriptor(),
        };
        if let Err(refusal) = accept_signature_forms(
            &SignatureAcceptanceDeps {},
            SignatureAcceptanceParams {
                declaration: self.declaration.member_declaration().clone(),
                plan_params: params.plan_params.clone(),
                collaborator_set: SECP256K1_COLLABORATOR_SET,
            },
            SignatureAcceptancePayload {
                input_forms: SignatureInputForms::Sign(sign_forms),
                protocol_binding: None,
                provenance: None,
            },
        ) {
            let err =
                Secp256k1Error::receipt_refusal_signature_error(Secp256k1ReceiptRefusalParams {
                    refusal,
                    stage_idempotency_key: Some(stage_key),
                    operation: Secp256k1ReceiptRefusalOperation::Sign {
                        unconsumed_signing_material: signing_material.into_single_use(),
                    },
                });
            emit_error_event(&err, timer.elapsed_micros());
            return Err(Box::new(err));
        }

        let signing_key_view = match signing_material.decode_receipt(SigningKeyReceiptParams {
            accepted_form: signing_material.form_descriptor(),
        }) {
            Ok(view) => view,
            Err(err) => {
                return Err(lift_sign_error(
                    Secp256k1SignReason::SigningKeyReceipt(err),
                    signing_material,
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
                return Err(lift_sign_error(
                    Secp256k1SignReason::MessageReceipt(err),
                    signing_material,
                    stage_key,
                    timer.elapsed_micros(),
                ));
            }
        };

        if let Err(reason) =
            self.check_sign_layer_and_context(message_view.layer_role, message_view.context_policy)
        {
            return Err(lift_sign_error(
                reason,
                signing_material,
                stage_key,
                timer.elapsed_micros(),
            ));
        }

        let declared_bounds = params.plan_params.declared_context_bounds();
        let actual_context_bytes = message_view.domain_context.len();
        if !declared_bounds.contains(actual_context_bytes) {
            return Err(lift_sign_error(
                Secp256k1SignReason::DomainContextOutsideDeclaredBounds {
                    declared_bounds,
                    actual_bytes: actual_context_bytes,
                },
                signing_material,
                stage_key,
                timer.elapsed_micros(),
            ));
        }
        if params
            .plan_params
            .contains_disallowed_component_commitment(&signing_key_view.public_key_commitment)
        {
            return Err(lift_sign_error(
                Secp256k1SignReason::DisallowedSignerKeyCommitment,
                signing_material,
                stage_key,
                timer.elapsed_micros(),
            ));
        }

        let signing_key = match decode_secp256k1_signing_key(
            signing_key_view.signing_key_material.expose_secret_bytes(),
        ) {
            Ok(key) => key,
            Err(reason) => {
                return Err(lift_sign_error(
                    reason,
                    signing_material,
                    stage_key,
                    timer.elapsed_micros(),
                ));
            }
        };
        if let Err(reason) = verify_signing_key_commitment_three_widths(
            &signing_key,
            &signing_key_view.public_key_commitment,
        ) {
            return Err(lift_sign_error(
                reason,
                signing_material,
                stage_key,
                timer.elapsed_micros(),
            ));
        }

        let Some(prehash) = derive_message_prehash(&message_view) else {
            return Err(lift_sign_error(
                Secp256k1SignReason::DeterministicSigningRefused,
                signing_material,
                stage_key,
                timer.elapsed_micros(),
            ));
        };
        let signature_bytes = match sign_prehash_slice_canonical_low_s(&signing_key, &prehash) {
            Ok(bytes) => bytes,
            Err(reason) => {
                return Err(lift_sign_error(
                    reason,
                    signing_material,
                    stage_key,
                    timer.elapsed_micros(),
                ));
            }
        };
        drop(signing_key);

        let product_params = DigitalSignatureConstructorParams {
            form_descriptor: SECP256K1_EMITTED_SIGNATURE_FORM,
            view: DigitalSignatureView {
                scheme_id: SECP256K1_SCHEME_ID,
                usage_isolation: SECP256K1_KEY_USAGE_ISOLATION,
                layer_role: message_view.layer_role,
                context_policy: message_view.context_policy,
                signer_key_commitment: signing_key_view.public_key_commitment,
                signature_bytes,
            },
        };
        Self::finalize_sign_output_and_commit(FinalizeSignParams {
            product_params,
            signing_material,
            commit_mode: SingleUseCommitMode::OutputEmission,
            stage_idempotency_key: stage_key,
            duration_micros: timer.elapsed_micros(),
        })
    }
}
