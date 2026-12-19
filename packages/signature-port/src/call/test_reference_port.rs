//! Deterministic in-memory reference [`ISignaturePort`] test double for [`super`] unit and contract-runner tests.

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::intent_and_voucher_forms::signature_byte_bounds_for_scheme;

use crate::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureInputForms, SignatureSignInputForms, SignatureSigningCustodyForm,
    SignatureVerifyInputForms, accept_signature_forms,
};
use crate::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureConstructorParamsOverrides,
    DigitalSignatureFormDescriptor, DigitalSignatureProduct, DigitalSignatureReceiptParams,
    DigitalSignatureView, SignatureMemberDeclaration, SignatureMessageReceiptParams,
    SignatureVerificationConstructorParams, SignatureVerificationFormDescriptor,
    SignatureVerificationProduct, SignatureVerificationView, SigningKeyReceiptParams,
    SigningMaterialSlot, VerifyingKeyReceiptParams, build_digital_signature_product,
};
use crate::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureVerifyCause,
};
use crate::port::{
    ISignaturePort, SignatureSignFuture, SignatureSignInput, SignatureSignParams,
    SignatureSignPayload, SignatureVerifyFuture, SignatureVerifyParams, SignatureVerifyPayload,
};

pub(super) use super::test_reference_fixtures::{
    ReferenceFaultMode, ReferenceMemberError, build_all_members_call_deps,
    declaration_for_identifier, keypair_fixtures_for_declaration,
};
use super::test_reference_fixtures::{
    compute_deterministic_signature_bytes, map_sign_refusal_slot, map_verify_refusal_slot,
};

#[derive(Clone)]
pub(super) struct ReferenceSignaturePort {
    pub(super) declaration: SignatureMemberDeclaration,
    pub(super) fault_mode: ReferenceFaultMode,
}

impl ISignaturePort for ReferenceSignaturePort {
    fn sign<'a>(
        &'a self,
        params: SignatureSignParams,
        payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a> {
        let declaration = self.declaration.clone();
        let fault_mode = self.fault_mode;
        Box::pin(async move {
            let member_identifier = declaration.member_identifier();
            let SignatureSignPayload {
                idempotency_key,
                input:
                    SignatureSignInput {
                        signing_material,
                        message,
                    },
            } = payload;

            let recover_su = |slot: SigningMaterialSlot| {
                if fault_mode == ReferenceFaultMode::DropSingleUseMaterialOnSignRefusal {
                    None
                } else {
                    slot.into_single_use()
                }
            };

            if fault_mode == ReferenceFaultMode::SimulateHedgedEntropyPreEffectFailure {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::PreEffectFailure,
                        cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                            ReferenceMemberError::SimulatedHedgedEntropyFailure,
                        )),
                        unconsumed_signing_material: recover_su(signing_material),
                    },
                }));
            }

            let signing_key_form = signing_material.form_descriptor();
            let signing_custody_form = match &signing_material {
                SigningMaterialSlot::Persistent(key) => SignatureSigningCustodyForm::Persistent {
                    secret_form: key.form_descriptor().secret_form_descriptor(),
                },
                SigningMaterialSlot::SingleUse(su) => SignatureSigningCustodyForm::SingleUse {
                    single_use_form: su.single_use_form_descriptor(),
                },
            };
            let accept_res = accept_signature_forms(
                &SignatureAcceptanceDeps {},
                SignatureAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params: params.plan_params.clone(),
                    collaborator_set: declaration.collaborator_set(),
                },
                SignatureAcceptancePayload {
                    input_forms: SignatureInputForms::Sign(SignatureSignInputForms {
                        signing_key_form,
                        signing_custody_form,
                        message_form: message.form_descriptor(),
                    }),
                    protocol_binding: None,
                    provenance: None,
                },
            );
            if let Err(refusal) = accept_res {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::ValueRefusal,
                        cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                            expected_slot: map_sign_refusal_slot(&refusal),
                        },
                        unconsumed_signing_material: recover_su(signing_material),
                    },
                }));
            }

            let malformed_disp = if fault_mode
                == ReferenceFaultMode::ReturnPreEffectOnMalformedInsteadOfValueRefusal
            {
                SignaturePreEffectDisposition::PreEffectFailure
            } else {
                SignaturePreEffectDisposition::ValueRefusal
            };

            let key_view = match signing_material.decode_receipt(SigningKeyReceiptParams {
                accepted_form: signing_key_form,
            }) {
                Ok(view) => view,
                Err(err) => {
                    if fault_mode == ReferenceFaultMode::AcceptMalformedInputsWithDefaultOutput {
                        return Ok(build_digital_signature_product(
                            DigitalSignatureConstructorParamsOverrides {
                                form_descriptor: Some(declaration.emitted_signature_form()),
                                view: None,
                            },
                        ));
                    }
                    return Err(SignatureError::new(SignatureErrorParams {
                        member_identifier,
                        stage_idempotency_key: Some(idempotency_key),
                        classification: SignatureErrorClassification::SignPreEffect {
                            disposition: malformed_disp,
                            cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                                ReferenceMemberError::ReceiptDecodeFailed(err.to_string()),
                            )),
                            unconsumed_signing_material: recover_su(signing_material),
                        },
                    }));
                }
            };

            let msg_view = match message.decode_receipt(SignatureMessageReceiptParams {
                accepted_form: message.form_descriptor(),
            }) {
                Ok(view) => view,
                Err(err) => {
                    return Err(SignatureError::new(SignatureErrorParams {
                        member_identifier,
                        stage_idempotency_key: Some(idempotency_key),
                        classification: SignatureErrorClassification::SignPreEffect {
                            disposition: malformed_disp,
                            cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                                ReferenceMemberError::ReceiptDecodeFailed(err.to_string()),
                            )),
                            unconsumed_signing_material: recover_su(signing_material),
                        },
                    }));
                }
            };

            if let ReferenceFaultMode::FailSignWhenMessageAtLeastBytes(min_fail_len) = fault_mode
                && msg_view.message_bytes.len() >= min_fail_len
            {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::PreEffectFailure,
                        cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                            ReferenceMemberError::SimulatedHedgedEntropyFailure,
                        )),
                        unconsumed_signing_material: recover_su(signing_material),
                    },
                }));
            }

            let bounds = params.plan_params.declared_context_bounds();
            if fault_mode != ReferenceFaultMode::AcceptOutsideContextBounds
                && !bounds.contains(msg_view.domain_context.len())
            {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::ValueRefusal,
                        cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                            ReferenceMemberError::DomainContextOutOfDeclaredBounds {
                                min_bytes: bounds.min_bytes(),
                                max_bytes: bounds.max_bytes(),
                                actual_bytes: msg_view.domain_context.len(),
                            },
                        )),
                        unconsumed_signing_material: recover_su(signing_material),
                    },
                }));
            }

            let comp_collision = match key_view.composite_component_commitments {
                Some(comp) => {
                    params
                        .plan_params
                        .contains_disallowed_component_commitment(&comp.mldsa_component_commitment)
                        || params.plan_params.contains_disallowed_component_commitment(
                            &comp.p384_component_commitment,
                        )
                }
                None => false,
            };
            if params
                .plan_params
                .contains_disallowed_component_commitment(&key_view.public_key_commitment)
                || comp_collision
            {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::ValueRefusal,
                        cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                            ReferenceMemberError::DisallowedComponentCommitmentReuse,
                        )),
                        unconsumed_signing_material: recover_su(signing_material),
                    },
                }));
            }

            if fault_mode == ReferenceFaultMode::EmitWrongSchemeSignatureOutput {
                let wrong_form = match declaration.emitted_signature_form() {
                    DigitalSignatureFormDescriptor::MlDsa87 => {
                        DigitalSignatureFormDescriptor::Ed25519
                    }
                    DigitalSignatureFormDescriptor::MlDsa65
                    | DigitalSignatureFormDescriptor::CompositeMlDsa87P384
                    | DigitalSignatureFormDescriptor::CompositeMlDsa65P384
                    | DigitalSignatureFormDescriptor::Ed25519
                    | DigitalSignatureFormDescriptor::Secp256k1
                    | DigitalSignatureFormDescriptor::EcdsaP256
                    | DigitalSignatureFormDescriptor::EcdsaP384 => {
                        DigitalSignatureFormDescriptor::MlDsa87
                    }
                };
                return Ok(build_digital_signature_product(
                    DigitalSignatureConstructorParamsOverrides {
                        form_descriptor: Some(wrong_form),
                        view: None,
                    },
                ));
            }

            if fault_mode == ReferenceFaultMode::EmitCorruptSignatureWireBytes {
                let mut wrong_commitment = key_view.public_key_commitment;
                wrong_commitment[0] = wrong_commitment[0].wrapping_add(1).max(1);
                let sig_bounds = signature_byte_bounds_for_scheme(key_view.scheme_id);
                let sig_bytes = compute_deterministic_signature_bytes(
                    &wrong_commitment,
                    &msg_view,
                    sig_bounds.min_bytes,
                );
                if let Ok(bad_sig) =
                    DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
                        form_descriptor: declaration.emitted_signature_form(),
                        view: DigitalSignatureView {
                            scheme_id: key_view.scheme_id,
                            usage_isolation: key_view.usage_isolation,
                            layer_role: msg_view.layer_role,
                            context_policy: msg_view.context_policy,
                            signer_key_commitment: wrong_commitment,
                            signature_bytes: sig_bytes,
                        },
                    })
                {
                    return Ok(bad_sig);
                }
            }

            if let Some(su) = signing_material.into_single_use()
                && let Err(commit_err) = su.commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
            {
                let err_msg = commit_err.reason().to_string();
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::ValueRefusal,
                        cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                            ReferenceMemberError::ReceiptDecodeFailed(err_msg),
                        )),
                        unconsumed_signing_material: Some(commit_err.into_unconsumed()),
                    },
                }));
            }

            let sig_bounds = signature_byte_bounds_for_scheme(key_view.scheme_id);
            let signature_bytes = compute_deterministic_signature_bytes(
                &key_view.public_key_commitment,
                &msg_view,
                sig_bounds.min_bytes,
            );
            DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
                form_descriptor: declaration.emitted_signature_form(),
                view: DigitalSignatureView {
                    scheme_id: key_view.scheme_id,
                    usage_isolation: key_view.usage_isolation,
                    layer_role: msg_view.layer_role,
                    context_policy: msg_view.context_policy,
                    signer_key_commitment: key_view.public_key_commitment,
                    signature_bytes,
                },
            })
            .map_err(|err| {
                SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::ValueRefusal,
                        cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                            ReferenceMemberError::ReceiptDecodeFailed(err.to_string()),
                        )),
                        unconsumed_signing_material: None,
                    },
                })
            })
        })
    }

    fn verify<'a>(
        &'a self,
        params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a> {
        let declaration = self.declaration.clone();
        let fault_mode = self.fault_mode;
        Box::pin(async move {
            let member_identifier = declaration.member_identifier();
            let idempotency_key = payload.idempotency_key;
            let input = payload.input;

            let accept_res = accept_signature_forms(
                &SignatureAcceptanceDeps {},
                SignatureAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params: params.plan_params.clone(),
                    collaborator_set: declaration.collaborator_set(),
                },
                SignatureAcceptancePayload {
                    input_forms: SignatureInputForms::Verify(SignatureVerifyInputForms {
                        verifying_key_form: input.verifying_key.form_descriptor(),
                        message_form: input.message.form_descriptor(),
                        signature_form: input.signature.form_descriptor(),
                    }),
                    protocol_binding: None,
                    provenance: None,
                },
            );
            if let Err(refusal) = accept_res {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::ReceiptFormRefusal {
                            expected_slot: map_verify_refusal_slot(&refusal),
                        },
                    },
                }));
            }

            let vk_view = input
                .verifying_key
                .decode_receipt(VerifyingKeyReceiptParams {
                    accepted_form: input.verifying_key.form_descriptor(),
                })
                .map_err(|err| {
                    SignatureError::new(SignatureErrorParams {
                        member_identifier,
                        stage_idempotency_key: Some(idempotency_key),
                        classification: SignatureErrorClassification::Verify {
                            disposition: SignatureDisposition::ValueRefusal,
                            cause: SignatureVerifyCause::MemberSource(Box::new(
                                ReferenceMemberError::ReceiptDecodeFailed(err.to_string()),
                            )),
                        },
                    })
                })?;

            let msg_view = input
                .message
                .decode_receipt(SignatureMessageReceiptParams {
                    accepted_form: input.message.form_descriptor(),
                })
                .map_err(|err| {
                    SignatureError::new(SignatureErrorParams {
                        member_identifier,
                        stage_idempotency_key: Some(idempotency_key),
                        classification: SignatureErrorClassification::Verify {
                            disposition: SignatureDisposition::ValueRefusal,
                            cause: SignatureVerifyCause::MemberSource(Box::new(
                                ReferenceMemberError::ReceiptDecodeFailed(err.to_string()),
                            )),
                        },
                    })
                })?;

            let sig_view = input
                .signature
                .decode_receipt(DigitalSignatureReceiptParams {
                    accepted_form: input.signature.form_descriptor(),
                })
                .map_err(|err| {
                    SignatureError::new(SignatureErrorParams {
                        member_identifier,
                        stage_idempotency_key: Some(idempotency_key),
                        classification: SignatureErrorClassification::Verify {
                            disposition: SignatureDisposition::ValueRefusal,
                            cause: SignatureVerifyCause::MemberSource(Box::new(
                                ReferenceMemberError::ReceiptDecodeFailed(err.to_string()),
                            )),
                        },
                    })
                })?;

            if let ReferenceFaultMode::FailVerifyWhenMessageAtLeastBytes(min_fail_len) = fault_mode
                && msg_view.message_bytes.len() >= min_fail_len
            {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::PreEffectFailure,
                        cause: SignatureVerifyCause::MemberSource(Box::new(
                            ReferenceMemberError::SimulatedHedgedEntropyFailure,
                        )),
                    },
                }));
            }

            let bounds = params.plan_params.declared_context_bounds();
            if fault_mode != ReferenceFaultMode::AcceptOutsideContextBounds
                && !bounds.contains(msg_view.domain_context.len())
            {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::MemberSource(Box::new(
                            ReferenceMemberError::DomainContextOutOfDeclaredBounds {
                                min_bytes: bounds.min_bytes(),
                                max_bytes: bounds.max_bytes(),
                                actual_bytes: msg_view.domain_context.len(),
                            },
                        )),
                    },
                }));
            }

            let comp_collision = match vk_view.composite_component_commitments {
                Some(comp) => {
                    params
                        .plan_params
                        .contains_disallowed_component_commitment(&comp.mldsa_component_commitment)
                        || params.plan_params.contains_disallowed_component_commitment(
                            &comp.p384_component_commitment,
                        )
                }
                None => false,
            };
            if params
                .plan_params
                .contains_disallowed_component_commitment(&vk_view.key_commitment)
                || comp_collision
            {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::MemberSource(Box::new(
                            ReferenceMemberError::DisallowedComponentCommitmentReuse,
                        )),
                    },
                }));
            }

            if vk_view.key_commitment != sig_view.signer_key_commitment
                || sig_view.layer_role != msg_view.layer_role
                || sig_view.context_policy != msg_view.context_policy
            {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::MemberSource(Box::new(
                            ReferenceMemberError::CrossSlotKeyCommitmentMismatch,
                        )),
                    },
                }));
            }

            let expected_sig_bytes = compute_deterministic_signature_bytes(
                &vk_view.key_commitment,
                &msg_view,
                sig_view.signature_bytes.len(),
            );
            if sig_view.signature_bytes != expected_sig_bytes {
                return Err(SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::MemberSource(Box::new(
                            ReferenceMemberError::CryptographicSignatureMismatch,
                        )),
                    },
                }));
            }

            SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
                form_descriptor: SignatureVerificationFormDescriptor::for_scheme(vk_view.scheme_id),
                view: SignatureVerificationView {
                    scheme_id: vk_view.scheme_id,
                    layer_role: msg_view.layer_role,
                    context_policy: msg_view.context_policy,
                    verified_key_commitment: vk_view.key_commitment,
                    replay_binding: msg_view.replay_binding,
                },
            })
            .map_err(|err| {
                SignatureError::new(SignatureErrorParams {
                    member_identifier,
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::MemberSource(Box::new(
                            ReferenceMemberError::ReceiptDecodeFailed(err.to_string()),
                        )),
                    },
                })
            })
        })
    }
}
