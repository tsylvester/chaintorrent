//! Concrete `issue` execution routine backing [`kem_port::port::IKemPort`] on [`super::Bb1Bls12_381ArkworksConcrete`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use kem_port::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
};
use kem_port::declaration::{KemInputSlot, KemInputSlotForms, KemOperation, KemOutputSlot};
use kem_port::error::{KemError, KemUnconsumedInput};
use kem_port::port::{
    KemIssueCallFuture, KemIssueInput, KemIssueOutput, KemIssueParams, KemIssuePayload,
};
use pairing_protocol_capability::bb1_kem::{
    Bb1BindIdentityParams, Bb1BindIdentityPayload, Bb1DecodeParameterSetParams,
    Bb1DecodeParameterSetPayload, Bb1IssueParams, Bb1IssuePayload, Bb1SealIssuanceSecretParams,
    Bb1SealIssuanceSecretPayload, IBb1KemCapability,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialProductConstructorParams, IssuanceSecretProductReceiptParams,
    IssuanceSecretView, PAIRING_SCALAR_BYTES, ParameterSetProductReceiptParams,
    SingleUseCredentialProductReceiptParams,
};

use crate::error::{
    Bb1Bls12_381ArkworksBindingMismatch, Bb1Bls12_381ArkworksCodecFailure,
    Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorParams,
};

use super::error_map::{extract_refusal_slot, lift_error, map_bb1_kem_error};
use super::inner_calls::{decode_identity_binding_components, derive_inner_key, draw_wide_entropy};
use super::interface::Bb1Bls12_381ArkworksConcrete;
use super::operations::{
    identity_binding_form, scope_credential_product_form, scope_issuance_secret_form,
    scope_parameter_set_form,
};

pub(super) fn execute_issue<'a>(
    concrete: &'a Bb1Bls12_381ArkworksConcrete,
    params: KemIssueParams,
    payload: KemIssuePayload,
) -> KemIssueCallFuture<'a> {
    Box::pin(async move {
        let KemIssuePayload {
            idempotency_key,
            input,
        } = payload;
        let KemIssueInput {
            parameter_set,
            issuance_secret,
            identity_binding,
        } = input;

        let input_forms = KemInputSlotForms::Issue {
            parameter_set_form: parameter_set.form_descriptor(),
            issuance_secret_form: issuance_secret.form_descriptor(),
            identity_binding: identity_binding_form(&identity_binding),
        };
        if let Err(refusal) = accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration: concrete.declaration.member_declaration().clone(),
                plan_params: params.plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms,
                single_use_input_form: Some(
                    issuance_secret
                        .form_descriptor()
                        .identity_scope()
                        .to_single_use_form_descriptor(SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: PAIRING_SCALAR_BYTES,
                        }),
                ),
            },
        ) {
            return Err(KemError::from_receipt_form_refusal(
                KemOperation::Issue,
                extract_refusal_slot(&refusal),
                Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
            ));
        }

        let identity_scope = params.plan_params.identity_scope;
        let param_set_form = scope_parameter_set_form(identity_scope);
        let issuance_secret_form = scope_issuance_secret_form(identity_scope);
        let cred_form = scope_credential_product_form(identity_scope);
        let posture = concrete.declaration.verification_posture();

        if let Err(err) = concrete.bb1_capability.decode_parameter_set(
            Bb1DecodeParameterSetParams {
                accepted_form: param_set_form,
            },
            Bb1DecodeParameterSetPayload {
                parameter_set: &parameter_set,
            },
        ) {
            return Err(lift_error(
                map_bb1_kem_error(
                    KemOperation::Issue,
                    KemInputSlot::ParameterSet,
                    None,
                    posture,
                    &err,
                ),
                Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
            ));
        }

        let param_view = match parameter_set.decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: param_set_form,
        }) {
            Ok(view) => view,
            Err(_) => {
                return Err(lift_error(
                    Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                        operation: KemOperation::Issue,
                        cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                            slot: KemInputSlot::ParameterSet,
                            reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                        },
                    }),
                    Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
                ));
            }
        };
        let param_digest = param_view.parameter_set_digest().clone();

        let id_components =
            match decode_identity_binding_components(KemOperation::Issue, &identity_binding) {
                Ok(components) => components,
                Err(err) => {
                    return Err(lift_error(
                        *err,
                        Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
                    ));
                }
            };
        let bound_identity = match concrete.bb1_capability.bind_identity(
            Bb1BindIdentityParams {
                parameter_set_form: param_set_form,
            },
            Bb1BindIdentityPayload {
                parameter_set: &parameter_set,
                target: id_components.as_bb1_target(),
            },
        ) {
            Ok(bound) => bound,
            Err(err) => {
                return Err(lift_error(
                    map_bb1_kem_error(
                        KemOperation::Issue,
                        KemInputSlot::IdentityBinding,
                        None,
                        posture,
                        &err,
                    ),
                    Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
                ));
            }
        };

        let child_key = match derive_inner_key(
            idempotency_key,
            b"bb1_bls12_381_arkworks.issue.issuance_coin_r",
            KemOperation::Issue,
        ) {
            Ok(key) => key,
            Err(err) => {
                return Err(lift_error(
                    *err,
                    Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
                ));
            }
        };
        let issuance_coin_r = match draw_wide_entropy(
            &concrete.deps.entropy_call_deps,
            child_key,
            KemOperation::Issue,
        )
        .await
        {
            Ok(coin) => coin,
            Err(err) => {
                return Err(lift_error(
                    *err,
                    Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
                ));
            }
        };

        let secret_view = match issuance_secret.decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: issuance_secret_form,
        }) {
            Ok(view) => view,
            Err(_) => {
                return Err(lift_error(
                    Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                        operation: KemOperation::Issue,
                        cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                            slot: KemInputSlot::IssuanceSecret,
                            reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                        },
                    }),
                    Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
                ));
            }
        };
        let (secret_digest, master_scalar_alpha) = match secret_view {
            IssuanceSecretView::BonehBoyenBls12_381Asset(material)
            | IssuanceSecretView::BonehBoyenBls12_381Entitlement(material) => {
                (material.parameter_set_digest, material.master_scalar_alpha)
            }
            IssuanceSecretView::BonehBoyenBn254Asset(_)
            | IssuanceSecretView::BonehBoyenBn254Entitlement(_)
            | IssuanceSecretView::C12MpCat5Asset(_)
            | IssuanceSecretView::C12MpCat3Asset(_)
            | IssuanceSecretView::AlternativeDDualEntitlement(_) => {
                return Err(lift_error(
                    Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                        operation: KemOperation::Issue,
                        cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                            slot: KemInputSlot::IssuanceSecret,
                            reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                        },
                    }),
                    Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
                ));
            }
        };
        if secret_digest != param_digest {
            return Err(lift_error(
                Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Issue,
                    cause: Bb1Bls12_381ArkworksErrorCause::CrossSlotBinding {
                        input_slot: KemInputSlot::IssuanceSecret,
                        mismatch: Bb1Bls12_381ArkworksBindingMismatch::ParameterSetDigest,
                    },
                }),
                Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
            ));
        }

        let retained_issuance_secret = match concrete.bb1_capability.seal_issuance_secret(
            Bb1SealIssuanceSecretParams {
                parameter_set_form: param_set_form,
            },
            Bb1SealIssuanceSecretPayload {
                parameter_set: &parameter_set,
                master_scalar_alpha: &master_scalar_alpha,
            },
        ) {
            Ok(retained) => retained,
            Err(err) => {
                return Err(lift_error(
                    map_bb1_kem_error(
                        KemOperation::Issue,
                        KemInputSlot::IssuanceSecret,
                        Some(KemOutputSlot::RetainedIssuanceSecret),
                        posture,
                        &err,
                    ),
                    Some(KemUnconsumedInput::IssuanceSecret(issuance_secret)),
                ));
            }
        };

        let bb1_issued = match concrete.bb1_capability.issue(
            Bb1IssueParams {
                parameter_set_form: param_set_form,
            },
            Bb1IssuePayload {
                parameter_set: &parameter_set,
                bound_identity: &bound_identity,
                issuance_secret,
                issuance_coin_r: &issuance_coin_r,
            },
        ) {
            Ok(out) => out,
            Err(issue_err) => {
                let mapped = map_bb1_kem_error(
                    KemOperation::Issue,
                    KemInputSlot::IssuanceSecret,
                    None,
                    posture,
                    issue_err.reason(),
                );
                let unconsumed = issue_err.into_unconsumed_issuance_secret();
                return Err(lift_error(
                    mapped,
                    Some(KemUnconsumedInput::IssuanceSecret(unconsumed)),
                ));
            }
        };

        let cred_view = bb1_issued
            .credential
            .decode_receipt(SingleUseCredentialProductReceiptParams {
                accepted_form: cred_form,
            })
            .map_err(|_| {
                lift_error(
                    Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                        operation: KemOperation::Issue,
                        cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                            slot: KemOutputSlot::IssuedCredential,
                            reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                        },
                    }),
                    None,
                )
            })?;
        let issued_credential = CredentialProduct::try_new(CredentialProductConstructorParams {
            form_descriptor: cred_form,
            view: cred_view,
        })
        .map_err(|_| {
            lift_error(
                Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Issue,
                    cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                        slot: KemOutputSlot::IssuedCredential,
                        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                    },
                }),
                None,
            )
        })?;

        Ok(KemIssueOutput {
            issuance_secret_commit_receipt: bb1_issued.commit_receipt,
            retained_issuance_secret,
            issued_credential,
            reissue_witness: bb1_issued.reissue_witness,
        })
    })
}
