//! Concrete `reissue`, `encapsulate`, and `decapsulate` execution routines backing [`kem_port::port::IKemPort`] on [`super::Bb1Bls12_381ArkworksConcrete`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use kdf_port::declaration::KdfDomainProfile;
use kdf_port::port::{DeploymentPieceGroupContext, KdfContextInput};
use kem_port::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
};
use kem_port::declaration::{KemInputSlot, KemInputSlotForms, KemOperation, KemOutputSlot};
use kem_port::error::{KemError, KemUnconsumedInput};
use kem_port::port::{
    KemDecapsulateCallFuture, KemDecapsulateOutput, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateCoinSource, KemEncapsulateOutput, KemEncapsulateParams,
    KemEncapsulatePayload, KemReissueCallFuture, KemReissueInput, KemReissueOutput,
    KemReissueParams, KemReissuePayload,
};
use pairing_protocol_capability::bb1_kem::{
    Bb1BindIdentityParams, Bb1BindIdentityPayload, Bb1CapsuleRef, Bb1CredentialRef,
    Bb1DecapsulateParams, Bb1DecapsulatePayload, Bb1DecodeParameterSetParams,
    Bb1DecodeParameterSetPayload, Bb1EncapsulateParams, Bb1EncapsulatePayload, Bb1ReissueParams,
    Bb1ReissuePayload, Bb1ReissuePurpose, IBb1KemCapability,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialProductConstructorParams, PAIRING_SCALAR_BYTES,
    SingleUseCredentialProductReceiptParams,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::piece_geometry::{
    CounterLayout, EncodeGroupIndexParams, GroupIndexForm, GroupIndexProduct, GroupIndexView,
};

use crate::error::{
    Bb1Bls12_381ArkworksCodecFailure, Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause,
    Bb1Bls12_381ArkworksErrorParams,
};

use super::error_map::{extract_refusal_slot, lift_error, map_bb1_kem_error};
use super::inner_calls::{
    decode_identity_binding_components, derive_inner_key, derive_kdf_wide_coin, draw_wide_entropy,
    normalize_publisher_seed,
};
use super::interface::Bb1Bls12_381ArkworksConcrete;
use super::operations::{
    identity_binding_form, scope_credential_product_form, scope_parameter_set_form,
};

pub(super) fn execute_reissue<'a>(
    concrete: &'a Bb1Bls12_381ArkworksConcrete,
    params: KemReissueParams,
    payload: KemReissuePayload,
) -> KemReissueCallFuture<'a> {
    Box::pin(async move {
        let KemReissuePayload {
            idempotency_key,
            input,
        } = payload;
        let KemReissueInput {
            parameter_set,
            source_credential,
            identity_binding,
        } = input;

        let source_cred_form = source_credential.form_descriptor();
        let input_forms = KemInputSlotForms::Reissue {
            parameter_set_form: parameter_set.form_descriptor(),
            source_credential_form: source_cred_form,
            source_single_use_scope: source_cred_form.identity_scope().to_single_use_scope(),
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
                    source_cred_form
                        .identity_scope()
                        .to_single_use_form_descriptor(SecretFormDescriptor::DecryptedCredential {
                            declared_byte_length: PAIRING_SCALAR_BYTES,
                        }),
                ),
            },
        ) {
            return Err(KemError::from_receipt_form_refusal(
                KemOperation::Reissue,
                extract_refusal_slot(&refusal),
                Some(KemUnconsumedInput::Credential(source_credential)),
            ));
        }

        let identity_scope = params.plan_params.identity_scope;
        let param_set_form = scope_parameter_set_form(identity_scope);
        let cred_form = scope_credential_product_form(identity_scope);
        let posture = concrete.declaration.verification_posture();
        let purpose = match params.plan_params.delivery_purpose {
            Some(DeliveryPurpose::Resale) => Bb1ReissuePurpose::SaleTransfer,
            Some(DeliveryPurpose::Grant) => Bb1ReissuePurpose::HolderAssistedGrant,
            Some(DeliveryPurpose::Mint | DeliveryPurpose::Replacement) | None => {
                return Err(KemError::from_receipt_form_refusal(
                    KemOperation::Reissue,
                    None,
                    Some(KemUnconsumedInput::Credential(source_credential)),
                ));
            }
        };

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
                    KemOperation::Reissue,
                    KemInputSlot::ParameterSet,
                    None,
                    posture,
                    &err,
                ),
                Some(KemUnconsumedInput::Credential(source_credential)),
            ));
        }

        let id_components =
            match decode_identity_binding_components(KemOperation::Reissue, &identity_binding) {
                Ok(components) => components,
                Err(err) => {
                    return Err(lift_error(
                        *err,
                        Some(KemUnconsumedInput::Credential(source_credential)),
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
                        KemOperation::Reissue,
                        KemInputSlot::IdentityBinding,
                        None,
                        posture,
                        &err,
                    ),
                    Some(KemUnconsumedInput::Credential(source_credential)),
                ));
            }
        };

        let child_key = match derive_inner_key(
            idempotency_key,
            b"bb1_bls12_381_arkworks.reissue.rerandomization_coin_s",
            KemOperation::Reissue,
        ) {
            Ok(key) => key,
            Err(err) => {
                return Err(lift_error(
                    *err,
                    Some(KemUnconsumedInput::Credential(source_credential)),
                ));
            }
        };
        let rerandomization_coin_s = match draw_wide_entropy(
            &concrete.deps.entropy_call_deps,
            child_key,
            KemOperation::Reissue,
        )
        .await
        {
            Ok(coin) => coin,
            Err(err) => {
                return Err(lift_error(
                    *err,
                    Some(KemUnconsumedInput::Credential(source_credential)),
                ));
            }
        };

        let bb1_reissued = match concrete.bb1_capability.reissue(
            Bb1ReissueParams {
                parameter_set_form: param_set_form,
                purpose,
            },
            Bb1ReissuePayload {
                parameter_set: &parameter_set,
                bound_identity: &bound_identity,
                credential: source_credential,
                rerandomization_coin_s: &rerandomization_coin_s,
            },
        ) {
            Ok(out) => out,
            Err(reissue_err) => {
                let mapped = map_bb1_kem_error(
                    KemOperation::Reissue,
                    KemInputSlot::SourceCredential,
                    None,
                    posture,
                    reissue_err.reason(),
                );
                let unconsumed = reissue_err.into_unconsumed_credential();
                return Err(lift_error(
                    mapped,
                    Some(KemUnconsumedInput::Credential(unconsumed)),
                ));
            }
        };

        let cred_view = bb1_reissued
            .credential
            .decode_receipt(SingleUseCredentialProductReceiptParams {
                accepted_form: cred_form,
            })
            .map_err(|_| {
                lift_error(
                    Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                        operation: KemOperation::Reissue,
                        cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                            slot: KemOutputSlot::ReissuedCredential,
                            reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                        },
                    }),
                    None,
                )
            })?;
        let reissued_credential = CredentialProduct::try_new(CredentialProductConstructorParams {
            form_descriptor: cred_form,
            view: cred_view,
        })
        .map_err(|_| {
            lift_error(
                Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Reissue,
                    cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                        slot: KemOutputSlot::ReissuedCredential,
                        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                    },
                }),
                None,
            )
        })?;

        Ok(KemReissueOutput {
            source_credential_commit_receipt: bb1_reissued.commit_receipt,
            reissued_credential,
            reissue_witness: bb1_reissued.reissue_witness,
        })
    })
}

pub(super) fn execute_encapsulate<'a>(
    concrete: &'a Bb1Bls12_381ArkworksConcrete,
    params: KemEncapsulateParams,
    payload: KemEncapsulatePayload,
) -> KemEncapsulateCallFuture<'a> {
    Box::pin(async move {
        let input_forms = KemInputSlotForms::Encapsulate {
            parameter_set_form: payload.input.parameter_set.form_descriptor(),
            deployment_id_form: payload.input.deployment_id.form_descriptor(),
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
                single_use_input_form: None,
            },
        ) {
            return Err(KemError::from_receipt_form_refusal(
                KemOperation::Encapsulate,
                extract_refusal_slot(&refusal),
                None,
            ));
        }

        let identity_scope = params.plan_params.identity_scope;
        let param_set_form = scope_parameter_set_form(identity_scope);
        let posture = concrete.declaration.verification_posture();

        concrete
            .bb1_capability
            .decode_parameter_set(
                Bb1DecodeParameterSetParams {
                    accepted_form: param_set_form,
                },
                Bb1DecodeParameterSetPayload {
                    parameter_set: &payload.input.parameter_set,
                },
            )
            .map_err(|err| {
                lift_error(
                    map_bb1_kem_error(
                        KemOperation::Encapsulate,
                        KemInputSlot::ParameterSet,
                        None,
                        posture,
                        &err,
                    ),
                    None,
                )
            })?;

        let encapsulation_coin_t = match payload.input.coin_source {
            KemEncapsulateCoinSource::FreshEntropy => {
                let child_key = derive_inner_key(
                    payload.idempotency_key,
                    b"bb1_bls12_381_arkworks.encapsulate.encapsulation_coin_t",
                    KemOperation::Encapsulate,
                )
                .map_err(|err| lift_error(*err, None))?;
                draw_wide_entropy(
                    &concrete.deps.entropy_call_deps,
                    child_key,
                    KemOperation::Encapsulate,
                )
                .await
                .map_err(|err| lift_error(*err, None))?
            }
            KemEncapsulateCoinSource::PublisherDerived(seed) => {
                if seed.asset_derivation_seed.form_descriptor().material_kind()
                    != SecretMaterialKind::PublisherDerivationSeed
                {
                    return Err(lift_error(
                        Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                            operation: KemOperation::Encapsulate,
                            cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                                slot: KemInputSlot::ParameterSet,
                                reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                            },
                        }),
                        None,
                    ));
                }
                let group_index = GroupIndexProduct::encode(EncodeGroupIndexParams {
                    form: GroupIndexForm::EvmAbi,
                    view: GroupIndexView {
                        group_index: seed.piece_group_index,
                    },
                })
                .map_err(|_| {
                    lift_error(
                        Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                            operation: KemOperation::Encapsulate,
                            cause: Bb1Bls12_381ArkworksErrorCause::InputEncoding {
                                slot: KemInputSlot::DeploymentId,
                                reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                            },
                        }),
                        None,
                    )
                })?;
                let child_key = derive_inner_key(
                    payload.idempotency_key,
                    b"bb1_bls12_381_arkworks.encapsulate.kdf_encapsulation_coin_t",
                    KemOperation::Encapsulate,
                )
                .map_err(|err| lift_error(*err, None))?;
                let normalized_seed = normalize_publisher_seed(
                    &concrete.deps.hashing_call_deps,
                    payload.idempotency_key,
                    KemOperation::Encapsulate,
                    seed.asset_derivation_seed,
                )
                .map_err(|err| lift_error(*err, None))?;
                derive_kdf_wide_coin(
                    &concrete.deps.kdf_call_deps,
                    child_key,
                    KemOperation::Encapsulate,
                    KdfDomainProfile::PieceGroupCapsuleCoins,
                    normalized_seed,
                    KdfContextInput::DeploymentPieceGroup(DeploymentPieceGroupContext {
                        deployment_id: payload.input.deployment_id,
                        group_index,
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    }),
                )
                .map_err(|err| lift_error(*err, None))?
            }
        };

        let bb1_encap = concrete
            .bb1_capability
            .encapsulate(
                Bb1EncapsulateParams {
                    parameter_set_form: param_set_form,
                },
                Bb1EncapsulatePayload {
                    parameter_set: &payload.input.parameter_set,
                    encapsulation_coin_t: &encapsulation_coin_t,
                },
            )
            .map_err(|err| {
                lift_error(
                    map_bb1_kem_error(
                        KemOperation::Encapsulate,
                        KemInputSlot::ParameterSet,
                        Some(KemOutputSlot::Capsule),
                        posture,
                        &err,
                    ),
                    None,
                )
            })?;
        let encapsulated_key = bb1_encap.encapsulated_key.into_single_use().map_err(|_| {
            lift_error(
                Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Encapsulate,
                    cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                        slot: KemOutputSlot::EncapsulatedKey,
                        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                    },
                }),
                None,
            )
        })?;

        Ok(KemEncapsulateOutput {
            capsule: bb1_encap.capsule,
            encapsulated_key,
        })
    })
}

pub(super) fn execute_decapsulate<'a>(
    concrete: &'a Bb1Bls12_381ArkworksConcrete,
    params: KemDecapsulateParams,
    payload: KemDecapsulatePayload,
) -> KemDecapsulateCallFuture<'a> {
    Box::pin(async move {
        let input_forms = KemInputSlotForms::Decapsulate {
            parameter_set_form: payload.input.parameter_set.form_descriptor(),
            credential_form: payload.input.credential.form_descriptor(),
            capsule_form: payload.input.capsule.form_descriptor(),
            identity_binding: identity_binding_form(&payload.input.identity_binding),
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
                single_use_input_form: None,
            },
        ) {
            return Err(KemError::from_receipt_form_refusal(
                KemOperation::Decapsulate,
                extract_refusal_slot(&refusal),
                None,
            ));
        }

        let identity_scope = params.plan_params.identity_scope;
        let param_set_form = scope_parameter_set_form(identity_scope);
        let posture = concrete.declaration.verification_posture();

        concrete
            .bb1_capability
            .decode_parameter_set(
                Bb1DecodeParameterSetParams {
                    accepted_form: param_set_form,
                },
                Bb1DecodeParameterSetPayload {
                    parameter_set: &payload.input.parameter_set,
                },
            )
            .map_err(|err| {
                lift_error(
                    map_bb1_kem_error(
                        KemOperation::Decapsulate,
                        KemInputSlot::ParameterSet,
                        None,
                        posture,
                        &err,
                    ),
                    None,
                )
            })?;

        let id_components = decode_identity_binding_components(
            KemOperation::Decapsulate,
            &payload.input.identity_binding,
        )
        .map_err(|err| lift_error(*err, None))?;
        let bound_identity = concrete
            .bb1_capability
            .bind_identity(
                Bb1BindIdentityParams {
                    parameter_set_form: param_set_form,
                },
                Bb1BindIdentityPayload {
                    parameter_set: &payload.input.parameter_set,
                    target: id_components.as_bb1_target(),
                },
            )
            .map_err(|err| {
                lift_error(
                    map_bb1_kem_error(
                        KemOperation::Decapsulate,
                        KemInputSlot::IdentityBinding,
                        None,
                        posture,
                        &err,
                    ),
                    None,
                )
            })?;

        let bb1_decap = concrete
            .bb1_capability
            .decapsulate(
                Bb1DecapsulateParams {
                    parameter_set_form: param_set_form,
                },
                Bb1DecapsulatePayload {
                    parameter_set: &payload.input.parameter_set,
                    bound_identity: &bound_identity,
                    credential: Bb1CredentialRef::MultiUse(&payload.input.credential),
                    capsule: Bb1CapsuleRef::Product(&payload.input.capsule),
                },
            )
            .map_err(|err| {
                lift_error(
                    map_bb1_kem_error(
                        KemOperation::Decapsulate,
                        KemInputSlot::Capsule,
                        None,
                        posture,
                        &err,
                    ),
                    None,
                )
            })?;
        let encapsulated_key = bb1_decap.encapsulated_key.into_single_use().map_err(|_| {
            lift_error(
                Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Decapsulate,
                    cause: Bb1Bls12_381ArkworksErrorCause::OutputEncoding {
                        slot: KemOutputSlot::EncapsulatedKey,
                        reason: Bb1Bls12_381ArkworksCodecFailure::MalformedHeader,
                    },
                }),
                None,
            )
        })?;

        Ok(KemDecapsulateOutput { encapsulated_key })
    })
}
