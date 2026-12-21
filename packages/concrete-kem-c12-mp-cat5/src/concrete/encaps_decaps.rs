//! `encapsulate` and `decapsulate` execution for [`super::C12MpCat5Kem`].

use kem_port::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, accept_kem_forms,
};
use kem_port::declaration::{
    KemCrossSlotRelation, KemInputSlot, KemInputSlotForms, KemOperation, KemOutputSlot,
};
use kem_port::error::KemError;
use kem_port::port::{
    KemDecapsulateCallFuture, KemDecapsulateOutput, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateCoinSource, KemEncapsulateOutput, KemEncapsulateParams,
    KemEncapsulatePayload,
};
use lattice_capability::c12_mp_kem::{
    DecapsulateC12MpParams, DecapsulateC12MpPayload, EncapsulateC12MpParams,
    EncapsulateC12MpPayload, IC12MpKemCapability, UnpackCapsuleParams, UnpackCapsulePayload,
    UnpackCredentialERestParams, UnpackCredentialERestPayload,
};
use protocol_products::capsule_and_key_forms::{
    C12MpCapsuleMaterialView, CapsuleFormDescriptor, CapsuleProduct,
    CapsuleProductConstructorParams, CapsuleView, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyView, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
};
use tracing::Instrument;

use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

use super::collaborators::{
    build_capsule_context, classify_check_credential_error, decode_asset_deployment_bytes,
    decode_c12_mp_cat5_capsule, decode_c12_mp_cat5_credential, decode_c12_mp_cat5_parameter_set,
    decode_digest_bytes, digests_ct_eq, project_identity_binding_form,
};
use super::interface::{
    BoxedKemError, C12_MP_CAT5_CAPSULE_XOF_DOMAIN_TAG, C12_MP_CAT5_CHILD_ENTROPY_ENCAPS_LABEL,
    C12_MP_CAT5_CHILD_HASHING_ENCAPS_XOF_LABEL, C12_MP_CAT5_CHILD_KDF_DECAPS_LABEL,
    C12_MP_CAT5_CHILD_KDF_ENCAPS_LABEL, C12_MP_CAT5_ENCAPSULATE_SAMPLER_DOMAIN_TAG, C12MpCat5Kem,
    DrawEntropyCoinParams, ExpandPublisherXofCoinParams, InternalDecapsulateReturn,
    InternalEncapsulateReturn, VerifiedPublicParametersInput,
};
use super::telemetry::{
    TelemetryTimer, build_op_span, classify_composition_refusal_slot, emit_err_event, emit_ok_event,
};

fn box_plain_err(err: C12MpCat5Error) -> BoxedKemError {
    Box::new(err.into_kem_error(None))
}

impl C12MpCat5Kem {
    pub(super) fn execute_encapsulate<'a>(
        &'a self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        let span = build_op_span(
            &payload.idempotency_key,
            self.member_identifier(),
            self.parameter_profile,
            KemOperation::Encapsulate,
            params.plan_params,
        );
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self.execute_encapsulate_inner(params, payload).await;
                match &outcome {
                    Ok(_) => emit_ok_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Encapsulate,
                        CapsuleFormDescriptor::C12MpCat5Asset.name(),
                        timer.elapsed_micros(),
                    ),
                    Err(err) => emit_err_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Encapsulate,
                        err,
                        timer.elapsed_micros(),
                    ),
                }
                outcome.map_err(|boxed| *boxed)
            }
            .instrument(span),
        )
    }

    async fn execute_encapsulate_inner(
        &self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> InternalEncapsulateReturn {
        let input_forms = KemInputSlotForms::Encapsulate {
            parameter_set_form: payload.input.parameter_set.form_descriptor(),
            deployment_id_form: payload.input.deployment_id.form_descriptor(),
        };
        if let Err(refusal) = accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration: self.kem_declaration().clone(),
                plan_params: params.plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms,
                single_use_input_form: None,
            },
        ) {
            return Err(Box::new(KemError::from_receipt_form_refusal(
                params.plan_params.operation,
                classify_composition_refusal_slot(&refusal),
                None,
            )));
        }

        let ps_view = decode_c12_mp_cat5_parameter_set(
            KemOperation::Encapsulate,
            &payload.input.parameter_set,
        )
        .map_err(box_plain_err)?;

        let deployment_bytes = payload
            .input
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map(|view| view.bytes)
            .map_err(|_| {
                box_plain_err(C12MpCat5Error::from(
                    C12MpCat5RefusalDetail::InputProductReceipt {
                        operation: KemOperation::Encapsulate,
                        slot: KemInputSlot::DeploymentId,
                    },
                ))
            })?;

        let verified_pp = self
            .verify_public_parameters_and_digest(VerifiedPublicParametersInput {
                operation: KemOperation::Encapsulate,
                idempotency_key: payload.idempotency_key,
                view: &ps_view,
            })
            .map_err(box_plain_err)?;

        let fo_seed_len = self.parameter_profile.fo_seed_byte_length();
        let encapsulation_coin = match payload.input.coin_source {
            KemEncapsulateCoinSource::FreshEntropy => self
                .draw_entropy_coin(DrawEntropyCoinParams {
                    parent_key: &payload.idempotency_key,
                    child_label: C12_MP_CAT5_CHILD_ENTROPY_ENCAPS_LABEL,
                    draw_byte_length: fo_seed_len,
                    operation: KemOperation::Encapsulate,
                    output_slot: KemOutputSlot::Capsule,
                })
                .await
                .map_err(box_plain_err)?,
            KemEncapsulateCoinSource::PublisherDerived(seed) => {
                let mut prefix = Vec::with_capacity(
                    1_usize
                        .saturating_add(deployment_bytes.len())
                        .saturating_add(8),
                );
                prefix.push(self.parameter_profile.tag());
                prefix.extend_from_slice(&deployment_bytes);
                prefix.extend_from_slice(&seed.piece_group_index.index().to_le_bytes());
                self.expand_publisher_xof_coin(ExpandPublisherXofCoinParams {
                    parent_key: &payload.idempotency_key,
                    child_label: C12_MP_CAT5_CHILD_HASHING_ENCAPS_XOF_LABEL,
                    domain_tag_bytes: C12_MP_CAT5_CAPSULE_XOF_DOMAIN_TAG,
                    public_prefix_bytes: prefix,
                    asset_derivation_seed: seed.asset_derivation_seed,
                    output_byte_length: fo_seed_len,
                    operation: KemOperation::Encapsulate,
                    output_slot: KemOutputSlot::Capsule,
                })
                .map_err(box_plain_err)?
            }
        };

        let capsule_context = build_capsule_context(
            self.parameter_profile.tag(),
            &verified_pp.digest_bytes,
            &deployment_bytes,
        );

        let enc_out = self
            .engine
            .encapsulate(
                EncapsulateC12MpParams,
                EncapsulateC12MpPayload {
                    public_parameters: &verified_pp.public_parameters,
                    encapsulation_coin,
                    domain_tag: C12_MP_CAT5_ENCAPSULATE_SAMPLER_DOMAIN_TAG,
                    capsule_context: &capsule_context,
                },
            )
            .map_err(|_| {
                box_plain_err(C12MpCat5Error::from(
                    C12MpCat5RefusalDetail::AlgebraicInvariant {
                        operation: KemOperation::Encapsulate,
                        reason: C12MpCat5AlgebraicReason::FoDerandomizedNoiseBounds,
                    },
                ))
            })?;

        let packed_capsule = enc_out.capsule.packed_components().clone();

        let single_use_prekey =
            enc_out
                .encapsulated_key
                .into_single_use_wrapper()
                .map_err(|_| {
                    box_plain_err(C12MpCat5Error::from(
                        C12MpCat5RefusalDetail::OutputProductEncoding {
                            operation: KemOperation::Encapsulate,
                            slot: KemOutputSlot::EncapsulatedKey,
                        },
                    ))
                })?;

        let derived_key_material = self
            .derive_kdf_encapsulated_key(
                &payload.idempotency_key,
                C12_MP_CAT5_CHILD_KDF_ENCAPS_LABEL,
                single_use_prekey,
                capsule_context,
                KemOperation::Encapsulate,
            )
            .map_err(box_plain_err)?;

        let capsule = CapsuleProduct::try_new(CapsuleProductConstructorParams {
            form_descriptor: CapsuleFormDescriptor::C12MpCat5Asset,
            view: CapsuleView::C12MpCat5Asset(C12MpCapsuleMaterialView {
                parameter_set_digest: verified_pp.parameter_set_digest.clone(),
                c_a_bytes: packed_capsule.c_a_bytes,
                c_u_bytes: packed_capsule.c_u_bytes,
            }),
        })
        .map_err(|_| {
            box_plain_err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::OutputProductEncoding {
                    operation: KemOperation::Encapsulate,
                    slot: KemOutputSlot::Capsule,
                },
            ))
        })?;

        let encapsulated_key = SingleUseEncapsulatedKeyProduct::try_new(
            SingleUseEncapsulatedKeyProductConstructorParams {
                form_descriptor: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                view: EncapsulatedKeyView {
                    form_descriptor: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                    parameter_set_digest: verified_pp.parameter_set_digest,
                    key_material: derived_key_material,
                },
            },
        )
        .map_err(|_| {
            box_plain_err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::OutputProductEncoding {
                    operation: KemOperation::Encapsulate,
                    slot: KemOutputSlot::EncapsulatedKey,
                },
            ))
        })?;

        Ok(KemEncapsulateOutput {
            capsule,
            encapsulated_key,
        })
    }

    pub(super) fn execute_decapsulate<'a>(
        &'a self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        let span = build_op_span(
            &payload.idempotency_key,
            self.member_identifier(),
            self.parameter_profile,
            KemOperation::Decapsulate,
            params.plan_params,
        );
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self.execute_decapsulate_inner(params, payload);
                match &outcome {
                    Ok(_) => emit_ok_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Decapsulate,
                        EncapsulatedKeyFormDescriptor::C12MpCat5Asset.name(),
                        timer.elapsed_micros(),
                    ),
                    Err(err) => emit_err_event(
                        self.member_identifier(),
                        self.parameter_profile,
                        KemOperation::Decapsulate,
                        err,
                        timer.elapsed_micros(),
                    ),
                }
                outcome.map_err(|boxed| *boxed)
            }
            .instrument(span),
        )
    }

    fn execute_decapsulate_inner(
        &self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> InternalDecapsulateReturn {
        let input_forms = KemInputSlotForms::Decapsulate {
            parameter_set_form: payload.input.parameter_set.form_descriptor(),
            credential_form: payload.input.credential.form_descriptor(),
            capsule_form: payload.input.capsule.form_descriptor(),
            identity_binding: project_identity_binding_form(&payload.input.identity_binding),
        };
        if let Err(refusal) = accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration: self.kem_declaration().clone(),
                plan_params: params.plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms,
                single_use_input_form: None,
            },
        ) {
            return Err(Box::new(KemError::from_receipt_form_refusal(
                params.plan_params.operation,
                classify_composition_refusal_slot(&refusal),
                None,
            )));
        }

        let ps_view = decode_c12_mp_cat5_parameter_set(
            KemOperation::Decapsulate,
            &payload.input.parameter_set,
        )
        .map_err(box_plain_err)?;

        let deployment_bytes = decode_asset_deployment_bytes(
            KemOperation::Decapsulate,
            &payload.input.identity_binding,
        )
        .map_err(box_plain_err)?;

        let cred_view =
            decode_c12_mp_cat5_credential(KemOperation::Decapsulate, &payload.input.credential)
                .map_err(box_plain_err)?;

        let cap_view =
            decode_c12_mp_cat5_capsule(KemOperation::Decapsulate, &payload.input.capsule)
                .map_err(box_plain_err)?;

        let ps_digest_bytes = decode_digest_bytes(
            KemOperation::Decapsulate,
            KemInputSlot::ParameterSet,
            &ps_view.parameter_set_digest,
        )
        .map_err(box_plain_err)?;
        let cred_digest_bytes = decode_digest_bytes(
            KemOperation::Decapsulate,
            KemInputSlot::Credential,
            &cred_view.parameter_set_digest,
        )
        .map_err(box_plain_err)?;
        if !digests_ct_eq(&ps_digest_bytes, &cred_digest_bytes) {
            return Err(box_plain_err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::CrossSlotBinding {
                    operation: KemOperation::Decapsulate,
                    relation: KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
                    slot: KemInputSlot::Credential,
                },
            )));
        }
        let cap_digest_bytes = decode_digest_bytes(
            KemOperation::Decapsulate,
            KemInputSlot::Capsule,
            &cap_view.parameter_set_digest,
        )
        .map_err(box_plain_err)?;
        if !digests_ct_eq(&ps_digest_bytes, &cap_digest_bytes) {
            return Err(box_plain_err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::CrossSlotBinding {
                    operation: KemOperation::Decapsulate,
                    relation: KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
                    slot: KemInputSlot::Capsule,
                },
            )));
        }

        let verified_pp = self
            .verify_public_parameters_and_digest(VerifiedPublicParametersInput {
                operation: KemOperation::Decapsulate,
                idempotency_key: payload.idempotency_key,
                view: &ps_view,
            })
            .map_err(box_plain_err)?;

        let unpacked_cred = self
            .engine
            .unpack_credential_e_rest(
                UnpackCredentialERestParams {
                    expected_descriptor: self.parameter_descriptor.clone(),
                },
                UnpackCredentialERestPayload {
                    secret_wrapper: &cred_view.e_rest,
                },
            )
            .map_err(|_| {
                box_plain_err(C12MpCat5Error::from(
                    C12MpCat5RefusalDetail::AlgebraicInvariant {
                        operation: KemOperation::Decapsulate,
                        reason: C12MpCat5AlgebraicReason::CredentialHeadReconstruction,
                    },
                ))
            })?
            .credential;

        let unpacked_capsule = self
            .engine
            .unpack_capsule(
                UnpackCapsuleParams {
                    expected_descriptor: self.parameter_descriptor.clone(),
                },
                UnpackCapsulePayload {
                    c_a_bytes: &cap_view.c_a_bytes,
                    c_u_bytes: &cap_view.c_u_bytes,
                },
            )
            .map_err(|_| {
                box_plain_err(C12MpCat5Error::from(
                    C12MpCat5RefusalDetail::AlgebraicInvariant {
                        operation: KemOperation::Decapsulate,
                        reason: C12MpCat5AlgebraicReason::FoDerandomizedNoiseBounds,
                    },
                ))
            })?
            .capsule;

        let capsule_context = build_capsule_context(
            self.parameter_profile.tag(),
            &verified_pp.digest_bytes,
            &deployment_bytes,
        );

        let dec_out = self
            .engine
            .decapsulate(
                DecapsulateC12MpParams,
                DecapsulateC12MpPayload {
                    public_parameters: &verified_pp.public_parameters,
                    credential: &unpacked_cred,
                    capsule: &unpacked_capsule,
                    capsule_context: &capsule_context,
                },
            )
            .map_err(|err| {
                box_plain_err(C12MpCat5Error::from(
                    C12MpCat5RefusalDetail::AlgebraicInvariant {
                        operation: KemOperation::Decapsulate,
                        reason: classify_check_credential_error(&err),
                    },
                ))
            })?;
        drop(unpacked_cred);

        let single_use_prekey =
            dec_out
                .encapsulated_key
                .into_single_use_wrapper()
                .map_err(|_| {
                    box_plain_err(C12MpCat5Error::from(
                        C12MpCat5RefusalDetail::OutputProductEncoding {
                            operation: KemOperation::Decapsulate,
                            slot: KemOutputSlot::EncapsulatedKey,
                        },
                    ))
                })?;

        let derived_key_material = self
            .derive_kdf_encapsulated_key(
                &payload.idempotency_key,
                C12_MP_CAT5_CHILD_KDF_DECAPS_LABEL,
                single_use_prekey,
                capsule_context,
                KemOperation::Decapsulate,
            )
            .map_err(box_plain_err)?;

        let encapsulated_key = SingleUseEncapsulatedKeyProduct::try_new(
            SingleUseEncapsulatedKeyProductConstructorParams {
                form_descriptor: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                view: EncapsulatedKeyView {
                    form_descriptor: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                    parameter_set_digest: verified_pp.parameter_set_digest,
                    key_material: derived_key_material,
                },
            },
        )
        .map_err(|_| {
            box_plain_err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::OutputProductEncoding {
                    operation: KemOperation::Decapsulate,
                    slot: KemOutputSlot::EncapsulatedKey,
                },
            ))
        })?;

        Ok(KemDecapsulateOutput { encapsulated_key })
    }
}
