//! Deterministic capsule/key builders and `encapsulate` / `decapsulate` execution helpers for [`DeterministicTestKemMember`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::capsule_and_key_forms::{
    AlternativeDCapsuleMaterialView, BonehBoyenBls12_381CapsuleMaterialView,
    BonehBoyenBn254CapsuleMaterialView, C12MpCapsuleMaterialView, CapsuleFormDescriptor,
    CapsuleProduct, CapsuleProductConstructorParams, CapsuleProductReceiptParams, CapsuleView,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyView, MIN_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_U_BYTES, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams,
};
use protocol_products::credential_forms::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm, CredentialProductFormDescriptor,
    CredentialProductReceiptParams, ParameterSetFormDescriptor, ParameterSetProductReceiptParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    ParameterSetDigest, ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};

use crate::declaration::{KemIdentifier, KemInputSlotForms};
use crate::error::{KemError, SampleKemMemberError};
use crate::port::{
    KemDecapsulateCallFuture, KemDecapsulateOutput, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateCoinSource, KemEncapsulateOutput, KemEncapsulateParams,
    KemEncapsulatePayload,
};

use super::interface::{DeterministicTestKemMember, EncodedCapsuleWithView, TestKemFaultMode};
use super::mock_member::{eip2537_g1, eip2537_g2, make_digest_from_tag, non_zero_byte};
use super::mock_member_port::{decode_identity_binding_deployment_bytes, project_binding_form};

pub(super) fn make_capsule_for_form(
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    tag: u8,
) -> EncodedCapsuleWithView {
    let form_descriptor = CapsuleFormDescriptor::from_credential_form(credential_form);
    let b = non_zero_byte(tag);
    let view = match credential_form {
        CredentialForm::C12MpCat5Asset => CapsuleView::C12MpCat5Asset(C12MpCapsuleMaterialView {
            parameter_set_digest: digest,
            c_a_bytes: vec![b; MIN_C12_MP_CAPSULE_C_A_BYTES],
            c_u_bytes: vec![non_zero_byte(b.wrapping_add(1)); MIN_C12_MP_CAPSULE_C_U_BYTES],
        }),
        CredentialForm::C12MpCat3Asset => CapsuleView::C12MpCat3Asset(C12MpCapsuleMaterialView {
            parameter_set_digest: digest,
            c_a_bytes: vec![b; MIN_C12_MP_CAPSULE_C_A_BYTES],
            c_u_bytes: vec![non_zero_byte(b.wrapping_add(1)); MIN_C12_MP_CAPSULE_C_U_BYTES],
        }),
        CredentialForm::BonehBoyenBls12_381Asset => {
            CapsuleView::BonehBoyenBls12_381Asset(BonehBoyenBls12_381CapsuleMaterialView {
                parameter_set_digest: digest,
                point_u_g2: eip2537_g2(b),
                point_v_g1: eip2537_g1(b.wrapping_add(1)),
                point_w_g1: eip2537_g1(b.wrapping_add(2)),
            })
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            CapsuleView::BonehBoyenBls12_381Entitlement(BonehBoyenBls12_381CapsuleMaterialView {
                parameter_set_digest: digest,
                point_u_g2: eip2537_g2(b),
                point_v_g1: eip2537_g1(b.wrapping_add(1)),
                point_w_g1: eip2537_g1(b.wrapping_add(2)),
            })
        }
        CredentialForm::BonehBoyenBn254Asset => {
            CapsuleView::BonehBoyenBn254Asset(BonehBoyenBn254CapsuleMaterialView {
                parameter_set_digest: digest,
                point_u_g2: [b; BN254_EIP197_G2_BYTES],
                point_v_g1: [non_zero_byte(b.wrapping_add(1)); BN254_EIP196_G1_BYTES],
                point_w_g1: [non_zero_byte(b.wrapping_add(2)); BN254_EIP196_G1_BYTES],
            })
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            CapsuleView::BonehBoyenBn254Entitlement(BonehBoyenBn254CapsuleMaterialView {
                parameter_set_digest: digest,
                point_u_g2: [b; BN254_EIP197_G2_BYTES],
                point_v_g1: [non_zero_byte(b.wrapping_add(1)); BN254_EIP196_G1_BYTES],
                point_w_g1: [non_zero_byte(b.wrapping_add(2)); BN254_EIP196_G1_BYTES],
            })
        }
        CredentialForm::AlternativeDDualEntitlement => {
            CapsuleView::AlternativeDDualEntitlement(AlternativeDCapsuleMaterialView {
                parameter_set_digest: digest,
                c_a_bytes: vec![b; MIN_C12_MP_CAPSULE_C_A_BYTES],
                c_u_bytes: vec![non_zero_byte(b.wrapping_add(1)); MIN_C12_MP_CAPSULE_C_U_BYTES],
                point_u_g2: eip2537_g2(b.wrapping_add(2)),
                point_v_g1: eip2537_g1(b.wrapping_add(3)),
                point_w_g1: eip2537_g1(b.wrapping_add(4)),
            })
        }
    };
    let product = CapsuleProduct::try_new(CapsuleProductConstructorParams {
        form_descriptor,
        view: view.clone(),
    })
    .expect("deterministic CapsuleProduct encodes validly");
    EncodedCapsuleWithView { product, view }
}

pub(super) fn capsule_fingerprint(view: &CapsuleView) -> [u8; 32] {
    let mut acc = [0x4B_u8; 32];
    let fold = |state: &mut [u8; 32], slice: &[u8]| {
        for (idx, &byte) in slice.iter().take(256).enumerate() {
            let slot = idx.checked_rem(32).unwrap_or(0);
            state[slot] = state[slot].wrapping_mul(31).wrapping_add(byte);
        }
    };
    match view {
        CapsuleView::C12MpCat5Asset(m) | CapsuleView::C12MpCat3Asset(m) => {
            fold(&mut acc, &m.c_a_bytes);
            fold(&mut acc, &m.c_u_bytes);
        }
        CapsuleView::BonehBoyenBls12_381Asset(m)
        | CapsuleView::BonehBoyenBls12_381Entitlement(m) => {
            fold(&mut acc, &m.point_u_g2);
            fold(&mut acc, &m.point_v_g1);
            fold(&mut acc, &m.point_w_g1);
        }
        CapsuleView::BonehBoyenBn254Asset(m) | CapsuleView::BonehBoyenBn254Entitlement(m) => {
            fold(&mut acc, &m.point_u_g2);
            fold(&mut acc, &m.point_v_g1);
            fold(&mut acc, &m.point_w_g1);
        }
        CapsuleView::AlternativeDDualEntitlement(m) => {
            fold(&mut acc, &m.c_a_bytes);
            fold(&mut acc, &m.c_u_bytes);
            fold(&mut acc, &m.point_u_g2);
            fold(&mut acc, &m.point_v_g1);
            fold(&mut acc, &m.point_w_g1);
        }
    }
    acc
}

pub(super) fn make_encapsulated_key_for_form(
    identifier: KemIdentifier,
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    digest_bytes: &[u8; BYTES64_IDENTIFIER_BYTES],
    deployment_bytes: &[u8; BYTES64_IDENTIFIER_BYTES],
    capsule_fp: &[u8; 32],
    invert_key: bool,
) -> SingleUseEncapsulatedKeyProduct {
    let form_descriptor = EncapsulatedKeyFormDescriptor::from_credential_form(credential_form);
    let key_len = form_descriptor.key_byte_length();
    let mut raw_key = Vec::with_capacity(key_len);
    for idx in 0..key_len {
        let d1 = digest_bytes[idx.checked_rem(BYTES64_IDENTIFIER_BYTES).unwrap_or(0)];
        let d2 = deployment_bytes[idx.checked_rem(BYTES64_IDENTIFIER_BYTES).unwrap_or(0)];
        let cf = capsule_fp[idx.checked_rem(32).unwrap_or(0)];
        let base = non_zero_byte(
            identifier
                .wire_code()
                .wrapping_add(credential_form.wire_code())
                .wrapping_add(d1 ^ d2 ^ cf),
        );
        let final_byte = if invert_key {
            non_zero_byte(base ^ 0xFF)
        } else {
            base
        };
        raw_key.push(final_byte);
    }
    if invert_key && let Some(first) = raw_key.first_mut() {
        *first = if *first == 0xAA { 0x55 } else { 0xAA };
    }
    let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: key_len,
        },
        secret_bytes: raw_key,
    })
    .expect("non-zero derived key bytes wrap validly");
    SingleUseEncapsulatedKeyProduct::try_new(SingleUseEncapsulatedKeyProductConstructorParams {
        form_descriptor,
        view: EncapsulatedKeyView {
            form_descriptor,
            parameter_set_digest: digest,
            key_material,
        },
    })
    .expect("deterministic SingleUseEncapsulatedKeyProduct encodes validly")
}

impl DeterministicTestKemMember {
    pub(super) fn run_encapsulate<'a>(
        &'a self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        Box::pin(async move {
            if self.fault_mode == TestKemFaultMode::AdmitUnacceptedInput {
                let form = self.fallback_form(params.plan_params.identity_scope);
                let digest = make_digest_from_tag(self.identifier.wire_code(), b"admit_encap");
                let digest_bytes = digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    })
                    .expect("digest decodes")
                    .bytes;
                let encoded_capsule = make_capsule_for_form(form, digest.clone(), 0x52);
                let fp = capsule_fingerprint(&encoded_capsule.view);
                let encapsulated_key = make_encapsulated_key_for_form(
                    self.identifier,
                    form,
                    digest,
                    &digest_bytes,
                    &[0x53_u8; BYTES64_IDENTIFIER_BYTES],
                    &fp,
                    false,
                );
                return Ok(KemEncapsulateOutput {
                    capsule: encoded_capsule.product,
                    encapsulated_key,
                });
            }
            let input = payload.input;
            let input_forms = KemInputSlotForms::Encapsulate {
                parameter_set_form: input.parameter_set.form_descriptor(),
                deployment_id_form: input.deployment_id.form_descriptor(),
            };
            let output_forms = match self.pre_decode_accept(params.plan_params, input_forms, None) {
                Ok(forms) => forms,
                Err(slot) => {
                    return Err(KemError::from_receipt_form_refusal(
                        params.plan_params.operation,
                        slot,
                        None,
                    ));
                }
            };
            let coin_tag = match &input.coin_source {
                KemEncapsulateCoinSource::FreshEntropy => {
                    payload.idempotency_key.stage_identity_digest()[0]
                }
                KemEncapsulateCoinSource::PublisherDerived(seed) => {
                    if seed.asset_derivation_seed.form_descriptor().material_kind()
                        != SecretMaterialKind::PublisherDerivationSeed
                    {
                        return Err(KemError::from_value_refusal_member(
                            SampleKemMemberError::AlgebraicInvariantRefused,
                            None,
                        ));
                    }
                    let seed_b = seed
                        .asset_derivation_seed
                        .expose_secret_bytes()
                        .first()
                        .copied()
                        .unwrap_or(0x61);
                    let group_b = seed.piece_group_index.index().to_le_bytes()[0];
                    seed_b.wrapping_add(group_b)
                }
            };
            let resolved_form = output_forms.credential_form();
            let ps_view = input
                .parameter_set
                .decode_receipt(ParameterSetProductReceiptParams {
                    accepted_form: ParameterSetFormDescriptor::from_credential_form(resolved_form),
                })
                .map_err(|_| {
                    KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        None,
                    )
                })?;
            let dep_view = input
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                })
                .map_err(|_| {
                    KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        None,
                    )
                })?;
            if self.fault_mode == TestKemFaultMode::ReturnMemberValueRefusal {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    None,
                ));
            }
            let digest = ps_view.parameter_set_digest().clone();
            let digest_bytes = digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .map_err(|_| {
                    KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        None,
                    )
                })?
                .bytes;
            let emit = self.emit_form(resolved_form);
            let encoded_capsule = make_capsule_for_form(
                emit,
                digest.clone(),
                non_zero_byte(coin_tag.wrapping_add(dep_view.bytes[0])),
            );
            let fp = capsule_fingerprint(&encoded_capsule.view);
            let encapsulated_key = make_encapsulated_key_for_form(
                self.identifier,
                emit,
                digest,
                &digest_bytes,
                &dep_view.bytes,
                &fp,
                false,
            );
            Ok(KemEncapsulateOutput {
                capsule: encoded_capsule.product,
                encapsulated_key,
            })
        })
    }

    pub(super) fn run_decapsulate<'a>(
        &'a self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        Box::pin(async move {
            if self.fault_mode == TestKemFaultMode::AdmitUnacceptedInput {
                let form = self.fallback_form(params.plan_params.identity_scope);
                let digest = make_digest_from_tag(self.identifier.wire_code(), b"admit_decap");
                let digest_bytes = digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    })
                    .expect("digest decodes")
                    .bytes;
                let encapsulated_key = make_encapsulated_key_for_form(
                    self.identifier,
                    form,
                    digest,
                    &digest_bytes,
                    &[0x73_u8; BYTES64_IDENTIFIER_BYTES],
                    &[0x74_u8; 32],
                    false,
                );
                return Ok(KemDecapsulateOutput { encapsulated_key });
            }
            let input = payload.input;
            let input_forms = KemInputSlotForms::Decapsulate {
                parameter_set_form: input.parameter_set.form_descriptor(),
                credential_form: input.credential.form_descriptor(),
                capsule_form: input.capsule.form_descriptor(),
                identity_binding: project_binding_form(&input.identity_binding),
            };
            let output_forms = match self.pre_decode_accept(params.plan_params, input_forms, None) {
                Ok(forms) => forms,
                Err(slot) => {
                    return Err(KemError::from_receipt_form_refusal(
                        params.plan_params.operation,
                        slot,
                        None,
                    ));
                }
            };
            let resolved_form = output_forms.credential_form();
            let ps_view = input
                .parameter_set
                .decode_receipt(ParameterSetProductReceiptParams {
                    accepted_form: ParameterSetFormDescriptor::from_credential_form(resolved_form),
                })
                .map_err(|_| {
                    KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        None,
                    )
                })?;
            let cred_view = input
                .credential
                .decode_receipt(CredentialProductReceiptParams {
                    accepted_form: CredentialProductFormDescriptor::from_credential_form(
                        resolved_form,
                    ),
                })
                .map_err(|_| {
                    KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        None,
                    )
                })?;
            let cap_view = input
                .capsule
                .decode_receipt(CapsuleProductReceiptParams {
                    accepted_form: CapsuleFormDescriptor::from_credential_form(resolved_form),
                })
                .map_err(|_| {
                    KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        None,
                    )
                })?;
            let dep_bytes = decode_identity_binding_deployment_bytes(&input.identity_binding)
                .map_err(|err| KemError::from_value_refusal_member(err, None))?;
            if ps_view.parameter_set_digest() != cred_view.parameter_set_digest()
                || ps_view.parameter_set_digest() != cap_view.parameter_set_digest()
                || self.fault_mode == TestKemFaultMode::ReturnMemberValueRefusal
            {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    None,
                ));
            }
            let digest = ps_view.parameter_set_digest().clone();
            let digest_bytes = digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .map_err(|_| {
                    KemError::from_value_refusal_member(
                        SampleKemMemberError::AlgebraicInvariantRefused,
                        None,
                    )
                })?
                .bytes;
            let emit = self.emit_form(resolved_form);
            let fp = capsule_fingerprint(&cap_view);
            let invert = self.fault_mode == TestKemFaultMode::MismatchDecapsulatedKey;
            let encapsulated_key = make_encapsulated_key_for_form(
                self.identifier,
                emit,
                digest,
                &digest_bytes,
                &dep_bytes,
                &fp,
                invert,
            );
            Ok(KemDecapsulateOutput { encapsulated_key })
        })
    }
}
