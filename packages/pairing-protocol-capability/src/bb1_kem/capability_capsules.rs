//! Capsule decoding, encapsulation, and two-equation capsule verification implementations for [`super::Bb1KemCapability`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES, BLS12_381_G2_COMPRESSED_BYTES,
    BLS12_381_G2_EVM_BYTES, BN254_G1_COMPRESSED_BYTES, BN254_G1_EVM_BYTES,
    BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES, DecodePointParams, EncodePairingProductParams,
    EncodePointParams, EncodedPointPayload, GroupInspectPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, IPairingCapability,
    IdentityPointPolicy, PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    PairingProductParams, PairingProductPayload, PairingTerm, SourceGroupEncodingFormat,
};
use protocol_products::capsule_and_key_forms::{
    BonehBoyenBls12_381CapsuleMaterialView, BonehBoyenBn254CapsuleMaterialView,
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParams,
    CapsuleProductReceiptParams, CapsuleView, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyProduct, EncapsulatedKeyProductConstructorParams, EncapsulatedKeyView,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetView};

use super::interface::{
    BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES, BN254_COMPRESSED_BB1_CAPSULE_BYTES, Bb1CoinRole,
    Bb1KemCapability, Bb1KemError, DecodedCapsulePoints, DecodedParameterSetWithView,
    InternalBytesReturn, InternalCapsulePointsReturn, InternalFixedBytesReturn, InternalKemReturn,
};
use super::interface_capability::{
    Bb1CheckCapsuleParams, Bb1CheckCapsulePayload, Bb1CheckCapsuleReturn,
    Bb1DecodeParameterSetParams, Bb1DecodeParameterSetPayload, Bb1EncapsulateMaterialParams,
    Bb1EncapsulateMaterialPayload, Bb1EncapsulateMaterialReturn, Bb1EncapsulateParams,
    Bb1EncapsulatePayload, Bb1EncapsulateReturn,
};
use super::interface_types::{
    Bb1CapsuleRef, Bb1CheckCapsuleSuccessReturn, Bb1DecodedParameterSet,
    Bb1EncapsulateSuccessReturn, Bb1EncapsulatedMaterial,
};

struct RawCapsuleSlices<'a> {
    u_bytes: &'a [u8],
    v_bytes: &'a [u8],
    w_bytes: &'a [u8],
}

fn copy_fixed_evm_point_bytes<const N: usize>(
    curve: PairingCurveIdentifier,
    group: PairingGroupIdentifier,
    bytes: &[u8],
) -> InternalFixedBytesReturn<N> {
    <[u8; N]>::try_from(bytes).map_err(|_| {
        Bb1KemError::PairingCapability(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group,
            format: SourceGroupEncodingFormat::EvmPrecompile,
            expected_bytes: N,
            actual_bytes: bytes.len(),
        })
    })
}

fn concat_compressed_capsule_bytes(
    curve: PairingCurveIdentifier,
    u_comp: &[u8],
    v_comp: &[u8],
    w_comp: &[u8],
) -> InternalBytesReturn {
    let expected_bytes = match curve {
        PairingCurveIdentifier::Bn254 => BN254_COMPRESSED_BB1_CAPSULE_BYTES,
        PairingCurveIdentifier::Bls12_381 => BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES,
    };
    let Some(total_bytes) = u_comp
        .len()
        .checked_add(v_comp.len())
        .and_then(|n| n.checked_add(w_comp.len()))
    else {
        return Err(Bb1KemError::InvalidCompressedCapsuleByteLength {
            expected_bytes,
            actual_bytes: u_comp.len(),
        });
    };
    if total_bytes != expected_bytes {
        return Err(Bb1KemError::InvalidCompressedCapsuleByteLength {
            expected_bytes,
            actual_bytes: total_bytes,
        });
    }
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(u_comp);
    out.extend_from_slice(v_comp);
    out.extend_from_slice(w_comp);
    Ok(out)
}

fn build_standalone_capsule_product(
    credential_form: CredentialForm,
    curve: PairingCurveIdentifier,
    param_view: &ParameterSetView,
    u_evm: &[u8],
    v_evm: &[u8],
    w_evm: &[u8],
) -> InternalKemReturn<CapsuleProduct> {
    let parameter_set_digest = param_view.parameter_set_digest().clone();
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement => {
            let material = BonehBoyenBls12_381CapsuleMaterialView {
                parameter_set_digest,
                point_u_g2: copy_fixed_evm_point_bytes::<BLS12_381_G2_EVM_BYTES>(
                    curve,
                    PairingGroupIdentifier::G2,
                    u_evm,
                )?,
                point_v_g1: copy_fixed_evm_point_bytes::<BLS12_381_G1_EVM_BYTES>(
                    curve,
                    PairingGroupIdentifier::G1,
                    v_evm,
                )?,
                point_w_g1: copy_fixed_evm_point_bytes::<BLS12_381_G1_EVM_BYTES>(
                    curve,
                    PairingGroupIdentifier::G1,
                    w_evm,
                )?,
            };
            if credential_form == CredentialForm::BonehBoyenBls12_381Asset {
                CapsuleView::BonehBoyenBls12_381Asset(material)
            } else {
                CapsuleView::BonehBoyenBls12_381Entitlement(material)
            }
        }
        CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
            let material = BonehBoyenBn254CapsuleMaterialView {
                parameter_set_digest,
                point_u_g2: copy_fixed_evm_point_bytes::<BN254_G2_EVM_BYTES>(
                    curve,
                    PairingGroupIdentifier::G2,
                    u_evm,
                )?,
                point_v_g1: copy_fixed_evm_point_bytes::<BN254_G1_EVM_BYTES>(
                    curve,
                    PairingGroupIdentifier::G1,
                    v_evm,
                )?,
                point_w_g1: copy_fixed_evm_point_bytes::<BN254_G1_EVM_BYTES>(
                    curve,
                    PairingGroupIdentifier::G1,
                    w_evm,
                )?,
            };
            if credential_form == CredentialForm::BonehBoyenBn254Asset {
                CapsuleView::BonehBoyenBn254Asset(material)
            } else {
                CapsuleView::BonehBoyenBn254Entitlement(material)
            }
        }
        CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::AlternativeDDualEntitlement => {
            return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
        }
    };
    CapsuleProduct::try_new(CapsuleProductConstructorParams {
        form_descriptor: CapsuleFormDescriptor::from_credential_form(credential_form),
        view,
    })
    .map_err(Bb1KemError::CapsuleAndKeyForms)
}

pub(super) fn build_standalone_encapsulated_key_product(
    credential_form: CredentialForm,
    param_view: &ParameterSetView,
    key_material: SecretWrapper,
) -> InternalKemReturn<EncapsulatedKeyProduct> {
    let form_descriptor = EncapsulatedKeyFormDescriptor::from_credential_form(credential_form);
    EncapsulatedKeyProduct::try_new(EncapsulatedKeyProductConstructorParams {
        form_descriptor,
        view: EncapsulatedKeyView {
            form_descriptor,
            parameter_set_digest: param_view.parameter_set_digest().clone(),
            key_material,
        },
    })
    .map_err(Bb1KemError::CapsuleAndKeyForms)
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> Bb1KemCapability<P, H> {
    pub(super) fn decode_capsule_ref(
        &self,
        decoded_with_view: &DecodedParameterSetWithView<P::G1Element, P::G2Element>,
        capsule: Bb1CapsuleRef<'_>,
    ) -> InternalCapsulePointsReturn<P::G1Element, P::G2Element> {
        let credential_form = decoded_with_view.decoded.credential_form;
        let curve = decoded_with_view.decoded.curve;
        match capsule {
            Bb1CapsuleRef::Product(product) => {
                let view = product
                    .decode_receipt(CapsuleProductReceiptParams {
                        accepted_form: CapsuleFormDescriptor::from_credential_form(credential_form),
                    })
                    .map_err(Bb1KemError::CapsuleAndKeyForms)?;
                if view.parameter_set_digest() != decoded_with_view.view.parameter_set_digest() {
                    return Err(Bb1KemError::ParameterSetDigestMismatch);
                }
                let slices = match &view {
                    CapsuleView::BonehBoyenBls12_381Asset(m)
                    | CapsuleView::BonehBoyenBls12_381Entitlement(m) => RawCapsuleSlices {
                        u_bytes: &m.point_u_g2,
                        v_bytes: &m.point_v_g1,
                        w_bytes: &m.point_w_g1,
                    },
                    CapsuleView::BonehBoyenBn254Asset(m)
                    | CapsuleView::BonehBoyenBn254Entitlement(m) => RawCapsuleSlices {
                        u_bytes: &m.point_u_g2,
                        v_bytes: &m.point_v_g1,
                        w_bytes: &m.point_w_g1,
                    },
                    CapsuleView::AlternativeDDualEntitlement(m) => RawCapsuleSlices {
                        u_bytes: &m.point_u_g2,
                        v_bytes: &m.point_v_g1,
                        w_bytes: &m.point_w_g1,
                    },
                    CapsuleView::C12MpCat5Asset(_) | CapsuleView::C12MpCat3Asset(_) => {
                        return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
                    }
                };
                let decode_evm = DecodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                    identity_policy: IdentityPointPolicy::Reject,
                };
                let point_u = self
                    .pairing
                    .decode_g2(
                        decode_evm,
                        EncodedPointPayload {
                            bytes: slices.u_bytes,
                        },
                    )
                    .map_err(Bb1KemError::PairingCapability)?;
                let point_v = self
                    .pairing
                    .decode_g1(
                        decode_evm,
                        EncodedPointPayload {
                            bytes: slices.v_bytes,
                        },
                    )
                    .map_err(Bb1KemError::PairingCapability)?;
                let point_w = self
                    .pairing
                    .decode_g1(
                        decode_evm,
                        EncodedPointPayload {
                            bytes: slices.w_bytes,
                        },
                    )
                    .map_err(Bb1KemError::PairingCapability)?;
                Ok(DecodedCapsulePoints {
                    point_u,
                    point_v,
                    point_w,
                })
            }
            Bb1CapsuleRef::CompressedBytes(bytes) => {
                let (u_bytes, v_bytes, w_bytes) = match curve {
                    PairingCurveIdentifier::Bn254 => {
                        if bytes.len() != BN254_COMPRESSED_BB1_CAPSULE_BYTES {
                            return Err(Bb1KemError::InvalidCompressedCapsuleByteLength {
                                expected_bytes: BN254_COMPRESSED_BB1_CAPSULE_BYTES,
                                actual_bytes: bytes.len(),
                            });
                        }
                        let (u_part, vw_part) = bytes.split_at(BN254_G2_COMPRESSED_BYTES);
                        let (v_part, w_part) = vw_part.split_at(BN254_G1_COMPRESSED_BYTES);
                        (u_part, v_part, w_part)
                    }
                    PairingCurveIdentifier::Bls12_381 => {
                        if bytes.len() != BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES {
                            return Err(Bb1KemError::InvalidCompressedCapsuleByteLength {
                                expected_bytes: BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES,
                                actual_bytes: bytes.len(),
                            });
                        }
                        let (u_part, vw_part) = bytes.split_at(BLS12_381_G2_COMPRESSED_BYTES);
                        let (v_part, w_part) = vw_part.split_at(BLS12_381_G1_COMPRESSED_BYTES);
                        (u_part, v_part, w_part)
                    }
                };
                let decode_compressed = DecodePointParams {
                    format: SourceGroupEncodingFormat::Compressed,
                    identity_policy: IdentityPointPolicy::Reject,
                };
                let point_u = self
                    .pairing
                    .decode_g2(decode_compressed, EncodedPointPayload { bytes: u_bytes })
                    .map_err(Bb1KemError::PairingCapability)?;
                let point_v = self
                    .pairing
                    .decode_g1(decode_compressed, EncodedPointPayload { bytes: v_bytes })
                    .map_err(Bb1KemError::PairingCapability)?;
                let point_w = self
                    .pairing
                    .decode_g1(decode_compressed, EncodedPointPayload { bytes: w_bytes })
                    .map_err(Bb1KemError::PairingCapability)?;
                Ok(DecodedCapsulePoints {
                    point_u,
                    point_v,
                    point_w,
                })
            }
        }
    }

    pub(super) fn verify_capsule_pairing_equations(
        &self,
        decoded: &Bb1DecodedParameterSet<P::G1Element, P::G2Element>,
        capsule_points: &DecodedCapsulePoints<P::G1Element, P::G2Element>,
    ) -> InternalKemReturn<bool> {
        let neg_u0 = self.pairing.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &decoded.u0,
            },
        );
        let terms_v = [
            PairingTerm {
                g1: capsule_points.point_v.clone(),
                g2: decoded.g2.clone(),
            },
            PairingTerm {
                g1: neg_u0,
                g2: capsule_points.point_u.clone(),
            },
        ];
        let v_ok = self
            .pairing
            .pairing_product_is_one(
                PairingProductParams,
                PairingProductPayload { terms: &terms_v },
            )
            .map_err(Bb1KemError::PairingCapability)?;

        let neg_u1 = self.pairing.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &decoded.u1,
            },
        );
        let terms_w = [
            PairingTerm {
                g1: capsule_points.point_w.clone(),
                g2: decoded.g2.clone(),
            },
            PairingTerm {
                g1: neg_u1,
                g2: capsule_points.point_u.clone(),
            },
        ];
        let w_ok = self
            .pairing
            .pairing_product_is_one(
                PairingProductParams,
                PairingProductPayload { terms: &terms_w },
            )
            .map_err(Bb1KemError::PairingCapability)?;

        Ok(v_ok && w_ok)
    }

    pub(super) fn encapsulate_material_impl(
        &self,
        params: Bb1EncapsulateMaterialParams,
        payload: Bb1EncapsulateMaterialPayload<'_>,
    ) -> Bb1EncapsulateMaterialReturn {
        let decoded = self
            .decode_parameter_set_with_view(
                Bb1DecodeParameterSetParams {
                    accepted_form: params.parameter_set_form,
                },
                Bb1DecodeParameterSetPayload {
                    parameter_set: payload.parameter_set,
                },
            )?
            .decoded;
        let t = self.decode_secret_coin_nonzero(
            payload.encapsulation_coin_t,
            Bb1CoinRole::EncapsulationScalarT,
        )?;

        let point_u = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.g2,
                scalar: &t,
            },
        );
        let point_v = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.u0,
                scalar: &t,
            },
        );
        let point_w = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.u1,
                scalar: &t,
            },
        );
        let g1_to_t = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.g1,
                scalar: &t,
            },
        );

        let key_terms = [PairingTerm {
            g1: g1_to_t,
            g2: decoded.hpub,
        }];
        let gt_key_material = self
            .pairing
            .encode_pairing_product(
                EncodePairingProductParams {
                    form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: decoded.curve.target_group_byte_length(),
                    },
                },
                PairingProductPayload { terms: &key_terms },
            )
            .map_err(Bb1KemError::PairingCapability)?;

        let encode_evm = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let point_u_g2_evm_bytes = self
            .pairing
            .encode_g2(encode_evm, GroupInspectPayload { element: &point_u })
            .bytes;
        let point_v_g1_evm_bytes = self
            .pairing
            .encode_g1(encode_evm, GroupInspectPayload { element: &point_v })
            .bytes;
        let point_w_g1_evm_bytes = self
            .pairing
            .encode_g1(encode_evm, GroupInspectPayload { element: &point_w })
            .bytes;

        let encode_compressed = EncodePointParams {
            format: SourceGroupEncodingFormat::Compressed,
        };
        let u_comp = self
            .pairing
            .encode_g2(encode_compressed, GroupInspectPayload { element: &point_u })
            .bytes;
        let v_comp = self
            .pairing
            .encode_g1(encode_compressed, GroupInspectPayload { element: &point_v })
            .bytes;
        let w_comp = self
            .pairing
            .encode_g1(encode_compressed, GroupInspectPayload { element: &point_w })
            .bytes;
        let compressed_capsule_bytes =
            concat_compressed_capsule_bytes(decoded.curve, &u_comp, &v_comp, &w_comp)?;

        Ok(Bb1EncapsulatedMaterial {
            point_u_g2_evm_bytes,
            point_v_g1_evm_bytes,
            point_w_g1_evm_bytes,
            compressed_capsule_bytes,
            gt_key_material,
        })
    }

    pub(super) fn encapsulate_impl(
        &self,
        params: Bb1EncapsulateParams,
        payload: Bb1EncapsulatePayload<'_>,
    ) -> Bb1EncapsulateReturn {
        Self::enforce_standalone_boneh_boyen_form(params.parameter_set_form)?;
        let decoded_with_view = self.decode_parameter_set_with_view(
            Bb1DecodeParameterSetParams {
                accepted_form: params.parameter_set_form,
            },
            Bb1DecodeParameterSetPayload {
                parameter_set: payload.parameter_set,
            },
        )?;
        let material = self.encapsulate_material_impl(
            Bb1EncapsulateMaterialParams {
                parameter_set_form: params.parameter_set_form,
            },
            Bb1EncapsulateMaterialPayload {
                parameter_set: payload.parameter_set,
                encapsulation_coin_t: payload.encapsulation_coin_t,
            },
        )?;
        let credential_form = decoded_with_view.decoded.credential_form;
        let capsule = build_standalone_capsule_product(
            credential_form,
            decoded_with_view.decoded.curve,
            &decoded_with_view.view,
            &material.point_u_g2_evm_bytes,
            &material.point_v_g1_evm_bytes,
            &material.point_w_g1_evm_bytes,
        )?;
        let encapsulated_key = build_standalone_encapsulated_key_product(
            credential_form,
            &decoded_with_view.view,
            material.gt_key_material,
        )?;
        Ok(Bb1EncapsulateSuccessReturn {
            capsule,
            encapsulated_key,
            compressed_capsule_bytes: material.compressed_capsule_bytes,
        })
    }

    pub(super) fn check_capsule_impl(
        &self,
        params: Bb1CheckCapsuleParams,
        payload: Bb1CheckCapsulePayload<'_>,
    ) -> Bb1CheckCapsuleReturn {
        let decoded_with_view = self.decode_parameter_set_with_view(
            Bb1DecodeParameterSetParams {
                accepted_form: params.parameter_set_form,
            },
            Bb1DecodeParameterSetPayload {
                parameter_set: payload.parameter_set,
            },
        )?;
        let capsule_points = self.decode_capsule_ref(&decoded_with_view, payload.capsule)?;
        let is_valid =
            self.verify_capsule_pairing_equations(&decoded_with_view.decoded, &capsule_points)?;
        Ok(Bb1CheckCapsuleSuccessReturn { is_valid })
    }
}
