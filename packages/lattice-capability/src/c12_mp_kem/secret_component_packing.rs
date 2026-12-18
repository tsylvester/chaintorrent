//! Secret and single-use `issuance_secret`, `credential_e_rest`, `mint_witness`, and `transfer_witness` packing,
//! unpacking, and non-consuming borrow inspection plus [`super::IC12MpKemCapability`] trait delegation for
//! [`super::C12MpKemEngine`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::credential_forms::{
    CredentialFormsError, MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MAX_C12_MP_TRAPDOOR_T0_BYTES,
    MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_TRAPDOOR_T0_BYTES,
};

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::mp12_trapdoor::{
    IMp12TrapdoorCapability, InspectSingleUseTrapdoorSecretParams,
    InspectSingleUseTrapdoorSecretPayload, PackSingleUseTrapdoorSecretParams,
    PackSingleUseTrapdoorSecretPayload, PackTrapdoorSecretParams, PackTrapdoorSecretPayload,
    UnpackTrapdoorSecretParams, UnpackTrapdoorSecretPayload,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, PackSecretPolynomialsParams,
    PackSecretPolynomialsPayload, UnpackSecretPolynomialsParams, UnpackSecretPolynomialsPayload,
};

use super::interface::{
    C12MpComponentKind, C12MpCredential, C12MpCredentialConstructorParams, C12MpIssuanceSecret,
    C12MpIssuanceSecretConstructorParams, C12MpKemError, C12MpMintWitness,
    C12MpMintWitnessFromCredentialParams, C12MpParameterDescriptor, C12MpTransferWitness,
    C12MpTransferWitnessConstructorParams, InternalCredentialReturn, InternalSecretWrapperReturn,
    InternalSingleUseWrapperReturn, InternalUnitReturn,
};
use super::interface_ops::{
    C12MpKemEngine, InspectSingleUseCredentialERestParams, InspectSingleUseCredentialERestPayload,
    InspectSingleUseCredentialERestReturn, InspectSingleUseCredentialERestSuccessReturn,
    InspectSingleUseIssuanceSecretParams, InspectSingleUseIssuanceSecretPayload,
    InspectSingleUseIssuanceSecretReturn, InspectSingleUseIssuanceSecretSuccessReturn,
    PackCredentialERestParams, PackCredentialERestPayload, PackCredentialERestReturn,
    PackCredentialERestSuccessReturn, PackIssuanceSecretParams, PackIssuanceSecretPayload,
    PackIssuanceSecretReturn, PackIssuanceSecretSuccessReturn, PackMintWitnessParams,
    PackMintWitnessPayload, PackMintWitnessReturn, PackMintWitnessSuccessReturn,
    PackSingleUseCredentialERestParams, PackSingleUseCredentialERestPayload,
    PackSingleUseCredentialERestReturn, PackSingleUseCredentialERestSuccessReturn,
    PackSingleUseIssuanceSecretParams, PackSingleUseIssuanceSecretPayload,
    PackSingleUseIssuanceSecretReturn, PackSingleUseIssuanceSecretSuccessReturn,
    PackTransferWitnessParams, PackTransferWitnessPayload, PackTransferWitnessReturn,
    PackTransferWitnessSuccessReturn, UnpackCredentialERestParams, UnpackCredentialERestPayload,
    UnpackCredentialERestReturn, UnpackCredentialERestSuccessReturn, UnpackIssuanceSecretParams,
    UnpackIssuanceSecretPayload, UnpackIssuanceSecretReturn, UnpackIssuanceSecretSuccessReturn,
    UnpackMintWitnessParams, UnpackMintWitnessPayload, UnpackMintWitnessReturn,
    UnpackMintWitnessSuccessReturn, UnpackTransferWitnessParams, UnpackTransferWitnessPayload,
    UnpackTransferWitnessReturn, UnpackTransferWitnessSuccessReturn,
};
use super::public_bundles::is_slice_all_zero_ct;

fn validate_secret_wrapper_component(
    wrapper: &SecretWrapper,
    expected_kind: SecretMaterialKind,
    component: C12MpComponentKind,
    min_bytes: usize,
    max_bytes: usize,
) -> InternalUnitReturn {
    let actual_kind = wrapper.form_descriptor().material_kind();
    if actual_kind != expected_kind {
        let cf_err = match expected_kind {
            SecretMaterialKind::IssuanceSecret => {
                CredentialFormsError::IssuanceSecretMaterialMismatch {
                    expected_kind,
                    actual_kind,
                }
            }
            SecretMaterialKind::DecryptedCredential => {
                CredentialFormsError::CredentialMaterialMismatch {
                    expected_kind,
                    actual_kind,
                }
            }
            SecretMaterialKind::ProtocolWitness
            | SecretMaterialKind::IdentitySigningKey
            | SecretMaterialKind::PostQuantumAnchorKey
            | SecretMaterialKind::RecipientEnvelopeSecret
            | SecretMaterialKind::HolderSeed
            | SecretMaterialKind::PublisherDerivationSeed
            | SecretMaterialKind::WrappingKey
            | SecretMaterialKind::PieceGroupKey
            | SecretMaterialKind::VerificationSecret
            | SecretMaterialKind::CipherState
            | SecretMaterialKind::EphemeralPairingSecret
            | SecretMaterialKind::TrapdoorSetupIntermediate
            | SecretMaterialKind::DerivedKeyMaterial
            | SecretMaterialKind::EntropyDraw => {
                CredentialFormsError::ReissueWitnessMaterialMismatch {
                    expected_kind,
                    actual_kind,
                }
            }
        };
        return Err(C12MpKemError::CredentialForms(cf_err));
    }
    let actual_bytes = wrapper.form_descriptor().declared_byte_length();
    if actual_bytes < min_bytes || actual_bytes > max_bytes {
        return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
            component,
            min_bytes,
            max_bytes,
            actual_bytes,
        });
    }
    if is_slice_all_zero_ct(wrapper.expose_secret_bytes()) {
        return Err(C12MpKemError::ZeroComponentMaterial { component });
    }
    Ok(())
}

fn wrap_scoped_single_use(
    descriptor: &C12MpParameterDescriptor,
    secret_wrapper: SecretWrapper,
) -> InternalSingleUseWrapperReturn {
    let secret_form = secret_wrapper.form_descriptor();
    let form_descriptor = descriptor
        .identity_scope()
        .to_single_use_form_descriptor(secret_form);
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor,
        material: SingleUseMaterial::Secret(secret_wrapper),
    })
    .map_err(C12MpKemError::SingleUseWrapper)
}

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    pub(super) fn pack_issuance_secret_impl(
        &self,
        _params: PackIssuanceSecretParams,
        payload: PackIssuanceSecretPayload<'_>,
    ) -> PackIssuanceSecretReturn {
        let secret_wrapper = self
            .trapdoor_capability
            .pack_trapdoor_secret(
                PackTrapdoorSecretParams,
                PackTrapdoorSecretPayload {
                    trapdoor: payload.issuance_secret.trapdoor(),
                },
            )
            .map_err(C12MpKemError::Mp12Trapdoor)?
            .secret_wrapper;
        validate_secret_wrapper_component(
            &secret_wrapper,
            SecretMaterialKind::IssuanceSecret,
            C12MpComponentKind::IssuanceTrapdoorT0,
            MIN_C12_MP_TRAPDOOR_T0_BYTES,
            MAX_C12_MP_TRAPDOOR_T0_BYTES,
        )?;
        Ok(PackIssuanceSecretSuccessReturn { secret_wrapper })
    }

    pub(super) fn unpack_issuance_secret_impl(
        &self,
        params: UnpackIssuanceSecretParams,
        payload: UnpackIssuanceSecretPayload<'_>,
    ) -> UnpackIssuanceSecretReturn {
        let expected_bytes = params.expected_descriptor.packed_trapdoor_t0_byte_length();
        validate_secret_wrapper_component(
            payload.secret_wrapper,
            SecretMaterialKind::IssuanceSecret,
            C12MpComponentKind::IssuanceTrapdoorT0,
            MIN_C12_MP_TRAPDOOR_T0_BYTES,
            MAX_C12_MP_TRAPDOOR_T0_BYTES,
        )?;
        if payload
            .secret_wrapper
            .form_descriptor()
            .declared_byte_length()
            != expected_bytes
        {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::IssuanceTrapdoorT0,
                min_bytes: expected_bytes,
                max_bytes: expected_bytes,
                actual_bytes: payload
                    .secret_wrapper
                    .form_descriptor()
                    .declared_byte_length(),
            });
        }
        let trapdoor = self
            .trapdoor_capability
            .unpack_trapdoor_secret(
                UnpackTrapdoorSecretParams {
                    expected_descriptor: params.expected_descriptor.gadget_descriptor().clone(),
                },
                UnpackTrapdoorSecretPayload {
                    secret_wrapper: payload.secret_wrapper,
                },
            )
            .map_err(C12MpKemError::Mp12Trapdoor)?
            .trapdoor;
        let issuance_secret = C12MpIssuanceSecret::try_new(C12MpIssuanceSecretConstructorParams {
            descriptor: params.expected_descriptor,
            trapdoor,
        })?;
        Ok(UnpackIssuanceSecretSuccessReturn { issuance_secret })
    }

    pub(super) fn pack_single_use_issuance_secret_impl(
        &self,
        _params: PackSingleUseIssuanceSecretParams,
        payload: PackSingleUseIssuanceSecretPayload<'_>,
    ) -> PackSingleUseIssuanceSecretReturn {
        let scope = payload
            .issuance_secret
            .identity_scope()
            .to_single_use_scope();
        let single_use_wrapper = self
            .trapdoor_capability
            .pack_single_use_trapdoor_secret(
                PackSingleUseTrapdoorSecretParams { scope },
                PackSingleUseTrapdoorSecretPayload {
                    trapdoor: payload.issuance_secret.trapdoor(),
                },
            )
            .map_err(C12MpKemError::Mp12Trapdoor)?
            .single_use_wrapper;
        let actual_bytes = single_use_wrapper.form_descriptor().declared_byte_length();
        if !(MIN_C12_MP_TRAPDOOR_T0_BYTES..=MAX_C12_MP_TRAPDOOR_T0_BYTES).contains(&actual_bytes) {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::IssuanceTrapdoorT0,
                min_bytes: MIN_C12_MP_TRAPDOOR_T0_BYTES,
                max_bytes: MAX_C12_MP_TRAPDOOR_T0_BYTES,
                actual_bytes,
            });
        }
        Ok(PackSingleUseIssuanceSecretSuccessReturn { single_use_wrapper })
    }

    pub(super) fn inspect_single_use_issuance_secret_impl(
        &self,
        params: InspectSingleUseIssuanceSecretParams,
        payload: InspectSingleUseIssuanceSecretPayload<'_>,
    ) -> InspectSingleUseIssuanceSecretReturn {
        let expected_bytes = params.expected_descriptor.packed_trapdoor_t0_byte_length();
        let secret_form = SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: expected_bytes,
        };
        let accepted_form = params
            .expected_descriptor
            .identity_scope()
            .to_single_use_form_descriptor(secret_form);
        let borrowed = payload
            .single_use_wrapper
            .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
            .map_err(C12MpKemError::SingleUseWrapper)?;
        if is_slice_all_zero_ct(borrowed) {
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::IssuanceTrapdoorT0,
            });
        }
        let trapdoor = self
            .trapdoor_capability
            .inspect_single_use_trapdoor_secret(
                InspectSingleUseTrapdoorSecretParams {
                    expected_descriptor: params.expected_descriptor.gadget_descriptor().clone(),
                    accepted_form,
                },
                InspectSingleUseTrapdoorSecretPayload {
                    single_use_wrapper: payload.single_use_wrapper,
                },
            )
            .map_err(C12MpKemError::Mp12Trapdoor)?
            .trapdoor;
        let issuance_secret = C12MpIssuanceSecret::try_new(C12MpIssuanceSecretConstructorParams {
            descriptor: params.expected_descriptor,
            trapdoor,
        })?;
        Ok(InspectSingleUseIssuanceSecretSuccessReturn { issuance_secret })
    }

    fn pack_e_rest_as_kind(
        &self,
        credential: &C12MpCredential,
        material_kind: SecretMaterialKind,
    ) -> InternalSecretWrapperReturn {
        let bound = credential.descriptor().credential_secret_pack_bound();
        let secret_wrapper = self
            .ring_capability
            .pack_secret_polynomials(
                PackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    coefficient_bound: bound,
                    material_kind,
                },
                PackSecretPolynomialsPayload {
                    polynomials: credential.e_rest(),
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .secret_wrapper;
        validate_secret_wrapper_component(
            &secret_wrapper,
            material_kind,
            C12MpComponentKind::CredentialERest,
            MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
        )?;
        Ok(secret_wrapper)
    }

    fn unpack_e_rest_as_kind(
        &self,
        expected_descriptor: &C12MpParameterDescriptor,
        secret_wrapper: &SecretWrapper,
        expected_material_kind: SecretMaterialKind,
    ) -> InternalCredentialReturn {
        let expected_bytes = expected_descriptor.packed_credential_e_rest_byte_length();
        validate_secret_wrapper_component(
            secret_wrapper,
            expected_material_kind,
            C12MpComponentKind::CredentialERest,
            MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
        )?;
        if secret_wrapper.form_descriptor().declared_byte_length() != expected_bytes {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CredentialERest,
                min_bytes: expected_bytes,
                max_bytes: expected_bytes,
                actual_bytes: secret_wrapper.form_descriptor().declared_byte_length(),
            });
        }
        let gad = expected_descriptor.gadget_descriptor();
        let e_rest_count = gad.extended_columns().saturating_sub(gad.module_rank());
        let polynomials = self
            .ring_capability
            .unpack_secret_polynomials(
                UnpackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    polynomial_count: e_rest_count,
                    coefficient_bound: expected_descriptor.credential_secret_pack_bound(),
                    expected_material_kind,
                },
                UnpackSecretPolynomialsPayload { secret_wrapper },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .polynomials;
        C12MpCredential::try_new(C12MpCredentialConstructorParams {
            descriptor: expected_descriptor.clone(),
            e_rest: polynomials,
        })
    }

    pub(super) fn pack_credential_e_rest_impl(
        &self,
        _params: PackCredentialERestParams,
        payload: PackCredentialERestPayload<'_>,
    ) -> PackCredentialERestReturn {
        let secret_wrapper =
            self.pack_e_rest_as_kind(payload.credential, SecretMaterialKind::DecryptedCredential)?;
        Ok(PackCredentialERestSuccessReturn { secret_wrapper })
    }

    pub(super) fn unpack_credential_e_rest_impl(
        &self,
        params: UnpackCredentialERestParams,
        payload: UnpackCredentialERestPayload<'_>,
    ) -> UnpackCredentialERestReturn {
        let credential = self.unpack_e_rest_as_kind(
            &params.expected_descriptor,
            payload.secret_wrapper,
            SecretMaterialKind::DecryptedCredential,
        )?;
        Ok(UnpackCredentialERestSuccessReturn { credential })
    }

    pub(super) fn pack_single_use_credential_e_rest_impl(
        &self,
        _params: PackSingleUseCredentialERestParams,
        payload: PackSingleUseCredentialERestPayload<'_>,
    ) -> PackSingleUseCredentialERestReturn {
        let secret_wrapper =
            self.pack_e_rest_as_kind(payload.credential, SecretMaterialKind::DecryptedCredential)?;
        let single_use_wrapper =
            wrap_scoped_single_use(payload.credential.descriptor(), secret_wrapper)?;
        Ok(PackSingleUseCredentialERestSuccessReturn { single_use_wrapper })
    }

    pub(super) fn inspect_single_use_credential_e_rest_impl(
        &self,
        params: InspectSingleUseCredentialERestParams,
        payload: InspectSingleUseCredentialERestPayload<'_>,
    ) -> InspectSingleUseCredentialERestReturn {
        let expected_bytes = params
            .expected_descriptor
            .packed_credential_e_rest_byte_length();
        let secret_form = SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: expected_bytes,
        };
        let accepted_form = params
            .expected_descriptor
            .identity_scope()
            .to_single_use_form_descriptor(secret_form);
        let borrowed = payload
            .single_use_wrapper
            .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
            .map_err(C12MpKemError::SingleUseWrapper)?;
        if is_slice_all_zero_ct(borrowed) {
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::CredentialERest,
            });
        }
        let temp_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: secret_form,
            secret_bytes: borrowed.to_vec(),
        })
        .map_err(C12MpKemError::SecretWrapper)?;
        let credential = self.unpack_e_rest_as_kind(
            &params.expected_descriptor,
            &temp_wrapper,
            SecretMaterialKind::DecryptedCredential,
        )?;
        Ok(InspectSingleUseCredentialERestSuccessReturn { credential })
    }

    pub(super) fn pack_mint_witness_impl(
        &self,
        _params: PackMintWitnessParams,
        payload: PackMintWitnessPayload<'_>,
    ) -> PackMintWitnessReturn {
        let credential_e_rest = self.pack_e_rest_as_kind(
            payload.mint_witness.credential(),
            SecretMaterialKind::ProtocolWitness,
        )?;
        Ok(PackMintWitnessSuccessReturn { credential_e_rest })
    }

    pub(super) fn unpack_mint_witness_impl(
        &self,
        params: UnpackMintWitnessParams,
        payload: UnpackMintWitnessPayload<'_>,
    ) -> UnpackMintWitnessReturn {
        let credential = self.unpack_e_rest_as_kind(
            &params.expected_descriptor,
            payload.credential_e_rest,
            SecretMaterialKind::ProtocolWitness,
        )?;
        let mint_witness =
            C12MpMintWitness::from_credential(C12MpMintWitnessFromCredentialParams { credential });
        Ok(UnpackMintWitnessSuccessReturn { mint_witness })
    }

    pub(super) fn pack_transfer_witness_impl(
        &self,
        _params: PackTransferWitnessParams,
        payload: PackTransferWitnessPayload<'_>,
    ) -> PackTransferWitnessReturn {
        let tw = payload.transfer_witness;
        let credential_e_rest =
            self.pack_e_rest_as_kind(tw.credential(), SecretMaterialKind::ProtocolWitness)?;
        let r_slice = std::slice::from_ref(tw.coset_perturbation_r());
        let coset_perturbation_r = self
            .ring_capability
            .pack_secret_polynomials(
                PackSecretPolynomialsParams {
                    degree: CyclotomicDegree::Primary256,
                    coefficient_bound: tw.descriptor().coset_perturbation_pack_bound(),
                    material_kind: SecretMaterialKind::ProtocolWitness,
                },
                PackSecretPolynomialsPayload {
                    polynomials: r_slice,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .secret_wrapper;
        validate_secret_wrapper_component(
            &coset_perturbation_r,
            SecretMaterialKind::ProtocolWitness,
            C12MpComponentKind::CosetPerturbationR,
            MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
            MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
        )?;
        Ok(PackTransferWitnessSuccessReturn {
            credential_e_rest,
            coset_perturbation_r,
        })
    }

    pub(super) fn unpack_transfer_witness_impl(
        &self,
        params: UnpackTransferWitnessParams,
        payload: UnpackTransferWitnessPayload<'_>,
    ) -> UnpackTransferWitnessReturn {
        let credential = self.unpack_e_rest_as_kind(
            &params.expected_descriptor,
            payload.credential_e_rest,
            SecretMaterialKind::ProtocolWitness,
        )?;
        let expected_r_bytes = params.expected_descriptor.packed_coset_r_byte_length();
        validate_secret_wrapper_component(
            payload.coset_perturbation_r,
            SecretMaterialKind::ProtocolWitness,
            C12MpComponentKind::CosetPerturbationR,
            MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
            MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
        )?;
        if payload
            .coset_perturbation_r
            .form_descriptor()
            .declared_byte_length()
            != expected_r_bytes
        {
            drop(credential);
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CosetPerturbationR,
                min_bytes: expected_r_bytes,
                max_bytes: expected_r_bytes,
                actual_bytes: payload
                    .coset_perturbation_r
                    .form_descriptor()
                    .declared_byte_length(),
            });
        }
        let mut r_polys = match self.ring_capability.unpack_secret_polynomials(
            UnpackSecretPolynomialsParams {
                degree: CyclotomicDegree::Primary256,
                polynomial_count: 1,
                coefficient_bound: params.expected_descriptor.coset_perturbation_pack_bound(),
                expected_material_kind: SecretMaterialKind::ProtocolWitness,
            },
            UnpackSecretPolynomialsPayload {
                secret_wrapper: payload.coset_perturbation_r,
            },
        ) {
            Ok(res) => res.polynomials,
            Err(err) => {
                drop(credential);
                return Err(C12MpKemError::LatticeRing(err));
            }
        };
        let Some(coset_perturbation_r) = r_polys.pop() else {
            drop(credential);
            return Err(C12MpKemError::PolynomialCountMismatch {
                component: C12MpComponentKind::CosetPerturbationR,
                expected_count: 1,
                actual_count: 0,
            });
        };
        let transfer_witness =
            C12MpTransferWitness::try_new(C12MpTransferWitnessConstructorParams {
                descriptor: params.expected_descriptor,
                credential,
                coset_perturbation_r,
            })?;
        Ok(UnpackTransferWitnessSuccessReturn { transfer_witness })
    }
}
