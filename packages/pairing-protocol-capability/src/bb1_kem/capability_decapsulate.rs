//! Capsule decapsulation and [`super::IBb1KemCapability`] trait delegation for [`super::Bb1KemCapability`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, IHashToScalarCapability,
};
use pairing_capability::pairing_trait::{
    EncodePairingProductParams, GroupBinaryParams, GroupBinaryPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, IPairingCapability,
    PairingCapabilityDeclaration, PairingProductPayload, PairingTerm,
};

use super::capability_capsules::build_standalone_encapsulated_key_product;
use super::interface::{
    Bb1KemCapability, Bb1KemError, DecodedParameterSetWithView, InternalKemReturn,
};
use super::interface_capability::{
    Bb1BindIdentityParams, Bb1BindIdentityPayload, Bb1BindIdentityReturn, Bb1CheckCapsuleParams,
    Bb1CheckCapsulePayload, Bb1CheckCapsuleReturn, Bb1CheckCredentialParams,
    Bb1CheckCredentialPayload, Bb1CheckCredentialReturn, Bb1DecapsulateMaterialParams,
    Bb1DecapsulateMaterialPayload, Bb1DecapsulateMaterialReturn, Bb1DecapsulateParams,
    Bb1DecapsulatePayload, Bb1DecapsulateReturn, Bb1DeclarationParams, Bb1DeclarationPayload,
    Bb1DecodeParameterSetParams, Bb1DecodeParameterSetPayload, Bb1DecodeParameterSetReturn,
    Bb1EncapsulateMaterialParams, Bb1EncapsulateMaterialPayload, Bb1EncapsulateMaterialReturn,
    Bb1EncapsulateParams, Bb1EncapsulatePayload, Bb1EncapsulateReturn, Bb1HashAlgorithmParams,
    Bb1HashAlgorithmPayload, Bb1IssueMaterialParams, Bb1IssueMaterialPayload,
    Bb1IssueMaterialReturn, Bb1IssueParams, Bb1IssuePayload, Bb1IssueReturn,
    Bb1ReissueMaterialParams, Bb1ReissueMaterialPayload, Bb1ReissueMaterialReturn,
    Bb1ReissueParams, Bb1ReissuePayload, Bb1ReissueReturn, Bb1SealIssuanceSecretParams,
    Bb1SealIssuanceSecretPayload, Bb1SealIssuanceSecretReturn, Bb1SetupParams, Bb1SetupPayload,
    Bb1SetupReturn, IBb1KemCapability,
};
use super::interface_types::{
    Bb1BoundIdentity, Bb1CapsuleRef, Bb1CredentialRef, Bb1DecapsulateSuccessReturn,
    Bb1DecapsulatedMaterial,
};

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> Bb1KemCapability<P, H> {
    fn decapsulate_with_view(
        &self,
        decoded_with_view: &DecodedParameterSetWithView<P::G1Element, P::G2Element>,
        bound_identity: &Bb1BoundIdentity<P::Scalar, P::G1Element>,
        credential: Bb1CredentialRef<'_>,
        capsule: Bb1CapsuleRef<'_>,
    ) -> InternalKemReturn<SecretWrapper> {
        self.validate_bound_identity(&decoded_with_view.decoded, bound_identity)?;
        let capsule_points = self.decode_capsule_ref(decoded_with_view, capsule)?;
        let capsule_ok =
            self.verify_capsule_pairing_equations(&decoded_with_view.decoded, &capsule_points)?;
        if !capsule_ok {
            return Err(Bb1KemError::InvalidCapsulePairingEquation);
        }
        let credential_points = self.decode_credential_ref(decoded_with_view, credential)?;
        let credential_ok = self.verify_credential_pairing_equation(
            &decoded_with_view.decoded,
            &bound_identity.target_point_f_i,
            &credential_points.point_a,
            &credential_points.point_b,
        )?;
        if !credential_ok {
            return Err(Bb1KemError::InvalidCredentialPairingEquation);
        }

        let w_to_i = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &capsule_points.point_w,
                scalar: &bound_identity.identity_scalar_i,
            },
        );
        let d_i = self.pairing.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &capsule_points.point_v,
                rhs: &w_to_i,
            },
        );
        let neg_d_i = self
            .pairing
            .g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &d_i });
        let terms = [
            PairingTerm {
                g1: credential_points.point_a,
                g2: capsule_points.point_u,
            },
            PairingTerm {
                g1: neg_d_i,
                g2: credential_points.point_b,
            },
        ];
        self.pairing
            .encode_pairing_product(
                EncodePairingProductParams {
                    form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: decoded_with_view
                            .decoded
                            .curve
                            .target_group_byte_length(),
                    },
                },
                PairingProductPayload { terms: &terms },
            )
            .map_err(Bb1KemError::PairingCapability)
    }

    pub(super) fn decapsulate_material_impl(
        &self,
        params: Bb1DecapsulateMaterialParams,
        payload: Bb1DecapsulateMaterialPayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1DecapsulateMaterialReturn {
        let decoded_with_view = self.decode_parameter_set_with_view(
            Bb1DecodeParameterSetParams {
                accepted_form: params.parameter_set_form,
            },
            Bb1DecodeParameterSetPayload {
                parameter_set: payload.parameter_set,
            },
        )?;
        let gt_key_material = self.decapsulate_with_view(
            &decoded_with_view,
            payload.bound_identity,
            payload.credential,
            payload.capsule,
        )?;
        Ok(Bb1DecapsulatedMaterial { gt_key_material })
    }

    pub(super) fn decapsulate_impl(
        &self,
        params: Bb1DecapsulateParams,
        payload: Bb1DecapsulatePayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1DecapsulateReturn {
        Self::enforce_standalone_boneh_boyen_form(params.parameter_set_form)?;
        let decoded_with_view = self.decode_parameter_set_with_view(
            Bb1DecodeParameterSetParams {
                accepted_form: params.parameter_set_form,
            },
            Bb1DecodeParameterSetPayload {
                parameter_set: payload.parameter_set,
            },
        )?;
        let gt_key_material = self.decapsulate_with_view(
            &decoded_with_view,
            payload.bound_identity,
            payload.credential,
            payload.capsule,
        )?;
        let encapsulated_key = build_standalone_encapsulated_key_product(
            decoded_with_view.decoded.credential_form,
            &decoded_with_view.view,
            gt_key_material,
        )?;
        Ok(Bb1DecapsulateSuccessReturn { encapsulated_key })
    }
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> IBb1KemCapability
    for Bb1KemCapability<P, H>
{
    type Pairing = P;

    fn pairing_declaration(
        &self,
        _params: Bb1DeclarationParams,
        _payload: Bb1DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        self.declaration
    }

    fn hash_algorithm_id(
        &self,
        _params: Bb1HashAlgorithmParams,
        _payload: Bb1HashAlgorithmPayload,
    ) -> HashToScalarAlgorithmId {
        self.hash_algorithm
    }

    fn decode_parameter_set(
        &self,
        params: Bb1DecodeParameterSetParams,
        payload: Bb1DecodeParameterSetPayload<'_>,
    ) -> Bb1DecodeParameterSetReturn<P::G1Element, P::G2Element> {
        self.decode_parameter_set_with_view(params, payload)
            .map(|out| out.decoded)
    }

    fn setup(
        &self,
        params: Bb1SetupParams,
        payload: Bb1SetupPayload<'_>,
    ) -> Bb1SetupReturn<P::G1Element, P::G2Element> {
        self.setup_impl(params, payload)
    }

    fn seal_issuance_secret(
        &self,
        params: Bb1SealIssuanceSecretParams,
        payload: Bb1SealIssuanceSecretPayload<'_>,
    ) -> Bb1SealIssuanceSecretReturn {
        self.seal_issuance_secret_impl(params, payload)
    }

    fn bind_identity(
        &self,
        params: Bb1BindIdentityParams,
        payload: Bb1BindIdentityPayload<'_>,
    ) -> Bb1BindIdentityReturn<P::Scalar, P::G1Element> {
        self.bind_identity_impl(params, payload)
    }

    fn issue_material(
        &self,
        params: Bb1IssueMaterialParams,
        payload: Bb1IssueMaterialPayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1IssueMaterialReturn {
        self.issue_material_impl(params, payload)
    }

    fn issue(
        &self,
        params: Bb1IssueParams,
        payload: Bb1IssuePayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1IssueReturn {
        self.issue_impl(params, payload)
    }

    fn reissue_material(
        &self,
        params: Bb1ReissueMaterialParams,
        payload: Bb1ReissueMaterialPayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1ReissueMaterialReturn {
        self.reissue_material_impl(params, payload)
    }

    fn reissue(
        &self,
        params: Bb1ReissueParams,
        payload: Bb1ReissuePayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1ReissueReturn {
        self.reissue_impl(params, payload)
    }

    fn check_credential(
        &self,
        params: Bb1CheckCredentialParams,
        payload: Bb1CheckCredentialPayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1CheckCredentialReturn {
        self.check_credential_impl(params, payload)
    }

    fn encapsulate_material(
        &self,
        params: Bb1EncapsulateMaterialParams,
        payload: Bb1EncapsulateMaterialPayload<'_>,
    ) -> Bb1EncapsulateMaterialReturn {
        self.encapsulate_material_impl(params, payload)
    }

    fn encapsulate(
        &self,
        params: Bb1EncapsulateParams,
        payload: Bb1EncapsulatePayload<'_>,
    ) -> Bb1EncapsulateReturn {
        self.encapsulate_impl(params, payload)
    }

    fn check_capsule(
        &self,
        params: Bb1CheckCapsuleParams,
        payload: Bb1CheckCapsulePayload<'_>,
    ) -> Bb1CheckCapsuleReturn {
        self.check_capsule_impl(params, payload)
    }

    fn decapsulate_material(
        &self,
        params: Bb1DecapsulateMaterialParams,
        payload: Bb1DecapsulateMaterialPayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1DecapsulateMaterialReturn {
        self.decapsulate_material_impl(params, payload)
    }

    fn decapsulate(
        &self,
        params: Bb1DecapsulateParams,
        payload: Bb1DecapsulatePayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1DecapsulateReturn {
        self.decapsulate_impl(params, payload)
    }
}
