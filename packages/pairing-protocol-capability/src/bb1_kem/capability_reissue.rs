//! Credential reissuance and pairing-equation verification implementations for [`super::Bb1KemCapability`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseCommitParams;
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, EncodeSecretScalarParams, GroupBinaryParams, GroupBinaryPayload,
    GroupInspectParams, GroupInspectPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, PairingGroupIdentifier, SCALAR_CANONICAL_BYTES, ScalarInspectPayload,
    SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::{
    BonehBoyenTransferWitnessMaterialView, CredentialForm, CredentialProductFormDescriptor,
    ParameterSetProduct, ParameterSetView, ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParams, ReissueWitnessView, SingleUseCredentialProduct,
    SingleUseCredentialProductReceiptParams, WitnessOrigin,
};

use super::capability_credentials::{
    build_standalone_single_use_credential, validate_credential_view_wrappers,
};
use super::capability_setup_and_identity::wrap_decrypted_credential_point;
use super::interface::{
    Bb1CoinRole, Bb1KemCapability, Bb1KemError, Bb1ReissueError, Bb1ReissuePurpose,
    InternalKemReturn, InternalPreparedCredentialReturn, PreparedCredentialAndWitness,
};
use super::interface_capability::{
    Bb1CheckCredentialParams, Bb1CheckCredentialPayload, Bb1CheckCredentialReturn,
    Bb1DecodeParameterSetParams, Bb1DecodeParameterSetPayload, Bb1ReissueMaterialParams,
    Bb1ReissueMaterialPayload, Bb1ReissueMaterialReturn, Bb1ReissueParams, Bb1ReissuePayload,
    Bb1ReissueReturn,
};
use super::interface_types::{
    Bb1BoundIdentity, Bb1CheckCredentialSuccessReturn, Bb1ReissueSuccessReturn, Bb1ReissuedMaterial,
};

fn build_standalone_transfer_witness(
    credential_form: CredentialForm,
    param_view: &ParameterSetView,
    rerandomization_scalar_s: SecretWrapper,
) -> InternalKemReturn<ReissueWitnessProduct> {
    let material = BonehBoyenTransferWitnessMaterialView {
        parameter_set_digest: param_view.parameter_set_digest().clone(),
        rerandomization_scalar_s,
    };
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => {
            ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(material)
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(material)
        }
        CredentialForm::BonehBoyenBn254Asset => {
            ReissueWitnessView::BonehBoyenBn254AssetTransfer(material)
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(material)
        }
        CredentialForm::C12MpCat5Asset
        | CredentialForm::C12MpCat3Asset
        | CredentialForm::AlternativeDDualEntitlement => {
            return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
        }
    };
    ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
        form_descriptor: ReissueWitnessFormDescriptor::resolve(
            credential_form,
            WitnessOrigin::TransferReissue,
        ),
        view,
    })
    .map_err(Bb1KemError::CredentialForms)
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> Bb1KemCapability<P, H> {
    pub(super) fn reissue_material_impl(
        &self,
        params: Bb1ReissueMaterialParams,
        payload: Bb1ReissueMaterialPayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1ReissueMaterialReturn {
        let scope = params.parameter_set_form.identity_scope();
        if !params.purpose.admits_identity_scope(scope) {
            return Err(Bb1KemError::HolderAssistedGrantRefusedForScope { scope });
        }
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
        self.validate_bound_identity(&decoded, payload.bound_identity)?;
        let input_points =
            self.decode_raw_credential_wrappers(&decoded, payload.point_a_g1, payload.point_b_g2)?;
        let s = self.decode_secret_coin_nonzero(
            payload.rerandomization_coin_s,
            Bb1CoinRole::RerandomizationScalarS,
        )?;

        let input_valid = self.verify_credential_pairing_equation(
            &decoded,
            &payload.bound_identity.target_point_f_i,
            &input_points.point_a,
            &input_points.point_b,
        )?;
        if !input_valid {
            return Err(Bb1KemError::InvalidCredentialPairingEquation);
        }

        let f_i_to_s = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &payload.bound_identity.target_point_f_i,
                scalar: &s,
            },
        );
        let point_a_prime = self.pairing.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &input_points.point_a,
                rhs: &f_i_to_s,
            },
        );
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &point_a_prime,
            },
        ) {
            return Err(Bb1KemError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G1,
            });
        }
        let g2_to_s = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.g2,
                scalar: &s,
            },
        );
        let point_b_prime = self.pairing.g2_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &input_points.point_b,
                rhs: &g2_to_s,
            },
        );
        if self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &point_b_prime,
            },
        ) {
            return Err(Bb1KemError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G2,
            });
        }
        let output_valid = self.verify_credential_pairing_equation(
            &decoded,
            &payload.bound_identity.target_point_f_i,
            &point_a_prime,
            &point_b_prime,
        )?;
        if !output_valid {
            return Err(Bb1KemError::InvalidCredentialPairingEquation);
        }

        let encode_evm = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let point_a_g1 = wrap_decrypted_credential_point(
            self.pairing
                .encode_g1(
                    encode_evm,
                    GroupInspectPayload {
                        element: &point_a_prime,
                    },
                )
                .bytes,
        )?;
        let point_b_g2 = wrap_decrypted_credential_point(
            self.pairing
                .encode_g2(
                    encode_evm,
                    GroupInspectPayload {
                        element: &point_b_prime,
                    },
                )
                .bytes,
        )?;
        let rerandomization_scalar_s_witness = self
            .pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: SCALAR_CANONICAL_BYTES,
                    },
                },
                ScalarInspectPayload { scalar: &s },
            )
            .map_err(Bb1KemError::PairingCapability)?;

        Ok(Bb1ReissuedMaterial {
            point_a_g1,
            point_b_g2,
            rerandomization_scalar_s_witness,
        })
    }

    fn prepare_reissued_products(
        &self,
        params: Bb1ReissueParams,
        parameter_set: &ParameterSetProduct,
        bound_identity: &Bb1BoundIdentity<P::Scalar, P::G1Element>,
        credential: &SingleUseCredentialProduct,
        rerandomization_coin_s: &SecretWrapper,
    ) -> InternalPreparedCredentialReturn {
        if params.purpose == Bb1ReissuePurpose::HolderAssistedGrant {
            let scope = params.parameter_set_form.identity_scope();
            if !params.purpose.admits_identity_scope(scope) {
                return Err(Bb1KemError::HolderAssistedGrantRefusedForScope { scope });
            }
            credential
                .admit_holder_assisted_grant()
                .map_err(Bb1KemError::CredentialForms)?;
        }
        Self::enforce_standalone_boneh_boyen_form(params.parameter_set_form)?;
        let decoded_with_view = self.decode_parameter_set_with_view(
            Bb1DecodeParameterSetParams {
                accepted_form: params.parameter_set_form,
            },
            Bb1DecodeParameterSetPayload { parameter_set },
        )?;
        let credential_form = decoded_with_view.decoded.credential_form;
        let cred_view = credential
            .decode_receipt(SingleUseCredentialProductReceiptParams {
                accepted_form: CredentialProductFormDescriptor::from_credential_form(
                    credential_form,
                ),
            })
            .map_err(Bb1KemError::CredentialForms)?;
        let wrappers = validate_credential_view_wrappers(&decoded_with_view, &cred_view)?;
        let reissued = self.reissue_material_impl(
            Bb1ReissueMaterialParams {
                parameter_set_form: params.parameter_set_form,
                purpose: params.purpose,
            },
            Bb1ReissueMaterialPayload {
                parameter_set,
                bound_identity,
                point_a_g1: wrappers.point_a_g1,
                point_b_g2: wrappers.point_b_g2,
                rerandomization_coin_s,
            },
        )?;
        let next_credential = build_standalone_single_use_credential(
            credential_form,
            &decoded_with_view.view,
            reissued.point_a_g1,
            reissued.point_b_g2,
        )?;
        let reissue_witness = build_standalone_transfer_witness(
            credential_form,
            &decoded_with_view.view,
            reissued.rerandomization_scalar_s_witness,
        )?;
        Ok(PreparedCredentialAndWitness {
            credential: next_credential,
            reissue_witness,
        })
    }

    pub(super) fn reissue_impl(
        &self,
        params: Bb1ReissueParams,
        payload: Bb1ReissuePayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1ReissueReturn {
        let prepared = match self.prepare_reissued_products(
            params,
            payload.parameter_set,
            payload.bound_identity,
            &payload.credential,
            payload.rerandomization_coin_s,
        ) {
            Ok(products) => products,
            Err(reason) => {
                return Err(Bb1ReissueError {
                    reason,
                    unconsumed_credential: Box::new(payload.credential),
                });
            }
        };
        match payload.credential.commit(SingleUseCommitParams {
            mode: params.purpose.single_use_commit_mode(),
        }) {
            Ok(commit_receipt) => Ok(Bb1ReissueSuccessReturn {
                credential: prepared.credential,
                reissue_witness: prepared.reissue_witness,
                commit_receipt,
            }),
            Err(commit_err) => {
                let reason = Bb1KemError::CredentialForms(commit_err.reason().clone());
                let unconsumed = commit_err.into_unconsumed();
                Err(Bb1ReissueError {
                    reason,
                    unconsumed_credential: Box::new(unconsumed),
                })
            }
        }
    }

    pub(super) fn check_credential_impl(
        &self,
        params: Bb1CheckCredentialParams,
        payload: Bb1CheckCredentialPayload<'_, P::Scalar, P::G1Element>,
    ) -> Bb1CheckCredentialReturn {
        let decoded_with_view = self.decode_parameter_set_with_view(
            Bb1DecodeParameterSetParams {
                accepted_form: params.parameter_set_form,
            },
            Bb1DecodeParameterSetPayload {
                parameter_set: payload.parameter_set,
            },
        )?;
        self.validate_bound_identity(&decoded_with_view.decoded, payload.bound_identity)?;
        let points = self.decode_credential_ref(&decoded_with_view, payload.credential)?;
        let is_valid = self.verify_credential_pairing_equation(
            &decoded_with_view.decoded,
            &payload.bound_identity.target_point_f_i,
            &points.point_a,
            &points.point_b,
        )?;
        Ok(Bb1CheckCredentialSuccessReturn { is_valid })
    }
}
