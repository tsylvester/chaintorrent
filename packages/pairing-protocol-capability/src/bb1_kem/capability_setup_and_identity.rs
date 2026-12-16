//! `Bb1KemCapability::try_new`, shared algebraic validation helpers, and `decode_parameter_set`, `setup`, and `seal_issuance_secret` implementations for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, IHashToScalarCapability, ScalarFieldModulusId,
};
use pairing_capability::pairing_trait::{
    AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorParams, AdmitPairingCollaboratorPayload,
    DeclarationParams, DeclarationPayload, DecodePointParams, DecodeScalarParams,
    DecodeSecretScalarPayload, EncodePointParams, EncodeSecretScalarParams, EncodedPointPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectPayload, GroupScalarMulParams,
    GroupScalarMulPayload, IPairingCapability, IdentityPointPolicy, PairingCurveIdentifier,
    PairingGroupIdentifier, ReduceSecretWideScalarPayload, ReduceWideScalarParams,
    SCALAR_CANONICAL_BYTES, ScalarInspectPayload, ScalarZeroPolicy, SourceGroupEncodingFormat,
    WIDE_SCALAR_REDUCTION_BYTES, admit_pairing_collaborator,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, BonehBoyenIssuanceSecretMaterialView, CredentialForm,
    IssuanceSecretFormDescriptor, IssuanceSecretProduct, IssuanceSecretProductConstructorParams,
    IssuanceSecretView, ParameterSetFormDescriptor, ParameterSetProductReceiptParams,
    ParameterSetView,
};
use zeroize::Zeroizing;

use super::interface::{
    Bb1CoinRole, Bb1KemCapability, Bb1KemCapabilityConstructorParams, Bb1KemCapabilityTryNewReturn,
    Bb1KemError, DecodedParameterSetWithView, InternalCurveReturn,
    InternalDecodedParamSetWithViewReturn, InternalKemReturn, InternalScalarReturn,
    InternalUnitReturn,
};
use super::interface_capability::{
    Bb1DecodeParameterSetParams, Bb1DecodeParameterSetPayload, Bb1SealIssuanceSecretParams,
    Bb1SealIssuanceSecretPayload, Bb1SealIssuanceSecretReturn, Bb1SetupParams, Bb1SetupPayload,
    Bb1SetupReturn,
};
use super::interface_types::{
    Bb1DecodedParameterSet, Bb1PublicGeneratorsPayload, Bb1SetupSuccessReturn,
};

struct RawParameterSetSlices<'a> {
    g1_bytes: &'a [u8],
    u0_bytes: &'a [u8],
    u1_bytes: &'a [u8],
    g2_bytes: &'a [u8],
    hpub_bytes: &'a [u8],
}

pub(super) fn wrap_decrypted_credential_point(
    encoded_bytes: Vec<u8>,
) -> InternalKemReturn<SecretWrapper> {
    let declared_byte_length = encoded_bytes.len();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        secret_bytes: encoded_bytes,
    })
    .map_err(Bb1KemError::SecretWrapper)
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> Bb1KemCapability<P, H> {
    /// Validates `params.pairing` and `params.scalar_hash` against `params.expected_curve` and `params.expected_hash_algorithm` ahead of any algebraic evaluation.
    pub fn try_new(
        params: Bb1KemCapabilityConstructorParams<P, H>,
    ) -> Bb1KemCapabilityTryNewReturn<P, H> {
        let candidate_declaration = params
            .pairing
            .declaration(DeclarationParams, DeclarationPayload);
        let admitted = admit_pairing_collaborator(
            &AdmitPairingCollaboratorDeps,
            AdmitPairingCollaboratorParams {
                expected_curve: params.expected_curve,
                expected_verifier_form: params.expected_curve.verifier_form(),
                expected_target_group_encoding: params
                    .expected_curve
                    .canonical_target_group_encoding(),
                expected_scalar_modulus_be: params.expected_curve.scalar_modulus_be(),
            },
            AdmitPairingCollaboratorPayload {
                declaration: candidate_declaration,
            },
        )
        .map_err(Bb1KemError::PairingCapability)?;

        let actual_hash = params
            .scalar_hash
            .algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
        if actual_hash != params.expected_hash_algorithm {
            return Err(Bb1KemError::CollaboratorHashAlgorithmMismatch {
                expected: params.expected_hash_algorithm,
                actual: actual_hash,
            });
        }

        let scalar_modulus_id = match params.expected_curve {
            PairingCurveIdentifier::Bn254 => ScalarFieldModulusId::Bn254,
            PairingCurveIdentifier::Bls12_381 => ScalarFieldModulusId::Bls12381,
        };

        Ok(Self {
            declaration: admitted.declaration,
            hash_algorithm: actual_hash,
            scalar_modulus_id,
            pairing: params.pairing,
            scalar_hash: params.scalar_hash,
        })
    }

    pub(super) fn admit_pairing_credential_form(
        &self,
        credential_form: CredentialForm,
    ) -> InternalCurveReturn {
        let choice = credential_form.capability_choice();
        if !choice.uses_pairing_algebra() {
            return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
        }
        let form_curve = match choice {
            AlgebraicCapabilityChoice::Bls12_381
            | AlgebraicCapabilityChoice::DualModuleLweBls12_381 => {
                PairingCurveIdentifier::Bls12_381
            }
            AlgebraicCapabilityChoice::Bn254 => PairingCurveIdentifier::Bn254,
            AlgebraicCapabilityChoice::ModuleLweCat5 | AlgebraicCapabilityChoice::ModuleLweCat3 => {
                return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
            }
        };
        let expected_curve = self.declaration.curve();
        if form_curve != expected_curve {
            return Err(Bb1KemError::CredentialFormCurveMismatch {
                expected_curve,
                credential_form,
            });
        }
        Ok(form_curve)
    }

    pub(super) fn enforce_standalone_boneh_boyen_form(
        parameter_set_form: ParameterSetFormDescriptor,
    ) -> InternalUnitReturn {
        let choice = parameter_set_form.capability_choice();
        if !choice.uses_pairing_algebra() || choice.uses_lattice_algebra() {
            return Err(Bb1KemError::UnsupportedCredentialForm {
                credential_form: parameter_set_form.credential_form(),
            });
        }
        Ok(())
    }

    pub(super) fn decode_secret_coin_nonzero(
        &self,
        coin: &SecretWrapper,
        role: Bb1CoinRole,
    ) -> InternalScalarReturn<P::Scalar> {
        let actual_bytes = coin.form_descriptor().declared_byte_length();
        match actual_bytes {
            SCALAR_CANONICAL_BYTES => self
                .pairing
                .decode_secret_scalar(
                    DecodeScalarParams {
                        zero_policy: ScalarZeroPolicy::Reject,
                    },
                    DecodeSecretScalarPayload { secret: coin },
                )
                .map(Zeroizing::new)
                .map_err(Bb1KemError::PairingCapability),
            WIDE_SCALAR_REDUCTION_BYTES => self
                .pairing
                .reduce_secret_wide_scalar(
                    ReduceWideScalarParams {
                        zero_policy: ScalarZeroPolicy::Reject,
                    },
                    ReduceSecretWideScalarPayload { secret: coin },
                )
                .map(Zeroizing::new)
                .map_err(Bb1KemError::PairingCapability),
            _ => Err(Bb1KemError::InvalidSecretCoinByteLength { role, actual_bytes }),
        }
    }

    pub(super) fn decode_master_scalar_alpha_nonzero(
        &self,
        master_scalar_alpha: &SecretWrapper,
        decoded: &Bb1DecodedParameterSet<P::G1Element, P::G2Element>,
    ) -> InternalScalarReturn<P::Scalar> {
        let expected_form = SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        };
        let actual_form = master_scalar_alpha.form_descriptor();
        if actual_form != expected_form {
            return Err(Bb1KemError::SecretFormMismatch {
                expected_form,
                actual_form,
            });
        }
        let alpha = self
            .pairing
            .decode_secret_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Reject,
                },
                DecodeSecretScalarPayload {
                    secret: master_scalar_alpha,
                },
            )
            .map(Zeroizing::new)
            .map_err(Bb1KemError::PairingCapability)?;
        let derived_hpub = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.g2,
                scalar: &alpha,
            },
        );
        if derived_hpub != decoded.hpub {
            return Err(Bb1KemError::IssuanceSecretPublicKeyMismatch);
        }
        Ok(alpha)
    }

    pub(super) fn decode_parameter_set_with_view(
        &self,
        params: Bb1DecodeParameterSetParams,
        payload: Bb1DecodeParameterSetPayload<'_>,
    ) -> InternalDecodedParamSetWithViewReturn<P::G1Element, P::G2Element> {
        let credential_form = params.accepted_form.credential_form();
        let curve = self.admit_pairing_credential_form(credential_form)?;
        let view = payload
            .parameter_set
            .decode_receipt(ParameterSetProductReceiptParams {
                accepted_form: params.accepted_form,
            })
            .map_err(Bb1KemError::CredentialForms)?;

        let slices = match &view {
            ParameterSetView::BonehBoyenBls12_381Asset(m)
            | ParameterSetView::BonehBoyenBls12_381Entitlement(m) => RawParameterSetSlices {
                g1_bytes: &m.g1,
                u0_bytes: &m.u0,
                u1_bytes: &m.u1,
                g2_bytes: &m.g2,
                hpub_bytes: &m.hpub,
            },
            ParameterSetView::BonehBoyenBn254Asset(m)
            | ParameterSetView::BonehBoyenBn254Entitlement(m) => RawParameterSetSlices {
                g1_bytes: &m.g1,
                u0_bytes: &m.u0,
                u1_bytes: &m.u1,
                g2_bytes: &m.g2,
                hpub_bytes: &m.hpub,
            },
            ParameterSetView::AlternativeDDualEntitlement(m) => RawParameterSetSlices {
                g1_bytes: &m.g1,
                u0_bytes: &m.u0,
                u1_bytes: &m.u1,
                g2_bytes: &m.g2,
                hpub_bytes: &m.hpub,
            },
            ParameterSetView::C12MpCat5Asset(_) | ParameterSetView::C12MpCat3Asset(_) => {
                return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
            }
        };

        let decode_params = DecodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
            identity_policy: IdentityPointPolicy::Reject,
        };
        let g1 = self
            .pairing
            .decode_g1(
                decode_params,
                EncodedPointPayload {
                    bytes: slices.g1_bytes,
                },
            )
            .map_err(Bb1KemError::PairingCapability)?;
        let u0 = self
            .pairing
            .decode_g1(
                decode_params,
                EncodedPointPayload {
                    bytes: slices.u0_bytes,
                },
            )
            .map_err(Bb1KemError::PairingCapability)?;
        let u1 = self
            .pairing
            .decode_g1(
                decode_params,
                EncodedPointPayload {
                    bytes: slices.u1_bytes,
                },
            )
            .map_err(Bb1KemError::PairingCapability)?;
        let g2 = self
            .pairing
            .decode_g2(
                decode_params,
                EncodedPointPayload {
                    bytes: slices.g2_bytes,
                },
            )
            .map_err(Bb1KemError::PairingCapability)?;
        let hpub = self
            .pairing
            .decode_g2(
                decode_params,
                EncodedPointPayload {
                    bytes: slices.hpub_bytes,
                },
            )
            .map_err(Bb1KemError::PairingCapability)?;

        let canonical_g1 = self
            .pairing
            .g1_generator(GroupConstantParams, GroupConstantPayload);
        if g1 != canonical_g1 {
            return Err(Bb1KemError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G1,
            });
        }
        let canonical_g2 = self
            .pairing
            .g2_generator(GroupConstantParams, GroupConstantPayload);
        if g2 != canonical_g2 {
            return Err(Bb1KemError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G2,
            });
        }

        let decoded = Bb1DecodedParameterSet {
            credential_form,
            identity_scope: params.accepted_form.identity_scope(),
            curve,
            g1,
            u0,
            u1,
            g2,
            hpub,
        };
        Ok(DecodedParameterSetWithView { decoded, view })
    }

    pub(super) fn setup_impl(
        &self,
        params: Bb1SetupParams,
        payload: Bb1SetupPayload<'_>,
    ) -> Bb1SetupReturn<P::G1Element, P::G2Element> {
        let curve = self.admit_pairing_credential_form(params.credential_form)?;
        let alpha = self.decode_secret_coin_nonzero(
            payload.master_scalar_coin,
            Bb1CoinRole::MasterScalarAlpha,
        )?;
        let g1 = self
            .pairing
            .g1_generator(GroupConstantParams, GroupConstantPayload);
        let g2 = self
            .pairing
            .g2_generator(GroupConstantParams, GroupConstantPayload);

        let (u0, u1) = match payload.public_generators {
            Bb1PublicGeneratorsPayload::FromSecretCoins { u0_coin, u1_coin } => {
                let c0 = self.decode_secret_coin_nonzero(u0_coin, Bb1CoinRole::GeneratorU0)?;
                let c1 = self.decode_secret_coin_nonzero(u1_coin, Bb1CoinRole::GeneratorU1)?;
                let derived_u0 = self.pairing.g1_mul(
                    GroupScalarMulParams,
                    GroupScalarMulPayload {
                        element: &g1,
                        scalar: &c0,
                    },
                );
                let derived_u1 = self.pairing.g1_mul(
                    GroupScalarMulParams,
                    GroupScalarMulPayload {
                        element: &g1,
                        scalar: &c1,
                    },
                );
                (derived_u0, derived_u1)
            }
            Bb1PublicGeneratorsPayload::PrecomputedPoints {
                u0_evm_bytes,
                u1_evm_bytes,
            } => {
                let decode_params = DecodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                    identity_policy: IdentityPointPolicy::Reject,
                };
                let decoded_u0 = self
                    .pairing
                    .decode_g1(
                        decode_params,
                        EncodedPointPayload {
                            bytes: u0_evm_bytes,
                        },
                    )
                    .map_err(Bb1KemError::PairingCapability)?;
                let decoded_u1 = self
                    .pairing
                    .decode_g1(
                        decode_params,
                        EncodedPointPayload {
                            bytes: u1_evm_bytes,
                        },
                    )
                    .map_err(Bb1KemError::PairingCapability)?;
                (decoded_u0, decoded_u1)
            }
        };

        let hpub = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2,
                scalar: &alpha,
            },
        );
        let encode_evm = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let g1_evm_bytes = self
            .pairing
            .encode_g1(encode_evm, GroupInspectPayload { element: &g1 })
            .bytes;
        let u0_evm_bytes = self
            .pairing
            .encode_g1(encode_evm, GroupInspectPayload { element: &u0 })
            .bytes;
        let u1_evm_bytes = self
            .pairing
            .encode_g1(encode_evm, GroupInspectPayload { element: &u1 })
            .bytes;
        let g2_evm_bytes = self
            .pairing
            .encode_g2(encode_evm, GroupInspectPayload { element: &g2 })
            .bytes;
        let hpub_evm_bytes = self
            .pairing
            .encode_g2(encode_evm, GroupInspectPayload { element: &hpub })
            .bytes;
        let master_scalar_alpha = self
            .pairing
            .encode_secret_scalar(
                EncodeSecretScalarParams {
                    form_descriptor: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: SCALAR_CANONICAL_BYTES,
                    },
                },
                ScalarInspectPayload { scalar: &alpha },
            )
            .map_err(Bb1KemError::PairingCapability)?;

        Ok(Bb1SetupSuccessReturn {
            credential_form: params.credential_form,
            identity_scope: params.credential_form.identity_scope(),
            curve,
            g1,
            u0,
            u1,
            g2,
            hpub,
            g1_evm_bytes,
            u0_evm_bytes,
            u1_evm_bytes,
            g2_evm_bytes,
            hpub_evm_bytes,
            master_scalar_alpha,
        })
    }

    pub(super) fn seal_issuance_secret_impl(
        &self,
        params: Bb1SealIssuanceSecretParams,
        payload: Bb1SealIssuanceSecretPayload<'_>,
    ) -> Bb1SealIssuanceSecretReturn {
        Self::enforce_standalone_boneh_boyen_form(params.parameter_set_form)?;
        let decoded_with_view = self.decode_parameter_set_with_view(
            Bb1DecodeParameterSetParams {
                accepted_form: params.parameter_set_form,
            },
            Bb1DecodeParameterSetPayload {
                parameter_set: payload.parameter_set,
            },
        )?;
        let _alpha = self.decode_master_scalar_alpha_nonzero(
            payload.master_scalar_alpha,
            &decoded_with_view.decoded,
        )?;
        let material = BonehBoyenIssuanceSecretMaterialView {
            parameter_set_digest: decoded_with_view.view.parameter_set_digest().clone(),
            master_scalar_alpha: payload.master_scalar_alpha.clone(),
        };
        let credential_form = decoded_with_view.decoded.credential_form;
        let view = match credential_form {
            CredentialForm::BonehBoyenBls12_381Asset => {
                IssuanceSecretView::BonehBoyenBls12_381Asset(material)
            }
            CredentialForm::BonehBoyenBls12_381Entitlement => {
                IssuanceSecretView::BonehBoyenBls12_381Entitlement(material)
            }
            CredentialForm::BonehBoyenBn254Asset => {
                IssuanceSecretView::BonehBoyenBn254Asset(material)
            }
            CredentialForm::BonehBoyenBn254Entitlement => {
                IssuanceSecretView::BonehBoyenBn254Entitlement(material)
            }
            CredentialForm::C12MpCat5Asset
            | CredentialForm::C12MpCat3Asset
            | CredentialForm::AlternativeDDualEntitlement => {
                return Err(Bb1KemError::UnsupportedCredentialForm { credential_form });
            }
        };
        IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
            form_descriptor: IssuanceSecretFormDescriptor::from_credential_form(credential_form),
            view,
        })
        .map_err(Bb1KemError::CredentialForms)
    }
}
