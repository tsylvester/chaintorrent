//! Material and classical ElGamal envelope unwrapping (`unwrap_envelope_material` and `unwrap_classical_envelope`) for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, GroupBinaryParams, GroupBinaryPayload, GroupInspectParams,
    GroupInspectPayload, GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability,
    PairingGroupIdentifier, ScalarUnaryParams, ScalarUnaryPayload, SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::{
    BonehBoyenBls12_381CredentialMaterialView, BonehBoyenBn254CredentialMaterialView,
    CredentialForm, CredentialProduct, CredentialProductConstructorParams,
    CredentialProductFormDescriptor, CredentialView,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams,
    EnvelopeView,
};
use zeroize::Zeroize;

use super::interface::{InternalSecretWrapperReturn, InternalUnitReturn};
use super::interface_capability::{
    DecodeEnvelopeProductParams, DecodeEnvelopeProductPayload, DecodeSecretKeyProductParams,
    DecodeSecretKeyProductPayload, UnwrapClassicalEnvelopeParams, UnwrapClassicalEnvelopePayload,
    UnwrapClassicalEnvelopeReturn, UnwrapEnvelopeMaterialParams, UnwrapEnvelopeMaterialPayload,
    UnwrapEnvelopeMaterialReturn,
};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{
    ElGamalCiphertextMaterial, ElGamalClassicalUnwrapOutput, ElGamalCredentialMaterial,
    ElGamalEnvelopeCapability,
};

fn wrap_recovered_credential_bytes(secret_bytes: Vec<u8>) -> InternalSecretWrapperReturn {
    let declared_byte_length = secret_bytes.len();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        secret_bytes,
    })
    .map_err(ElGamalEnvelopeError::SecretWrapper)
}

impl<P: IPairingCapability, H: IHashToScalarCapability> ElGamalEnvelopeCapability<P, H> {
    fn validate_ciphertext_material(
        &self,
        expected_algebra: EnvelopeAlgebraIdentifier,
        expected_form: CredentialForm,
        ciphertext: &ElGamalCiphertextMaterial<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        if ciphertext.curve != self.declaration.curve() {
            return Err(ElGamalEnvelopeError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: ciphertext.curve,
            });
        }
        if ciphertext.envelope_algebra != expected_algebra {
            return Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
                expected_algebra,
                actual_algebra: ciphertext.envelope_algebra,
            });
        }
        if ciphertext.credential_form != expected_form {
            return Err(ElGamalEnvelopeError::CredentialFormDisagreement {
                expected_form,
                actual_form: ciphertext.credential_form,
            });
        }
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &ciphertext.c1_g1,
            },
        ) || self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &ciphertext.c2_g1,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        if self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &ciphertext.d1_g2,
            },
        ) || self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &ciphertext.d2_g2,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let c1_enc = self.pairing.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &ciphertext.c1_g1,
            },
        );
        let c2_enc = self.pairing.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &ciphertext.c2_g1,
            },
        );
        let d1_enc = self.pairing.encode_g2(
            fmt,
            GroupInspectPayload {
                element: &ciphertext.d1_g2,
            },
        );
        let d2_enc = self.pairing.encode_g2(
            fmt,
            GroupInspectPayload {
                element: &ciphertext.d2_g2,
            },
        );
        if ciphertext.c1_g1_evm_bytes != c1_enc.bytes
            || ciphertext.c2_g1_evm_bytes != c2_enc.bytes
            || ciphertext.d1_g2_evm_bytes != d1_enc.bytes
            || ciphertext.d2_g2_evm_bytes != d2_enc.bytes
        {
            return Err(ElGamalEnvelopeError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn impl_unwrap_envelope_material(
        &self,
        params: UnwrapEnvelopeMaterialParams,
        payload: UnwrapEnvelopeMaterialPayload<'_, P::Scalar, P::G1Element, P::G2Element>,
    ) -> UnwrapEnvelopeMaterialReturn<P::G1Element, P::G2Element> {
        self.validate_algebra_and_credential_form(params.envelope_algebra, params.credential_form)?;
        self.validate_secret_key_material(params.envelope_algebra, payload.recipient_secret_key)?;
        self.validate_ciphertext_material(
            params.envelope_algebra,
            params.credential_form,
            payload.ciphertext,
        )?;

        let mut neg_x = self.pairing.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &payload.recipient_secret_key.scalar_x,
            },
        );
        let c1_neg_x = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &payload.ciphertext.c1_g1,
                scalar: &neg_x,
            },
        );
        neg_x.zeroize();
        let point_a_g1 = self.pairing.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &payload.ciphertext.c2_g1,
                rhs: &c1_neg_x,
            },
        );
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &point_a_g1,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityRecoveredCredentialElement {
                group: PairingGroupIdentifier::G1,
            });
        }

        let mut neg_y = self.pairing.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &payload.recipient_secret_key.scalar_y,
            },
        );
        let d1_neg_y = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &payload.ciphertext.d1_g2,
                scalar: &neg_y,
            },
        );
        neg_y.zeroize();
        let point_b_g2 = self.pairing.g2_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &payload.ciphertext.d2_g2,
                rhs: &d1_neg_y,
            },
        );
        if self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &point_b_g2,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityRecoveredCredentialElement {
                group: PairingGroupIdentifier::G2,
            });
        }

        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let a_encoded = self.pairing.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &point_a_g1,
            },
        );
        let b_encoded = self.pairing.encode_g2(
            fmt,
            GroupInspectPayload {
                element: &point_b_g2,
            },
        );
        let point_a_g1_secret = wrap_recovered_credential_bytes(a_encoded.bytes)?;
        let point_b_g2_secret = wrap_recovered_credential_bytes(b_encoded.bytes)?;

        Ok(ElGamalCredentialMaterial {
            curve: self.declaration.curve(),
            credential_form: params.credential_form,
            point_a_g1,
            point_b_g2,
            point_a_g1_secret,
            point_b_g2_secret,
        })
    }

    pub(super) fn impl_unwrap_classical_envelope(
        &self,
        params: UnwrapClassicalEnvelopeParams,
        payload: UnwrapClassicalEnvelopePayload<'_>,
    ) -> UnwrapClassicalEnvelopeReturn<P::G1Element, P::G2Element> {
        if params.envelope_algebra == EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 {
            return Err(
                ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra {
                    envelope_algebra: params.envelope_algebra,
                },
            );
        }
        self.validate_algebra_and_credential_form(params.envelope_algebra, params.credential_form)?;

        let recipient_secret_key = self.impl_decode_secret_key_product(
            DecodeSecretKeyProductParams {
                expected_algebra: params.envelope_algebra,
            },
            DecodeSecretKeyProductPayload {
                secret_key_product: payload.recipient_secret_key_product,
                expected_public_key: None,
            },
        )?;
        let envelope_form =
            EnvelopeProductFormDescriptor::from_credential_form(params.credential_form);
        let decoded_env_view = payload
            .envelope_product
            .decode_receipt(EnvelopeProductReceiptParams {
                accepted_form: envelope_form,
            })
            .map_err(ElGamalEnvelopeError::EnvelopeForms)?;
        let parameter_set_digest = match decoded_env_view {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(v)
            | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(v) => v.parameter_set_digest,
            EnvelopeView::BonehBoyenBn254AssetElGamal(v)
            | EnvelopeView::BonehBoyenBn254EntitlementElGamal(v) => v.parameter_set_digest,
            EnvelopeView::AlternativeDDualEntitlement(_) => {
                return Err(
                    ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra {
                        envelope_algebra: params.envelope_algebra,
                    },
                );
            }
            EnvelopeView::C12MpCat5AssetMlwe(_)
            | EnvelopeView::C12MpCat3AssetMlwe(_)
            | EnvelopeView::MlKem1024PairwiseSecretSync(_)
            | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => {
                return Err(ElGamalEnvelopeError::NonPairingCredentialForm {
                    credential_form: params.credential_form,
                });
            }
        };

        let ciphertext = self.impl_decode_envelope_product(
            DecodeEnvelopeProductParams {
                envelope_algebra: params.envelope_algebra,
                expected_credential_form: params.credential_form,
            },
            DecodeEnvelopeProductPayload {
                envelope_product: payload.envelope_product,
            },
        )?;
        let credential = self.impl_unwrap_envelope_material(
            UnwrapEnvelopeMaterialParams {
                envelope_algebra: params.envelope_algebra,
                credential_form: params.credential_form,
            },
            UnwrapEnvelopeMaterialPayload {
                recipient_secret_key: &recipient_secret_key,
                ciphertext: &ciphertext,
            },
        )?;

        let cred_form_descriptor =
            CredentialProductFormDescriptor::from_credential_form(params.credential_form);
        let cred_view = match params.credential_form {
            CredentialForm::BonehBoyenBls12_381Asset => CredentialView::BonehBoyenBls12_381Asset(
                BonehBoyenBls12_381CredentialMaterialView {
                    parameter_set_digest,
                    point_a_g1: credential.point_a_g1_secret.clone(),
                    point_b_g2: credential.point_b_g2_secret.clone(),
                },
            ),
            CredentialForm::BonehBoyenBls12_381Entitlement => {
                CredentialView::BonehBoyenBls12_381Entitlement(
                    BonehBoyenBls12_381CredentialMaterialView {
                        parameter_set_digest,
                        point_a_g1: credential.point_a_g1_secret.clone(),
                        point_b_g2: credential.point_b_g2_secret.clone(),
                    },
                )
            }
            CredentialForm::BonehBoyenBn254Asset => {
                CredentialView::BonehBoyenBn254Asset(BonehBoyenBn254CredentialMaterialView {
                    parameter_set_digest,
                    point_a_g1: credential.point_a_g1_secret.clone(),
                    point_b_g2: credential.point_b_g2_secret.clone(),
                })
            }
            CredentialForm::BonehBoyenBn254Entitlement => {
                CredentialView::BonehBoyenBn254Entitlement(BonehBoyenBn254CredentialMaterialView {
                    parameter_set_digest,
                    point_a_g1: credential.point_a_g1_secret.clone(),
                    point_b_g2: credential.point_b_g2_secret.clone(),
                })
            }
            CredentialForm::AlternativeDDualEntitlement => {
                return Err(
                    ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra {
                        envelope_algebra: params.envelope_algebra,
                    },
                );
            }
            CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
                return Err(ElGamalEnvelopeError::NonPairingCredentialForm {
                    credential_form: params.credential_form,
                });
            }
        };

        let credential_product = CredentialProduct::try_new(CredentialProductConstructorParams {
            form_descriptor: cred_form_descriptor,
            view: cred_view,
        })
        .map_err(ElGamalEnvelopeError::CredentialForms)?;

        Ok(ElGamalClassicalUnwrapOutput {
            credential_product,
            credential,
        })
    }
}
