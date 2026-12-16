//! Material and classical ElGamal credential wrapping (`wrap_credential_material` and `wrap_classical_credential`) for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, EncodeSecretScalarParams, GroupBinaryParams, GroupBinaryPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectParams, GroupInspectPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, PairingGroupIdentifier,
    ScalarInspectPayload, SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm, CredentialProductFormDescriptor, CredentialView,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381EnvelopeView, ElGamalBn254EnvelopeView, ElGamalWrapCoinsView,
    EnvelopeAlgebraIdentifier, EnvelopeFormsError, EnvelopeProduct,
    EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor, EnvelopeView,
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParams, WrapCoinsView,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::delivery_decode::{decode_credential_source_view, wrap_scoped_coin_single_use};
use super::interface::{BYTES64_DIGEST_LENGTH, ElGamalSecretSlot, InternalUnitReturn};
use super::interface_capability::{
    DecodeCredentialMaterialParams, DecodeCredentialMaterialPayload, DecodePublicKeyProductParams,
    DecodePublicKeyProductPayload, WrapClassicalCredentialParams, WrapClassicalCredentialPayload,
    WrapClassicalCredentialReturn, WrapCredentialMaterialParams, WrapCredentialMaterialPayload,
    WrapCredentialMaterialReturn,
};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{
    ElGamalCiphertextMaterial, ElGamalClassicalWrapOutput, ElGamalCredentialMaterial,
    ElGamalEnvelopeCapability, ElGamalWrapCoinsMaterial, ElGamalWrappedMaterialOutput,
};

impl<P: IPairingCapability, H: IHashToScalarCapability> ElGamalEnvelopeCapability<P, H> {
    fn validate_credential_material(
        &self,
        expected_form: CredentialForm,
        credential: &ElGamalCredentialMaterial<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        if credential.curve != self.declaration.curve() {
            return Err(ElGamalEnvelopeError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: credential.curve,
            });
        }
        if credential.credential_form != expected_form {
            return Err(ElGamalEnvelopeError::CredentialFormDisagreement {
                expected_form,
                actual_form: credential.credential_form,
            });
        }
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &credential.point_a_g1,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityCredentialElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        if self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &credential.point_b_g2,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityCredentialElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        let expected_a_len = self
            .declaration
            .curve()
            .g1_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile);
        let expected_b_len = self
            .declaration
            .curve()
            .g2_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile);
        let expected_a_form = SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: expected_a_len,
        };
        let expected_b_form = SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: expected_b_len,
        };
        if credential.point_a_g1_secret.form_descriptor() != expected_a_form
            || credential.point_b_g2_secret.form_descriptor() != expected_b_form
        {
            return Err(ElGamalEnvelopeError::InconsistentMaterialEncoding);
        }
        let mut a_enc = self.pairing.encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &credential.point_a_g1,
            },
        );
        let mut b_enc = self.pairing.encode_g2(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &credential.point_b_g2,
            },
        );
        let a_ok = bool::from(
            credential
                .point_a_g1_secret
                .expose_secret_bytes()
                .ct_eq(&a_enc.bytes),
        );
        let b_ok = bool::from(
            credential
                .point_b_g2_secret
                .expose_secret_bytes()
                .ct_eq(&b_enc.bytes),
        );
        a_enc.bytes.zeroize();
        b_enc.bytes.zeroize();
        if !a_ok || !b_ok {
            return Err(ElGamalEnvelopeError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn impl_wrap_credential_material(
        &self,
        params: WrapCredentialMaterialParams,
        payload: WrapCredentialMaterialPayload<'_, P::G1Element, P::G2Element>,
    ) -> WrapCredentialMaterialReturn<P::Scalar, P::G1Element, P::G2Element> {
        self.validate_algebra_and_credential_form(params.envelope_algebra, params.credential_form)?;
        self.validate_public_key_material(params.envelope_algebra, payload.recipient_public_key)?;
        self.validate_credential_material(params.credential_form, payload.credential)?;

        let mut coins = self.decode_distinct_dual_seed_scalars(
            ElGamalSecretSlot::WrapCoinRho,
            payload.coin_rho_seed,
            ElGamalSecretSlot::WrapCoinSigma,
            payload.coin_sigma_seed,
            ElGamalEnvelopeError::DuplicateWrapCoinScalars,
        )?;

        let g1 = self
            .pairing
            .g1_generator(GroupConstantParams, GroupConstantPayload);
        let g2 = self
            .pairing
            .g2_generator(GroupConstantParams, GroupConstantPayload);

        let c1_g1 = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1,
                scalar: &coins.first,
            },
        );
        let pk1_rho = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &payload.recipient_public_key.pk1_g1,
                scalar: &coins.first,
            },
        );
        let c2_g1 = self.pairing.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &payload.credential.point_a_g1,
                rhs: &pk1_rho,
            },
        );
        if self
            .pairing
            .g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &c1_g1 })
            || self
                .pairing
                .g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &c2_g1 })
        {
            coins.first.zeroize();
            coins.second.zeroize();
            return Err(ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement {
                group: PairingGroupIdentifier::G1,
            });
        }

        let d1_g2 = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2,
                scalar: &coins.second,
            },
        );
        let pk2_sigma = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &payload.recipient_public_key.pk2_g2,
                scalar: &coins.second,
            },
        );
        let d2_g2 = self.pairing.g2_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &payload.credential.point_b_g2,
                rhs: &pk2_sigma,
            },
        );
        if self
            .pairing
            .g2_is_identity(GroupInspectParams, GroupInspectPayload { element: &d1_g2 })
            || self
                .pairing
                .g2_is_identity(GroupInspectParams, GroupInspectPayload { element: &d2_g2 })
        {
            coins.first.zeroize();
            coins.second.zeroize();
            return Err(ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement {
                group: PairingGroupIdentifier::G2,
            });
        }

        let witness_form = ElGamalSecretSlot::WrapCoinRho.canonical_secret_form();
        let coin_rho_secret = match self.pairing.encode_secret_scalar(
            EncodeSecretScalarParams {
                form_descriptor: witness_form,
            },
            ScalarInspectPayload {
                scalar: &coins.first,
            },
        ) {
            Ok(sw) => sw,
            Err(err) => {
                coins.first.zeroize();
                coins.second.zeroize();
                return Err(ElGamalEnvelopeError::PairingCapability(err));
            }
        };
        let coin_sigma_secret = match self.pairing.encode_secret_scalar(
            EncodeSecretScalarParams {
                form_descriptor: witness_form,
            },
            ScalarInspectPayload {
                scalar: &coins.second,
            },
        ) {
            Ok(sw) => sw,
            Err(err) => {
                coins.first.zeroize();
                coins.second.zeroize();
                return Err(ElGamalEnvelopeError::PairingCapability(err));
            }
        };

        let coin_rho_single_use =
            match wrap_scoped_coin_single_use(params.credential_form, &coin_rho_secret) {
                Ok(su) => su,
                Err(err) => {
                    coins.first.zeroize();
                    coins.second.zeroize();
                    return Err(err);
                }
            };
        let coin_sigma_single_use =
            match wrap_scoped_coin_single_use(params.credential_form, &coin_sigma_secret) {
                Ok(su) => su,
                Err(err) => {
                    coins.first.zeroize();
                    coins.second.zeroize();
                    return Err(err);
                }
            };

        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let c1_g1_evm_bytes = self
            .pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c1_g1 })
            .bytes;
        let c2_g1_evm_bytes = self
            .pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c2_g1 })
            .bytes;
        let d1_g2_evm_bytes = self
            .pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d1_g2 })
            .bytes;
        let d2_g2_evm_bytes = self
            .pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d2_g2 })
            .bytes;

        let curve = self.declaration.curve();
        Ok(ElGamalWrappedMaterialOutput {
            ciphertext: ElGamalCiphertextMaterial {
                curve,
                envelope_algebra: params.envelope_algebra,
                credential_form: params.credential_form,
                c1_g1,
                c2_g1,
                d1_g2,
                d2_g2,
                c1_g1_evm_bytes,
                c2_g1_evm_bytes,
                d1_g2_evm_bytes,
                d2_g2_evm_bytes,
            },
            wrap_coins: ElGamalWrapCoinsMaterial {
                curve,
                credential_form: params.credential_form,
                identity_scope: params.credential_form.identity_scope(),
                coin_rho: coins.first,
                coin_sigma: coins.second,
                coin_rho_secret,
                coin_sigma_secret,
                coin_rho_single_use,
                coin_sigma_single_use,
            },
        })
    }

    pub(super) fn impl_wrap_classical_credential(
        &self,
        params: WrapClassicalCredentialParams,
        payload: WrapClassicalCredentialPayload<'_>,
    ) -> WrapClassicalCredentialReturn<P::Scalar, P::G1Element, P::G2Element> {
        if params.envelope_algebra == EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 {
            return Err(
                ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra {
                    envelope_algebra: params.envelope_algebra,
                },
            );
        }
        self.validate_algebra_and_credential_form(params.envelope_algebra, params.credential_form)?;
        if payload.recipient_public_key_digest == [0_u8; BYTES64_DIGEST_LENGTH] {
            return Err(ElGamalEnvelopeError::EnvelopeForms(
                EnvelopeFormsError::ZeroEnvelopeComponent,
            ));
        }
        if payload.transcript_digest == [0_u8; BYTES64_DIGEST_LENGTH] {
            return Err(ElGamalEnvelopeError::EnvelopeForms(
                EnvelopeFormsError::ZeroWrapCoinsComponent,
            ));
        }

        let recipient_public_key = self.impl_decode_public_key_product(
            DecodePublicKeyProductParams {
                expected_algebra: params.envelope_algebra,
            },
            DecodePublicKeyProductPayload {
                public_key_product: payload.recipient_public_key_product,
            },
        )?;
        let accepted_cred_form =
            CredentialProductFormDescriptor::from_credential_form(params.credential_form);
        let decoded_cred_view =
            decode_credential_source_view(payload.credential_source, accepted_cred_form)?;
        let parameter_set_digest = match decoded_cred_view {
            CredentialView::BonehBoyenBls12_381Asset(v)
            | CredentialView::BonehBoyenBls12_381Entitlement(v) => v.parameter_set_digest,
            CredentialView::BonehBoyenBn254Asset(v)
            | CredentialView::BonehBoyenBn254Entitlement(v) => v.parameter_set_digest,
            CredentialView::AlternativeDDualEntitlement(_) => {
                return Err(
                    ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra {
                        envelope_algebra: params.envelope_algebra,
                    },
                );
            }
            CredentialView::C12MpCat5Asset(_) | CredentialView::C12MpCat3Asset(_) => {
                return Err(ElGamalEnvelopeError::NonPairingCredentialForm {
                    credential_form: params.credential_form,
                });
            }
        };

        let credential = self.impl_decode_credential_material(
            DecodeCredentialMaterialParams {
                envelope_algebra: params.envelope_algebra,
                expected_credential_form: params.credential_form,
            },
            DecodeCredentialMaterialPayload {
                credential_source: payload.credential_source,
            },
        )?;
        let wrapped = self.impl_wrap_credential_material(
            WrapCredentialMaterialParams {
                envelope_algebra: params.envelope_algebra,
                credential_form: params.credential_form,
            },
            WrapCredentialMaterialPayload {
                recipient_public_key: &recipient_public_key,
                credential: &credential,
                coin_rho_seed: payload.coin_rho_seed,
                coin_sigma_seed: payload.coin_sigma_seed,
            },
        )?;

        let envelope_form =
            EnvelopeProductFormDescriptor::from_credential_form(params.credential_form);
        let envelope_view = match params.credential_form {
            CredentialForm::BonehBoyenBls12_381Asset
            | CredentialForm::BonehBoyenBls12_381Entitlement => {
                let c1_g1 = <[u8; BLS12_381_EIP2537_G1_BYTES]>::try_from(
                    wrapped.ciphertext.c1_g1_evm_bytes.as_slice(),
                )
                .map_err(|_| ElGamalEnvelopeError::InconsistentMaterialEncoding)?;
                let c2_g1 = <[u8; BLS12_381_EIP2537_G1_BYTES]>::try_from(
                    wrapped.ciphertext.c2_g1_evm_bytes.as_slice(),
                )
                .map_err(|_| ElGamalEnvelopeError::InconsistentMaterialEncoding)?;
                let d1_g2 = <[u8; BLS12_381_EIP2537_G2_BYTES]>::try_from(
                    wrapped.ciphertext.d1_g2_evm_bytes.as_slice(),
                )
                .map_err(|_| ElGamalEnvelopeError::InconsistentMaterialEncoding)?;
                let d2_g2 = <[u8; BLS12_381_EIP2537_G2_BYTES]>::try_from(
                    wrapped.ciphertext.d2_g2_evm_bytes.as_slice(),
                )
                .map_err(|_| ElGamalEnvelopeError::InconsistentMaterialEncoding)?;
                let inner = ElGamalBls12_381EnvelopeView {
                    credential_form: params.credential_form,
                    parameter_set_digest: parameter_set_digest.clone(),
                    recipient_public_key_digest: payload.recipient_public_key_digest,
                    c1_g1,
                    c2_g1,
                    d1_g2,
                    d2_g2,
                };
                if params.credential_form == CredentialForm::BonehBoyenBls12_381Asset {
                    EnvelopeView::BonehBoyenBls12_381AssetElGamal(inner)
                } else {
                    EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(inner)
                }
            }
            CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
                let c1_g1 = <[u8; BN254_EIP196_G1_BYTES]>::try_from(
                    wrapped.ciphertext.c1_g1_evm_bytes.as_slice(),
                )
                .map_err(|_| ElGamalEnvelopeError::InconsistentMaterialEncoding)?;
                let c2_g1 = <[u8; BN254_EIP196_G1_BYTES]>::try_from(
                    wrapped.ciphertext.c2_g1_evm_bytes.as_slice(),
                )
                .map_err(|_| ElGamalEnvelopeError::InconsistentMaterialEncoding)?;
                let d1_g2 = <[u8; BN254_EIP197_G2_BYTES]>::try_from(
                    wrapped.ciphertext.d1_g2_evm_bytes.as_slice(),
                )
                .map_err(|_| ElGamalEnvelopeError::InconsistentMaterialEncoding)?;
                let d2_g2 = <[u8; BN254_EIP197_G2_BYTES]>::try_from(
                    wrapped.ciphertext.d2_g2_evm_bytes.as_slice(),
                )
                .map_err(|_| ElGamalEnvelopeError::InconsistentMaterialEncoding)?;
                let inner = ElGamalBn254EnvelopeView {
                    credential_form: params.credential_form,
                    parameter_set_digest: parameter_set_digest.clone(),
                    recipient_public_key_digest: payload.recipient_public_key_digest,
                    c1_g1,
                    c2_g1,
                    d1_g2,
                    d2_g2,
                };
                if params.credential_form == CredentialForm::BonehBoyenBn254Asset {
                    EnvelopeView::BonehBoyenBn254AssetElGamal(inner)
                } else {
                    EnvelopeView::BonehBoyenBn254EntitlementElGamal(inner)
                }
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

        let envelope_product = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
            form_descriptor: envelope_form,
            view: envelope_view,
        })
        .map_err(ElGamalEnvelopeError::EnvelopeForms)?;

        let wrap_coins_form = WrapCoinsFormDescriptor::from_envelope_form(envelope_form);
        let coins_inner = ElGamalWrapCoinsView {
            credential_form: params.credential_form,
            parameter_set_digest,
            coin_rho: wrapped.wrap_coins.coin_rho_secret.clone(),
            coin_sigma: wrapped.wrap_coins.coin_sigma_secret.clone(),
        };
        let coins_view = match params.credential_form {
            CredentialForm::BonehBoyenBls12_381Asset => {
                WrapCoinsView::BonehBoyenBls12_381AssetElGamal(coins_inner)
            }
            CredentialForm::BonehBoyenBls12_381Entitlement => {
                WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(coins_inner)
            }
            CredentialForm::BonehBoyenBn254Asset => {
                WrapCoinsView::BonehBoyenBn254AssetElGamal(coins_inner)
            }
            CredentialForm::BonehBoyenBn254Entitlement => {
                WrapCoinsView::BonehBoyenBn254EntitlementElGamal(coins_inner)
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
        let wrap_coins_product = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
            form_descriptor: wrap_coins_form,
            view: coins_view,
        })
        .map_err(ElGamalEnvelopeError::EnvelopeForms)?;

        Ok(ElGamalClassicalWrapOutput {
            envelope_product,
            wrap_coins_product,
            ciphertext: wrapped.ciphertext,
            wrap_coins: wrapped.wrap_coins,
        })
    }
}
