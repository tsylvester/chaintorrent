//! Dual-secret recipient keypair derivation, public-key/secret-key/PoP product decoders, and `IElGamalEnvelopeCapability` trait implementation for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeSecretScalarPayload, EncodePointParams, EncodeScalarParams,
    EncodeSecretScalarParams, GroupConstantParams, GroupConstantPayload, GroupInspectParams,
    GroupInspectPayload, GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability,
    PairingGroupIdentifier, ScalarInspectPayload, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductReceiptParams, EnvelopeSecretKeyView,
    PopStatementFormDescriptor, PopStatementProductReceiptParams, PopStatementView,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::interface::{
    ElGamalEnvelopeSuiteDeclaration, ElGamalSecretSlot, ExtractedPopSlices,
    ExtractedPublicKeySlices,
};
use super::interface_capability::{
    DecodeCredentialMaterialParams, DecodeCredentialMaterialPayload,
    DecodeCredentialMaterialReturn, DecodeEnvelopeProductParams, DecodeEnvelopeProductPayload,
    DecodeEnvelopeProductReturn, DecodePopProofProductParams, DecodePopProofProductPayload,
    DecodePopProofProductReturn, DecodePublicKeyProductParams, DecodePublicKeyProductPayload,
    DecodePublicKeyProductReturn, DecodeSecretKeyProductParams, DecodeSecretKeyProductPayload,
    DecodeSecretKeyProductReturn, DecodeWrapCoinsProductParams, DecodeWrapCoinsProductPayload,
    DecodeWrapCoinsProductReturn, DeriveRecipientKeypairParams, DeriveRecipientKeypairPayload,
    DeriveRecipientKeypairReturn, IElGamalEnvelopeCapability, ProveSchnorrPopParams,
    ProveSchnorrPopPayload, ProveSchnorrPopReturn, SuiteDeclarationParams, SuiteDeclarationPayload,
    UnwrapClassicalEnvelopeParams, UnwrapClassicalEnvelopePayload, UnwrapClassicalEnvelopeReturn,
    UnwrapEnvelopeMaterialParams, UnwrapEnvelopeMaterialPayload, UnwrapEnvelopeMaterialReturn,
    VerifyPopProductsParams, VerifyPopProductsPayload, VerifyPopProductsReturn,
    VerifySchnorrPopParams, VerifySchnorrPopPayload, VerifySchnorrPopReturn,
    WrapClassicalCredentialParams, WrapClassicalCredentialPayload, WrapClassicalCredentialReturn,
    WrapCredentialMaterialParams, WrapCredentialMaterialPayload, WrapCredentialMaterialReturn,
};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{
    ElGamalDerivedKeypair, ElGamalEnvelopeCapability, ElGamalPublicKeyMaterial,
    ElGamalSecretKeyMaterial, SchnorrPopProofMaterial,
};

impl<P: IPairingCapability, H: IHashToScalarCapability> ElGamalEnvelopeCapability<P, H> {
    pub(super) fn impl_derive_recipient_keypair(
        &self,
        params: DeriveRecipientKeypairParams,
        payload: DeriveRecipientKeypairPayload<'_>,
    ) -> DeriveRecipientKeypairReturn<P::Scalar, P::G1Element, P::G2Element> {
        self.validate_envelope_algebra(params.envelope_algebra)?;
        let mut scalars = self.decode_distinct_dual_seed_scalars(
            ElGamalSecretSlot::RecipientScalarX,
            payload.scalar_x_seed,
            ElGamalSecretSlot::RecipientScalarY,
            payload.scalar_y_seed,
            ElGamalEnvelopeError::DuplicateRecipientSecretScalars,
        )?;

        let g1 = self
            .pairing
            .g1_generator(GroupConstantParams, GroupConstantPayload);
        let pk1_g1 = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1,
                scalar: &scalars.first,
            },
        );
        if self
            .pairing
            .g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &pk1_g1 })
        {
            scalars.first.zeroize();
            scalars.second.zeroize();
            return Err(ElGamalEnvelopeError::IdentityPublicKeyElement {
                group: PairingGroupIdentifier::G1,
            });
        }

        let g2 = self
            .pairing
            .g2_generator(GroupConstantParams, GroupConstantPayload);
        let pk2_g2 = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2,
                scalar: &scalars.second,
            },
        );
        if self
            .pairing
            .g2_is_identity(GroupInspectParams, GroupInspectPayload { element: &pk2_g2 })
        {
            scalars.first.zeroize();
            scalars.second.zeroize();
            return Err(ElGamalEnvelopeError::IdentityPublicKeyElement {
                group: PairingGroupIdentifier::G2,
            });
        }

        let recipient_secret_form = ElGamalSecretSlot::RecipientScalarX.canonical_secret_form();
        let scalar_x_secret = match self.pairing.encode_secret_scalar(
            EncodeSecretScalarParams {
                form_descriptor: recipient_secret_form,
            },
            ScalarInspectPayload {
                scalar: &scalars.first,
            },
        ) {
            Ok(sw) => sw,
            Err(err) => {
                scalars.first.zeroize();
                scalars.second.zeroize();
                return Err(ElGamalEnvelopeError::PairingCapability(err));
            }
        };
        let scalar_y_secret = match self.pairing.encode_secret_scalar(
            EncodeSecretScalarParams {
                form_descriptor: recipient_secret_form,
            },
            ScalarInspectPayload {
                scalar: &scalars.second,
            },
        ) {
            Ok(sw) => sw,
            Err(err) => {
                scalars.first.zeroize();
                scalars.second.zeroize();
                return Err(ElGamalEnvelopeError::PairingCapability(err));
            }
        };

        let pk1_g1_evm_bytes = self
            .pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload { element: &pk1_g1 },
            )
            .bytes;
        let pk2_g2_evm_bytes = self
            .pairing
            .encode_g2(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload { element: &pk2_g2 },
            )
            .bytes;

        let curve = self.declaration.curve();
        Ok(ElGamalDerivedKeypair {
            public_key: ElGamalPublicKeyMaterial {
                curve,
                envelope_algebra: params.envelope_algebra,
                pk1_g1,
                pk2_g2,
                pk1_g1_evm_bytes,
                pk2_g2_evm_bytes,
            },
            secret_key: ElGamalSecretKeyMaterial {
                curve,
                envelope_algebra: params.envelope_algebra,
                scalar_x: scalars.first,
                scalar_y: scalars.second,
                scalar_x_secret,
                scalar_y_secret,
            },
        })
    }

    pub(super) fn impl_decode_public_key_product(
        &self,
        params: DecodePublicKeyProductParams,
        payload: DecodePublicKeyProductPayload<'_>,
    ) -> DecodePublicKeyProductReturn<P::G1Element, P::G2Element> {
        self.validate_envelope_algebra(params.expected_algebra)?;
        let accepted_form = EnvelopePublicKeyFormDescriptor::from_algebra(params.expected_algebra);
        let decoded_view = payload
            .public_key_product
            .decode_receipt(EnvelopePublicKeyProductReceiptParams { accepted_form })
            .map_err(ElGamalEnvelopeError::EnvelopeForms)?;

        let extracted = match &decoded_view {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => ExtractedPublicKeySlices {
                pk1_slice: &v.pk1_g1,
                pk2_slice: &v.pk2_g2,
            },
            EnvelopePublicKeyView::ElGamalBn254Recipient(v) => ExtractedPublicKeySlices {
                pk1_slice: &v.pk1_g1,
                pk2_slice: &v.pk2_g2,
            },
            EnvelopePublicKeyView::AlternativeDDualRecipient(v) => ExtractedPublicKeySlices {
                pk1_slice: &v.pk1_g1,
                pk2_slice: &v.pk2_g2,
            },
            EnvelopePublicKeyView::ModuleLweCat5Recipient(_)
            | EnvelopePublicKeyView::ModuleLweCat3Recipient(_)
            | EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
            | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => {
                return Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
                    envelope_algebra: params.expected_algebra,
                });
            }
        };

        let pk1_g1 = self.decode_non_identity_g1(extracted.pk1_slice, |group| {
            ElGamalEnvelopeError::IdentityPublicKeyElement { group }
        })?;
        let pk2_g2 = self.decode_non_identity_g2(extracted.pk2_slice, |group| {
            ElGamalEnvelopeError::IdentityPublicKeyElement { group }
        })?;

        let pk1_g1_evm_bytes = self
            .pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload { element: &pk1_g1 },
            )
            .bytes;
        let pk2_g2_evm_bytes = self
            .pairing
            .encode_g2(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload { element: &pk2_g2 },
            )
            .bytes;

        Ok(ElGamalPublicKeyMaterial {
            curve: self.declaration.curve(),
            envelope_algebra: params.expected_algebra,
            pk1_g1,
            pk2_g2,
            pk1_g1_evm_bytes,
            pk2_g2_evm_bytes,
        })
    }

    pub(super) fn impl_decode_secret_key_product(
        &self,
        params: DecodeSecretKeyProductParams,
        payload: DecodeSecretKeyProductPayload<'_, P::G1Element, P::G2Element>,
    ) -> DecodeSecretKeyProductReturn<P::Scalar> {
        self.validate_envelope_algebra(params.expected_algebra)?;
        if let Some(expected_pk) = payload.expected_public_key {
            self.validate_public_key_material(params.expected_algebra, expected_pk)?;
        }

        let accepted_form = EnvelopeSecretKeyFormDescriptor::from_algebra(params.expected_algebra);
        let decoded_view = payload
            .secret_key_product
            .decode_receipt(EnvelopeSecretKeyProductReceiptParams { accepted_form })
            .map_err(ElGamalEnvelopeError::EnvelopeForms)?;

        let (scalar_x_secret, scalar_y_secret) = match decoded_view {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(v)
            | EnvelopeSecretKeyView::ElGamalBn254Recipient(v) => (v.scalar_x, v.scalar_y),
            EnvelopeSecretKeyView::AlternativeDDualRecipient(v) => (v.scalar_x, v.scalar_y),
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(_)
            | EnvelopeSecretKeyView::ModuleLweCat3Recipient(_)
            | EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(_)
            | EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(_) => {
                return Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
                    envelope_algebra: params.expected_algebra,
                });
            }
        };

        let mut scalar_x = self
            .pairing
            .decode_secret_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Reject,
                },
                DecodeSecretScalarPayload {
                    secret: &scalar_x_secret,
                },
            )
            .map_err(ElGamalEnvelopeError::PairingCapability)?;
        let mut scalar_y = match self.pairing.decode_secret_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeSecretScalarPayload {
                secret: &scalar_y_secret,
            },
        ) {
            Ok(val) => val,
            Err(err) => {
                scalar_x.zeroize();
                return Err(ElGamalEnvelopeError::PairingCapability(err));
            }
        };

        if bool::from(scalar_x.ct_eq(&scalar_y)) {
            scalar_x.zeroize();
            scalar_y.zeroize();
            return Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars);
        }

        if let Some(expected_pk) = payload.expected_public_key {
            let g1 = self
                .pairing
                .g1_generator(GroupConstantParams, GroupConstantPayload);
            let derived_pk1 = self.pairing.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &g1,
                    scalar: &scalar_x,
                },
            );
            if derived_pk1 != expected_pk.pk1_g1 {
                scalar_x.zeroize();
                scalar_y.zeroize();
                return Err(ElGamalEnvelopeError::SecretKeyPublicKeyMismatch {
                    group: PairingGroupIdentifier::G1,
                });
            }

            let g2 = self
                .pairing
                .g2_generator(GroupConstantParams, GroupConstantPayload);
            let derived_pk2 = self.pairing.g2_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &g2,
                    scalar: &scalar_y,
                },
            );
            if derived_pk2 != expected_pk.pk2_g2 {
                scalar_x.zeroize();
                scalar_y.zeroize();
                return Err(ElGamalEnvelopeError::SecretKeyPublicKeyMismatch {
                    group: PairingGroupIdentifier::G2,
                });
            }
        }

        Ok(ElGamalSecretKeyMaterial {
            curve: self.declaration.curve(),
            envelope_algebra: params.expected_algebra,
            scalar_x,
            scalar_y,
            scalar_x_secret,
            scalar_y_secret,
        })
    }

    pub(super) fn impl_decode_pop_proof_product(
        &self,
        params: DecodePopProofProductParams,
        payload: DecodePopProofProductPayload<'_>,
    ) -> DecodePopProofProductReturn<P::G1Element, P::G2Element, P::Scalar> {
        self.validate_envelope_algebra(params.expected_algebra)?;
        let accepted_form = PopStatementFormDescriptor::from_algebra(params.expected_algebra);
        let decoded_view = payload
            .pop_statement_product
            .decode_receipt(PopStatementProductReceiptParams { accepted_form })
            .map_err(ElGamalEnvelopeError::EnvelopeForms)?;

        let extracted = match &decoded_view {
            PopStatementView::SchnorrBls12_381Pop(v) => ExtractedPopSlices {
                public_key_digest: v.public_key_digest,
                r1_slice: &v.commitment_r1_g1,
                s1_slice: &v.response_s1,
                r2_slice: &v.commitment_r2_g2,
                s2_slice: &v.response_s2,
            },
            PopStatementView::SchnorrBn254Pop(v) => ExtractedPopSlices {
                public_key_digest: v.public_key_digest,
                r1_slice: &v.commitment_r1_g1,
                s1_slice: &v.response_s1,
                r2_slice: &v.commitment_r2_g2,
                s2_slice: &v.response_s2,
            },
            PopStatementView::AlternativeDDualPop(v) => ExtractedPopSlices {
                public_key_digest: v.public_key_digest,
                r1_slice: &v.commitment_r1_g1,
                s1_slice: &v.response_s1,
                r2_slice: &v.commitment_r2_g2,
                s2_slice: &v.response_s2,
            },
            PopStatementView::MlweCat5T1ShortKeyPop(_)
            | PopStatementView::MlweCat3T1ShortKeyPop(_)
            | PopStatementView::MlKem1024PairwiseDeviceBinding(_)
            | PopStatementView::MlKem1024P384PairwiseDeviceBinding(_) => {
                return Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
                    envelope_algebra: params.expected_algebra,
                });
            }
        };

        let commitment_r1_g1 = self.decode_non_identity_g1(extracted.r1_slice, |group| {
            ElGamalEnvelopeError::IdentityPopCommitmentElement { group }
        })?;
        let response_s1 =
            self.decode_nonzero_pop_scalar(extracted.s1_slice, PairingGroupIdentifier::G1)?;
        let commitment_r2_g2 = self.decode_non_identity_g2(extracted.r2_slice, |group| {
            ElGamalEnvelopeError::IdentityPopCommitmentElement { group }
        })?;
        let response_s2 =
            self.decode_nonzero_pop_scalar(extracted.s2_slice, PairingGroupIdentifier::G2)?;
        let public_key_digest = extracted.public_key_digest;

        let commitment_r1_g1_evm_bytes = self
            .pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &commitment_r1_g1,
                },
            )
            .bytes;
        let response_s1_be_bytes = self
            .pairing
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: &response_s1,
                },
            )
            .bytes;
        let commitment_r2_g2_evm_bytes = self
            .pairing
            .encode_g2(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &commitment_r2_g2,
                },
            )
            .bytes;
        let response_s2_be_bytes = self
            .pairing
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: &response_s2,
                },
            )
            .bytes;

        Ok(SchnorrPopProofMaterial {
            curve: self.declaration.curve(),
            envelope_algebra: params.expected_algebra,
            public_key_digest,
            commitment_r1_g1,
            response_s1,
            commitment_r2_g2,
            response_s2,
            commitment_r1_g1_evm_bytes,
            response_s1_be_bytes,
            commitment_r2_g2_evm_bytes,
            response_s2_be_bytes,
        })
    }
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> IElGamalEnvelopeCapability
    for ElGamalEnvelopeCapability<P, H>
{
    type Scalar = P::Scalar;
    type G1Element = P::G1Element;
    type G2Element = P::G2Element;

    fn suite_declaration(
        &self,
        _params: SuiteDeclarationParams,
        _payload: SuiteDeclarationPayload,
    ) -> ElGamalEnvelopeSuiteDeclaration {
        self.declaration
    }

    fn derive_recipient_keypair(
        &self,
        params: DeriveRecipientKeypairParams,
        payload: DeriveRecipientKeypairPayload<'_>,
    ) -> DeriveRecipientKeypairReturn<Self::Scalar, Self::G1Element, Self::G2Element> {
        self.impl_derive_recipient_keypair(params, payload)
    }

    fn decode_public_key_product(
        &self,
        params: DecodePublicKeyProductParams,
        payload: DecodePublicKeyProductPayload<'_>,
    ) -> DecodePublicKeyProductReturn<Self::G1Element, Self::G2Element> {
        self.impl_decode_public_key_product(params, payload)
    }

    fn decode_secret_key_product(
        &self,
        params: DecodeSecretKeyProductParams,
        payload: DecodeSecretKeyProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> DecodeSecretKeyProductReturn<Self::Scalar> {
        self.impl_decode_secret_key_product(params, payload)
    }

    fn decode_pop_proof_product(
        &self,
        params: DecodePopProofProductParams,
        payload: DecodePopProofProductPayload<'_>,
    ) -> DecodePopProofProductReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.impl_decode_pop_proof_product(params, payload)
    }

    fn prove_schnorr_pop(
        &self,
        params: ProveSchnorrPopParams,
        payload: ProveSchnorrPopPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> ProveSchnorrPopReturn<Self::G1Element, Self::G2Element, Self::Scalar> {
        self.impl_prove_schnorr_pop(params, payload)
    }

    fn verify_schnorr_pop(
        &self,
        params: VerifySchnorrPopParams,
        payload: VerifySchnorrPopPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar>,
    ) -> VerifySchnorrPopReturn {
        self.impl_verify_schnorr_pop(params, payload)
    }

    fn verify_pop_products(
        &self,
        params: VerifyPopProductsParams,
        payload: VerifyPopProductsPayload<'_>,
    ) -> VerifyPopProductsReturn {
        self.impl_verify_pop_products(params, payload)
    }

    fn decode_credential_material(
        &self,
        params: DecodeCredentialMaterialParams,
        payload: DecodeCredentialMaterialPayload<'_>,
    ) -> DecodeCredentialMaterialReturn<Self::G1Element, Self::G2Element> {
        self.impl_decode_credential_material(params, payload)
    }

    fn decode_wrap_coins_product(
        &self,
        params: DecodeWrapCoinsProductParams,
        payload: DecodeWrapCoinsProductPayload<'_>,
    ) -> DecodeWrapCoinsProductReturn<Self::Scalar> {
        self.impl_decode_wrap_coins_product(params, payload)
    }

    fn decode_envelope_product(
        &self,
        params: DecodeEnvelopeProductParams,
        payload: DecodeEnvelopeProductPayload<'_>,
    ) -> DecodeEnvelopeProductReturn<Self::G1Element, Self::G2Element> {
        self.impl_decode_envelope_product(params, payload)
    }

    fn wrap_credential_material(
        &self,
        params: WrapCredentialMaterialParams,
        payload: WrapCredentialMaterialPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> WrapCredentialMaterialReturn<Self::Scalar, Self::G1Element, Self::G2Element> {
        self.impl_wrap_credential_material(params, payload)
    }

    fn wrap_classical_credential(
        &self,
        params: WrapClassicalCredentialParams,
        payload: WrapClassicalCredentialPayload<'_>,
    ) -> WrapClassicalCredentialReturn<Self::Scalar, Self::G1Element, Self::G2Element> {
        self.impl_wrap_classical_credential(params, payload)
    }

    fn unwrap_envelope_material(
        &self,
        params: UnwrapEnvelopeMaterialParams,
        payload: UnwrapEnvelopeMaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> UnwrapEnvelopeMaterialReturn<Self::G1Element, Self::G2Element> {
        self.impl_unwrap_envelope_material(params, payload)
    }

    fn unwrap_classical_envelope(
        &self,
        params: UnwrapClassicalEnvelopeParams,
        payload: UnwrapClassicalEnvelopePayload<'_>,
    ) -> UnwrapClassicalEnvelopeReturn<Self::G1Element, Self::G2Element> {
        self.impl_unwrap_classical_envelope(params, payload)
    }
}
