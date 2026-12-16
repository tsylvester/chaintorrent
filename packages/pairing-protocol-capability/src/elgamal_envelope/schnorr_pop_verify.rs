//! Dual-form Schnorr proof-of-possession verification (`verify_schnorr_pop`) and boundary-product verification (`verify_pop_products`) for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, EncodeScalarParams, GroupConstantParams, GroupConstantPayload,
    GroupInspectParams, GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, IPairingCapability, MsmTerm,
    PairingGroupIdentifier, PairingProductParams, PairingProductPayload, PairingTerm,
    ScalarConstantParams, ScalarConstantPayload, ScalarInspectParams, ScalarInspectPayload,
    ScalarUnaryParams, ScalarUnaryPayload, SourceGroupEncodingFormat,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
    PopStatementFormDescriptor, PopStatementProductReceiptParams, PopStatementView,
};

use super::interface_capability::{
    DecodePopProofProductParams, DecodePopProofProductPayload, DecodePublicKeyProductParams,
    DecodePublicKeyProductPayload, VerifyPopProductsParams, VerifyPopProductsPayload,
    VerifyPopProductsReturn, VerifySchnorrPopParams, VerifySchnorrPopPayload,
    VerifySchnorrPopReturn,
};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{ElGamalEnvelopeCapability, SchnorrPopVerifiedOutput};
use super::schnorr_pop::TranscriptComponents;

impl<P: IPairingCapability, H: IHashToScalarCapability> ElGamalEnvelopeCapability<P, H> {
    pub(super) fn impl_verify_schnorr_pop(
        &self,
        params: VerifySchnorrPopParams,
        payload: VerifySchnorrPopPayload<'_, P::G1Element, P::G2Element, P::Scalar>,
    ) -> VerifySchnorrPopReturn {
        self.validate_envelope_algebra(params.envelope_algebra)?;
        self.validate_public_key_material(params.envelope_algebra, payload.public_key)?;
        if payload.pop_context.envelope_algebra() != params.envelope_algebra {
            return Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
                expected_algebra: params.envelope_algebra,
                actual_algebra: payload.pop_context.envelope_algebra(),
            });
        }
        if payload.pop_proof.curve != self.declaration.curve() {
            return Err(ElGamalEnvelopeError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: payload.pop_proof.curve,
            });
        }
        if payload.pop_proof.envelope_algebra != params.envelope_algebra {
            return Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
                expected_algebra: params.envelope_algebra,
                actual_algebra: payload.pop_proof.envelope_algebra,
            });
        }
        if payload.pop_proof.public_key_digest != payload.pop_context.public_key_digest() {
            return Err(ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop);
        }
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &payload.pop_proof.commitment_r1_g1,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityPopCommitmentElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        if self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &payload.pop_proof.commitment_r2_g2,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityPopCommitmentElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        if self.pairing.scalar_is_zero(
            ScalarInspectParams,
            ScalarInspectPayload {
                scalar: &payload.pop_proof.response_s1,
            },
        ) {
            return Err(ElGamalEnvelopeError::ZeroSchnorrPopResponse {
                group: PairingGroupIdentifier::G1,
            });
        }
        if self.pairing.scalar_is_zero(
            ScalarInspectParams,
            ScalarInspectPayload {
                scalar: &payload.pop_proof.response_s2,
            },
        ) {
            return Err(ElGamalEnvelopeError::ZeroSchnorrPopResponse {
                group: PairingGroupIdentifier::G2,
            });
        }

        let canonical_r1 = self.pairing.encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &payload.pop_proof.commitment_r1_g1,
            },
        );
        let canonical_r2 = self.pairing.encode_g2(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &payload.pop_proof.commitment_r2_g2,
            },
        );
        let canonical_s1 = self.pairing.encode_scalar(
            EncodeScalarParams,
            ScalarInspectPayload {
                scalar: &payload.pop_proof.response_s1,
            },
        );
        let canonical_s2 = self.pairing.encode_scalar(
            EncodeScalarParams,
            ScalarInspectPayload {
                scalar: &payload.pop_proof.response_s2,
            },
        );
        if payload.pop_proof.commitment_r1_g1_evm_bytes != canonical_r1.bytes
            || payload.pop_proof.commitment_r2_g2_evm_bytes != canonical_r2.bytes
            || payload.pop_proof.response_s1_be_bytes != canonical_s1.bytes
            || payload.pop_proof.response_s2_be_bytes != canonical_s2.bytes
        {
            return Err(ElGamalEnvelopeError::InconsistentMaterialEncoding);
        }

        let challenge = self.derive_schnorr_pop_challenge(TranscriptComponents {
            curve_tag: self.declaration.curve().tag(),
            envelope_algebra: params.envelope_algebra,
            pop_context: payload.pop_context,
            pk1_evm: &payload.public_key.pk1_g1_evm_bytes,
            pk2_evm: &payload.public_key.pk2_g2_evm_bytes,
            r1_evm: &payload.pop_proof.commitment_r1_g1_evm_bytes,
            r2_evm: &payload.pop_proof.commitment_r2_g2_evm_bytes,
        })?;
        let neg_challenge = self
            .pairing
            .scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: &challenge });
        let one = self
            .pairing
            .scalar_one(ScalarConstantParams, ScalarConstantPayload);
        let g1 = self
            .pairing
            .g1_generator(GroupConstantParams, GroupConstantPayload);
        let neg_r1 = self.pairing.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &payload.pop_proof.commitment_r1_g1,
            },
        );
        let g1_terms = [
            MsmTerm {
                base: g1.clone(),
                scalar: payload.pop_proof.response_s1.clone(),
            },
            MsmTerm {
                base: neg_r1,
                scalar: one.clone(),
            },
            MsmTerm {
                base: payload.public_key.pk1_g1.clone(),
                scalar: neg_challenge.clone(),
            },
        ];
        let g1_residual = self
            .pairing
            .g1_msm(GroupMsmParams, GroupMsmPayload { terms: &g1_terms })
            .map_err(ElGamalEnvelopeError::PairingCapability)?;
        if !self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &g1_residual,
            },
        ) {
            return Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed {
                group: PairingGroupIdentifier::G1,
            });
        }

        let verifier_form = self.declaration.verifier_form();
        let g2 = self
            .pairing
            .g2_generator(GroupConstantParams, GroupConstantPayload);
        if verifier_form.supports_verifier_g2_arithmetic() {
            let neg_r2 = self.pairing.g2_neg(
                GroupUnaryParams,
                GroupUnaryPayload {
                    element: &payload.pop_proof.commitment_r2_g2,
                },
            );
            let g2_terms = [
                MsmTerm {
                    base: g2,
                    scalar: payload.pop_proof.response_s2.clone(),
                },
                MsmTerm {
                    base: neg_r2,
                    scalar: one,
                },
                MsmTerm {
                    base: payload.public_key.pk2_g2.clone(),
                    scalar: neg_challenge,
                },
            ];
            let g2_residual = self
                .pairing
                .g2_msm(GroupMsmParams, GroupMsmPayload { terms: &g2_terms })
                .map_err(ElGamalEnvelopeError::PairingCapability)?;
            if !self.pairing.g2_is_identity(
                GroupInspectParams,
                GroupInspectPayload {
                    element: &g2_residual,
                },
            ) {
                return Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed {
                    group: PairingGroupIdentifier::G2,
                });
            }
        } else {
            let g1_s2 = self.pairing.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &g1,
                    scalar: &payload.pop_proof.response_s2,
                },
            );
            let neg_g1 = self
                .pairing
                .g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &g1 });
            let g1_neg_c = self.pairing.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &g1,
                    scalar: &neg_challenge,
                },
            );
            let pairs = [
                PairingTerm { g1: g1_s2, g2 },
                PairingTerm {
                    g1: neg_g1,
                    g2: payload.pop_proof.commitment_r2_g2.clone(),
                },
                PairingTerm {
                    g1: g1_neg_c,
                    g2: payload.public_key.pk2_g2.clone(),
                },
            ];
            let valid_pairing = self
                .pairing
                .pairing_product_is_one(
                    PairingProductParams,
                    PairingProductPayload { terms: &pairs },
                )
                .map_err(ElGamalEnvelopeError::PairingCapability)?;
            if !valid_pairing {
                return Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed {
                    group: PairingGroupIdentifier::G2,
                });
            }
        }

        let challenge_be_bytes = self
            .pairing
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload { scalar: &challenge },
            )
            .bytes;
        Ok(SchnorrPopVerifiedOutput {
            curve: self.declaration.curve(),
            envelope_algebra: params.envelope_algebra,
            verifier_form,
            challenge_be_bytes,
        })
    }

    pub(super) fn impl_verify_pop_products(
        &self,
        params: VerifyPopProductsParams,
        payload: VerifyPopProductsPayload<'_>,
    ) -> VerifyPopProductsReturn {
        self.validate_envelope_algebra(params.expected_algebra)?;
        if payload.pop_context.envelope_algebra() != params.expected_algebra {
            return Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
                expected_algebra: params.expected_algebra,
                actual_algebra: payload.pop_context.envelope_algebra(),
            });
        }
        let pk_view = payload
            .public_key_product
            .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                accepted_form: EnvelopePublicKeyFormDescriptor::from_algebra(
                    params.expected_algebra,
                ),
            })
            .map_err(ElGamalEnvelopeError::EnvelopeForms)?;
        let pop_view = payload
            .pop_statement_product
            .decode_receipt(PopStatementProductReceiptParams {
                accepted_form: PopStatementFormDescriptor::from_algebra(params.expected_algebra),
            })
            .map_err(ElGamalEnvelopeError::EnvelopeForms)?;

        let pk_suite_id = match &pk_view {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => &v.suite_id,
            EnvelopePublicKeyView::ElGamalBn254Recipient(v) => &v.suite_id,
            EnvelopePublicKeyView::AlternativeDDualRecipient(v) => &v.suite_id,
            EnvelopePublicKeyView::ModuleLweCat5Recipient(_)
            | EnvelopePublicKeyView::ModuleLweCat3Recipient(_)
            | EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
            | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => {
                return Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
                    envelope_algebra: params.expected_algebra,
                });
            }
        };
        let (pop_suite_id, pop_pk_digest) = match &pop_view {
            PopStatementView::SchnorrBls12_381Pop(v) => (&v.suite_id, v.public_key_digest),
            PopStatementView::SchnorrBn254Pop(v) => (&v.suite_id, v.public_key_digest),
            PopStatementView::AlternativeDDualPop(v) => (&v.suite_id, v.public_key_digest),
            PopStatementView::MlweCat5T1ShortKeyPop(_)
            | PopStatementView::MlweCat3T1ShortKeyPop(_)
            | PopStatementView::MlKem1024PairwiseDeviceBinding(_)
            | PopStatementView::MlKem1024P384PairwiseDeviceBinding(_) => {
                return Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
                    envelope_algebra: params.expected_algebra,
                });
            }
        };

        if pk_suite_id != pop_suite_id {
            return Err(ElGamalEnvelopeError::SuiteIdDisagreementBetweenPublicKeyAndPop);
        }
        if pop_pk_digest != payload.pop_context.public_key_digest() {
            return Err(ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop);
        }

        let public_key = self.impl_decode_public_key_product(
            DecodePublicKeyProductParams {
                expected_algebra: params.expected_algebra,
            },
            DecodePublicKeyProductPayload {
                public_key_product: payload.public_key_product,
            },
        )?;
        let pop_proof = self.impl_decode_pop_proof_product(
            DecodePopProofProductParams {
                expected_algebra: params.expected_algebra,
            },
            DecodePopProofProductPayload {
                pop_statement_product: payload.pop_statement_product,
            },
        )?;
        self.impl_verify_schnorr_pop(
            VerifySchnorrPopParams {
                envelope_algebra: params.expected_algebra,
            },
            VerifySchnorrPopPayload {
                public_key: &public_key,
                pop_context: payload.pop_context,
                pop_proof: &pop_proof,
            },
        )
    }
}
