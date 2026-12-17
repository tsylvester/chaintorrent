//! `E_o`-chained `R_T` transfer/grant proving (`prove_transfer_material`, `prove_transfer_from_borrowed_products`) for [`SchnorrProverCapability`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, EncodeScalarParams, GroupInspectParams, GroupInspectPayload, GroupMsmParams,
    GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, MsmTerm,
    PairingGroupIdentifier, ScalarBinaryParams, ScalarBinaryPayload, ScalarInspectParams,
    ScalarInspectPayload, SourceGroupEncodingFormat,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use super::interface::{SchnorrIdentityScope, SchnorrSecretSlot};
use super::interface_capability::{
    BuildTransferChallengeTranscriptParams, BuildTransferChallengeTranscriptPayload,
    DecodeTransferStatementProductParams, DecodeTransferStatementProductPayload,
    DecodeTransferWitnessProductsParams, DecodeTransferWitnessProductsPayload,
    ProveTransferFromBorrowedProductsParams, ProveTransferFromBorrowedProductsPayload,
    ProveTransferMaterialParams, ProveTransferMaterialPayload, ProveTransferMaterialReturn,
    ResolveVerificationAnchorParams, ResolveVerificationAnchorPayload,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{
    SchnorrProverCapability, SchnorrTransferFirstMessages, SchnorrTransferProofMaterial,
};
use super::prove_mint::extract_bn254_g2_array;

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    pub(super) fn prove_transfer_material_impl(
        &self,
        _params: ProveTransferMaterialParams,
        payload: ProveTransferMaterialPayload<'_, P::Scalar, P::G1Element, P::G2Element>,
    ) -> ProveTransferMaterialReturn<P::G1Element, P::G2Element, P::Scalar> {
        self.validate_transfer_anchor_and_statement(payload.anchor, payload.statement)?;
        let ctx = &payload.statement.context;
        self.validate_transfer_witness_material(ctx.credential_form(), payload.witness)?;

        let p = self.pairing();
        let w = payload.witness;
        let anchor = payload.anchor;
        let pk_b = &payload.statement.recipient_public_key;

        let bases =
            self.verify_transfer_credential_and_chained_equations(anchor, payload.statement, w)?;
        let neg_c1_o = bases.neg_c1_o;
        let neg_d1_o = bases.neg_d1_o;

        // Five pairwise-distinct nonces (Zeroizing)
        let nonces = self.decode_transfer_nonces(payload.nonces)?;

        // Six first-message commitments
        let r_pk1_g1 = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g1,
                scalar: &*nonces.k_x_s,
            },
        );
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_pk1_g1 },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G1,
            });
        }
        let r_c1_g1 = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g1,
                scalar: &*nonces.k_rho,
            },
        );
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_c1_g1 },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G1,
            });
        }
        let r_c2_g1 = p
            .g1_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: neg_c1_o,
                            scalar: (*nonces.k_x_s).clone(),
                        },
                        MsmTerm {
                            base: anchor.target_point_f_i_g1.clone(),
                            scalar: (*nonces.k_s).clone(),
                        },
                        MsmTerm {
                            base: pk_b.pk1_g1.clone(),
                            scalar: (*nonces.k_rho).clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_c2_g1 },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G1,
            });
        }
        let r_pk2_g2 = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g2,
                scalar: &*nonces.k_y_s,
            },
        );
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_pk2_g2 },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G2,
            });
        }
        let r_d1_g2 = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g2,
                scalar: &*nonces.k_sigma,
            },
        );
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_d1_g2 },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G2,
            });
        }
        let r_d2_g2 = p
            .g2_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: neg_d1_o,
                            scalar: (*nonces.k_y_s).clone(),
                        },
                        MsmTerm {
                            base: anchor.g2.clone(),
                            scalar: (*nonces.k_s).clone(),
                        },
                        MsmTerm {
                            base: pk_b.pk2_g2.clone(),
                            scalar: (*nonces.k_sigma).clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_d2_g2 },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G2,
            });
        }

        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let first_messages = SchnorrTransferFirstMessages {
            r_pk1_g1_evm_bytes: p
                .encode_g1(fmt, GroupInspectPayload { element: &r_pk1_g1 })
                .bytes,
            r_c1_g1_evm_bytes: p
                .encode_g1(fmt, GroupInspectPayload { element: &r_c1_g1 })
                .bytes,
            r_c2_g1_evm_bytes: p
                .encode_g1(fmt, GroupInspectPayload { element: &r_c2_g1 })
                .bytes,
            r_pk2_g2_evm_bytes: p
                .encode_g2(fmt, GroupInspectPayload { element: &r_pk2_g2 })
                .bytes,
            r_d1_g2_evm_bytes: p
                .encode_g2(fmt, GroupInspectPayload { element: &r_d1_g2 })
                .bytes,
            r_d2_g2_evm_bytes: p
                .encode_g2(fmt, GroupInspectPayload { element: &r_d2_g2 })
                .bytes,
            r_pk1_g1,
            r_c1_g1,
            r_c2_g1,
            r_pk2_g2,
            r_d1_g2,
            r_d2_g2,
        };

        let challenge_out = self.build_transfer_challenge_transcript_impl(
            BuildTransferChallengeTranscriptParams,
            BuildTransferChallengeTranscriptPayload {
                anchor,
                statement: payload.statement,
                first_messages: &first_messages,
            },
        )?;
        let c = &challenge_out.challenge_c;

        let compute_resp = |slot: SchnorrSecretSlot,
                            k: &P::Scalar,
                            secret_w: &P::Scalar|
         -> super::interface::InternalProverReturn<P::Scalar> {
            let cw = p.scalar_mul(
                ScalarBinaryParams,
                ScalarBinaryPayload {
                    lhs: c,
                    rhs: secret_w,
                },
            );
            let s_w = p.scalar_add(ScalarBinaryParams, ScalarBinaryPayload { lhs: k, rhs: &cw });
            if p.scalar_is_zero(ScalarInspectParams, ScalarInspectPayload { scalar: &s_w }) {
                return Err(SchnorrProverError::ZeroSchnorrResponseScalar { slot });
            }
            Ok(s_w)
        };

        let response_s_x_s = compute_resp(
            SchnorrSecretSlot::NonceAuthorX,
            &nonces.k_x_s,
            &w.author_scalar_x,
        )?;
        let response_s_y_s = compute_resp(
            SchnorrSecretSlot::NonceAuthorY,
            &nonces.k_y_s,
            &w.author_scalar_y,
        )?;
        let response_s_s = compute_resp(
            SchnorrSecretSlot::NonceRerandomizationS,
            &nonces.k_s,
            &w.rerandomization_scalar_s,
        )?;
        let response_s_rho =
            compute_resp(SchnorrSecretSlot::NonceWrapRho, &nonces.k_rho, &w.coin_rho)?;
        let response_s_sigma = compute_resp(
            SchnorrSecretSlot::NonceWrapSigma,
            &nonces.k_sigma,
            &w.coin_sigma,
        )?;

        let enc = |s: &P::Scalar| {
            p.encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: s })
                .bytes
        };
        let scalars_be_bytes = [
            challenge_out.challenge_c_be_bytes,
            enc(&response_s_x_s),
            enc(&response_s_y_s),
            enc(&response_s_s),
            enc(&response_s_rho),
            enc(&response_s_sigma),
        ];
        let bn254_g2_first_messages = if ctx.verifier_form().requires_g2_first_messages() {
            Some(extract_bn254_g2_array(
                &first_messages.r_pk2_g2_evm_bytes,
                &first_messages.r_d1_g2_evm_bytes,
                &first_messages.r_d2_g2_evm_bytes,
            )?)
        } else {
            None
        };

        drop(nonces);
        Ok(SchnorrTransferProofMaterial {
            curve: self.declaration.curve(),
            verifier_form: ctx.verifier_form(),
            purpose: ctx.purpose(),
            first_messages,
            challenge_c: challenge_out.challenge_c,
            response_s_x_s,
            response_s_y_s,
            response_s_s,
            response_s_rho,
            response_s_sigma,
            scalars_be_bytes,
            bn254_g2_first_messages,
        })
    }

    pub(super) fn prove_transfer_from_borrowed_products_impl(
        &self,
        _params: ProveTransferFromBorrowedProductsParams,
        payload: ProveTransferFromBorrowedProductsPayload<'_>,
    ) -> ProveTransferMaterialReturn<P::G1Element, P::G2Element, P::Scalar> {
        if payload.context.purpose() == DeliveryPurpose::Grant
            && !payload
                .context
                .identity_scope()
                .admits_holder_assisted_grant()
        {
            return Err(SchnorrProverError::HolderAssistedGrantRefusedForScope {
                identity_scope: payload.context.identity_scope(),
            });
        }
        let target_ent = payload.context.target_entitlement();
        let target_entitlement_bytes = match payload.context.identity_scope() {
            SchnorrIdentityScope::Asset => None,
            SchnorrIdentityScope::Entitlement => Some(target_ent.as_bytes()),
        };
        let anchor = self.resolve_verification_anchor_impl(
            ResolveVerificationAnchorParams {
                verifier_form: payload.context.verifier_form(),
                identity_scope: payload.context.identity_scope(),
            },
            ResolveVerificationAnchorPayload {
                parameter_set_product: payload.parameter_set_product,
                asset_root_bytes: payload.context.asset_root_bytes(),
                target_entitlement_bytes,
            },
        )?;
        let statement = self.decode_transfer_statement_product_impl(
            DecodeTransferStatementProductParams {
                expected_context: Some(payload.context),
            },
            DecodeTransferStatementProductPayload {
                anchor: &anchor,
                statement_product: payload.statement_product,
            },
        )?;
        let witness = self.decode_transfer_witness_products_impl(
            DecodeTransferWitnessProductsParams {
                verifier_form: payload.context.verifier_form(),
                identity_scope: payload.context.identity_scope(),
                purpose: payload.context.purpose(),
            },
            DecodeTransferWitnessProductsPayload {
                parameter_set_product: payload.parameter_set_product,
                author_secret_key_product: payload.author_secret_key_product,
                expected_author_public_key: Some(&statement.author_public_key),
                reissue_witness_product: payload.reissue_witness_product,
                wrap_coins_product: payload.wrap_coins_product,
            },
        )?;
        self.prove_transfer_material_impl(
            ProveTransferMaterialParams,
            ProveTransferMaterialPayload {
                anchor: &anchor,
                statement: &statement,
                witness: &witness,
                nonces: payload.nonces,
            },
        )
    }
}
