//! `R_M` mint and replacement material and borrowed-product proving (`prove_mint_material`, `prove_mint_from_borrowed_products`) for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, EncodeScalarParams, GroupBinaryParams, GroupBinaryPayload,
    GroupInspectParams, GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupScalarMulParams,
    GroupScalarMulPayload, IPairingCapability, MsmTerm, PairingGroupIdentifier, ScalarBinaryParams,
    ScalarBinaryPayload, ScalarInspectParams, ScalarInspectPayload, SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::BN254_EIP197_G2_BYTES;
use protocol_products::delivery_statements::BN254_G2_FIRST_MESSAGE_COUNT;
use subtle::ConstantTimeEq;

use super::interface::{
    InternalProverReturn, InternalUnitReturn, SchnorrIdentityScope, SchnorrMintEquationSlot,
    SchnorrSecretSlot,
};
use super::interface_capability::{
    BuildMintChallengeTranscriptParams, BuildMintChallengeTranscriptPayload,
    DecodeMintStatementProductParams, DecodeMintStatementProductPayload,
    DecodeMintWitnessProductsParams, DecodeMintWitnessProductsPayload,
    ProveMintFromBorrowedProductsParams, ProveMintFromBorrowedProductsPayload,
    ProveMintMaterialParams, ProveMintMaterialPayload, ProveMintMaterialReturn,
    ResolveVerificationAnchorParams, ResolveVerificationAnchorPayload,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{
    SchnorrMintFirstMessages, SchnorrMintProofMaterial, SchnorrMintWitnessMaterial,
    SchnorrProverCapability,
};

pub(super) fn extract_bn254_g2_array(
    first: &[u8],
    second: &[u8],
    third: &[u8],
) -> InternalProverReturn<[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]> {
    let a0 = <[u8; BN254_EIP197_G2_BYTES]>::try_from(first)
        .map_err(|_| SchnorrProverError::InconsistentMaterialEncoding)?;
    let a1 = <[u8; BN254_EIP197_G2_BYTES]>::try_from(second)
        .map_err(|_| SchnorrProverError::InconsistentMaterialEncoding)?;
    let a2 = <[u8; BN254_EIP197_G2_BYTES]>::try_from(third)
        .map_err(|_| SchnorrProverError::InconsistentMaterialEncoding)?;
    Ok([a0, a1, a2])
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    pub(super) fn validate_scalar_and_wrapper(
        &self,
        slot: SchnorrSecretSlot,
        scalar: &P::Scalar,
        secret: &SecretWrapper,
    ) -> InternalUnitReturn {
        let p = self.pairing();
        if p.scalar_is_zero(ScalarInspectParams, ScalarInspectPayload { scalar }) {
            return Err(SchnorrProverError::ZeroWitnessScalar { slot });
        }
        let actual_form = secret.form_descriptor();
        if !slot.admits_seed_secret_form(false, actual_form) {
            return Err(SchnorrProverError::SecretSeedFormMismatch {
                slot,
                expected_form: slot.expected_seed_secret_form(false),
                actual_form,
            });
        }
        let canonical_be = p
            .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar })
            .bytes;
        if !bool::from(canonical_be.as_slice().ct_eq(secret.expose_secret_bytes())) {
            return Err(SchnorrProverError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    fn validate_mint_witness_material(
        &self,
        expected_form: protocol_products::credential_forms::CredentialForm,
        witness: &SchnorrMintWitnessMaterial<P::Scalar>,
    ) -> InternalUnitReturn {
        if witness.curve != self.declaration.curve() {
            return Err(SchnorrProverError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: witness.curve,
            });
        }
        if witness.credential_form != expected_form {
            return Err(SchnorrProverError::CredentialFormDisagreement {
                expected_form,
                actual_form: witness.credential_form,
            });
        }
        self.validate_scalar_and_wrapper(
            SchnorrSecretSlot::MintMasterAlpha,
            &witness.master_scalar_alpha,
            &witness.master_scalar_alpha_secret,
        )?;
        self.validate_scalar_and_wrapper(
            SchnorrSecretSlot::MintIssuanceR,
            &witness.issuance_scalar_r,
            &witness.issuance_scalar_r_secret,
        )?;
        self.validate_scalar_and_wrapper(
            SchnorrSecretSlot::WrapCoinRho,
            &witness.coin_rho,
            &witness.coin_rho_secret,
        )?;
        self.validate_scalar_and_wrapper(
            SchnorrSecretSlot::WrapCoinSigma,
            &witness.coin_sigma,
            &witness.coin_sigma_secret,
        )?;
        if bool::from(witness.coin_rho.ct_eq(&witness.coin_sigma)) {
            return Err(SchnorrProverError::DuplicateWrapCoinScalars);
        }
        Ok(())
    }

    pub(super) fn prove_mint_material_impl(
        &self,
        _params: ProveMintMaterialParams,
        payload: ProveMintMaterialPayload<'_, P::Scalar, P::G1Element, P::G2Element>,
    ) -> ProveMintMaterialReturn<P::G1Element, P::G2Element, P::Scalar> {
        self.validate_mint_anchor_and_statement(payload.anchor, payload.statement)?;
        let ctx = &payload.statement.context;
        self.validate_mint_witness_material(ctx.credential_form(), payload.witness)?;

        let p = self.pairing();
        let w = payload.witness;
        let anchor = payload.anchor;
        let pk_b = &payload.statement.recipient_public_key;
        let env_n = &payload.statement.new_envelope;

        // Credential points A = g1^alpha * F_I^r and B = g2^r
        let g1_alpha = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g1,
                scalar: &w.master_scalar_alpha,
            },
        );
        let f_i_r = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.target_point_f_i_g1,
                scalar: &w.issuance_scalar_r,
            },
        );
        let point_a = p.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &g1_alpha,
                rhs: &f_i_r,
            },
        );
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &point_a },
        ) {
            return Err(SchnorrProverError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G1,
            });
        }
        let point_b = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g2,
                scalar: &w.issuance_scalar_r,
            },
        );
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &point_b },
        ) {
            return Err(SchnorrProverError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G2,
            });
        }

        // Five R_M equations in SchnorrMintEquationSlot order
        let g2_alpha = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g2,
                scalar: &w.master_scalar_alpha,
            },
        );
        if g2_alpha != anchor.hpub_g2 {
            return Err(SchnorrProverError::MintWitnessEquationViolation {
                equation: SchnorrMintEquationSlot::MasterPublicKeyHpub,
            });
        }
        let expected_c1 = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g1,
                scalar: &w.coin_rho,
            },
        );
        if expected_c1 != env_n.c1_g1 {
            return Err(SchnorrProverError::MintWitnessEquationViolation {
                equation: SchnorrMintEquationSlot::CiphertextC1,
            });
        }
        let expected_c2 = p
            .g1_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: anchor.g1.clone(),
                            scalar: w.master_scalar_alpha.clone(),
                        },
                        MsmTerm {
                            base: anchor.target_point_f_i_g1.clone(),
                            scalar: w.issuance_scalar_r.clone(),
                        },
                        MsmTerm {
                            base: pk_b.pk1_g1.clone(),
                            scalar: w.coin_rho.clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        if expected_c2 != env_n.c2_g1 {
            return Err(SchnorrProverError::MintWitnessEquationViolation {
                equation: SchnorrMintEquationSlot::CiphertextC2,
            });
        }
        let expected_d1 = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g2,
                scalar: &w.coin_sigma,
            },
        );
        if expected_d1 != env_n.d1_g2 {
            return Err(SchnorrProverError::MintWitnessEquationViolation {
                equation: SchnorrMintEquationSlot::CiphertextD1,
            });
        }
        let expected_d2 = p
            .g2_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: anchor.g2.clone(),
                            scalar: w.issuance_scalar_r.clone(),
                        },
                        MsmTerm {
                            base: pk_b.pk2_g2.clone(),
                            scalar: w.coin_sigma.clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        if expected_d2 != env_n.d2_g2 {
            return Err(SchnorrProverError::MintWitnessEquationViolation {
                equation: SchnorrMintEquationSlot::CiphertextD2,
            });
        }

        // Four pairwise-distinct nonces (wrapped in Zeroizing so they scrub automatically on all exits)
        let nonces = self.decode_mint_nonces(payload.nonces)?;

        // Five first-message commitments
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
                            base: anchor.g1.clone(),
                            scalar: (*nonces.k_alpha).clone(),
                        },
                        MsmTerm {
                            base: anchor.target_point_f_i_g1.clone(),
                            scalar: (*nonces.k_r).clone(),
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
        let r_hpub_g2 = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g2,
                scalar: &*nonces.k_alpha,
            },
        );
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &r_hpub_g2,
            },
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
                            base: anchor.g2.clone(),
                            scalar: (*nonces.k_r).clone(),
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
        let first_messages = SchnorrMintFirstMessages {
            r_c1_g1_evm_bytes: p
                .encode_g1(fmt, GroupInspectPayload { element: &r_c1_g1 })
                .bytes,
            r_c2_g1_evm_bytes: p
                .encode_g1(fmt, GroupInspectPayload { element: &r_c2_g1 })
                .bytes,
            r_hpub_g2_evm_bytes: p
                .encode_g2(
                    fmt,
                    GroupInspectPayload {
                        element: &r_hpub_g2,
                    },
                )
                .bytes,
            r_d1_g2_evm_bytes: p
                .encode_g2(fmt, GroupInspectPayload { element: &r_d1_g2 })
                .bytes,
            r_d2_g2_evm_bytes: p
                .encode_g2(fmt, GroupInspectPayload { element: &r_d2_g2 })
                .bytes,
            r_c1_g1,
            r_c2_g1,
            r_hpub_g2,
            r_d1_g2,
            r_d2_g2,
        };

        let challenge_out = self.build_mint_challenge_transcript_impl(
            BuildMintChallengeTranscriptParams,
            BuildMintChallengeTranscriptPayload {
                anchor,
                statement: payload.statement,
                first_messages: &first_messages,
            },
        )?;
        let c = &challenge_out.challenge_c;

        let compute_resp = |slot: SchnorrSecretSlot,
                            k: &P::Scalar,
                            secret_w: &P::Scalar|
         -> InternalProverReturn<P::Scalar> {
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

        let response_s_alpha = compute_resp(
            SchnorrSecretSlot::NonceAlpha,
            &nonces.k_alpha,
            &w.master_scalar_alpha,
        )?;
        let response_s_r = compute_resp(
            SchnorrSecretSlot::NonceIssuanceR,
            &nonces.k_r,
            &w.issuance_scalar_r,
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
            enc(&response_s_alpha),
            enc(&response_s_r),
            enc(&response_s_rho),
            enc(&response_s_sigma),
        ];
        let bn254_g2_first_messages = if ctx.verifier_form().requires_g2_first_messages() {
            Some(extract_bn254_g2_array(
                &first_messages.r_hpub_g2_evm_bytes,
                &first_messages.r_d1_g2_evm_bytes,
                &first_messages.r_d2_g2_evm_bytes,
            )?)
        } else {
            None
        };

        drop(nonces);
        Ok(SchnorrMintProofMaterial {
            curve: self.declaration.curve(),
            verifier_form: ctx.verifier_form(),
            purpose: ctx.purpose(),
            first_messages,
            challenge_c: challenge_out.challenge_c,
            response_s_alpha,
            response_s_r,
            response_s_rho,
            response_s_sigma,
            scalars_be_bytes,
            bn254_g2_first_messages,
        })
    }

    pub(super) fn prove_mint_from_borrowed_products_impl(
        &self,
        _params: ProveMintFromBorrowedProductsParams,
        payload: ProveMintFromBorrowedProductsPayload<'_>,
    ) -> ProveMintMaterialReturn<P::G1Element, P::G2Element, P::Scalar> {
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
        let statement = self.decode_mint_statement_product_impl(
            DecodeMintStatementProductParams {
                expected_context: Some(payload.context),
            },
            DecodeMintStatementProductPayload {
                anchor: &anchor,
                statement_product: payload.statement_product,
            },
        )?;
        let witness = self.decode_mint_witness_products_impl(
            DecodeMintWitnessProductsParams {
                verifier_form: payload.context.verifier_form(),
                identity_scope: payload.context.identity_scope(),
            },
            DecodeMintWitnessProductsPayload {
                parameter_set_product: payload.parameter_set_product,
                reissue_witness_product: payload.reissue_witness_product,
                wrap_coins_product: payload.wrap_coins_product,
            },
        )?;
        self.prove_mint_material_impl(
            ProveMintMaterialParams,
            ProveMintMaterialPayload {
                anchor: &anchor,
                statement: &statement,
                witness: &witness,
                nonces: payload.nonces,
            },
        )
    }
}
