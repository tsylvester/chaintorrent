//! Dual-form `E_o`-chained `R_T` resale and `Asset`-scoped grant verification (`verify_transfer_material`) for [`SchnorrVerifierCapability`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, GroupBinaryParams, GroupBinaryPayload, GroupInspectParams,
    GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupUnaryParams, GroupUnaryPayload,
    IPairingCapability, MsmTerm, ScalarUnaryParams, ScalarUnaryPayload, SourceGroupEncodingFormat,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use subtle::ConstantTimeEq;

use crate::schnorr_prover::{
    BuildTransferChallengeTranscriptParams, BuildTransferChallengeTranscriptPayload,
    ISchnorrProverCapability, SchnorrTransferFirstMessages,
};

use super::interface::{
    G2_DIRECT_TRANSFER_MSM_COUNT, G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT, SchnorrContractStateSlot,
    SchnorrFirstMessageSlot, SchnorrVerificationForm,
};
use super::interface_capability::{
    VerifyTransferMaterialParams, VerifyTransferMaterialPayload, VerifyTransferReturn,
};
use super::interface_error::SchnorrVerifierError;
use super::interface_material::{
    SchnorrTransferVerificationReceipt, SchnorrVerificationModeReceipt, SchnorrVerifierCapability,
};

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrVerifierCapability<P, H> {
    pub(super) fn verify_transfer_material_impl(
        &self,
        params: VerifyTransferMaterialParams,
        payload: VerifyTransferMaterialPayload<'_, P::G1Element, P::G2Element, P::Scalar>,
    ) -> VerifyTransferReturn<P::G1Element, P::G2Element, P::Scalar> {
        let ctx = &payload.statement.context;
        if !ctx.verifier_form().uses_pairing_verifier() {
            return Err(SchnorrVerifierError::NonPairingVerifierForm {
                verifier_form: ctx.verifier_form(),
            });
        }
        let proof = payload.proof;
        if (ctx.purpose() == DeliveryPurpose::Grant || proof.purpose == DeliveryPurpose::Grant)
            && !ctx.identity_scope().admits_holder_assisted_grant()
        {
            return Err(SchnorrVerifierError::HolderAssistedGrantRefusedForScope {
                identity_scope: ctx.identity_scope(),
            });
        }
        if !self.declaration.admits_statement_context(ctx) {
            return Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form: ctx.verifier_form(),
            });
        }
        if !ctx.purpose().chains_previous_envelope_in_schnorr() {
            return Err(SchnorrVerifierError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: true,
                purpose: ctx.purpose(),
            });
        }
        if let Some(expected_ctx) = params.expected_context {
            if !expected_ctx.verifier_form().uses_pairing_verifier() {
                return Err(SchnorrVerifierError::NonPairingVerifierForm {
                    verifier_form: expected_ctx.verifier_form(),
                });
            }
            if expected_ctx.purpose() == DeliveryPurpose::Grant
                && !expected_ctx.identity_scope().admits_holder_assisted_grant()
            {
                return Err(SchnorrVerifierError::HolderAssistedGrantRefusedForScope {
                    identity_scope: expected_ctx.identity_scope(),
                });
            }
            if !self.declaration.admits_statement_context(&expected_ctx) {
                return Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                    curve: self.declaration.curve(),
                    verifier_form: expected_ctx.verifier_form(),
                });
            }
            if !expected_ctx.purpose().chains_previous_envelope_in_schnorr() {
                return Err(SchnorrVerifierError::RelationModeDisagreesWithPurpose {
                    expected_chained_transfer: true,
                    purpose: expected_ctx.purpose(),
                });
            }
            if *ctx != expected_ctx {
                return Err(SchnorrVerifierError::ContractStateMismatch {
                    slot: SchnorrContractStateSlot::StatementContext,
                });
            }
        }

        if payload.statement.previous_envelope == payload.statement.new_envelope {
            return Err(SchnorrVerifierError::SchnorrProver(
                crate::schnorr_prover::SchnorrProverError::UnchangedChainedEnvelope,
            ));
        }
        if proof.curve != self.declaration.curve() {
            return Err(SchnorrVerifierError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: proof.curve,
            });
        }
        if proof.verifier_form != ctx.verifier_form() {
            return Err(SchnorrVerifierError::VerifierFormDisagreement {
                expected_form: ctx.verifier_form(),
                actual_form: proof.verifier_form,
            });
        }
        if proof.purpose != ctx.purpose() {
            return Err(SchnorrVerifierError::PurposeDisagreement {
                expected_purpose: ctx.purpose(),
                actual_purpose: proof.purpose,
            });
        }
        if proof.shared_t3_context_digest != ctx.shared_t3_context_digest() {
            return Err(SchnorrVerifierError::SharedT3ContextDigestDisagreement);
        }
        let requires_g2 = ctx.verifier_form().requires_g2_first_messages();
        if proof.bn254_g2_first_messages.is_some() != requires_g2
            || proof.bn254_g2_first_messages_evm_bytes.is_some() != requires_g2
        {
            return Err(SchnorrVerifierError::Bn254G2FirstMessagesPresenceMismatch {
                verifier_form: ctx.verifier_form(),
            });
        }

        self.validate_scalar_pair(&proof.scalars_be_bytes[0], &proof.challenge_c)?;
        self.validate_scalar_pair(&proof.scalars_be_bytes[1], &proof.response_s_x_s)?;
        self.validate_scalar_pair(&proof.scalars_be_bytes[2], &proof.response_s_y_s)?;
        self.validate_scalar_pair(&proof.scalars_be_bytes[3], &proof.response_s_s)?;
        self.validate_scalar_pair(&proof.scalars_be_bytes[4], &proof.response_s_rho)?;
        self.validate_scalar_pair(&proof.scalars_be_bytes[5], &proof.response_s_sigma)?;

        if let (Some(pts), Some(evm_bytes)) = (
            &proof.bn254_g2_first_messages,
            &proof.bn254_g2_first_messages_evm_bytes,
        ) {
            self.validate_bn254_g2_proof_triplet(true, pts, evm_bytes)?;
        }

        self.validate_transfer_anchor_and_statement_hygiene(payload.anchor, payload.statement)?;

        let p = self.pairing();
        let anchor = payload.anchor;
        let pk_s = &payload.statement.author_public_key;
        let pk_b = &payload.statement.recipient_public_key;
        let env_o = &payload.statement.previous_envelope;
        let env_n = &payload.statement.new_envelope;
        let neg_c = p.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &proof.challenge_c,
            },
        );

        // R'_pk1_g1 = g1^{s_x_s} · pk1_s^{-c} (2-term G1 MSM)
        let r_pk1_g1 = p
            .g1_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: anchor.g1.clone(),
                            scalar: proof.response_s_x_s.clone(),
                        },
                        MsmTerm {
                            base: pk_s.pk1_g1.clone(),
                            scalar: neg_c.clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrVerifierError::PairingCapability)?;
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_pk1_g1 },
        ) {
            return Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
                slot: SchnorrFirstMessageSlot::TransferAuthorPk1G1,
            });
        }

        // R'_c1_g1 = g1^{s_rho} · C1_n^{-c} (2-term G1 MSM)
        let r_c1_g1 = p
            .g1_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: anchor.g1.clone(),
                            scalar: proof.response_s_rho.clone(),
                        },
                        MsmTerm {
                            base: env_n.c1_g1.clone(),
                            scalar: neg_c.clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrVerifierError::PairingCapability)?;
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_c1_g1 },
        ) {
            return Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
                slot: SchnorrFirstMessageSlot::TransferCiphertextC1G1,
            });
        }

        // R'_c2_g1 = (-C1_o)^{s_x_s} · F_I^{s_s} · pk1_b^{s_rho} · (C2_n · C2_o^{-1})^{-c} (4-term G1 MSM)
        let neg_c1_o = p.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &env_o.c1_g1,
            },
        );
        let neg_c2_o = p.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &env_o.c2_g1,
            },
        );
        let delta_c2 = p.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &env_n.c2_g1,
                rhs: &neg_c2_o,
            },
        );
        let r_c2_g1 = p
            .g1_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: neg_c1_o,
                            scalar: proof.response_s_x_s.clone(),
                        },
                        MsmTerm {
                            base: anchor.target_point_f_i_g1.clone(),
                            scalar: proof.response_s_s.clone(),
                        },
                        MsmTerm {
                            base: pk_b.pk1_g1.clone(),
                            scalar: proof.response_s_rho.clone(),
                        },
                        MsmTerm {
                            base: delta_c2,
                            scalar: neg_c.clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrVerifierError::PairingCapability)?;
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload { element: &r_c2_g1 },
        ) {
            return Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
                slot: SchnorrFirstMessageSlot::TransferChainedC2G1,
            });
        }

        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let verification_form = self.declaration.verification_form();
        let reconstructed_first_messages = match verification_form {
            SchnorrVerificationForm::G2DirectMsm => {
                let r_pk2_g2 = p
                    .g2_msm(
                        GroupMsmParams,
                        GroupMsmPayload {
                            terms: &[
                                MsmTerm {
                                    base: anchor.g2.clone(),
                                    scalar: proof.response_s_y_s.clone(),
                                },
                                MsmTerm {
                                    base: pk_s.pk2_g2.clone(),
                                    scalar: neg_c.clone(),
                                },
                            ],
                        },
                    )
                    .map_err(SchnorrVerifierError::PairingCapability)?;
                if p.g2_is_identity(
                    GroupInspectParams,
                    GroupInspectPayload { element: &r_pk2_g2 },
                ) {
                    return Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
                        slot: SchnorrFirstMessageSlot::TransferAuthorPk2G2,
                    });
                }

                let r_d1_g2 = p
                    .g2_msm(
                        GroupMsmParams,
                        GroupMsmPayload {
                            terms: &[
                                MsmTerm {
                                    base: anchor.g2.clone(),
                                    scalar: proof.response_s_sigma.clone(),
                                },
                                MsmTerm {
                                    base: env_n.d1_g2.clone(),
                                    scalar: neg_c.clone(),
                                },
                            ],
                        },
                    )
                    .map_err(SchnorrVerifierError::PairingCapability)?;
                if p.g2_is_identity(
                    GroupInspectParams,
                    GroupInspectPayload { element: &r_d1_g2 },
                ) {
                    return Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
                        slot: SchnorrFirstMessageSlot::TransferCiphertextD1G2,
                    });
                }

                let neg_d1_o = p.g2_neg(
                    GroupUnaryParams,
                    GroupUnaryPayload {
                        element: &env_o.d1_g2,
                    },
                );
                let neg_d2_o = p.g2_neg(
                    GroupUnaryParams,
                    GroupUnaryPayload {
                        element: &env_o.d2_g2,
                    },
                );
                let delta_d2 = p.g2_add(
                    GroupBinaryParams,
                    GroupBinaryPayload {
                        lhs: &env_n.d2_g2,
                        rhs: &neg_d2_o,
                    },
                );
                let r_d2_g2 = p
                    .g2_msm(
                        GroupMsmParams,
                        GroupMsmPayload {
                            terms: &[
                                MsmTerm {
                                    base: neg_d1_o,
                                    scalar: proof.response_s_y_s.clone(),
                                },
                                MsmTerm {
                                    base: anchor.g2.clone(),
                                    scalar: proof.response_s_s.clone(),
                                },
                                MsmTerm {
                                    base: pk_b.pk2_g2.clone(),
                                    scalar: proof.response_s_sigma.clone(),
                                },
                                MsmTerm {
                                    base: delta_d2,
                                    scalar: neg_c.clone(),
                                },
                            ],
                        },
                    )
                    .map_err(SchnorrVerifierError::PairingCapability)?;
                if p.g2_is_identity(
                    GroupInspectParams,
                    GroupInspectPayload { element: &r_d2_g2 },
                ) {
                    return Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity {
                        slot: SchnorrFirstMessageSlot::TransferChainedD2G2,
                    });
                }

                SchnorrTransferFirstMessages {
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
                }
            }
            SchnorrVerificationForm::Bn254HashWeightedPairing => {
                let (Some(g2_pts), Some(g2_evm)) = (
                    &proof.bn254_g2_first_messages,
                    &proof.bn254_g2_first_messages_evm_bytes,
                ) else {
                    return Err(SchnorrVerifierError::Bn254G2FirstMessagesPresenceMismatch {
                        verifier_form: ctx.verifier_form(),
                    });
                };
                SchnorrTransferFirstMessages {
                    r_pk1_g1_evm_bytes: p
                        .encode_g1(fmt, GroupInspectPayload { element: &r_pk1_g1 })
                        .bytes,
                    r_c1_g1_evm_bytes: p
                        .encode_g1(fmt, GroupInspectPayload { element: &r_c1_g1 })
                        .bytes,
                    r_c2_g1_evm_bytes: p
                        .encode_g1(fmt, GroupInspectPayload { element: &r_c2_g1 })
                        .bytes,
                    r_pk2_g2_evm_bytes: g2_evm[0].to_vec(),
                    r_d1_g2_evm_bytes: g2_evm[1].to_vec(),
                    r_d2_g2_evm_bytes: g2_evm[2].to_vec(),
                    r_pk1_g1,
                    r_c1_g1,
                    r_c2_g1,
                    r_pk2_g2: g2_pts[0].clone(),
                    r_d1_g2: g2_pts[1].clone(),
                    r_d2_g2: g2_pts[2].clone(),
                }
            }
        };

        let challenge_transcript = self
            .prover
            .build_transfer_challenge_transcript(
                BuildTransferChallengeTranscriptParams,
                BuildTransferChallengeTranscriptPayload {
                    anchor,
                    statement: payload.statement,
                    first_messages: &reconstructed_first_messages,
                },
            )
            .map_err(SchnorrVerifierError::SchnorrProver)?;
        if !bool::from(challenge_transcript.challenge_c.ct_eq(&proof.challenge_c)) {
            return Err(SchnorrVerifierError::ChallengeScalarMismatch);
        }

        let mode_receipt = match verification_form {
            SchnorrVerificationForm::G2DirectMsm => SchnorrVerificationModeReceipt::G2DirectMsm {
                msm_count: G2_DIRECT_TRANSFER_MSM_COUNT,
                scalar_mul_count: G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT,
            },
            SchnorrVerificationForm::Bn254HashWeightedPairing => self
                .evaluate_bn254_transfer_weighted_pairing(
                    &payload,
                    &reconstructed_first_messages,
                    &challenge_transcript.transcript_bytes,
                )?,
        };

        Ok(SchnorrTransferVerificationReceipt {
            curve: self.declaration.curve(),
            verifier_form: ctx.verifier_form(),
            verification_form,
            purpose: ctx.purpose(),
            context: *ctx,
            reconstructed_first_messages,
            challenge_transcript,
            mode_receipt,
        })
    }
}
