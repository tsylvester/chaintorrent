//! Witness hygiene, decrypted/reissued credential point checks, Boneh–Boyen pairing validity, and six `R_T` chained equation checks for [`SchnorrProverCapability::prove_transfer_material_impl`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    GroupBinaryParams, GroupBinaryPayload, GroupInspectParams, GroupInspectPayload, GroupMsmParams,
    GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams,
    GroupUnaryPayload, IPairingCapability, MsmTerm, PairingGroupIdentifier, PairingProductParams,
    PairingProductPayload, PairingTerm,
};
use protocol_products::credential_forms::CredentialForm;
use subtle::ConstantTimeEq;

use super::interface::{
    InternalProverReturn, InternalUnitReturn, SchnorrSecretSlot, SchnorrTransferEquationSlot,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{
    SchnorrProverCapability, SchnorrTransferStatementMaterial, SchnorrTransferWitnessMaterial,
    SchnorrVerificationAnchor,
};

pub(super) struct NegatedPreviousCiphertextBases<G1, G2> {
    pub(super) neg_c1_o: G1,
    pub(super) neg_d1_o: G2,
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    pub(super) fn validate_transfer_witness_material(
        &self,
        expected_form: CredentialForm,
        witness: &SchnorrTransferWitnessMaterial<P::Scalar>,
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
            SchnorrSecretSlot::TransferAuthorScalarX,
            &witness.author_scalar_x,
            &witness.author_scalar_x_secret,
        )?;
        self.validate_scalar_and_wrapper(
            SchnorrSecretSlot::TransferAuthorScalarY,
            &witness.author_scalar_y,
            &witness.author_scalar_y_secret,
        )?;
        if bool::from(witness.author_scalar_x.ct_eq(&witness.author_scalar_y)) {
            return Err(SchnorrProverError::DuplicateAuthorSecretScalars);
        }
        self.validate_scalar_and_wrapper(
            SchnorrSecretSlot::TransferRerandomizationS,
            &witness.rerandomization_scalar_s,
            &witness.rerandomization_scalar_s_secret,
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

    pub(super) fn verify_transfer_credential_and_chained_equations(
        &self,
        anchor: &SchnorrVerificationAnchor<P::G1Element, P::G2Element>,
        statement: &SchnorrTransferStatementMaterial<P::G1Element, P::G2Element>,
        w: &SchnorrTransferWitnessMaterial<P::Scalar>,
    ) -> InternalProverReturn<NegatedPreviousCiphertextBases<P::G1Element, P::G2Element>> {
        let p = self.pairing();
        let pk_s = &statement.author_public_key;
        let pk_b = &statement.recipient_public_key;
        let env_o = &statement.previous_envelope;
        let env_n = &statement.new_envelope;

        let neg_c1_o = p.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &env_o.c1_g1,
            },
        );
        let neg_c1_o_x = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &neg_c1_o,
                scalar: &w.author_scalar_x,
            },
        );
        let a_o = p.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &env_o.c2_g1,
                rhs: &neg_c1_o_x,
            },
        );
        if p.g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &a_o }) {
            return Err(SchnorrProverError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G1,
            });
        }
        let neg_d1_o = p.g2_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &env_o.d1_g2,
            },
        );
        let neg_d1_o_y = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &neg_d1_o,
                scalar: &w.author_scalar_y,
            },
        );
        let b_o = p.g2_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &env_o.d2_g2,
                rhs: &neg_d1_o_y,
            },
        );
        if p.g2_is_identity(GroupInspectParams, GroupInspectPayload { element: &b_o }) {
            return Err(SchnorrProverError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G2,
            });
        }

        let f_i_s = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.target_point_f_i_g1,
                scalar: &w.rerandomization_scalar_s,
            },
        );
        let a_n = p.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &a_o,
                rhs: &f_i_s,
            },
        );
        if p.g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &a_n }) {
            return Err(SchnorrProverError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G1,
            });
        }
        let g2_s = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g2,
                scalar: &w.rerandomization_scalar_s,
            },
        );
        let b_n = p.g2_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &b_o,
                rhs: &g2_s,
            },
        );
        if p.g2_is_identity(GroupInspectParams, GroupInspectPayload { element: &b_n }) {
            return Err(SchnorrProverError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G2,
            });
        }

        let neg_g1 = p.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &anchor.g1,
            },
        );
        let neg_f_i = p.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &anchor.target_point_f_i_g1,
            },
        );
        let pairing_ok = p
            .pairing_product_is_one(
                PairingProductParams,
                PairingProductPayload {
                    terms: &[
                        PairingTerm {
                            g1: a_n,
                            g2: anchor.g2.clone(),
                        },
                        PairingTerm {
                            g1: neg_g1,
                            g2: anchor.hpub_g2.clone(),
                        },
                        PairingTerm {
                            g1: neg_f_i,
                            g2: b_n,
                        },
                    ],
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        if !pairing_ok {
            return Err(SchnorrProverError::InvalidCredentialPairingEquation);
        }

        let g1_x = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g1,
                scalar: &w.author_scalar_x,
            },
        );
        if g1_x != pk_s.pk1_g1 {
            return Err(SchnorrProverError::TransferWitnessEquationViolation {
                equation: SchnorrTransferEquationSlot::AuthorPublicKeyG1,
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
            return Err(SchnorrProverError::TransferWitnessEquationViolation {
                equation: SchnorrTransferEquationSlot::CiphertextC1,
            });
        }
        let neg_c2_o = p.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &env_o.c2_g1,
            },
        );
        let lhs_chained_c2 = p.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &env_n.c2_g1,
                rhs: &neg_c2_o,
            },
        );
        let rhs_chained_c2 = p
            .g1_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: neg_c1_o.clone(),
                            scalar: w.author_scalar_x.clone(),
                        },
                        MsmTerm {
                            base: anchor.target_point_f_i_g1.clone(),
                            scalar: w.rerandomization_scalar_s.clone(),
                        },
                        MsmTerm {
                            base: pk_b.pk1_g1.clone(),
                            scalar: w.coin_rho.clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        if lhs_chained_c2 != rhs_chained_c2 {
            return Err(SchnorrProverError::TransferWitnessEquationViolation {
                equation: SchnorrTransferEquationSlot::ChainedCiphertextC2,
            });
        }

        let g2_y = p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &anchor.g2,
                scalar: &w.author_scalar_y,
            },
        );
        if g2_y != pk_s.pk2_g2 {
            return Err(SchnorrProverError::TransferWitnessEquationViolation {
                equation: SchnorrTransferEquationSlot::AuthorPublicKeyG2,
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
            return Err(SchnorrProverError::TransferWitnessEquationViolation {
                equation: SchnorrTransferEquationSlot::CiphertextD1,
            });
        }
        let neg_d2_o = p.g2_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &env_o.d2_g2,
            },
        );
        let lhs_chained_d2 = p.g2_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &env_n.d2_g2,
                rhs: &neg_d2_o,
            },
        );
        let rhs_chained_d2 = p
            .g2_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &[
                        MsmTerm {
                            base: neg_d1_o.clone(),
                            scalar: w.author_scalar_y.clone(),
                        },
                        MsmTerm {
                            base: anchor.g2.clone(),
                            scalar: w.rerandomization_scalar_s.clone(),
                        },
                        MsmTerm {
                            base: pk_b.pk2_g2.clone(),
                            scalar: w.coin_sigma.clone(),
                        },
                    ],
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        if lhs_chained_d2 != rhs_chained_d2 {
            return Err(SchnorrProverError::TransferWitnessEquationViolation {
                equation: SchnorrTransferEquationSlot::ChainedCiphertextD2,
            });
        }

        Ok(NegatedPreviousCiphertextBases { neg_c1_o, neg_d1_o })
    }
}
