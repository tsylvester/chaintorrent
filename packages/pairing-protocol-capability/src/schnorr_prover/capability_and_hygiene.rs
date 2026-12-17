//! [`SchnorrProverCapability::try_new`], collaborator accessors, and shared anchor/point/encoding hygiene validators for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, GroupConstantParams, GroupConstantPayload, GroupInspectParams,
    GroupInspectPayload, IPairingCapability, PairingGroupIdentifier, SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::elgamal_envelope::{
    ElGamalEnvelopeCapability, ElGamalEnvelopeCapabilityConstructorParams,
    IElGamalEnvelopeCapability, SuiteDeclarationParams, SuiteDeclarationPayload,
};

use super::interface::{
    InternalProverReturn, InternalTranscriptLengthStepReturn, InternalUnitReturn,
    SchnorrContextField, SchnorrIdentityScope, SchnorrProverSuiteDeclaration, TranscriptLengthStep,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{
    SchnorrEnvelopePoints, SchnorrMintFirstMessages, SchnorrProverCapability,
    SchnorrProverCapabilityConstructorParams, SchnorrProverCapabilityTryNewReturn,
    SchnorrPublicKeyPoints, SchnorrTransferFirstMessages, SchnorrVerificationAnchor,
};

pub(super) fn checked_transcript_step(
    current_total: usize,
    component_byte_length: usize,
) -> InternalTranscriptLengthStepReturn {
    let len_u32 = u32::try_from(component_byte_length).map_err(|_| {
        SchnorrProverError::TranscriptLengthOverflow {
            component_byte_length,
        }
    })?;
    let next_total = current_total
        .checked_add(4_usize)
        .and_then(|n| n.checked_add(component_byte_length))
        .ok_or(SchnorrProverError::TranscriptLengthOverflow {
            component_byte_length,
        })?;
    Ok(TranscriptLengthStep {
        len_u32,
        next_total,
    })
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    /// Admits `params.pairing` and `params.scalar_hash` via [`ElGamalEnvelopeCapability::try_new`] without requiring `Clone` on `P` or `H`, and constructs [`SchnorrProverCapability`].
    pub fn try_new(
        params: SchnorrProverCapabilityConstructorParams<P, H>,
    ) -> SchnorrProverCapabilityTryNewReturn<P, H> {
        let elgamal =
            ElGamalEnvelopeCapability::try_new(ElGamalEnvelopeCapabilityConstructorParams {
                expected_curve: params.expected_curve,
                expected_scalar_hash_algorithm: params.expected_scalar_hash_algorithm,
                pairing: params.pairing,
                scalar_hash: params.scalar_hash,
            })
            .map_err(SchnorrProverError::ElGamalEnvelope)?;

        let eg_decl = elgamal.suite_declaration(SuiteDeclarationParams, SuiteDeclarationPayload);
        let declaration = SchnorrProverSuiteDeclaration {
            curve: eg_decl.curve(),
            pairing_verifier_form: eg_decl.verifier_form(),
            target_group_encoding: eg_decl.target_group_encoding(),
            scalar_modulus_id: eg_decl.scalar_modulus_id(),
            scalar_hash_algorithm: eg_decl.scalar_hash_algorithm(),
        };
        Ok(Self {
            declaration,
            elgamal,
        })
    }

    /// Borrows the underlying `IPairingCapability` collaborator.
    #[must_use]
    pub const fn pairing(&self) -> &P {
        self.elgamal.pairing()
    }

    /// Borrows the underlying `IHashToScalarCapability` collaborator.
    #[must_use]
    pub const fn scalar_hash(&self) -> &H {
        self.elgamal.scalar_hash()
    }

    /// Borrows the owned [`ElGamalEnvelopeCapability`] collaborator.
    #[must_use]
    pub const fn elgamal(&self) -> &ElGamalEnvelopeCapability<P, H> {
        &self.elgamal
    }

    pub(super) fn validate_verifier_and_scope(
        &self,
        verifier_form: VerifierForm,
        identity_scope: SchnorrIdentityScope,
    ) -> InternalProverReturn<CredentialForm> {
        if !verifier_form.uses_pairing_verifier() {
            return Err(SchnorrProverError::NonPairingVerifierForm { verifier_form });
        }
        if !self.declaration.admits_verifier_form(verifier_form) {
            return Err(SchnorrProverError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form,
            });
        }
        identity_scope.resolve_credential_form(verifier_form)
    }

    pub(super) fn validate_anchor_hygiene(
        &self,
        anchor: &SchnorrVerificationAnchor<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        if anchor.curve != self.declaration.curve() {
            return Err(SchnorrProverError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: anchor.curve,
            });
        }
        let _ = self.validate_verifier_and_scope(anchor.verifier_form, anchor.identity_scope)?;
        if anchor.parameter_set_digest_bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::ParameterSetDigest,
            });
        }
        let p = self.pairing();
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &anchor.g1,
            },
        ) {
            return Err(SchnorrProverError::IdentityAnchorElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        if anchor.g1 != p.g1_generator(GroupConstantParams, GroupConstantPayload) {
            return Err(SchnorrProverError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G1,
            });
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &anchor.g2,
            },
        ) {
            return Err(SchnorrProverError::IdentityAnchorElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        if anchor.g2 != p.g2_generator(GroupConstantParams, GroupConstantPayload) {
            return Err(SchnorrProverError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G2,
            });
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &anchor.hpub_g2,
            },
        ) {
            return Err(SchnorrProverError::IdentityAnchorElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &anchor.target_point_f_i_g1,
            },
        ) {
            return Err(SchnorrProverError::IdentityTargetPointIsIdentity);
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        if p.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &anchor.g1,
            },
        )
        .bytes
            != anchor.g1_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &anchor.g2,
                },
            )
            .bytes
                != anchor.g2_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &anchor.hpub_g2,
                },
            )
            .bytes
                != anchor.hpub_g2_evm_bytes
            || p.encode_g1(
                fmt,
                GroupInspectPayload {
                    element: &anchor.target_point_f_i_g1,
                },
            )
            .bytes
                != anchor.target_point_f_i_g1_evm_bytes
        {
            return Err(SchnorrProverError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn validate_public_key_points(
        &self,
        pk: &SchnorrPublicKeyPoints<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        if pk.curve != self.declaration.curve() {
            return Err(SchnorrProverError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: pk.curve,
            });
        }
        let p = self.pairing();
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &pk.pk1_g1,
            },
        ) {
            return Err(SchnorrProverError::IdentityPublicKeyElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &pk.pk2_g2,
            },
        ) {
            return Err(SchnorrProverError::IdentityPublicKeyElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        if p.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &pk.pk1_g1,
            },
        )
        .bytes
            != pk.pk1_g1_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &pk.pk2_g2,
                },
            )
            .bytes
                != pk.pk2_g2_evm_bytes
        {
            return Err(SchnorrProverError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn validate_envelope_points(
        &self,
        env: &SchnorrEnvelopePoints<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        if env.curve != self.declaration.curve() {
            return Err(SchnorrProverError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: env.curve,
            });
        }
        let p = self.pairing();
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &env.c1_g1,
            },
        ) || p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &env.c2_g1,
            },
        ) {
            return Err(SchnorrProverError::IdentityEnvelopeElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &env.d1_g2,
            },
        ) || p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &env.d2_g2,
            },
        ) {
            return Err(SchnorrProverError::IdentityEnvelopeElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        if p.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &env.c1_g1,
            },
        )
        .bytes
            != env.c1_g1_evm_bytes
            || p.encode_g1(
                fmt,
                GroupInspectPayload {
                    element: &env.c2_g1,
                },
            )
            .bytes
                != env.c2_g1_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &env.d1_g2,
                },
            )
            .bytes
                != env.d1_g2_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &env.d2_g2,
                },
            )
            .bytes
                != env.d2_g2_evm_bytes
        {
            return Err(SchnorrProverError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn validate_mint_first_messages(
        &self,
        fm: &SchnorrMintFirstMessages<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        let p = self.pairing();
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_c1_g1,
            },
        ) || p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_c2_g1,
            },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G1,
            });
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_hpub_g2,
            },
        ) || p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_d1_g2,
            },
        ) || p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_d2_g2,
            },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G2,
            });
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        if p.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &fm.r_c1_g1,
            },
        )
        .bytes
            != fm.r_c1_g1_evm_bytes
            || p.encode_g1(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_c2_g1,
                },
            )
            .bytes
                != fm.r_c2_g1_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_hpub_g2,
                },
            )
            .bytes
                != fm.r_hpub_g2_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_d1_g2,
                },
            )
            .bytes
                != fm.r_d1_g2_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_d2_g2,
                },
            )
            .bytes
                != fm.r_d2_g2_evm_bytes
        {
            return Err(SchnorrProverError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn validate_transfer_first_messages(
        &self,
        fm: &SchnorrTransferFirstMessages<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        let p = self.pairing();
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_pk1_g1,
            },
        ) || p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_c1_g1,
            },
        ) || p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_c2_g1,
            },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G1,
            });
        }
        if p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_pk2_g2,
            },
        ) || p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_d1_g2,
            },
        ) || p.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &fm.r_d2_g2,
            },
        ) {
            return Err(SchnorrProverError::IdentityFirstMessageCommitment {
                group: PairingGroupIdentifier::G2,
            });
        }
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        if p.encode_g1(
            fmt,
            GroupInspectPayload {
                element: &fm.r_pk1_g1,
            },
        )
        .bytes
            != fm.r_pk1_g1_evm_bytes
            || p.encode_g1(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_c1_g1,
                },
            )
            .bytes
                != fm.r_c1_g1_evm_bytes
            || p.encode_g1(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_c2_g1,
                },
            )
            .bytes
                != fm.r_c2_g1_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_pk2_g2,
                },
            )
            .bytes
                != fm.r_pk2_g2_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_d1_g2,
                },
            )
            .bytes
                != fm.r_d1_g2_evm_bytes
            || p.encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &fm.r_d2_g2,
                },
            )
            .bytes
                != fm.r_d2_g2_evm_bytes
        {
            return Err(SchnorrProverError::InconsistentMaterialEncoding);
        }
        Ok(())
    }
}
