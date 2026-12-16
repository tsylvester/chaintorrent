//! `ElGamalEnvelopeCapability::try_new`, collaborator accessors, and shared seed/material hygiene helpers for [`super`].

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, IHashToScalarCapability, ScalarFieldModulusId,
};
use pairing_capability::pairing_trait::{
    AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorParams, AdmitPairingCollaboratorPayload,
    DeclarationParams, DeclarationPayload, DecodePointParams, DecodeScalarParams,
    DecodeScalarPayload, DecodeSecretScalarPayload, EncodePointParams, EncodeScalarParams,
    EncodedPointPayload, GroupInspectParams, GroupInspectPayload, IPairingCapability,
    IdentityPointPolicy, PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    SCALAR_CANONICAL_BYTES, ScalarInspectParams, ScalarInspectPayload, ScalarZeroPolicy,
    SourceGroupEncodingFormat, admit_pairing_collaborator,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::interface::{
    DecodedDualScalars, ElGamalEnvelopeSuiteDeclaration, ElGamalSecretSlot,
    InternalDualScalarsReturn, InternalG1Return, InternalG2Return, InternalScalarReturn,
    InternalUnitReturn, SecretScalarMaterialInput,
};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{
    ElGamalEnvelopeCapability, ElGamalEnvelopeCapabilityConstructorParams,
    ElGamalEnvelopeCapabilityTryNewReturn, ElGamalPublicKeyMaterial, ElGamalSecretKeyMaterial,
};

pub(super) fn verify_curve_modulus_agreement(
    curve: PairingCurveIdentifier,
    modulus_id: ScalarFieldModulusId,
    pairing_modulus_be: [u8; SCALAR_CANONICAL_BYTES],
) -> InternalUnitReturn {
    if modulus_id.modulus_be_bytes() != pairing_modulus_be {
        return Err(ElGamalEnvelopeError::ScalarModulusDisagreesWithCurve { curve, modulus_id });
    }
    Ok(())
}

impl<P: IPairingCapability, H: IHashToScalarCapability> ElGamalEnvelopeCapability<P, H> {
    /// Admits `params.pairing` and `params.scalar_hash` against `params.expected_curve` and `params.expected_scalar_hash_algorithm` and constructs [`ElGamalEnvelopeCapability`].
    pub fn try_new(
        params: ElGamalEnvelopeCapabilityConstructorParams<P, H>,
    ) -> ElGamalEnvelopeCapabilityTryNewReturn<P, H> {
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
        .map_err(ElGamalEnvelopeError::PairingCapability)?;

        let curve = admitted.declaration.curve();
        let scalar_modulus_id = match curve {
            PairingCurveIdentifier::Bn254 => ScalarFieldModulusId::Bn254,
            PairingCurveIdentifier::Bls12_381 => ScalarFieldModulusId::Bls12381,
        };
        verify_curve_modulus_agreement(
            curve,
            scalar_modulus_id,
            admitted.declaration.scalar_modulus_be(),
        )?;

        let actual_algorithm = params
            .scalar_hash
            .algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
        if actual_algorithm != params.expected_scalar_hash_algorithm {
            return Err(ElGamalEnvelopeError::ScalarHashAlgorithmMismatch {
                expected_algorithm: params.expected_scalar_hash_algorithm,
                actual_algorithm,
            });
        }

        let declaration = ElGamalEnvelopeSuiteDeclaration {
            curve,
            verifier_form: admitted.declaration.verifier_form(),
            target_group_encoding: admitted.declaration.target_group_encoding(),
            scalar_modulus_id,
            scalar_hash_algorithm: actual_algorithm,
        };
        Ok(Self {
            declaration,
            pairing: params.pairing,
            scalar_hash: params.scalar_hash,
        })
    }

    /// Borrows the underlying `IPairingCapability` collaborator.
    #[must_use]
    pub const fn pairing(&self) -> &P {
        &self.pairing
    }

    /// Borrows the underlying `IHashToScalarCapability` collaborator.
    #[must_use]
    pub const fn scalar_hash(&self) -> &H {
        &self.scalar_hash
    }

    pub(super) fn validate_envelope_algebra(
        &self,
        envelope_algebra: EnvelopeAlgebraIdentifier,
    ) -> InternalUnitReturn {
        if !envelope_algebra.uses_pairing_algebra() {
            return Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { envelope_algebra });
        }
        if !self.declaration.admits_envelope_algebra(envelope_algebra) {
            return Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve {
                curve: self.declaration.curve(),
                envelope_algebra,
            });
        }
        Ok(())
    }

    pub(super) fn validate_algebra_and_credential_form(
        &self,
        envelope_algebra: EnvelopeAlgebraIdentifier,
        credential_form: CredentialForm,
    ) -> InternalUnitReturn {
        self.validate_envelope_algebra(envelope_algebra)?;
        if !credential_form.capability_choice().uses_pairing_algebra() {
            return Err(ElGamalEnvelopeError::NonPairingCredentialForm { credential_form });
        }
        if !envelope_algebra.admits_credential_form(credential_form)
            || !self
                .declaration
                .admits_credential_form(envelope_algebra, credential_form)
        {
            return Err(
                ElGamalEnvelopeError::CredentialFormIncompatibleWithAlgebra {
                    envelope_algebra,
                    credential_form,
                },
            );
        }
        Ok(())
    }

    pub(super) fn validate_seed_wrapper_form(
        slot: ElGamalSecretSlot,
        seed: SecretScalarMaterialInput<'_>,
    ) -> InternalUnitReturn {
        match seed {
            SecretScalarMaterialInput::CanonicalSecret(wrapper) => {
                let actual_form = wrapper.form_descriptor();
                if !slot.admits_seed_secret_form(false, actual_form) {
                    return Err(ElGamalEnvelopeError::SecretSeedFormMismatch {
                        slot,
                        expected_form: slot.expected_seed_secret_form(false),
                        actual_form,
                    });
                }
                Ok(())
            }
            SecretScalarMaterialInput::WideSecret(wrapper) => {
                let actual_form = wrapper.form_descriptor();
                if !slot.admits_seed_secret_form(true, actual_form) {
                    return Err(ElGamalEnvelopeError::SecretSeedFormMismatch {
                        slot,
                        expected_form: slot.expected_seed_secret_form(true),
                        actual_form,
                    });
                }
                Ok(())
            }
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper,
                accepted_form,
            } => {
                let _ = wrapper
                    .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                    .map_err(ElGamalEnvelopeError::SingleUseWrapper)?;
                let Some(actual_form) = accepted_form.secret_form() else {
                    return Err(ElGamalEnvelopeError::PublicSingleUseSeedRejected {
                        slot,
                        actual_form: accepted_form,
                    });
                };
                if !slot.admits_seed_secret_form(false, actual_form) {
                    return Err(ElGamalEnvelopeError::SecretSeedFormMismatch {
                        slot,
                        expected_form: slot.expected_seed_secret_form(false),
                        actual_form,
                    });
                }
                Ok(())
            }
            SecretScalarMaterialInput::SingleUseWide {
                wrapper,
                accepted_form,
            } => {
                let _ = wrapper
                    .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                    .map_err(ElGamalEnvelopeError::SingleUseWrapper)?;
                let Some(actual_form) = accepted_form.secret_form() else {
                    return Err(ElGamalEnvelopeError::PublicSingleUseSeedRejected {
                        slot,
                        actual_form: accepted_form,
                    });
                };
                if !slot.admits_seed_secret_form(true, actual_form) {
                    return Err(ElGamalEnvelopeError::SecretSeedFormMismatch {
                        slot,
                        expected_form: slot.expected_seed_secret_form(true),
                        actual_form,
                    });
                }
                Ok(())
            }
        }
    }

    pub(super) fn decode_nonzero_seed_scalar(
        &self,
        slot: ElGamalSecretSlot,
        seed: SecretScalarMaterialInput<'_>,
    ) -> InternalScalarReturn<P::Scalar> {
        Self::validate_seed_wrapper_form(slot, seed)?;
        match seed {
            SecretScalarMaterialInput::CanonicalSecret(wrapper) => self
                .pairing
                .decode_secret_scalar(
                    DecodeScalarParams {
                        zero_policy: ScalarZeroPolicy::Reject,
                    },
                    DecodeSecretScalarPayload { secret: wrapper },
                )
                .map_err(ElGamalEnvelopeError::PairingCapability),
            SecretScalarMaterialInput::WideSecret(wrapper) => self
                .pairing
                .reduce_secret_wide_scalar(
                    ReduceWideScalarParams {
                        zero_policy: ScalarZeroPolicy::Reject,
                    },
                    ReduceSecretWideScalarPayload { secret: wrapper },
                )
                .map_err(ElGamalEnvelopeError::PairingCapability),
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper,
                accepted_form,
            } => {
                let bytes = wrapper
                    .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                    .map_err(ElGamalEnvelopeError::SingleUseWrapper)?;
                self.pairing
                    .decode_scalar(
                        DecodeScalarParams {
                            zero_policy: ScalarZeroPolicy::Reject,
                        },
                        DecodeScalarPayload { bytes },
                    )
                    .map_err(ElGamalEnvelopeError::PairingCapability)
            }
            SecretScalarMaterialInput::SingleUseWide {
                wrapper,
                accepted_form,
            } => {
                let wide_bytes = wrapper
                    .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                    .map_err(ElGamalEnvelopeError::SingleUseWrapper)?;
                self.pairing
                    .reduce_wide_scalar(
                        ReduceWideScalarParams {
                            zero_policy: ScalarZeroPolicy::Reject,
                        },
                        ReduceWideScalarPayload { wide_bytes },
                    )
                    .map_err(ElGamalEnvelopeError::PairingCapability)
            }
        }
    }

    pub(super) fn decode_distinct_dual_seed_scalars(
        &self,
        first_slot: ElGamalSecretSlot,
        first_seed: SecretScalarMaterialInput<'_>,
        second_slot: ElGamalSecretSlot,
        second_seed: SecretScalarMaterialInput<'_>,
        duplicate_error: ElGamalEnvelopeError,
    ) -> InternalDualScalarsReturn<P::Scalar> {
        Self::validate_seed_wrapper_form(first_slot, first_seed)?;
        Self::validate_seed_wrapper_form(second_slot, second_seed)?;
        let mut first = self.decode_nonzero_seed_scalar(first_slot, first_seed)?;
        let mut second = match self.decode_nonzero_seed_scalar(second_slot, second_seed) {
            Ok(val) => val,
            Err(err) => {
                first.zeroize();
                return Err(err);
            }
        };
        if bool::from(first.ct_eq(&second)) {
            first.zeroize();
            second.zeroize();
            return Err(duplicate_error);
        }
        Ok(DecodedDualScalars { first, second })
    }

    pub(super) fn validate_public_key_material(
        &self,
        expected_algebra: EnvelopeAlgebraIdentifier,
        public_key: &ElGamalPublicKeyMaterial<P::G1Element, P::G2Element>,
    ) -> InternalUnitReturn {
        if public_key.curve != self.declaration.curve() {
            return Err(ElGamalEnvelopeError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: public_key.curve,
            });
        }
        if public_key.envelope_algebra != expected_algebra {
            return Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
                expected_algebra,
                actual_algebra: public_key.envelope_algebra,
            });
        }
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &public_key.pk1_g1,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityPublicKeyElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        if self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &public_key.pk2_g2,
            },
        ) {
            return Err(ElGamalEnvelopeError::IdentityPublicKeyElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        let canonical_pk1 = self.pairing.encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &public_key.pk1_g1,
            },
        );
        let canonical_pk2 = self.pairing.encode_g2(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &public_key.pk2_g2,
            },
        );
        if public_key.pk1_g1_evm_bytes != canonical_pk1.bytes
            || public_key.pk2_g2_evm_bytes != canonical_pk2.bytes
        {
            return Err(ElGamalEnvelopeError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn validate_secret_key_material(
        &self,
        expected_algebra: EnvelopeAlgebraIdentifier,
        secret_key: &ElGamalSecretKeyMaterial<P::Scalar>,
    ) -> InternalUnitReturn {
        if secret_key.curve != self.declaration.curve() {
            return Err(ElGamalEnvelopeError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: secret_key.curve,
            });
        }
        if secret_key.envelope_algebra != expected_algebra {
            return Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
                expected_algebra,
                actual_algebra: secret_key.envelope_algebra,
            });
        }
        if self.pairing.scalar_is_zero(
            ScalarInspectParams,
            ScalarInspectPayload {
                scalar: &secret_key.scalar_x,
            },
        ) || self.pairing.scalar_is_zero(
            ScalarInspectParams,
            ScalarInspectPayload {
                scalar: &secret_key.scalar_y,
            },
        ) {
            return Err(ElGamalEnvelopeError::PairingCapability(
                PairingCapabilityError::ZeroScalarDisallowed {
                    curve: self.declaration.curve(),
                },
            ));
        }
        if bool::from(secret_key.scalar_x.ct_eq(&secret_key.scalar_y)) {
            return Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars);
        }
        let expected_secret_form = ElGamalSecretSlot::RecipientScalarX.canonical_secret_form();
        if secret_key.scalar_x_secret.form_descriptor() != expected_secret_form
            || secret_key.scalar_y_secret.form_descriptor() != expected_secret_form
        {
            return Err(ElGamalEnvelopeError::InconsistentMaterialEncoding);
        }
        let mut x_enc = self.pairing.encode_scalar(
            EncodeScalarParams,
            ScalarInspectPayload {
                scalar: &secret_key.scalar_x,
            },
        );
        let mut y_enc = self.pairing.encode_scalar(
            EncodeScalarParams,
            ScalarInspectPayload {
                scalar: &secret_key.scalar_y,
            },
        );
        let x_matches = bool::from(
            secret_key
                .scalar_x_secret
                .expose_secret_bytes()
                .ct_eq(&x_enc.bytes),
        );
        let y_matches = bool::from(
            secret_key
                .scalar_y_secret
                .expose_secret_bytes()
                .ct_eq(&y_enc.bytes),
        );
        x_enc.bytes.zeroize();
        y_enc.bytes.zeroize();
        if !x_matches || !y_matches {
            return Err(ElGamalEnvelopeError::InconsistentMaterialEncoding);
        }
        Ok(())
    }

    pub(super) fn decode_non_identity_g1(
        &self,
        bytes: &[u8],
        identity_error: fn(PairingGroupIdentifier) -> ElGamalEnvelopeError,
    ) -> InternalG1Return<P::G1Element> {
        self.pairing
            .decode_g1(
                DecodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                    identity_policy: IdentityPointPolicy::Reject,
                },
                EncodedPointPayload { bytes },
            )
            .map_err(|err| match err {
                PairingCapabilityError::IdentityPointDisallowed { group, .. } => {
                    identity_error(group)
                }
                other @ (PairingCapabilityError::UnrecognizedIdentifier { .. }
                | PairingCapabilityError::VerifierFormIncompatibleWithCurve { .. }
                | PairingCapabilityError::TargetEncodingIncompatibleWithCurve { .. }
                | PairingCapabilityError::ScalarModulusIncompatibleWithCurve { .. }
                | PairingCapabilityError::CollaboratorCurveMismatch { .. }
                | PairingCapabilityError::CollaboratorVerifierFormMismatch { .. }
                | PairingCapabilityError::CollaboratorTargetEncodingMismatch { .. }
                | PairingCapabilityError::CollaboratorScalarModulusMismatch { .. }
                | PairingCapabilityError::InvalidScalarByteLength { .. }
                | PairingCapabilityError::NonCanonicalScalar { .. }
                | PairingCapabilityError::ZeroScalarDisallowed { .. }
                | PairingCapabilityError::InvalidPointByteLength { .. }
                | PairingCapabilityError::MalformedPointEncodingFlags { .. }
                | PairingCapabilityError::CoordinateOutOfField { .. }
                | PairingCapabilityError::PointNotOnCurve { .. }
                | PairingCapabilityError::PointOutsidePrimeSubgroup { .. }
                | PairingCapabilityError::EmptyMsmTerms { .. }
                | PairingCapabilityError::MsmTermsExceedMaximum { .. }
                | PairingCapabilityError::EmptyPairingTerms
                | PairingCapabilityError::PairingTermsExceedMaximum { .. }
                | PairingCapabilityError::SecretWrapper { .. }) => {
                    ElGamalEnvelopeError::PairingCapability(other)
                }
            })
    }

    pub(super) fn decode_non_identity_g2(
        &self,
        bytes: &[u8],
        identity_error: fn(PairingGroupIdentifier) -> ElGamalEnvelopeError,
    ) -> InternalG2Return<P::G2Element> {
        self.pairing
            .decode_g2(
                DecodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                    identity_policy: IdentityPointPolicy::Reject,
                },
                EncodedPointPayload { bytes },
            )
            .map_err(|err| match err {
                PairingCapabilityError::IdentityPointDisallowed { group, .. } => {
                    identity_error(group)
                }
                other @ (PairingCapabilityError::UnrecognizedIdentifier { .. }
                | PairingCapabilityError::VerifierFormIncompatibleWithCurve { .. }
                | PairingCapabilityError::TargetEncodingIncompatibleWithCurve { .. }
                | PairingCapabilityError::ScalarModulusIncompatibleWithCurve { .. }
                | PairingCapabilityError::CollaboratorCurveMismatch { .. }
                | PairingCapabilityError::CollaboratorVerifierFormMismatch { .. }
                | PairingCapabilityError::CollaboratorTargetEncodingMismatch { .. }
                | PairingCapabilityError::CollaboratorScalarModulusMismatch { .. }
                | PairingCapabilityError::InvalidScalarByteLength { .. }
                | PairingCapabilityError::NonCanonicalScalar { .. }
                | PairingCapabilityError::ZeroScalarDisallowed { .. }
                | PairingCapabilityError::InvalidPointByteLength { .. }
                | PairingCapabilityError::MalformedPointEncodingFlags { .. }
                | PairingCapabilityError::CoordinateOutOfField { .. }
                | PairingCapabilityError::PointNotOnCurve { .. }
                | PairingCapabilityError::PointOutsidePrimeSubgroup { .. }
                | PairingCapabilityError::EmptyMsmTerms { .. }
                | PairingCapabilityError::MsmTermsExceedMaximum { .. }
                | PairingCapabilityError::EmptyPairingTerms
                | PairingCapabilityError::PairingTermsExceedMaximum { .. }
                | PairingCapabilityError::SecretWrapper { .. }) => {
                    ElGamalEnvelopeError::PairingCapability(other)
                }
            })
    }

    pub(super) fn decode_nonzero_pop_scalar(
        &self,
        bytes: &[u8],
        group: PairingGroupIdentifier,
    ) -> InternalScalarReturn<P::Scalar> {
        self.pairing
            .decode_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Reject,
                },
                DecodeScalarPayload { bytes },
            )
            .map_err(|err| match err {
                PairingCapabilityError::ZeroScalarDisallowed { .. } => {
                    ElGamalEnvelopeError::ZeroSchnorrPopResponse { group }
                }
                other @ (PairingCapabilityError::UnrecognizedIdentifier { .. }
                | PairingCapabilityError::VerifierFormIncompatibleWithCurve { .. }
                | PairingCapabilityError::TargetEncodingIncompatibleWithCurve { .. }
                | PairingCapabilityError::ScalarModulusIncompatibleWithCurve { .. }
                | PairingCapabilityError::CollaboratorCurveMismatch { .. }
                | PairingCapabilityError::CollaboratorVerifierFormMismatch { .. }
                | PairingCapabilityError::CollaboratorTargetEncodingMismatch { .. }
                | PairingCapabilityError::CollaboratorScalarModulusMismatch { .. }
                | PairingCapabilityError::InvalidScalarByteLength { .. }
                | PairingCapabilityError::NonCanonicalScalar { .. }
                | PairingCapabilityError::InvalidPointByteLength { .. }
                | PairingCapabilityError::MalformedPointEncodingFlags { .. }
                | PairingCapabilityError::CoordinateOutOfField { .. }
                | PairingCapabilityError::PointNotOnCurve { .. }
                | PairingCapabilityError::PointOutsidePrimeSubgroup { .. }
                | PairingCapabilityError::IdentityPointDisallowed { .. }
                | PairingCapabilityError::EmptyMsmTerms { .. }
                | PairingCapabilityError::MsmTermsExceedMaximum { .. }
                | PairingCapabilityError::EmptyPairingTerms
                | PairingCapabilityError::PairingTermsExceedMaximum { .. }
                | PairingCapabilityError::SecretWrapper { .. }) => {
                    ElGamalEnvelopeError::PairingCapability(other)
                }
            })
    }
}
