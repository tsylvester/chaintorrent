//! `PairingCapabilityDeclaration` validation/accessors and standalone `admit_pairing_collaborator` implementation for [`super`].

use super::interface::{
    AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorParams, AdmitPairingCollaboratorPayload,
    AdmitPairingCollaboratorReturn, AdmitPairingCollaboratorSuccessReturn,
    PairingCapabilityDeclaration, PairingCapabilityDeclarationConstructorParams,
    PairingCapabilityDeclarationReturn, PairingCapabilityError, PairingCurveIdentifier,
    PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES, TargetGroupEncodingIdentifier,
};

impl PairingCapabilityDeclaration {
    /// Constructs a validated [`PairingCapabilityDeclaration`] enforcing curve-consistent `verifier_form`, `target_group_encoding`, and `scalar_modulus_be`.
    pub fn try_new(
        params: PairingCapabilityDeclarationConstructorParams,
    ) -> PairingCapabilityDeclarationReturn {
        if params.verifier_form != params.curve.verifier_form() {
            return Err(PairingCapabilityError::VerifierFormIncompatibleWithCurve {
                curve: params.curve,
                verifier_form: params.verifier_form,
            });
        }
        if params.target_group_encoding.curve() != params.curve {
            return Err(
                PairingCapabilityError::TargetEncodingIncompatibleWithCurve {
                    curve: params.curve,
                    target_group_encoding: params.target_group_encoding,
                },
            );
        }
        if params.scalar_modulus_be != params.curve.scalar_modulus_be() {
            return Err(PairingCapabilityError::ScalarModulusIncompatibleWithCurve {
                curve: params.curve,
            });
        }
        Ok(Self {
            curve: params.curve,
            verifier_form: params.verifier_form,
            target_group_encoding: params.target_group_encoding,
            scalar_modulus_be: params.scalar_modulus_be,
        })
    }

    /// Returns the validated [`PairingCurveIdentifier`].
    #[must_use]
    pub const fn curve(&self) -> PairingCurveIdentifier {
        self.curve
    }

    /// Returns the validated [`PairingVerifierFormIdentifier`].
    #[must_use]
    pub const fn verifier_form(&self) -> PairingVerifierFormIdentifier {
        self.verifier_form
    }

    /// Returns the validated [`TargetGroupEncodingIdentifier`].
    #[must_use]
    pub const fn target_group_encoding(&self) -> TargetGroupEncodingIdentifier {
        self.target_group_encoding
    }

    /// Returns the validated `32`-byte big-endian prime subgroup order `r`.
    #[must_use]
    pub const fn scalar_modulus_be(&self) -> [u8; SCALAR_CANONICAL_BYTES] {
        self.scalar_modulus_be
    }
}

/// Verifies that `payload.declaration` matches all four suite parameters in `params` ahead of any algebraic evaluation.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-ADMIT-COLLABORATOR-CURVE-MISMATCH
/// // Contract: admit_pairing_collaborator refuses a BLS12-381 collaborator when the suite expects BN254.
/// // Arrange: validated BLS12-381 PairingCapabilityDeclaration and BN254 AdmitPairingCollaboratorParams.
/// // Act: invoke admit_pairing_collaborator.
/// // Assert: returns Err(PairingCapabilityError::CollaboratorCurveMismatch { expected: Bn254, actual: Bls12_381 }).
/// use pairing_capability::pairing_trait::{
///     AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorParams,
///     AdmitPairingCollaboratorPayload, BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE,
///     PairingCapabilityDeclaration, PairingCapabilityDeclarationConstructorParams,
///     PairingCapabilityError, PairingCurveIdentifier, PairingVerifierFormIdentifier,
///     TargetGroupEncodingIdentifier, admit_pairing_collaborator,
/// };
///
/// // Arrange
/// let bls_decl = PairingCapabilityDeclaration::try_new(
///     PairingCapabilityDeclarationConstructorParams {
///         curve: PairingCurveIdentifier::Bls12_381,
///         verifier_form: PairingVerifierFormIdentifier::BothSourceGroupsMsm,
///         target_group_encoding: TargetGroupEncodingIdentifier::Bls12_381Cfrg,
///         scalar_modulus_be: BLS12_381_SCALAR_MODULUS_BE,
///     },
/// )?;
/// let expected = AdmitPairingCollaboratorParams {
///     expected_curve: PairingCurveIdentifier::Bn254,
///     expected_verifier_form: PairingVerifierFormIdentifier::G1ArithmeticOnly,
///     expected_target_group_encoding: TargetGroupEncodingIdentifier::Bn254Eip197,
///     expected_scalar_modulus_be: BN254_SCALAR_MODULUS_BE,
/// };
///
/// // Act
/// let refusal = admit_pairing_collaborator(
///     &AdmitPairingCollaboratorDeps,
///     expected,
///     AdmitPairingCollaboratorPayload { declaration: bls_decl },
/// );
///
/// // Assert
/// assert_eq!(
///     refusal,
///     Err(PairingCapabilityError::CollaboratorCurveMismatch {
///         expected: PairingCurveIdentifier::Bn254,
///         actual: PairingCurveIdentifier::Bls12_381,
///     })
/// );
/// Ok::<(), PairingCapabilityError>(())
/// ```
pub fn admit_pairing_collaborator(
    _deps: &AdmitPairingCollaboratorDeps,
    params: AdmitPairingCollaboratorParams,
    payload: AdmitPairingCollaboratorPayload,
) -> AdmitPairingCollaboratorReturn {
    let actual_curve = payload.declaration.curve();
    if actual_curve != params.expected_curve {
        return Err(PairingCapabilityError::CollaboratorCurveMismatch {
            expected: params.expected_curve,
            actual: actual_curve,
        });
    }
    let actual_form = payload.declaration.verifier_form();
    if actual_form != params.expected_verifier_form {
        return Err(PairingCapabilityError::CollaboratorVerifierFormMismatch {
            expected: params.expected_verifier_form,
            actual: actual_form,
        });
    }
    let actual_encoding = payload.declaration.target_group_encoding();
    if actual_encoding != params.expected_target_group_encoding {
        return Err(PairingCapabilityError::CollaboratorTargetEncodingMismatch {
            expected: params.expected_target_group_encoding,
            actual: actual_encoding,
        });
    }
    if payload.declaration.scalar_modulus_be() != params.expected_scalar_modulus_be {
        return Err(PairingCapabilityError::CollaboratorScalarModulusMismatch {
            curve: actual_curve,
        });
    }
    Ok(AdmitPairingCollaboratorSuccessReturn {
        declaration: payload.declaration,
    })
}
