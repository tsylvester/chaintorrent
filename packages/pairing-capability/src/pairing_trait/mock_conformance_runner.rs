//! Reusable single-backend `IPairingCapability` conformance runner `run_pairing_capability_conformance`.

#![allow(clippy::expect_used)]

use super::admit_pairing_collaborator;
use super::interface::{
    AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorParams, AdmitPairingCollaboratorPayload,
    PairingCapabilityError, PairingCurveIdentifier, PairingVerifierFormIdentifier,
    TargetGroupEncodingIdentifier,
};
use super::interface_capability::{DeclarationParams, DeclarationPayload, IPairingCapability};
use super::mock_conformance::{
    PairingConformanceCheck, PairingConformanceDeps, PairingConformanceError,
    PairingConformanceFixtures, PairingConformanceParams, PairingConformanceReturn,
    PairingConformanceSuccessReturn,
};
use super::mock_conformance_groups::{
    verify_point_codecs_and_subgroups, verify_source_groups_and_msm,
};
use super::mock_conformance_pairing::verify_pairing_products_and_vectors;
pub(super) use super::mock_conformance_scalars::decode_seed;
use super::mock_conformance_scalars::verify_scalar_field_and_codecs;

/// Executes the `CR-10` single-backend conformance suite over `deps.capability`.
pub fn run_pairing_capability_conformance<P: IPairingCapability>(
    deps: &PairingConformanceDeps<'_, P>,
    params: PairingConformanceParams,
    payload: PairingConformanceFixtures<'_>,
) -> PairingConformanceReturn {
    let capability = deps.capability;
    let curve = verify_declaration_and_admission(capability, params)?;
    verify_scalar_field_and_codecs(capability, curve)?;
    verify_source_groups_and_msm(capability)?;
    verify_point_codecs_and_subgroups(capability, curve, &payload)?;
    verify_pairing_products_and_vectors(capability, curve, &payload)?;

    let checks_verified = 13_usize
        .checked_add(payload.known_answer_vectors.len())
        .expect("conformance check count fits in usize");
    Ok(PairingConformanceSuccessReturn {
        curve,
        checks_verified,
    })
}

fn verify_declaration_and_admission<P: IPairingCapability>(
    capability: &P,
    params: PairingConformanceParams,
) -> Result<PairingCurveIdentifier, PairingConformanceError> {
    let actual = capability.declaration(DeclarationParams, DeclarationPayload);
    if actual != params.expected_declaration {
        return Err(PairingConformanceError::DeclarationMismatch {
            expected: params.expected_declaration,
            actual,
        });
    }
    let curve = actual.curve();
    let matching_params = AdmitPairingCollaboratorParams {
        expected_curve: curve,
        expected_verifier_form: actual.verifier_form(),
        expected_target_group_encoding: actual.target_group_encoding(),
        expected_scalar_modulus_be: actual.scalar_modulus_be(),
    };
    let admitted = admit_pairing_collaborator(
        &AdmitPairingCollaboratorDeps,
        matching_params,
        AdmitPairingCollaboratorPayload {
            declaration: actual,
        },
    )
    .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
        check: PairingConformanceCheck::CollaboratorAdmission,
        error,
    })?;
    if admitted.declaration != actual {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::CollaboratorAdmission,
            detail: "admitted declaration differed from candidate declaration",
        });
    }

    let other_curve = match curve {
        PairingCurveIdentifier::Bn254 => PairingCurveIdentifier::Bls12_381,
        PairingCurveIdentifier::Bls12_381 => PairingCurveIdentifier::Bn254,
    };
    let curve_refusal = admit_pairing_collaborator(
        &AdmitPairingCollaboratorDeps,
        AdmitPairingCollaboratorParams {
            expected_curve: other_curve,
            ..matching_params
        },
        AdmitPairingCollaboratorPayload {
            declaration: actual,
        },
    );
    if curve_refusal
        != Err(PairingCapabilityError::CollaboratorCurveMismatch {
            expected: other_curve,
            actual: curve,
        })
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::CollaboratorAdmission,
            detail: "mismatched collaborator curve was not refused",
        });
    }

    let other_verifier_form = match actual.verifier_form() {
        PairingVerifierFormIdentifier::G1ArithmeticOnly => {
            PairingVerifierFormIdentifier::BothSourceGroupsMsm
        }
        PairingVerifierFormIdentifier::BothSourceGroupsMsm => {
            PairingVerifierFormIdentifier::G1ArithmeticOnly
        }
    };
    let form_refusal = admit_pairing_collaborator(
        &AdmitPairingCollaboratorDeps,
        AdmitPairingCollaboratorParams {
            expected_verifier_form: other_verifier_form,
            ..matching_params
        },
        AdmitPairingCollaboratorPayload {
            declaration: actual,
        },
    );
    if form_refusal
        != Err(PairingCapabilityError::CollaboratorVerifierFormMismatch {
            expected: other_verifier_form,
            actual: actual.verifier_form(),
        })
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::CollaboratorAdmission,
            detail: "mismatched collaborator verifier form was not refused",
        });
    }

    let other_encoding = match actual.target_group_encoding() {
        TargetGroupEncodingIdentifier::Bn254Eip197 => TargetGroupEncodingIdentifier::Bls12_381Cfrg,
        TargetGroupEncodingIdentifier::Bls12_381Cfrg => TargetGroupEncodingIdentifier::Bn254Eip197,
    };
    let encoding_refusal = admit_pairing_collaborator(
        &AdmitPairingCollaboratorDeps,
        AdmitPairingCollaboratorParams {
            expected_target_group_encoding: other_encoding,
            ..matching_params
        },
        AdmitPairingCollaboratorPayload {
            declaration: actual,
        },
    );
    if encoding_refusal
        != Err(PairingCapabilityError::CollaboratorTargetEncodingMismatch {
            expected: other_encoding,
            actual: actual.target_group_encoding(),
        })
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::CollaboratorAdmission,
            detail: "mismatched collaborator target-group encoding was not refused",
        });
    }

    let mut altered_modulus = actual.scalar_modulus_be();
    altered_modulus[31] ^= 0x02;
    let modulus_refusal = admit_pairing_collaborator(
        &AdmitPairingCollaboratorDeps,
        AdmitPairingCollaboratorParams {
            expected_scalar_modulus_be: altered_modulus,
            ..matching_params
        },
        AdmitPairingCollaboratorPayload {
            declaration: actual,
        },
    );
    if modulus_refusal != Err(PairingCapabilityError::CollaboratorScalarModulusMismatch { curve }) {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::CollaboratorAdmission,
            detail: "mismatched collaborator scalar modulus was not refused",
        });
    }

    Ok(curve)
}
