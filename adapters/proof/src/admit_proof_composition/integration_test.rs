use envelope::{
    ENVELOPE_ALGEBRAS, KeyAgreementDeclarationOverrides, build_key_agreement_declaration,
};
use pairing::{PairingDeclarationOverrides, VerifierGroupArithmetic, build_pairing_declaration};

use super::admit_proof_composition;
use super::interface::{ADMIT_PROOF_COMPOSITION_DEPS, AdmitProofCompositionSuccessReturn};
use super::mock::{
    AdmitProofCompositionParamsOverrides, AdmitProofCompositionPayloadOverrides,
    build_admit_proof_composition_params, build_admit_proof_composition_payload,
};
use crate::factory::provides::{
    DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_IDENTIFIERS, DeliveryProofConcrete,
    MockIDeliveryProofAdapterFailureMode,
};

/// Contract: the real lookup's declaration of each declared real member and each mock failure mode admits every declared version, algebra, and verifier form → `Ok(AdmitProofCompositionSuccessReturn)`.
/// Arrange: for each member of `DELIVERY_PROOF_CONCRETES` and each of `DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure)` and `DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NonceDrawRefused)`, each member of `DELIVERY_STATEMENT_VERSION_IDENTIFIERS`, each member of `ENVELOPE_ALGEBRAS`, and each of `VerifierGroupArithmetic::FirstGroupOnly` and `VerifierGroupArithmetic::BothGroups`, params from `build_admit_proof_composition_params` overriding `identifier` and `statement_version`, and a payload from `build_admit_proof_composition_payload` overriding the envelope declaration with `build_key_agreement_declaration` overriding `algebra` and the pairing declaration with `build_pairing_declaration` overriding `verifier_group_arithmetic`.
/// Act:     `admit_proof_composition` with `&ADMIT_PROOF_COMPOSITION_DEPS` once per combination.
/// Assert:  every result matches `Ok(AdmitProofCompositionSuccessReturn)`.
/// Boundary: `admit_proof_composition`, then the real `lookup_proof_declaration`, through the crate's private path.
/// Mocked:  nothing.
#[test]
fn every_declared_member_is_admitted_over_every_declared_algebra_form_and_version() {
    // Arrange
    for member in DELIVERY_PROOF_CONCRETES.iter().copied().chain([
        DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
        DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NonceDrawRefused),
    ]) {
        for statement_version in DELIVERY_STATEMENT_VERSION_IDENTIFIERS.iter().copied() {
            for algebra in ENVELOPE_ALGEBRAS.iter().copied() {
                for verifier_form in [
                    VerifierGroupArithmetic::FirstGroupOnly,
                    VerifierGroupArithmetic::BothGroups,
                ] {
                    let params = build_admit_proof_composition_params(
                        AdmitProofCompositionParamsOverrides {
                            identifier: Some(member),
                            statement_version: Some(statement_version),
                        },
                    );
                    let payload = build_admit_proof_composition_payload(
                        AdmitProofCompositionPayloadOverrides {
                            envelope_declaration: Some(build_key_agreement_declaration(
                                KeyAgreementDeclarationOverrides {
                                    algebra: Some(algebra),
                                    ..Default::default()
                                },
                            )),
                            pairing_declaration: Some(build_pairing_declaration(
                                PairingDeclarationOverrides {
                                    verifier_group_arithmetic: Some(verifier_form),
                                    ..Default::default()
                                },
                            )),
                        },
                    );

                    // Act
                    let result =
                        admit_proof_composition(&ADMIT_PROOF_COMPOSITION_DEPS, params, payload);

                    // Assert
                    assert!(
                        matches!(result, Ok(AdmitProofCompositionSuccessReturn)),
                        "member {member:?}, version {statement_version:?}, algebra {algebra:?}, form {verifier_form:?}",
                    );
                }
            }
        }
    }
}
// every_declared_member_is_admitted_over_every_declared_algebra_form_and_version

// Private-surface enumeration: the own entry
//   `every_declared_member_is_admitted_over_every_declared_algebra_form_and_version`,
//   proven by the block of the same name above.
