use envelope::{
    EnvelopeAlgebra, KeyAgreementDeclarationOverrides, build_key_agreement_declaration,
};
use pairing::{PairingDeclarationOverrides, VerifierGroupArithmetic, build_pairing_declaration};

use super::admit_proof_composition;
use super::interface::{
    AdmitProofCompositionErrorReturn, AdmitProofCompositionIncompatible,
    AdmitProofCompositionSuccessReturn,
};
use super::mock::{
    AdmitProofCompositionParamsOverrides, AdmitProofCompositionPayloadOverrides,
    build_admit_proof_composition_deps, build_admit_proof_composition_params,
    build_admit_proof_composition_payload,
};
use crate::factory::provides::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, DeliveryProofDeclarationOverrides,
    MockIDeliveryProofAdapterFailureMode, build_delivery_proof_declaration,
};
use crate::lookup_proof_declaration::provides::{
    LookupProofDeclarationDeps, LookupProofDeclarationFn, LookupProofDeclarationParams,
    LookupProofDeclarationPayload, LookupProofDeclarationReturn,
    LookupProofDeclarationSuccessReturnOverrides, build_lookup_proof_declaration_success_return,
};

/// Contract: the payload's algebra, the payload's verifier form, and the params' version each a member of the selected declaration's supported slices → `Ok(AdmitProofCompositionSuccessReturn)`.
/// Arrange: the declared lookup's declaration with `algebras: &[EnvelopeAlgebra::PairingElGamal]`, `verifier_forms: &[VerifierGroupArithmetic::FirstGroupOnly]`, and `statement_versions: &[DELIVERY_STATEMENT_VERSION_ONE]`, params requiring `DELIVERY_STATEMENT_VERSION_ONE`, and a payload providing `EnvelopeAlgebra::PairingElGamal` and `VerifierGroupArithmetic::FirstGroupOnly`.
/// Act:     `admit_proof_composition`.
/// Assert:  the result matches `Ok(AdmitProofCompositionSuccessReturn)`.
#[test]
fn a_compatible_composition_is_admitted() {
    // Arrange
    fn lookup(
        _deps: &LookupProofDeclarationDeps,
        _params: LookupProofDeclarationParams,
        _payload: LookupProofDeclarationPayload,
    ) -> LookupProofDeclarationReturn {
        Ok(build_lookup_proof_declaration_success_return(
            LookupProofDeclarationSuccessReturnOverrides {
                declaration: Some(build_delivery_proof_declaration(
                    DeliveryProofDeclarationOverrides {
                        algebras: Some(&[EnvelopeAlgebra::PairingElGamal]),
                        verifier_forms: Some(&[VerifierGroupArithmetic::FirstGroupOnly]),
                        statement_versions: Some(&[DELIVERY_STATEMENT_VERSION_ONE]),
                        ..Default::default()
                    },
                )),
            },
        ))
    }
    let lookup_fn: LookupProofDeclarationFn = lookup;
    let deps = build_admit_proof_composition_deps(lookup_fn, Default::default());
    let params = build_admit_proof_composition_params(AdmitProofCompositionParamsOverrides {
        identifier: Some(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
        )),
        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
    });
    let payload = build_admit_proof_composition_payload(AdmitProofCompositionPayloadOverrides {
        envelope_declaration: Some(build_key_agreement_declaration(
            KeyAgreementDeclarationOverrides {
                algebra: Some(EnvelopeAlgebra::PairingElGamal),
                ..Default::default()
            },
        )),
        pairing_declaration: Some(build_pairing_declaration(PairingDeclarationOverrides {
            verifier_group_arithmetic: Some(VerifierGroupArithmetic::FirstGroupOnly),
            ..Default::default()
        })),
    });

    // Act
    let result = admit_proof_composition(&deps, params, payload);

    // Assert
    assert!(matches!(result, Ok(AdmitProofCompositionSuccessReturn)));
}
// a_compatible_composition_is_admitted

/// Contract: the payload's algebra absent from the selected declaration's `algebras` → `Err(Incompatible(EnvelopeAlgebra))` naming the member, the supported slice, and the provided algebra.
/// Arrange: the declared lookup's declaration with `algebras: &[]`, `verifier_forms: &[VerifierGroupArithmetic::FirstGroupOnly]`, and `statement_versions: &[DELIVERY_STATEMENT_VERSION_ONE]`, params requiring `DELIVERY_STATEMENT_VERSION_ONE`, and a payload providing `EnvelopeAlgebra::PairingElGamal` and `VerifierGroupArithmetic::FirstGroupOnly`.
/// Act:     `admit_proof_composition`.
/// Assert:  the whole independently stated `Incompatible(EnvelopeAlgebra)` error.
#[test]
fn an_unsupported_envelope_algebra_is_refused_as_incompatible() {
    // Arrange
    fn lookup(
        _deps: &LookupProofDeclarationDeps,
        _params: LookupProofDeclarationParams,
        _payload: LookupProofDeclarationPayload,
    ) -> LookupProofDeclarationReturn {
        Ok(build_lookup_proof_declaration_success_return(
            LookupProofDeclarationSuccessReturnOverrides {
                declaration: Some(build_delivery_proof_declaration(
                    DeliveryProofDeclarationOverrides {
                        algebras: Some(&[]),
                        verifier_forms: Some(&[VerifierGroupArithmetic::FirstGroupOnly]),
                        statement_versions: Some(&[DELIVERY_STATEMENT_VERSION_ONE]),
                        ..Default::default()
                    },
                )),
            },
        ))
    }
    let lookup_fn: LookupProofDeclarationFn = lookup;
    let deps = build_admit_proof_composition_deps(lookup_fn, Default::default());
    let params = build_admit_proof_composition_params(AdmitProofCompositionParamsOverrides {
        identifier: Some(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
        )),
        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
    });
    let payload = build_admit_proof_composition_payload(AdmitProofCompositionPayloadOverrides {
        envelope_declaration: Some(build_key_agreement_declaration(
            KeyAgreementDeclarationOverrides {
                algebra: Some(EnvelopeAlgebra::PairingElGamal),
                ..Default::default()
            },
        )),
        pairing_declaration: Some(build_pairing_declaration(PairingDeclarationOverrides {
            verifier_group_arithmetic: Some(VerifierGroupArithmetic::FirstGroupOnly),
            ..Default::default()
        })),
    });

    // Act
    let result = admit_proof_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitProofCompositionErrorReturn::Incompatible(
            AdmitProofCompositionIncompatible::EnvelopeAlgebra {
                concrete: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused
                ),
                supported: &[],
                provided: EnvelopeAlgebra::PairingElGamal,
            }
        ))
    );
}
// an_unsupported_envelope_algebra_is_refused_as_incompatible

/// Contract: the algebra supported and the payload's verifier form absent from the selected declaration's `verifier_forms` → `Err(Incompatible(VerifierForm))` naming the member, the supported slice, and the provided form.
/// Arrange: the declared lookup's declaration with `algebras: &[EnvelopeAlgebra::PairingElGamal]`, `verifier_forms: &[VerifierGroupArithmetic::BothGroups]`, and `statement_versions: &[DELIVERY_STATEMENT_VERSION_ONE]`, params requiring `DELIVERY_STATEMENT_VERSION_ONE`, and a payload providing `EnvelopeAlgebra::PairingElGamal` and `VerifierGroupArithmetic::FirstGroupOnly`.
/// Act:     `admit_proof_composition`.
/// Assert:  the whole independently stated `Incompatible(VerifierForm)` error.
#[test]
fn an_unsupported_verifier_form_is_refused_as_incompatible() {
    // Arrange
    fn lookup(
        _deps: &LookupProofDeclarationDeps,
        _params: LookupProofDeclarationParams,
        _payload: LookupProofDeclarationPayload,
    ) -> LookupProofDeclarationReturn {
        Ok(build_lookup_proof_declaration_success_return(
            LookupProofDeclarationSuccessReturnOverrides {
                declaration: Some(build_delivery_proof_declaration(
                    DeliveryProofDeclarationOverrides {
                        algebras: Some(&[EnvelopeAlgebra::PairingElGamal]),
                        verifier_forms: Some(&[VerifierGroupArithmetic::BothGroups]),
                        statement_versions: Some(&[DELIVERY_STATEMENT_VERSION_ONE]),
                        ..Default::default()
                    },
                )),
            },
        ))
    }
    let lookup_fn: LookupProofDeclarationFn = lookup;
    let deps = build_admit_proof_composition_deps(lookup_fn, Default::default());
    let params = build_admit_proof_composition_params(AdmitProofCompositionParamsOverrides {
        identifier: Some(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
        )),
        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
    });
    let payload = build_admit_proof_composition_payload(AdmitProofCompositionPayloadOverrides {
        envelope_declaration: Some(build_key_agreement_declaration(
            KeyAgreementDeclarationOverrides {
                algebra: Some(EnvelopeAlgebra::PairingElGamal),
                ..Default::default()
            },
        )),
        pairing_declaration: Some(build_pairing_declaration(PairingDeclarationOverrides {
            verifier_group_arithmetic: Some(VerifierGroupArithmetic::FirstGroupOnly),
            ..Default::default()
        })),
    });

    // Act
    let result = admit_proof_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitProofCompositionErrorReturn::Incompatible(
            AdmitProofCompositionIncompatible::VerifierForm {
                concrete: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused
                ),
                supported: &[VerifierGroupArithmetic::BothGroups],
                provided: VerifierGroupArithmetic::FirstGroupOnly,
            }
        ))
    );
}
// an_unsupported_verifier_form_is_refused_as_incompatible

/// Contract: the algebra and verifier form supported and the params' version absent from the selected declaration's `statement_versions` → `Err(Incompatible(StatementVersion))` naming the member, the supported slice, and the required version.
/// Arrange: the declared lookup's declaration with `algebras: &[EnvelopeAlgebra::PairingElGamal]`, `verifier_forms: &[VerifierGroupArithmetic::FirstGroupOnly]`, and `statement_versions: &[]`, params requiring `DELIVERY_STATEMENT_VERSION_ONE`, and a payload providing `EnvelopeAlgebra::PairingElGamal` and `VerifierGroupArithmetic::FirstGroupOnly`.
/// Act:     `admit_proof_composition`.
/// Assert:  the whole independently stated `Incompatible(StatementVersion)` error.
#[test]
fn an_unsupported_delivery_statement_version_is_refused_as_incompatible() {
    // Arrange
    fn lookup(
        _deps: &LookupProofDeclarationDeps,
        _params: LookupProofDeclarationParams,
        _payload: LookupProofDeclarationPayload,
    ) -> LookupProofDeclarationReturn {
        Ok(build_lookup_proof_declaration_success_return(
            LookupProofDeclarationSuccessReturnOverrides {
                declaration: Some(build_delivery_proof_declaration(
                    DeliveryProofDeclarationOverrides {
                        algebras: Some(&[EnvelopeAlgebra::PairingElGamal]),
                        verifier_forms: Some(&[VerifierGroupArithmetic::FirstGroupOnly]),
                        statement_versions: Some(&[]),
                        ..Default::default()
                    },
                )),
            },
        ))
    }
    let lookup_fn: LookupProofDeclarationFn = lookup;
    let deps = build_admit_proof_composition_deps(lookup_fn, Default::default());
    let params = build_admit_proof_composition_params(AdmitProofCompositionParamsOverrides {
        identifier: Some(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
        )),
        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
    });
    let payload = build_admit_proof_composition_payload(AdmitProofCompositionPayloadOverrides {
        envelope_declaration: Some(build_key_agreement_declaration(
            KeyAgreementDeclarationOverrides {
                algebra: Some(EnvelopeAlgebra::PairingElGamal),
                ..Default::default()
            },
        )),
        pairing_declaration: Some(build_pairing_declaration(PairingDeclarationOverrides {
            verifier_group_arithmetic: Some(VerifierGroupArithmetic::FirstGroupOnly),
            ..Default::default()
        })),
    });

    // Act
    let result = admit_proof_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitProofCompositionErrorReturn::Incompatible(
            AdmitProofCompositionIncompatible::StatementVersion {
                concrete: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused
                ),
                supported: &[],
                required: DELIVERY_STATEMENT_VERSION_ONE,
            }
        ))
    );
}
// an_unsupported_delivery_statement_version_is_refused_as_incompatible

/// Contract: the algebra, verifier form, and version all unsupported → the `EnvelopeAlgebra` refusal, the first comparison's.
/// Arrange: the declared lookup's declaration with `algebras: &[]`, `verifier_forms: &[VerifierGroupArithmetic::BothGroups]`, and `statement_versions: &[]`, params requiring `DELIVERY_STATEMENT_VERSION_ONE`, and a payload providing `EnvelopeAlgebra::PairingElGamal` and `VerifierGroupArithmetic::FirstGroupOnly`.
/// Act:     `admit_proof_composition`.
/// Assert:  the whole independently stated `Incompatible(EnvelopeAlgebra)` error.
#[test]
fn an_algebra_disagreement_is_returned_before_later_disagreements() {
    // Arrange
    fn lookup(
        _deps: &LookupProofDeclarationDeps,
        _params: LookupProofDeclarationParams,
        _payload: LookupProofDeclarationPayload,
    ) -> LookupProofDeclarationReturn {
        Ok(build_lookup_proof_declaration_success_return(
            LookupProofDeclarationSuccessReturnOverrides {
                declaration: Some(build_delivery_proof_declaration(
                    DeliveryProofDeclarationOverrides {
                        algebras: Some(&[]),
                        verifier_forms: Some(&[VerifierGroupArithmetic::BothGroups]),
                        statement_versions: Some(&[]),
                        ..Default::default()
                    },
                )),
            },
        ))
    }
    let lookup_fn: LookupProofDeclarationFn = lookup;
    let deps = build_admit_proof_composition_deps(lookup_fn, Default::default());
    let params = build_admit_proof_composition_params(AdmitProofCompositionParamsOverrides {
        identifier: Some(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
        )),
        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
    });
    let payload = build_admit_proof_composition_payload(AdmitProofCompositionPayloadOverrides {
        envelope_declaration: Some(build_key_agreement_declaration(
            KeyAgreementDeclarationOverrides {
                algebra: Some(EnvelopeAlgebra::PairingElGamal),
                ..Default::default()
            },
        )),
        pairing_declaration: Some(build_pairing_declaration(PairingDeclarationOverrides {
            verifier_group_arithmetic: Some(VerifierGroupArithmetic::FirstGroupOnly),
            ..Default::default()
        })),
    });

    // Act
    let result = admit_proof_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitProofCompositionErrorReturn::Incompatible(
            AdmitProofCompositionIncompatible::EnvelopeAlgebra {
                concrete: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused
                ),
                supported: &[],
                provided: EnvelopeAlgebra::PairingElGamal,
            }
        ))
    );
}
// an_algebra_disagreement_is_returned_before_later_disagreements

/// Contract: the algebra supported and the verifier form and version unsupported → the `VerifierForm` refusal, ahead of the version comparison.
/// Arrange: the declared lookup's declaration with `algebras: &[EnvelopeAlgebra::PairingElGamal]`, `verifier_forms: &[VerifierGroupArithmetic::BothGroups]`, and `statement_versions: &[]`, params requiring `DELIVERY_STATEMENT_VERSION_ONE`, and a payload providing `EnvelopeAlgebra::PairingElGamal` and `VerifierGroupArithmetic::FirstGroupOnly`.
/// Act:     `admit_proof_composition`.
/// Assert:  the whole independently stated `Incompatible(VerifierForm)` error.
#[test]
fn a_verifier_form_disagreement_is_returned_before_a_statement_version_disagreement() {
    // Arrange
    fn lookup(
        _deps: &LookupProofDeclarationDeps,
        _params: LookupProofDeclarationParams,
        _payload: LookupProofDeclarationPayload,
    ) -> LookupProofDeclarationReturn {
        Ok(build_lookup_proof_declaration_success_return(
            LookupProofDeclarationSuccessReturnOverrides {
                declaration: Some(build_delivery_proof_declaration(
                    DeliveryProofDeclarationOverrides {
                        algebras: Some(&[EnvelopeAlgebra::PairingElGamal]),
                        verifier_forms: Some(&[VerifierGroupArithmetic::BothGroups]),
                        statement_versions: Some(&[]),
                        ..Default::default()
                    },
                )),
            },
        ))
    }
    let lookup_fn: LookupProofDeclarationFn = lookup;
    let deps = build_admit_proof_composition_deps(lookup_fn, Default::default());
    let params = build_admit_proof_composition_params(AdmitProofCompositionParamsOverrides {
        identifier: Some(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
        )),
        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
    });
    let payload = build_admit_proof_composition_payload(AdmitProofCompositionPayloadOverrides {
        envelope_declaration: Some(build_key_agreement_declaration(
            KeyAgreementDeclarationOverrides {
                algebra: Some(EnvelopeAlgebra::PairingElGamal),
                ..Default::default()
            },
        )),
        pairing_declaration: Some(build_pairing_declaration(PairingDeclarationOverrides {
            verifier_group_arithmetic: Some(VerifierGroupArithmetic::FirstGroupOnly),
            ..Default::default()
        })),
    });

    // Act
    let result = admit_proof_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitProofCompositionErrorReturn::Incompatible(
            AdmitProofCompositionIncompatible::VerifierForm {
                concrete: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused
                ),
                supported: &[VerifierGroupArithmetic::BothGroups],
                provided: VerifierGroupArithmetic::FirstGroupOnly,
            }
        ))
    );
}
// a_verifier_form_disagreement_is_returned_before_a_statement_version_disagreement
