#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{ChainDeclarationOverrides, ChainMemberIdentifier, build_chain_declaration};
use chain_forms::{
    ChainFormsDeclarationOverrides, ChainFormsIdentifier, build_chain_forms_declaration,
};
use encoding::{
    EncodingDeclarationOverrides, EncodingIdentifier, build_encoding_declaration, mock_type_name,
};
use harness_crypto::{
    ADMIT_VERIFIER_COMPOSITION_DEPS, AdmitVerifierCompositionErrorReturn,
    AdmitVerifierCompositionParamsOverrides, ChainMemberIdentifierDisagreementOverrides,
    ContractSuiteIdentifier, GenerateDeclarationOverrides, LookupVerifierDeclarationDeps,
    LookupVerifierDeclarationDepsOverrides, LookupVerifierDeclarationFn,
    LookupVerifierDeclarationParams, LookupVerifierDeclarationParamsOverrides,
    LookupVerifierDeclarationPayload, LookupVerifierDeclarationPayloadOverrides,
    LookupVerifierDeclarationReturn, LookupVerifierDeclarationSuccessReturnOverrides,
    VERIFIER_CONCRETES, VerifierConcreteKind, VerifierDeclarationOverrides,
    VerifierFormDisagreementOverrides, admit_verifier_composition,
    build_admit_verifier_composition_deps, build_admit_verifier_composition_params,
    build_admit_verifier_composition_payload, build_admit_verifier_composition_success_return,
    build_chain_member_identifier_disagreement, build_generate_declaration,
    build_lookup_verifier_declaration_deps, build_lookup_verifier_declaration_params,
    build_lookup_verifier_declaration_payload, build_lookup_verifier_declaration_success_return,
    build_verifier_declaration, build_verifier_form_disagreement, lookup_verifier_declaration,
};
use pairing::{PairingDeclarationOverrides, VerifierGroupArithmetic, build_pairing_declaration};

/// Contract: each identifier in `VERIFIER_CONCRETES` → `Ok` holding that
///   member's declaration.
/// Boundary: `lookup_verifier_declaration` through the family's public
///   surface over the fieldless production deps.
/// Mocked:  none.
/// Arrange: each identifier in the declared set.
/// Act:    `lookup_verifier_declaration` over each.
/// Assert: each result is `Ok` whose declaration equals by `assert_eq!`
///   the independently built declaration `build_verifier_declaration`
///   produces with `identifier` the identifier looked up and every other
///   field at its required default, the fixture naming no member's
///   declaration constant.
#[test]
fn every_declared_member_returns_the_declaration_it_owns() {
    // Arrange
    let deps = build_lookup_verifier_declaration_deps(LookupVerifierDeclarationDepsOverrides);

    for &identifier in VERIFIER_CONCRETES {
        let params =
            build_lookup_verifier_declaration_params(LookupVerifierDeclarationParamsOverrides {
                identifier: Some(identifier),
            });
        let payload =
            build_lookup_verifier_declaration_payload(LookupVerifierDeclarationPayloadOverrides);
        let expected = build_verifier_declaration(VerifierDeclarationOverrides {
            identifier: Some(identifier),
            ..Default::default()
        });

        // Act
        let result = lookup_verifier_declaration(&deps, params, payload);

        // Assert
        let Ok(success) = result;
        assert_eq!(success.declaration, expected);
    }
}
// every_declared_member_returns_the_declaration_it_owns

/// Contract: the identifier `VerifierConcreteKind::Mock` → `Ok` holding
///   the mock member's declaration, unequal to any declared member's.
/// Boundary: `lookup_verifier_declaration` through the family's public
///   surface over the fieldless production deps.
/// Mocked:  none.
/// Arrange: the identifier `VerifierConcreteKind::Mock`.
/// Act:    `lookup_verifier_declaration`.
/// Assert: the result is `Ok` whose declaration equals by `assert_eq!`
///   the independently built declaration `build_verifier_declaration`
///   produces with `identifier` `Some(VerifierConcreteKind::Mock)`, and
///   that declaration is not equal to the declared member's declaration.
#[test]
fn the_mock_member_returns_the_declaration_it_owns() {
    // Arrange
    let deps = build_lookup_verifier_declaration_deps(LookupVerifierDeclarationDepsOverrides);
    let params =
        build_lookup_verifier_declaration_params(LookupVerifierDeclarationParamsOverrides {
            identifier: Some(VerifierConcreteKind::Mock),
        });
    let payload =
        build_lookup_verifier_declaration_payload(LookupVerifierDeclarationPayloadOverrides);
    let expected = build_verifier_declaration(VerifierDeclarationOverrides {
        identifier: Some(VerifierConcreteKind::Mock),
        ..Default::default()
    });
    let declared = build_verifier_declaration(VerifierDeclarationOverrides {
        identifier: Some(VerifierConcreteKind::Evm),
        ..Default::default()
    });

    // Act
    let result = lookup_verifier_declaration(&deps, params, payload);

    // Assert
    let Ok(success) = result;
    assert_eq!(success.declaration, expected);
    assert_ne!(success.declaration, declared);
}
// the_mock_member_returns_the_declaration_it_owns

/// Contract: for each member of the declared set and each verifier form,
///   declarations carrying the required values →
///   `Ok(AdmitVerifierCompositionSuccessReturn)`.
/// Boundary: `admit_verifier_composition` through the family's public
///   surface over `&ADMIT_VERIFIER_COMPOSITION_DEPS`, which holds the
///   real `lookup_verifier_declaration`.
/// Mocked:  none.
/// Arrange: per member and per form the declarations built by the
///   official builders at the required values, each an independent
///   literal.
/// Act:    `admit_verifier_composition`.
/// Assert: the result equals `Ok(build_admit_verifier_composition_
///   success_return(Default::default()))` for every member and form.
#[test]
fn every_declared_member_is_admitted_against_the_values_it_requires() {
    for &identifier in VERIFIER_CONCRETES {
        for verifier_form in [
            VerifierGroupArithmetic::FirstGroupOnly,
            VerifierGroupArithmetic::BothGroups,
        ] {
            // Arrange
            let params =
                build_admit_verifier_composition_params(AdmitVerifierCompositionParamsOverrides {
                    identifier: Some(identifier),
                });
            let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
                identifier: Some(ChainFormsIdentifier::EvmV1),
                ..Default::default()
            });
            let chain = build_chain_declaration(ChainDeclarationOverrides {
                identifier: Some(ChainMemberIdentifier::Base),
                ..Default::default()
            });
            let encoder = build_encoding_declaration(
                mock_type_name,
                EncodingDeclarationOverrides {
                    identifier: Some(EncodingIdentifier::EthereumAbiV1),
                    ..Default::default()
                },
            );
            let pairing = build_pairing_declaration(PairingDeclarationOverrides {
                verifier_group_arithmetic: Some(verifier_form),
                ..Default::default()
            });
            let generate = build_generate_declaration(GenerateDeclarationOverrides {
                contract_suite: Some(ContractSuiteIdentifier::Evm),
                ..Default::default()
            });
            let payload = build_admit_verifier_composition_payload(
                &chain_forms,
                &chain,
                &encoder,
                &pairing,
                &generate,
                Default::default(),
            );

            // Act
            let result =
                admit_verifier_composition(&ADMIT_VERIFIER_COMPOSITION_DEPS, params, payload);

            // Assert
            assert_eq!(
                result,
                Ok(build_admit_verifier_composition_success_return(
                    Default::default()
                ))
            );
        }
    }
}
// every_declared_member_is_admitted_against_the_values_it_requires

/// Contract: the identifier `VerifierConcreteKind::Mock` with
///   declarations carrying the values its declaration requires →
///   `Ok(AdmitVerifierCompositionSuccessReturn)`.
/// Boundary: `admit_verifier_composition` through the family's public
///   surface over `&ADMIT_VERIFIER_COMPOSITION_DEPS`.
/// Mocked:  none.
/// Arrange: every declaration built by the official builders
///   independently at a required value — `ChainFormsIdentifier::EvmV1`,
///   `ChainMemberIdentifier::Base`, `EncodingIdentifier::
///   EthereumAbiV1`, `VerifierGroupArithmetic::FirstGroupOnly`,
///   `ContractSuiteIdentifier::Evm`.
/// Act:    `admit_verifier_composition`.
/// Assert: the result equals `Ok(build_admit_verifier_composition_
///   success_return(Default::default()))`.
#[test]
fn the_mock_member_is_admitted_against_the_values_it_requires() {
    // Arrange
    let params = build_admit_verifier_composition_params(AdmitVerifierCompositionParamsOverrides {
        identifier: Some(VerifierConcreteKind::Mock),
    });
    let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let chain = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Base),
        ..Default::default()
    });
    let encoder = build_encoding_declaration(
        mock_type_name,
        EncodingDeclarationOverrides {
            identifier: Some(EncodingIdentifier::EthereumAbiV1),
            ..Default::default()
        },
    );
    let pairing = build_pairing_declaration(PairingDeclarationOverrides {
        verifier_group_arithmetic: Some(VerifierGroupArithmetic::FirstGroupOnly),
        ..Default::default()
    });
    let generate = build_generate_declaration(GenerateDeclarationOverrides {
        contract_suite: Some(ContractSuiteIdentifier::Evm),
        ..Default::default()
    });
    let payload = build_admit_verifier_composition_payload(
        &chain_forms,
        &chain,
        &encoder,
        &pairing,
        &generate,
        Default::default(),
    );

    // Act
    let result = admit_verifier_composition(&ADMIT_VERIFIER_COMPOSITION_DEPS, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_verifier_composition_success_return(
            Default::default()
        ))
    );
}
// the_mock_member_is_admitted_against_the_values_it_requires

/// Contract: the identifier `VerifierConcreteKind::Evm` with a chain
///   declaration carrying `ChainMemberIdentifier::Mock`, every other
///   declaration at a required value → `Err(Incompatible)` holding the
///   chain member disagreement and no other.
/// Boundary: `admit_verifier_composition` through the family's public
///   surface over `&ADMIT_VERIFIER_COMPOSITION_DEPS`.
/// Mocked:  none.
/// Arrange: the chain declaration built with `identifier`
///   `Some(ChainMemberIdentifier::Mock)` and the other declarations
///   independently at their required values.
/// Act:    `admit_verifier_composition`.
/// Assert: the result equals `Err(AdmitVerifierCompositionErrorReturn::
///   Incompatible { chain_forms: None, chain_member: Some(
///   build_chain_member_identifier_disagreement(
///   ChainMemberIdentifierDisagreementOverrides { required:
///   Some(ChainMemberIdentifier::Base), declared:
///   Some(ChainMemberIdentifier::Mock) })), encoding: None,
///   verifier_form: None, contract_suite: None })` by `assert_eq!`.
#[test]
fn a_chain_member_other_than_the_required_one_is_refused_naming_both_identifiers() {
    // Arrange
    let params = build_admit_verifier_composition_params(AdmitVerifierCompositionParamsOverrides {
        identifier: Some(VerifierConcreteKind::Evm),
    });
    let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let chain = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
        ..Default::default()
    });
    let encoder = build_encoding_declaration(
        mock_type_name,
        EncodingDeclarationOverrides {
            identifier: Some(EncodingIdentifier::EthereumAbiV1),
            ..Default::default()
        },
    );
    let pairing = build_pairing_declaration(PairingDeclarationOverrides {
        verifier_group_arithmetic: Some(VerifierGroupArithmetic::FirstGroupOnly),
        ..Default::default()
    });
    let generate = build_generate_declaration(GenerateDeclarationOverrides {
        contract_suite: Some(ContractSuiteIdentifier::Evm),
        ..Default::default()
    });
    let payload = build_admit_verifier_composition_payload(
        &chain_forms,
        &chain,
        &encoder,
        &pairing,
        &generate,
        Default::default(),
    );

    // Act
    let result = admit_verifier_composition(&ADMIT_VERIFIER_COMPOSITION_DEPS, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitVerifierCompositionErrorReturn::Incompatible {
            chain_forms: None,
            chain_member: Some(build_chain_member_identifier_disagreement(
                ChainMemberIdentifierDisagreementOverrides {
                    required: Some(ChainMemberIdentifier::Base),
                    declared: Some(ChainMemberIdentifier::Mock),
                },
            )),
            encoding: None,
            verifier_form: None,
            contract_suite: None,
        })
    );
}
// a_chain_member_other_than_the_required_one_is_refused_naming_both_identifiers

/// Contract: a chain declaration carrying `ChainMemberIdentifier::Mock`
///   beside a pairing declaration carrying `VerifierGroupArithmetic::
///   BothGroups` a narrower member does not serve → `Err(Incompatible)`
///   holding the chain member and verifier form disagreements together,
///   `chain_forms`, `encoding`, and `contract_suite` `None`.
/// Boundary: `admit_verifier_composition` through the family's public
///   surface over deps built by `build_admit_verifier_composition_deps`
///   handed `lookup_serving_first_group_only`, a function the test
///   composes typed `LookupVerifierDeclarationFn` from
///   `build_lookup_verifier_declaration_success_return` over
///   `LookupVerifierDeclarationSuccessReturnOverrides` holding
///   `build_verifier_declaration` with `verifier_forms`
///   `Some(&[VerifierGroupArithmetic::FirstGroupOnly])`.
/// Mocked:  the declaration lookup.
/// Arrange: the chain declaration built with `identifier`
///   `Some(ChainMemberIdentifier::Mock)`, the pairing declaration built
///   with `verifier_group_arithmetic`
///   `Some(VerifierGroupArithmetic::BothGroups)`, and the chain forms,
///   encoder, and generate declarations independently at their required
///   values.
/// Act:    `admit_verifier_composition`.
/// Assert: the result equals `Err(AdmitVerifierCompositionErrorReturn::
///   Incompatible { chain_forms: None, chain_member: Some(
///   build_chain_member_identifier_disagreement(
///   ChainMemberIdentifierDisagreementOverrides { required:
///   Some(ChainMemberIdentifier::Base), declared:
///   Some(ChainMemberIdentifier::Mock) })), encoding: None,
///   verifier_form: Some(build_verifier_form_disagreement(
///   VerifierFormDisagreementOverrides { required:
///   Some(&[VerifierGroupArithmetic::FirstGroupOnly]), declared:
///   Some(VerifierGroupArithmetic::BothGroups) })), contract_suite:
///   None })` by `assert_eq!`.
#[test]
fn every_unmet_requirement_is_named_in_one_refusal() {
    // Arrange
    fn lookup_serving_first_group_only(
        _deps: &LookupVerifierDeclarationDeps,
        _params: LookupVerifierDeclarationParams,
        _payload: LookupVerifierDeclarationPayload,
    ) -> LookupVerifierDeclarationReturn {
        let _: LookupVerifierDeclarationFn = lookup_serving_first_group_only;
        Ok(build_lookup_verifier_declaration_success_return(
            LookupVerifierDeclarationSuccessReturnOverrides {
                declaration: Some(build_verifier_declaration(VerifierDeclarationOverrides {
                    verifier_forms: Some(&[VerifierGroupArithmetic::FirstGroupOnly]),
                    ..Default::default()
                })),
            },
        ))
    }

    let deps =
        build_admit_verifier_composition_deps(lookup_serving_first_group_only, Default::default());
    let params = build_admit_verifier_composition_params(Default::default());
    let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let chain = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
        ..Default::default()
    });
    let encoder = build_encoding_declaration(
        mock_type_name,
        EncodingDeclarationOverrides {
            identifier: Some(EncodingIdentifier::EthereumAbiV1),
            ..Default::default()
        },
    );
    let pairing = build_pairing_declaration(PairingDeclarationOverrides {
        verifier_group_arithmetic: Some(VerifierGroupArithmetic::BothGroups),
        ..Default::default()
    });
    let generate = build_generate_declaration(GenerateDeclarationOverrides {
        contract_suite: Some(ContractSuiteIdentifier::Evm),
        ..Default::default()
    });
    let payload = build_admit_verifier_composition_payload(
        &chain_forms,
        &chain,
        &encoder,
        &pairing,
        &generate,
        Default::default(),
    );

    // Act
    let result = admit_verifier_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitVerifierCompositionErrorReturn::Incompatible {
            chain_forms: None,
            chain_member: Some(build_chain_member_identifier_disagreement(
                ChainMemberIdentifierDisagreementOverrides {
                    required: Some(ChainMemberIdentifier::Base),
                    declared: Some(ChainMemberIdentifier::Mock),
                },
            )),
            encoding: None,
            verifier_form: Some(build_verifier_form_disagreement(
                VerifierFormDisagreementOverrides {
                    required: Some(&[VerifierGroupArithmetic::FirstGroupOnly]),
                    declared: Some(VerifierGroupArithmetic::BothGroups),
                },
            )),
            contract_suite: None,
        })
    );
}
// every_unmet_requirement_is_named_in_one_refusal

// Public-surface enumeration: the carried entries
//   `every_declared_member_returns_the_declaration_it_owns` and
//   `the_mock_member_returns_the_declaration_it_owns`, and the own
//   entries `every_declared_member_is_admitted_against_the_values_it_
//   requires`, `the_mock_member_is_admitted_against_the_values_it_
//   requires`, and `every_unmet_requirement_is_named_in_one_refusal`,
//   each proven by the block of the same name above.
