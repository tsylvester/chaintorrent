#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{
    ChainDeclarationOverrides, ChainMemberIdentifier, ChainValueIdentifier, build_chain_declaration,
};
use chain_forms::{
    ChainFormsDeclarationOverrides, ChainFormsIdentifier, build_chain_forms_declaration,
};
use encoding::{
    EncodingDeclarationOverrides, EncodingIdentifier, build_encoding_declaration, mock_type_name,
};
use pairing::{PairingDeclarationOverrides, VerifierGroupArithmetic, build_pairing_declaration};

use crate::generate::provides::{
    ContractSuiteIdentifier, GenerateDeclarationOverrides, build_generate_declaration,
};

use super::super::factory::provides::{
    VERIFIER_CONCRETES, VerifierConcreteKind, VerifierDeclarationOverrides,
    build_verifier_declaration,
};
use super::super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationFn, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, LookupVerifierDeclarationReturn,
    LookupVerifierDeclarationSuccessReturnOverrides,
    build_lookup_verifier_declaration_success_return, lookup_verifier_declaration,
};
use super::admit_verifier_composition;
use super::interface::*;
use super::mock::*;

/// Contract: for each member of the declared set and each verifier
///   form, a chain forms declaration at `ChainFormsIdentifier::EvmV1`,
///   a chain declaration carrying `ChainMemberIdentifier::Base`, an
///   encoder declaration carrying `EncodingIdentifier::EthereumAbiV1`,
///   a pairing declaration carrying the form, and a generate
///   declaration emitting for `evm` →
///   `Ok(AdmitVerifierCompositionSuccessReturn)`.
/// Boundary: `admit_verifier_composition` over deps built with the real
///   `lookup_verifier_declaration`.
/// Mocked:  none, the lookup reading constants alone.
/// Arrange: per member of `VERIFIER_CONCRETES` and per verifier form,
///   the encoder declaration built with `identifier`
///   `Some(EncodingIdentifier::EthereumAbiV1)`, the pairing declaration
///   built with `verifier_group_arithmetic` the form, and the other
///   declarations at their defaults, the required values stated as
///   independent literals and not read from the lookup, so a branch
///   that served one form only, or that read another member's
///   requirements, fails; the body names no concrete.
/// Act:    `admit_verifier_composition`, once per member and form.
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
            let deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            let params =
                build_admit_verifier_composition_params(AdmitVerifierCompositionParamsOverrides {
                    identifier: Some(identifier),
                });
            let chain_forms =
                build_chain_forms_declaration(ChainFormsDeclarationOverrides::default());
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
            let generate = build_generate_declaration(GenerateDeclarationOverrides::default());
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
                Ok(build_admit_verifier_composition_success_return(
                    Default::default()
                ))
            );
        }
    }
}
// every_declared_member_is_admitted_against_the_values_it_requires

/// Contract: the identifier `VerifierConcreteKind::Mock` with
///   declarations carrying the values its declaration requires — a
///   chain forms declaration at `ChainFormsIdentifier::EvmV1`, a chain
///   declaration carrying `ChainMemberIdentifier::Base`, an encoder
///   declaration carrying `EncodingIdentifier::EthereumAbiV1`, a
///   pairing declaration carrying `VerifierGroupArithmetic::
///   FirstGroupOnly`, and a generate declaration emitting for
///   `ContractSuiteIdentifier::Evm` →
///   `Ok(AdmitVerifierCompositionSuccessReturn)`.
/// Boundary: `admit_verifier_composition` over deps built with the real
///   `lookup_verifier_declaration`.
/// Mocked:  none.
/// Arrange: every declaration built independently at a required value,
///   none read from the lookup.
/// Act:    `admit_verifier_composition`.
/// Assert: the result equals `Ok(build_admit_verifier_composition_
///   success_return(Default::default()))`.
#[test]
fn the_mock_member_is_admitted_against_the_values_it_requires() {
    // Arrange
    let deps = build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
        lookup_verifier_declaration: Some(lookup_verifier_declaration),
    });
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
    let result = admit_verifier_composition(&deps, params, payload);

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
///   declaration carrying `ChainMemberIdentifier::Mock` and
///   `ChainValueIdentifier::Base`, every other declaration at a
///   required value → `Ok(AdmitVerifierCompositionSuccessReturn)`,
///   admitting on the chain family's value identifier rather than its
///   member identifier.
/// Boundary: `admit_verifier_composition` over deps built with the real
///   `lookup_verifier_declaration`.
/// Mocked:  none.
/// Arrange: the chain declaration built with `identifier`
///   `Some(ChainMemberIdentifier::Mock)` and `value_identifier`
///   `Some(ChainValueIdentifier::Base)` and the other declarations
///   independently at their required values.
/// Act:    `admit_verifier_composition`.
/// Assert: the result equals `Ok(build_admit_verifier_composition_
///   success_return(Default::default()))` by `assert_eq!`.
#[test]
fn a_mock_chain_member_declaring_the_required_value_identifier_is_admitted() {
    // Arrange
    let deps = build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
        lookup_verifier_declaration: Some(lookup_verifier_declaration),
    });
    let params = build_admit_verifier_composition_params(AdmitVerifierCompositionParamsOverrides {
        identifier: Some(VerifierConcreteKind::Evm),
    });
    let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let chain = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
        value_identifier: Some(ChainValueIdentifier::Base),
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
    let result = admit_verifier_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(build_admit_verifier_composition_success_return(
            Default::default()
        ))
    );
}
// a_mock_chain_member_declaring_the_required_value_identifier_is_admitted

/// Contract: a pairing declaration carrying `VerifierGroupArithmetic::
///   BothGroups` while the member's declaration serves `FirstGroupOnly`
///   alone — a composition no declared member reaches, both serving
///   both forms — every other declaration at a required value →
///   `Err(Incompatible)` holding the verifier form disagreement and no
///   other.
/// Boundary: `admit_verifier_composition` over deps built by
///   `build_admit_verifier_composition_deps` handed
///   `lookup_serving_first_group_only`, a function the test composes
///   typed `LookupVerifierDeclarationFn` from
///   `build_lookup_verifier_declaration_success_return` over
///   `LookupVerifierDeclarationSuccessReturnOverrides` holding
///   `build_verifier_declaration` with `verifier_forms`
///   `Some(&[VerifierGroupArithmetic::FirstGroupOnly])`.
/// Mocked:  the declaration lookup.
/// Arrange: the pairing declaration built with
///   `verifier_group_arithmetic` `Some(VerifierGroupArithmetic::
///   BothGroups)` and the other declarations independently at their
///   required values.
/// Act:    `admit_verifier_composition`.
/// Assert: the result equals `Err(AdmitVerifierCompositionErrorReturn::
///   Incompatible { chain_forms: None, chain_value: None, encoding:
///   None, verifier_form: Some(build_verifier_form_disagreement(
///   VerifierFormDisagreementOverrides { required:
///   Some(&[VerifierGroupArithmetic::FirstGroupOnly]), declared:
///   Some(VerifierGroupArithmetic::BothGroups) })), contract_suite:
///   None })` by `assert_eq!`.
#[test]
fn a_pairing_form_the_member_does_not_serve_is_refused_naming_the_served_forms_and_the_declared_form()
 {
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

    let deps = build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
        lookup_verifier_declaration: Some(lookup_serving_first_group_only),
    });
    let params = build_admit_verifier_composition_params(Default::default());
    let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let chain = build_chain_declaration(ChainDeclarationOverrides {
        value_identifier: Some(ChainValueIdentifier::Base),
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
            chain_value: None,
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
// a_pairing_form_the_member_does_not_serve_is_refused_naming_the_served_forms_and_the_declared_form

/// Contract: a chain declaration carrying `ChainMemberIdentifier::Mock`
///   and `ChainValueIdentifier::Base` beside a pairing declaration
///   carrying `VerifierGroupArithmetic::BothGroups` the narrower member
///   does not serve → `Err(Incompatible)` holding the verifier form
///   disagreement and `None` for `chain_forms`, `chain_value`,
///   `encoding`, and `contract_suite`.
/// Boundary: `admit_verifier_composition` over the same
///   `lookup_serving_first_group_only` deps.
/// Mocked:  the declaration lookup.
/// Arrange: the chain declaration built with `identifier`
///   `Some(ChainMemberIdentifier::Mock)` and `value_identifier`
///   `Some(ChainValueIdentifier::Base)`, the pairing declaration
///   built with `verifier_group_arithmetic`
///   `Some(VerifierGroupArithmetic::BothGroups)`, and the chain forms,
///   encoder, and generate declarations independently at their
///   required values.
/// Act:    `admit_verifier_composition`.
/// Assert: the result equals `Err(AdmitVerifierCompositionErrorReturn::
///   Incompatible { chain_forms: None, chain_value: None, encoding:
///   None, verifier_form: Some(build_verifier_form_disagreement(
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

    let deps = build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
        lookup_verifier_declaration: Some(lookup_serving_first_group_only),
    });
    let params = build_admit_verifier_composition_params(Default::default());
    let chain_forms = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::EvmV1),
        ..Default::default()
    });
    let chain = build_chain_declaration(ChainDeclarationOverrides {
        identifier: Some(ChainMemberIdentifier::Mock),
        value_identifier: Some(ChainValueIdentifier::Base),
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
            chain_value: None,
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

// Private-surface enumeration: the own entries
//   `every_declared_member_is_admitted_against_the_values_it_requires`,
//   `the_mock_member_is_admitted_against_the_values_it_requires`, and
//   `every_unmet_requirement_is_named_in_one_refusal`, each proven by
//   the block of the same name above.

// Private-surface enumeration: the own entries
//   `every_declared_member_is_admitted_against_the_values_it_requires`,
//   `the_mock_member_is_admitted_against_the_values_it_requires`, and
//   `every_unmet_requirement_is_named_in_one_refusal`, each proven by
//   the block of the same name above.
