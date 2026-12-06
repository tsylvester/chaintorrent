#![cfg(feature = "mocks")]
#![allow(clippy::expect_used)]

use core::num::NonZeroU32;
use std::collections::BTreeMap;
use std::env::temp_dir;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use chain::{
    ChainSelection, ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS, build_chain_selection,
};
use chain_forms::{CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS};
use encoding::{
    CANONICAL_FIELD_KINDS, CanonicalFieldKind, CanonicalFieldValue, ENCODING_CONCRETES,
};
use envelope::{ENVELOPE_ALGEBRAS, KEY_AGREEMENT_CONCRETES};
use hash_to_scalar::HASH_TO_SCALAR_CONCRETES;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{IDENTITY_SCOPES, IdentityScope, KEM_CONCRETES};
use pairing::{PAIRING_CONCRETES, PAIRING_CURVES, PairingCurve, TARGET_GROUP_ENCODING_IDENTIFIERS};
use proof::{DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_IDENTIFIERS};
use random::RANDOM_SOURCE_KINDS;

use harness_crypto::VERIFIER_CONCRETES;
use harness_crypto::{
    AdmitGenerateErrorReturn, AdmitOutputErrorReturn, AdmitSelectionsErrorReturn,
    AdmitStatementsErrorReturn, AdmittedEncodingOverrides, AdmittedGenerateOverrides,
    AdmittedIdentitiesOverrides, AdmittedIdentity, AdmittedOutputOverrides,
    AdmittedSelectionsOverrides, AdmittedVerifierOverrides, CanonicalValueRefusal, ConfigDeps,
    ConfigErrorReturn, ConfigParams, ConfigPayload, ConfigReturn, ContractSuiteIdentifier,
    DESTINATION_KINDS, DestinationKind, GENERATE_CONCRETES, GenerateConcrete, HarnessConfiguration,
    LookupGenerateDeclarationDeps, LookupGenerateDeclarationParams,
    LookupGenerateDeclarationPayload, MeasurementSettingsOverrides,
    MsmTermCountConstructorParamsOverrides, OutputDestination, ReportDestination,
    ReportTextConstructorParamsOverrides, ReportTextTryNewErrorReturn, SHIPPED_DEFAULTS,
    VECTOR_KINDS, VectorCountConstructorParamsOverrides, VectorKind,
    VectorKindConfigurationOverrides, VectorKindQuantitiesOverrides, admit_generate, admit_output,
    admit_selections, admit_statements, build_admitted_encoding, build_admitted_generate,
    build_admitted_identities, build_admitted_output, build_admitted_selections,
    build_admitted_verifier, build_generate_concrete, build_measurement_settings,
    build_msm_term_count, build_report_settings, build_report_text, build_vector_count,
    build_vector_kind_configuration, build_vector_kind_quantities, config, layers,
    lookup_generate_declaration, representative_canonical_value,
};

fn real_deps() -> ConfigDeps {
    ConfigDeps {
        layers,
        admit_selections,
        admit_statements,
        admit_generate,
        admit_output,
    }
}

fn shipped_payload() -> ConfigPayload {
    ConfigPayload {
        defaults: SHIPPED_DEFAULTS.to_string(),
    }
}

fn program_arguments(assignments: &[String]) -> Vec<OsString> {
    let mut arguments = vec![OsString::from("harness-crypto")];
    for assignment in assignments {
        arguments.push(OsString::from("--set"));
        arguments.push(OsString::from(assignment));
    }
    arguments
}

fn run_config(assignments: &[String]) -> ConfigReturn {
    config(
        &real_deps(),
        ConfigParams {
            arguments: program_arguments(assignments),
        },
        shipped_payload(),
    )
}

fn configured(assignments: &[String]) -> HarnessConfiguration {
    run_config(assignments)
        .expect("the configuration is admitted")
        .configuration
}

fn selections_error(result: ConfigReturn) -> AdmitSelectionsErrorReturn {
    match result {
        Err(ConfigErrorReturn::Selections(error)) => Some(error),
        _ => None,
    }
    .expect("the refusal is Selections")
}

fn statements_error(result: ConfigReturn) -> AdmitStatementsErrorReturn {
    match result {
        Err(ConfigErrorReturn::Statements(error)) => Some(error),
        _ => None,
    }
    .expect("the refusal is Statements")
}

fn generate_error(result: ConfigReturn) -> AdmitGenerateErrorReturn {
    match result {
        Err(ConfigErrorReturn::Generate(error)) => Some(error),
        _ => None,
    }
    .expect("the refusal is Generate")
}

fn output_error(result: ConfigReturn) -> AdmitOutputErrorReturn {
    match result {
        Err(ConfigErrorReturn::Output(error)) => Some(error),
        _ => None,
    }
    .expect("the refusal is Output")
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn strings_array(values: &[String]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(|value| quoted(value))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn fixed_bytes20_record_assignments(
    suite: ContractSuiteIdentifier,
    curve: PairingCurve,
    byte: u8,
) -> [String; 2] {
    let digits = format!("{byte:02x}");
    [
        format!(
            "deployment_records.{}.{}.kind={}",
            suite.name(),
            curve.name(),
            quoted(CanonicalFieldKind::FixedBytes20.name())
        ),
        format!(
            "deployment_records.{}.{}.value=\"0x{}\"",
            suite.name(),
            curve.name(),
            digits.repeat(20)
        ),
    ]
}

macro_rules! base_settings {
    ($configuration:expr) => {
        (match &$configuration.selections.chain.selection {
            ChainSelection::Base { settings } => Some(settings),
            _ => None,
        })
        .expect("the chain selection is Base")
    };
}

fn file_directory() -> PathBuf {
    let directory = temp_dir().join(format!(
        "chaintorrent-config-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    directory
}

/// Contract: own entry `the_shipped_defaults_configure_the_harness` — `config`
///   over `SHIPPED_DEFAULTS` and the program name alone returns the typed
///   configuration the spec states.
/// Arrange: the program name alone and independently built official-builder
///   expectations, including the fourteen generate kind configurations.
/// Act:     `config` through the crate root, once.
/// Assert:  the result is `Ok` and every stated configuration field equals
///   the expected value.
/// Boundary: the public call `config` and the real composed functions
///   `layers`, `admit_selections`, `admit_statements`, `admit_generate` with
///   `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and
///   `ReportText::try_new`.
/// Mocked:  none; no file is named, so the filesystem is never read.
#[test]
fn the_shipped_defaults_configure_the_harness() {
    // Arrange
    let params = ConfigParams {
        arguments: vec![OsString::from("harness-crypto")],
    };
    let expected_selections = build_admitted_selections(Default::default());
    let declaration = lookup_generate_declaration(
        &LookupGenerateDeclarationDeps,
        LookupGenerateDeclarationParams {
            identifier: GenerateConcrete::Solidity,
        },
        LookupGenerateDeclarationPayload,
    )
    .expect("the Solidity declaration exists")
    .declaration;
    let count = Some(build_vector_count(VectorCountConstructorParamsOverrides {
        count: Some(16),
    }));
    let terms = Some(build_msm_term_count(
        MsmTermCountConstructorParamsOverrides { count: Some(4) },
    ));
    let mut kinds = declaration
        .kinds
        .iter()
        .map(|declared| {
            let quantities = match declared.kind {
                VectorKind::G1Addition
                | VectorKind::G1Multiplication
                | VectorKind::PairingCheck
                | VectorKind::G2Addition
                | VectorKind::Possession
                | VectorKind::Challenge
                | VectorKind::MintProof
                | VectorKind::TransferProof => {
                    build_vector_kind_quantities(VectorKindQuantitiesOverrides {
                        count: Some(count),
                        terms: Some(None),
                        message_length: Some(None),
                    })
                }
                VectorKind::G1MultiScalarMultiplication
                | VectorKind::G2MultiScalarMultiplication => {
                    build_vector_kind_quantities(VectorKindQuantitiesOverrides {
                        count: Some(count),
                        terms: Some(terms),
                        message_length: Some(None),
                    })
                }
                VectorKind::HashToScalar => {
                    build_vector_kind_quantities(VectorKindQuantitiesOverrides {
                        count: Some(count),
                        terms: Some(None),
                        message_length: Some(Some(32)),
                    })
                }
                VectorKind::DecodeRejection
                | VectorKind::IdentityMapping
                | VectorKind::CellValues => {
                    build_vector_kind_quantities(VectorKindQuantitiesOverrides {
                        count: Some(None),
                        terms: Some(None),
                        message_length: Some(None),
                    })
                }
            };
            build_vector_kind_configuration(VectorKindConfigurationOverrides {
                kind: Some(declared.kind),
                quantities: Some(quantities),
            })
        })
        .collect::<Vec<_>>();
    kinds.sort_by(|left, right| left.kind.name().cmp(right.kind.name()));
    let expected_generate = build_admitted_generate(AdmittedGenerateOverrides {
        concrete: Some(build_generate_concrete(
            GenerateConcrete::Solidity,
            Default::default(),
        )),
        identifier: Some(GenerateConcrete::Solidity),
        kinds: Some(kinds),
    });
    let expected_output = build_admitted_output(AdmittedOutputOverrides {
        destinations: Some(vec![OutputDestination::StandardOutput]),
        report_destinations: Some(vec![ReportDestination::File {
            path: PathBuf::from("harness-report.json"),
        }]),
    });
    let expected_measurement = build_measurement_settings(MeasurementSettingsOverrides {
        iterations: Some(NonZeroU32::MIN.saturating_add(99)),
        conditions: Some(build_report_text(ReportTextConstructorParamsOverrides {
            text: Some(
                "Base Sepolia verifier, L1 data fee as Sepolia's, one idle machine".to_string(),
            ),
        })),
    });
    let expected_report = build_report_settings(Default::default());

    // Act
    let configuration = config(&real_deps(), params, shipped_payload())
        .expect("the shipped defaults configure")
        .configuration;

    // Assert
    assert_eq!(configuration.selections, expected_selections);
    let settings = base_settings!(configuration);
    assert_eq!(settings.endpoint.text, "https://mainnet.base.org");
    assert_eq!(
        settings.settlement_endpoint.text,
        "https://ethereum-rpc.publicnode.com"
    );
    let mut chain_identifier = [0u8; 32];
    chain_identifier[30] = 0x21;
    chain_identifier[31] = 0x05;
    assert_eq!(settings.chain_identifier, chain_identifier);
    assert_eq!(settings.registry, [0xdd; 20]);
    assert_eq!(settings.entitlement_contract, [0x00; 20]);
    assert_eq!(
        settings.anchor_state_registry,
        [
            0x90, 0x9f, 0x6c, 0xf4, 0x7e, 0xd1, 0x2f, 0x01, 0x0a, 0x79, 0x65, 0x27, 0xf5, 0x62,
            0xbf, 0xc2, 0x6c, 0x7f, 0x4e, 0x72,
        ]
    );
    assert_eq!(settings.batch_page_limit, 64);
    assert!(configuration.deployment_records.is_empty());
    assert_eq!(configuration.statements.mint_purpose.code(), 1);
    assert_eq!(configuration.statements.transfer_purpose.code(), 2);
    assert_eq!(
        configuration.identities,
        build_admitted_identities(AdmittedIdentitiesOverrides {
            proof: Some(AdmittedIdentity::Entitlement {
                canonical: vec![0x55; 32],
            }),
            mapping: Some(vec![
                AdmittedIdentity::Entitlement {
                    canonical: vec![0x66; 32],
                },
                AdmittedIdentity::Entitlement {
                    canonical: vec![0x77; 32],
                },
            ]),
        })
    );
    assert_eq!(configuration.generate, expected_generate);
    assert_eq!(configuration.generate.kinds.len(), 14);
    assert!(
        configuration
            .generate
            .kinds
            .iter()
            .any(|kind| kind.kind == VectorKind::CellValues)
    );
    assert_eq!(configuration.output, expected_output);
    assert_eq!(
        configuration.benchmark_iterations,
        NonZeroU32::MIN.saturating_add(99)
    );
    assert_eq!(configuration.measurement, expected_measurement);
    assert_eq!(configuration.report, expected_report);
    assert_eq!(
        configuration.report.defaults.primary_curve,
        PairingCurve::Bls12381
    );
    // the_shipped_defaults_configure_the_harness
}

/// Contract: own entry `a_file_and_a_flag_each_replace_a_shipped_default` —
///   scalar, table-key, and whole-array values are those of the last layer
///   naming each key.
/// Arrange: a real temporary directory removed before the act; file and flag
///   layers in file-then-flag, flag-then-file, and file-only order over
///   `benchmark.iterations`, `selections.identity_scope`, and
///   `selections.pairing_concretes` using canonical names.
/// Act:     `config` through the crate root, once per interleaving per key.
/// Assert:  each admitted value equals the last layer's value.
/// Boundary: the public call `config` and the real composed functions
///   `layers`, `admit_selections`, `admit_statements`, `admit_generate` with
///   `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and
///   `ReportText::try_new` over `SHIPPED_DEFAULTS` and real files.
/// Mocked:  the filesystem is a real directory beneath the operating
///   system's temporary directory; nothing else.
#[test]
fn a_file_and_a_flag_each_replace_a_shipped_default() {
    // Arrange
    let directory = file_directory();
    let program = OsString::from("harness-crypto");
    let config_flag = OsString::from("--config");
    let set_flag = OsString::from("--set");

    // Act / Assert — the scalar.
    let file = directory.join("benchmark.toml");
    fs::write(&file, "benchmark.iterations = 3\n").expect("the file is written");
    let path = file.into_os_string();
    let assignment = OsString::from("benchmark.iterations=4");
    for (arguments, expected) in [
        (
            vec![
                program.clone(),
                config_flag.clone(),
                path.clone(),
                set_flag.clone(),
                assignment.clone(),
            ],
            4,
        ),
        (
            vec![
                program.clone(),
                set_flag.clone(),
                assignment.clone(),
                config_flag.clone(),
                path.clone(),
            ],
            3,
        ),
        (vec![program.clone(), config_flag.clone(), path.clone()], 3),
    ] {
        let configuration = config(&real_deps(), ConfigParams { arguments }, shipped_payload())
            .expect("the layered scalar configures")
            .configuration;
        assert_eq!(configuration.benchmark_iterations.get(), expected);
    }

    // Act / Assert — the table key.
    let asset = IdentityScope::Asset.name();
    let entitlement = IdentityScope::Entitlement.name();
    let file = directory.join("scope.toml");
    fs::write(&file, format!("selections.identity_scope = \"{asset}\"\n"))
        .expect("the file is written");
    let path = file.into_os_string();
    let assignment = OsString::from(format!("selections.identity_scope=\"{entitlement}\""));
    for (arguments, expected) in [
        (
            vec![
                program.clone(),
                config_flag.clone(),
                path.clone(),
                set_flag.clone(),
                assignment.clone(),
            ],
            IdentityScope::Entitlement,
        ),
        (
            vec![
                program.clone(),
                set_flag.clone(),
                assignment.clone(),
                config_flag.clone(),
                path.clone(),
            ],
            IdentityScope::Asset,
        ),
        (
            vec![program.clone(), config_flag.clone(), path.clone()],
            IdentityScope::Asset,
        ),
    ] {
        let configuration = config(&real_deps(), ConfigParams { arguments }, shipped_payload())
            .expect("the layered table key configures")
            .configuration;
        assert_eq!(configuration.selections.kem.scope, expected);
    }

    // Act / Assert — the whole array.
    let first = PAIRING_CONCRETES[0];
    let second = PAIRING_CONCRETES[1];
    let file_values = strings_array(&[second.name().to_string(), first.name().to_string()]);
    let file = directory.join("pairing.toml");
    fs::write(
        &file,
        format!("selections.pairing_concretes = {file_values}\n"),
    )
    .expect("the file is written");
    let path = file.into_os_string();
    let assignment = OsString::from(format!(
        "selections.pairing_concretes={}",
        strings_array(&[first.name().to_string()])
    ));
    let file_pairings = vec![second, first];
    let flag_pairings = vec![first];
    for (arguments, expected) in [
        (
            vec![
                program.clone(),
                config_flag.clone(),
                path.clone(),
                set_flag.clone(),
                assignment.clone(),
            ],
            flag_pairings,
        ),
        (
            vec![
                program.clone(),
                set_flag.clone(),
                assignment.clone(),
                config_flag.clone(),
                path.clone(),
            ],
            file_pairings.clone(),
        ),
        (
            vec![program.clone(), config_flag.clone(), path.clone()],
            file_pairings,
        ),
    ] {
        let configuration = config(&real_deps(), ConfigParams { arguments }, shipped_payload())
            .expect("the layered array configures")
            .configuration;
        assert_eq!(configuration.selections.pairing_concretes, expected);
    }
    // a_file_and_a_flag_each_replace_a_shipped_default
}

/// Contract: own entry `an_unadmissible_value_is_refused_by_the_function_that_admits_it`
///   — each overridden unadmissible value returns its admitting function's
///   complete nested refusal inside that function's `ConfigErrorReturn` variant.
/// Arrange: unknown arguments and document keys, canonical mock text, an
///   unknown deployment-record kind, an unknown generate selection, and an
///   empty output destination list.
/// Act:     `config` through the crate root, once per variation.
/// Assert:  each result is `Err` of the stated variant and complete nested error.
/// Boundary: the public call `config` and the real composed functions
///   `layers`, `admit_selections`, `admit_statements`, `admit_generate` with
///   `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and
///   `ReportText::try_new`.
/// Mocked:  none.
#[test]
fn an_unadmissible_value_is_refused_by_the_function_that_admits_it() {
    // Arrange / Act / Assert — Layers variations.
    let result = config(
        &real_deps(),
        ConfigParams {
            arguments: vec![
                OsString::from("harness-crypto"),
                OsString::from("--unknown-flag"),
            ],
        },
        shipped_payload(),
    );
    assert!(matches!(
        result,
        Err(ConfigErrorReturn::Layers(
            harness_crypto::LayersErrorReturn::Arguments(_)
        ))
    ));
    let result = run_config(&["undeclared=1".to_string()]);
    assert!(matches!(
        result,
        Err(ConfigErrorReturn::Layers(
            harness_crypto::LayersErrorReturn::Document(_)
        ))
    ));

    // Arrange / Act / Assert — one callee variation at a time.
    assert_eq!(
        selections_error(run_config(&["selections.kem=\"mock\"".to_string()])),
        AdmitSelectionsErrorReturn::Kem {
            text: "mock".to_string()
        }
    );
    assert_eq!(
        statements_error(run_config(&[
            "deployment_records.evm.bn254.kind=\"unknown\"".to_string(),
            "deployment_records.evm.bn254.value=\"0x00\"".to_string(),
        ])),
        AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::UnknownKind {
                text: "unknown".to_string()
            }
        }
    );
    assert_eq!(
        generate_error(run_config(&["selections.generate=\"unknown\"".to_string()])),
        AdmitGenerateErrorReturn::Generate {
            text: "unknown".to_string()
        }
    );
    assert_eq!(
        output_error(run_config(&["output.destinations=[]".to_string()])),
        AdmitOutputErrorReturn::OutputDestinationsEmpty
    );
    // an_unadmissible_value_is_refused_by_the_function_that_admits_it
}

/// Contract: own entry `a_value_this_function_admits_is_refused_with_its_own_variant`
///   — a zero count, whitespace conditions, or unknown primary curve returns
///   the variant naming its own document path.
/// Arrange: zero for each count, whitespace for conditions, and unknown text
///   for both primary-curve fields.
/// Act:     `config` through the crate root, once per variation.
/// Assert:  each result is `Err` of the exact stated variant, curve variants
///   carrying the whole text.
/// Boundary: the public call `config` and the real composed functions
///   `layers`, `admit_selections`, `admit_statements`, `admit_generate` with
///   `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and
///   `ReportText::try_new`.
/// Mocked:  none.
#[test]
fn a_value_this_function_admits_is_refused_with_its_own_variant() {
    // Arrange / Act / Assert
    for (assignment, variant) in [
        ("benchmark.iterations=0", "benchmark"),
        ("measurement.iterations=0", "measurement"),
        ("report.piece_group_size=0", "report"),
        ("report.adjustment.piece_group_size=0", "adjustment"),
    ] {
        let result = run_config(&[assignment.to_string()]);
        let matched = match variant {
            "benchmark" => matches!(result, Err(ConfigErrorReturn::BenchmarkIterations)),
            "measurement" => matches!(result, Err(ConfigErrorReturn::MeasurementIterations)),
            "report" => matches!(result, Err(ConfigErrorReturn::ReportPieceGroupSize)),
            _ => matches!(result, Err(ConfigErrorReturn::AdjustmentPieceGroupSize)),
        };
        assert!(matched, "the count refusal names its own path");
    }
    assert!(matches!(
        run_config(&["measurement.conditions=\" \"".to_string()]),
        Err(ConfigErrorReturn::MeasurementConditions(
            ReportTextTryNewErrorReturn::Empty
        ))
    ));
    assert!(matches!(
        run_config(&["report.primary_curve=\"unknown_curve\"".to_string()]),
        Err(ConfigErrorReturn::ReportPrimaryCurve { text }) if text == "unknown_curve"
    ));
    assert!(matches!(
        run_config(&["report.adjustment.primary_curve=\"unknown_curve\"".to_string()]),
        Err(ConfigErrorReturn::AdjustmentPrimaryCurve { text }) if text == "unknown_curve"
    ));
    // a_value_this_function_admits_is_refused_with_its_own_variant
}

/// Contract: own entry `the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them`
///   — Base settings and deployment records reach the configuration under
///   their typed keys as the real admissions return them.
/// Arrange: each Base setting overridden alone and each canonical curve
///   record overridden alone and together over the shipped empty map.
/// Act:     `config` through the crate root, once per variation.
/// Assert:  every result is `Ok`; the Base settings and typed deployment map
///   equal the independently expected values.
/// Boundary: the public call `config` and the real composed functions
///   `layers`, `admit_selections`, `admit_statements`, `admit_generate` with
///   `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and
///   `ReportText::try_new`.
/// Mocked:  none.
#[test]
fn the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them()
 {
    // Arrange / Act / Assert — Base settings.
    let configuration =
        configured(&["chain.members.base.endpoint=\"http://localhost:8545\"".to_string()]);
    assert_eq!(
        base_settings!(configuration).endpoint.text,
        "http://localhost:8545"
    );
    let configuration = configured(&[
        "chain.members.base.settlement_endpoint=\"http://settlement.test\"".to_string(),
    ]);
    assert_eq!(
        base_settings!(configuration).settlement_endpoint.text,
        "http://settlement.test"
    );
    let configuration = configured(&["chain.members.base.chain_identifier=\"84532\"".to_string()]);
    let mut chain_identifier = [0u8; 32];
    chain_identifier[29] = 1;
    chain_identifier[30] = 0x4a;
    chain_identifier[31] = 0x34;
    assert_eq!(
        base_settings!(configuration).chain_identifier,
        chain_identifier
    );
    for (key, byte) in [
        ("registry", 0xaa),
        ("entitlement_contract", 0xbb),
        ("anchor_state_registry", 0xcc),
    ] {
        let configuration = configured(&[format!(
            "chain.members.base.{key}=\"0x{}\"",
            format!("{byte:02x}").repeat(20)
        )]);
        let settings = base_settings!(configuration);
        let actual = match key {
            "registry" => settings.registry,
            "entitlement_contract" => settings.entitlement_contract,
            _ => settings.anchor_state_registry,
        };
        assert_eq!(actual, [byte; 20]);
    }
    let configuration = configured(&["chain.members.base.batch_page_limit=\"128\"".to_string()]);
    assert_eq!(base_settings!(configuration).batch_page_limit, 128);

    // Arrange / Act / Assert — deployment records.
    let bn254 =
        fixed_bytes20_record_assignments(ContractSuiteIdentifier::Evm, PairingCurve::Bn254, 0x11);
    let bls12381 = fixed_bytes20_record_assignments(
        ContractSuiteIdentifier::Evm,
        PairingCurve::Bls12381,
        0x22,
    );
    for (assignments, curve, byte) in [
        (bn254.to_vec(), PairingCurve::Bn254, 0x11),
        (bls12381.to_vec(), PairingCurve::Bls12381, 0x22),
    ] {
        let configuration = configured(&assignments);
        let records = configuration
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .expect("the Evm record map exists");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records.get(&curve),
            Some(&CanonicalFieldValue::FixedBytes20([byte; 20]))
        );
    }
    let assignments = [bn254, bls12381].concat();
    let configuration = configured(&assignments);
    let records = configuration
        .deployment_records
        .get(&ContractSuiteIdentifier::Evm)
        .expect("the Evm record map exists");
    assert_eq!(records.len(), 2);
    assert_eq!(
        records.get(&PairingCurve::Bn254),
        Some(&CanonicalFieldValue::FixedBytes20([0x11; 20]))
    );
    assert_eq!(
        records.get(&PairingCurve::Bls12381),
        Some(&CanonicalFieldValue::FixedBytes20([0x22; 20]))
    );
    // the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them
}

/// Contract: own entry `the_first_refusal_is_returned_in_the_stated_order` —
///   with refusals in two consecutive steps, the earlier step's refusal returns.
/// Arrange: each consecutive pair from `Layers` through report adjustment.
/// Act:     `config` through the crate root, once per pair.
/// Assert:  each result is `Err` of the earlier step's variant.
/// Boundary: the public call `config` and the real composed functions
///   `layers`, `admit_selections`, `admit_statements`, `admit_generate` with
///   `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and
///   `ReportText::try_new`.
/// Mocked:  none.
#[test]
fn the_first_refusal_is_returned_in_the_stated_order() {
    // Arrange / Act / Assert
    let result = config(
        &real_deps(),
        ConfigParams {
            arguments: vec![
                OsString::from("harness-crypto"),
                OsString::from("--unknown-flag"),
                OsString::from("--set"),
                OsString::from("selections.kem=\"mock\""),
            ],
        },
        shipped_payload(),
    );
    assert!(matches!(
        result,
        Err(ConfigErrorReturn::Layers(
            harness_crypto::LayersErrorReturn::Arguments(_)
        ))
    ));
    assert!(matches!(
        run_config(&[
            "selections.kem=\"mock\"".to_string(),
            "deployment_records.evm.bn254.kind=\"unknown\"".to_string(),
            "deployment_records.evm.bn254.value=\"0x00\"".to_string(),
        ]),
        Err(ConfigErrorReturn::Selections(
            AdmitSelectionsErrorReturn::Kem { .. }
        ))
    ));
    assert!(matches!(
        run_config(&[
            "deployment_records.evm.bn254.kind=\"unknown\"".to_string(),
            "deployment_records.evm.bn254.value=\"0x00\"".to_string(),
            "selections.generate=\"unknown\"".to_string(),
        ]),
        Err(ConfigErrorReturn::Statements(
            AdmitStatementsErrorReturn::DeploymentRecord { .. }
        ))
    ));
    assert!(matches!(
        run_config(&[
            "selections.generate=\"unknown\"".to_string(),
            "output.destinations=[]".to_string(),
        ]),
        Err(ConfigErrorReturn::Generate(
            AdmitGenerateErrorReturn::Generate { .. }
        ))
    ));
    assert!(matches!(
        run_config(&[
            "output.destinations=[]".to_string(),
            "benchmark.iterations=0".to_string(),
        ]),
        Err(ConfigErrorReturn::Output(
            AdmitOutputErrorReturn::OutputDestinationsEmpty
        ))
    ));
    assert!(matches!(
        run_config(&[
            "benchmark.iterations=0".to_string(),
            "measurement.iterations=0".to_string(),
        ]),
        Err(ConfigErrorReturn::BenchmarkIterations)
    ));
    assert!(matches!(
        run_config(&[
            "measurement.iterations=0".to_string(),
            "report.piece_group_size=0".to_string(),
        ]),
        Err(ConfigErrorReturn::MeasurementIterations)
    ));
    assert!(matches!(
        run_config(&[
            "report.piece_group_size=0".to_string(),
            "report.adjustment.piece_group_size=0".to_string(),
        ]),
        Err(ConfigErrorReturn::ReportPieceGroupSize)
    ));
    // the_first_refusal_is_returned_in_the_stated_order
}

/// Contract: carried entry `layered_sources_merge_in_command_line_order` —
///   `config` hands the command line unchanged to `layers`, so the value of
///   the last layer naming a key is the value every admission reads.
/// Arrange: a real temporary file and a flag over `selections.identity_scope`
///   in both command-line orders.
/// Act:     `config` through the crate root, once per order.
/// Assert:  the admitted scope and identity shape are those of the last layer.
/// Boundary: the public call `config`; route `layers`, then
///   `admit_selections`, `admit_statements`, `admit_generate`, and
///   `admit_output` over the merged document, then `config`.
/// Mocked:  the filesystem is a real directory beneath the operating
///   system's temporary directory; nothing else.
#[test]
fn layered_sources_merge_in_command_line_order() {
    // Arrange
    let directory = file_directory();
    let file = directory.join("layered.toml");
    fs::write(
        &file,
        format!(
            "selections.identity_scope = {}\n",
            quoted(IdentityScope::Asset.name())
        ),
    )
    .expect("the file is written");
    let path = file.into_os_string();
    let assignment = OsString::from(format!(
        "selections.identity_scope={}",
        quoted(IdentityScope::Entitlement.name())
    ));
    let program = OsString::from("harness-crypto");
    let config_flag = OsString::from("--config");
    let set_flag = OsString::from("--set");

    // Act / Assert
    for (arguments, asset) in [
        (
            vec![
                program.clone(),
                config_flag.clone(),
                path.clone(),
                set_flag.clone(),
                assignment.clone(),
            ],
            false,
        ),
        (
            vec![
                program.clone(),
                set_flag.clone(),
                assignment.clone(),
                config_flag.clone(),
                path.clone(),
            ],
            true,
        ),
    ] {
        let configuration = config(&real_deps(), ConfigParams { arguments }, shipped_payload())
            .expect("the layered sources configure")
            .configuration;
        assert_eq!(
            configuration.selections.kem.scope,
            if asset {
                IdentityScope::Asset
            } else {
                IdentityScope::Entitlement
            }
        );
        assert_eq!(
            matches!(
                configuration.identities.proof,
                AdmittedIdentity::Asset { .. }
            ),
            asset
        );
    }
    // layered_sources_merge_in_command_line_order
}

/// Contract: carried entry `every_member_of_every_declared_set_is_admitted_by_its_own_name`
///   — every real member named by canonical `name()` reaches the configuration
///   unchanged, lists in the order the document holds.
/// Arrange: each real member of every declared set through `--set`, list keys
///   absent and in declared and reverse order.
/// Act:     `config` through the crate root, once per member or order.
/// Assert:  the corresponding admitted selection or list equals the expected member value.
/// Boundary: the public call `config`; route `layers`, `admit_selections`,
///   `member_named`, then `config`.
/// Mocked:  none.
#[test]
fn every_member_of_every_declared_set_is_admitted_by_its_own_name() {
    // Arrange / Act / Assert — scalar selections.
    for member in RANDOM_SOURCE_KINDS {
        let configuration = configured(&[format!(
            "selections.random_source={}",
            quoted(member.name())
        )]);
        assert_eq!(configuration.selections.random_source, *member);
    }
    for member in HASH_TO_SCALAR_CONCRETES {
        let configuration = configured(&[format!(
            "selections.hash_to_scalar={}",
            quoted(member.name())
        )]);
        assert_eq!(configuration.selections.hash_to_scalar.concrete, *member);
    }
    for member in DECLARED_CHAIN_MEMBERS {
        let configuration = configured(&[format!("selections.chain={}", quoted(member.name()))]);
        assert_eq!(configuration.selections.chain.identifier, *member);
        assert_eq!(
            configuration.selections.chain.selection,
            build_chain_selection(*member, ChainSelectionOverrides::default())
        );
    }
    for member in VERIFIER_CONCRETES {
        let configuration = configured(&[format!("selections.verifier={}", quoted(member.name()))]);
        let expected = build_admitted_selections(AdmittedSelectionsOverrides {
            verifier: Some(build_admitted_verifier(AdmittedVerifierOverrides {
                identifier: Some(*member),
                ..Default::default()
            })),
            ..Default::default()
        });
        assert_eq!(configuration.selections, expected);
    }
    for member in CHAIN_FORMS_CONCRETES {
        let configuration =
            configured(&[format!("selections.chain_forms={}", quoted(member.name()))]);
        assert_eq!(configuration.selections.chain_forms.concrete, *member);
    }
    for member in CHAIN_FORMS_IDENTIFIERS {
        let configuration = configured(&[format!(
            "selections.chain_forms_identifier={}",
            quoted(member.name())
        )]);
        assert_eq!(configuration.selections.chain_forms.identifier, *member);
    }
    for member in IDENTITY_SCOPES {
        let configuration = configured(&[format!(
            "selections.identity_scope={}",
            quoted(member.name())
        )]);
        assert_eq!(configuration.selections.kem.scope, *member);
    }
    for member in ENVELOPE_ALGEBRAS {
        let configuration = configured(&[format!(
            "selections.envelope_algebra={}",
            quoted(member.name())
        )]);
        assert_eq!(configuration.selections.key_agreement.algebra, *member);
        assert_eq!(configuration.selections.delivery_proof.algebra, *member);
    }
    for member in KEM_CONCRETES {
        let configuration = configured(&[format!("selections.kem={}", quoted(member.name()))]);
        assert_eq!(configuration.selections.kem.concrete, *member);
    }
    for member in KEY_AGREEMENT_CONCRETES {
        let configuration = configured(&[format!(
            "selections.key_agreement={}",
            quoted(member.name())
        )]);
        assert_eq!(configuration.selections.key_agreement.concrete, *member);
    }
    for member in DELIVERY_PROOF_CONCRETES {
        let configuration = configured(&[format!(
            "selections.delivery_proof={}",
            quoted(member.name())
        )]);
        assert_eq!(configuration.selections.delivery_proof.concrete, *member);
    }
    for member in DELIVERY_STATEMENT_VERSION_IDENTIFIERS {
        let configuration = configured(&[format!(
            "selections.delivery_statement_version={}",
            quoted(member.name())
        )]);
        assert_eq!(
            configuration.selections.delivery_proof.statement_version,
            *member
        );
    }

    // Arrange / Act / Assert — absent and ordered lists.
    let configuration = configured(&[]);
    assert_eq!(
        configuration.selections.pairing_concretes,
        PAIRING_CONCRETES.to_vec()
    );
    assert_eq!(
        configuration.selections.target_group_encodings,
        TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec()
    );
    assert_eq!(
        configuration.selections.encodings,
        ENCODING_CONCRETES
            .iter()
            .copied()
            .map(|concrete| {
                build_admitted_encoding(AdmittedEncodingOverrides {
                    concrete: Some(concrete),
                })
            })
            .collect::<Vec<_>>()
    );
    for reverse in [false, true] {
        let mut indices = (0..PAIRING_CONCRETES.len()).collect::<Vec<_>>();
        if reverse {
            indices.reverse();
        }
        let names = indices
            .iter()
            .map(|index| PAIRING_CONCRETES[*index].name().to_string())
            .collect::<Vec<_>>();
        let configuration = configured(&[format!(
            "selections.pairing_concretes={}",
            strings_array(&names)
        )]);
        assert_eq!(
            configuration.selections.pairing_concretes,
            indices
                .iter()
                .map(|index| PAIRING_CONCRETES[*index])
                .collect::<Vec<_>>()
        );

        let mut indices = (0..TARGET_GROUP_ENCODING_IDENTIFIERS.len()).collect::<Vec<_>>();
        if reverse {
            indices.reverse();
        }
        let names = indices
            .iter()
            .map(|index| TARGET_GROUP_ENCODING_IDENTIFIERS[*index].name().to_string())
            .collect::<Vec<_>>();
        let configuration = configured(&[format!(
            "selections.target_group_encodings={}",
            strings_array(&names)
        )]);
        assert_eq!(
            configuration.selections.target_group_encodings,
            indices
                .iter()
                .map(|index| TARGET_GROUP_ENCODING_IDENTIFIERS[*index])
                .collect::<Vec<_>>()
        );

        let mut indices = (0..ENCODING_CONCRETES.len()).collect::<Vec<_>>();
        if reverse {
            indices.reverse();
        }
        let names = indices
            .iter()
            .map(|index| ENCODING_CONCRETES[*index].name().to_string())
            .collect::<Vec<_>>();
        let configuration =
            configured(&[format!("selections.encodings={}", strings_array(&names))]);
        assert_eq!(
            configuration.selections.encodings,
            indices
                .iter()
                .map(|index| {
                    build_admitted_encoding(AdmittedEncodingOverrides {
                        concrete: Some(ENCODING_CONCRETES[*index]),
                    })
                })
                .collect::<Vec<_>>()
        );
    }
    // every_member_of_every_declared_set_is_admitted_by_its_own_name
}

/// Contract: carried entry `a_mock_selections_name_is_never_admitted` — the
///   canonical `mock` spelling is refused by each family's unknown-text variant
///   and reaches the caller inside `ConfigErrorReturn::Selections`.
/// Arrange: canonical `mock` in every scalar selection and in each list.
/// Act:     `config` through the crate root, once per family.
/// Assert:  each result equals the complete independently constructed nested error.
/// Boundary: the public call `config`; route `layers`, `admit_selections`,
///   `member_named`, then `config`.
/// Mocked:  none.
#[test]
fn a_mock_selections_name_is_never_admitted() {
    // Arrange / Act / Assert
    for (field, error) in [
        (
            "random_source",
            AdmitSelectionsErrorReturn::RandomSource {
                text: "mock".to_string(),
            },
        ),
        (
            "hash_to_scalar",
            AdmitSelectionsErrorReturn::HashToScalar {
                text: "mock".to_string(),
            },
        ),
        (
            "chain",
            AdmitSelectionsErrorReturn::Chain {
                text: "mock".to_string(),
            },
        ),
        (
            "verifier",
            AdmitSelectionsErrorReturn::Verifier {
                text: "mock".to_string(),
            },
        ),
        (
            "chain_forms",
            AdmitSelectionsErrorReturn::ChainForms {
                text: "mock".to_string(),
            },
        ),
        (
            "chain_forms_identifier",
            AdmitSelectionsErrorReturn::ChainFormsIdentifier {
                text: "mock".to_string(),
            },
        ),
        (
            "identity_scope",
            AdmitSelectionsErrorReturn::IdentityScope {
                text: "mock".to_string(),
            },
        ),
        (
            "envelope_algebra",
            AdmitSelectionsErrorReturn::EnvelopeAlgebra {
                text: "mock".to_string(),
            },
        ),
        (
            "kem",
            AdmitSelectionsErrorReturn::Kem {
                text: "mock".to_string(),
            },
        ),
        (
            "key_agreement",
            AdmitSelectionsErrorReturn::KeyAgreement {
                text: "mock".to_string(),
            },
        ),
        (
            "delivery_proof",
            AdmitSelectionsErrorReturn::DeliveryProof {
                text: "mock".to_string(),
            },
        ),
        (
            "delivery_statement_version",
            AdmitSelectionsErrorReturn::DeliveryStatementVersion {
                text: "mock".to_string(),
            },
        ),
    ] {
        assert_eq!(
            selections_error(run_config(&[format!("selections.{field}=\"mock\"")])),
            error
        );
    }
    for (field, error) in [
        (
            "pairing_concretes",
            AdmitSelectionsErrorReturn::PairingConcretes {
                index: 0,
                text: "mock".to_string(),
            },
        ),
        (
            "target_group_encodings",
            AdmitSelectionsErrorReturn::TargetGroupEncodings {
                index: 0,
                text: "mock".to_string(),
            },
        ),
        (
            "encodings",
            AdmitSelectionsErrorReturn::Encodings {
                index: 0,
                text: "mock".to_string(),
            },
        ),
    ] {
        assert_eq!(
            selections_error(run_config(&[format!("selections.{field}=[\"mock\"]")])),
            error
        );
    }
    // a_mock_selections_name_is_never_admitted
}

/// Contract: carried entry `every_declared_kind_admits_its_value_text_to_its_own_variant`
///   — every canonical field kind's value text reaches the typed deployment
///   record and statement field as that kind's variant.
/// Arrange: each member of `CANONICAL_FIELD_KINDS`, its representative text in
///   the `Evm`/`bn254` deployment record and mint `source_entitlement`.
/// Act:     `config` through the crate root, once per kind.
/// Assert:  both admitted values equal the expected variant.
/// Boundary: the public call `config`; route `layers`, `admit_selections`,
///   `admit_statements`, `kind_named`, `canonical_value`, typed key admission
///   through `CONTRACT_SUITE_IDENTIFIERS` and `PAIRING_CURVES`, and the
///   constructors, then `config`.
/// Mocked:  none.
#[test]
fn every_declared_kind_admits_its_value_text_to_its_own_variant() {
    // Arrange / Act / Assert
    for kind in CANONICAL_FIELD_KINDS {
        let (text, variant) = representative_canonical_value(*kind);
        let kind_name = kind.name();
        let value = quoted(&text);
        let configuration = configured(&[
            format!("deployment_records.evm.bn254.kind={}", quoted(kind_name)),
            format!("deployment_records.evm.bn254.value={value}"),
            format!(
                "statements.mint.source_entitlement.kind={}",
                quoted(kind_name)
            ),
            format!("statements.mint.source_entitlement.value={value}"),
        ]);
        assert_eq!(
            configuration
                .deployment_records
                .get(&ContractSuiteIdentifier::Evm)
                .and_then(|records| records.get(&PairingCurve::Bn254)),
            Some(&variant)
        );
        assert_eq!(configuration.statements.mint.source_entitlement, variant);
    }
    // every_declared_kind_admits_its_value_text_to_its_own_variant
}

/// Contract: carried entry `a_kind_outside_the_declared_sets_is_never_admitted`
///   — an unknown canonical-value kind in a deployment record returns the
///   complete typed-key `DeploymentRecord` refusal.
/// Arrange: kind texts `unknown` and `FIXED_BYTES20` under `Evm`/`bn254`.
/// Act:     `config` through the crate root, once per text.
/// Assert:  each result equals the complete nested `UnknownKind` error.
/// Boundary: the public call `config`; route `layers`, `admit_selections`,
///   `admit_statements`, `kind_named`, `canonical_value`, typed key admission
///   through `CONTRACT_SUITE_IDENTIFIERS` and `PAIRING_CURVES`, and the
///   constructors, then `config`.
/// Mocked:  none.
#[test]
fn a_kind_outside_the_declared_sets_is_never_admitted() {
    // Arrange / Act / Assert
    for text in ["unknown", "FIXED_BYTES20"] {
        assert_eq!(
            statements_error(run_config(&[
                format!("deployment_records.evm.bn254.kind={}", quoted(text)),
                "deployment_records.evm.bn254.value=\"0x\"".to_string(),
            ])),
            AdmitStatementsErrorReturn::DeploymentRecord {
                suite: ContractSuiteIdentifier::Evm,
                curve: PairingCurve::Bn254,
                refusal: CanonicalValueRefusal::UnknownKind {
                    text: text.to_string()
                }
            }
        );
    }
    // a_kind_outside_the_declared_sets_is_never_admitted
}

/// Contract: carried entry `identities_are_admitted_under_the_scope_the_payload_names`
///   — asset scope produces root identities and entitlement scope canonical
///   byte identities, the mapping in document order.
/// Arrange: asset scope with two ordered 32-byte mapping entries and an empty
///   mapping; entitlement scope with differing lengths and the empty string.
/// Act:     `config` through the crate root, once per case.
/// Assert:  the admitted identities equal the independently built variants.
/// Boundary: the public call `config`; route `layers`, `admit_selections`,
///   `admit_statements`, `kind_named`, `canonical_value`, typed key admission
///   through `CONTRACT_SUITE_IDENTIFIERS` and `PAIRING_CURVES`, and the
///   constructors, then `config`.
/// Mocked:  none.
#[test]
fn identities_are_admitted_under_the_scope_the_payload_names() {
    // Arrange / Act / Assert — asset identities in order.
    let configuration = configured(&[
        format!(
            "selections.identity_scope={}",
            quoted(IdentityScope::Asset.name())
        ),
        format!("identities.proof=\"0x{}\"", "71".repeat(32)),
        format!(
            "identities.mapping=[\"0x{}\",\"0x{}\"]",
            "72".repeat(32),
            "73".repeat(32)
        ),
    ]);
    assert_eq!(
        configuration.identities,
        build_admitted_identities(AdmittedIdentitiesOverrides {
            proof: Some(AdmittedIdentity::Asset {
                root: build_root(RootConstructorParamsOverrides {
                    bytes: Some([0x71; 32]),
                }),
            }),
            mapping: Some(vec![
                AdmittedIdentity::Asset {
                    root: build_root(RootConstructorParamsOverrides {
                        bytes: Some([0x72; 32]),
                    }),
                },
                AdmittedIdentity::Asset {
                    root: build_root(RootConstructorParamsOverrides {
                        bytes: Some([0x73; 32]),
                    }),
                },
            ]),
        })
    );

    // Arrange / Act / Assert — asset empty mapping.
    let configuration = configured(&[
        format!(
            "selections.identity_scope={}",
            quoted(IdentityScope::Asset.name())
        ),
        format!("identities.proof=\"0x{}\"", "71".repeat(32)),
        "identities.mapping=[]".to_string(),
    ]);
    assert!(configuration.identities.mapping.is_empty());

    // Arrange / Act / Assert — entitlement differing lengths.
    let configuration = configured(&[
        "identities.proof=\"0xaa01\"".to_string(),
        "identities.mapping=[\"0x0102\",\"0x\"]".to_string(),
    ]);
    assert_eq!(
        configuration.identities,
        build_admitted_identities(AdmittedIdentitiesOverrides {
            proof: Some(AdmittedIdentity::Entitlement {
                canonical: vec![0xaa, 0x01],
            }),
            mapping: Some(vec![
                AdmittedIdentity::Entitlement {
                    canonical: vec![0x01, 0x02],
                },
                AdmittedIdentity::Entitlement { canonical: vec![] },
            ]),
        })
    );
    // identities_are_admitted_under_the_scope_the_payload_names
}

/// Contract: carried entry `each_deployment_record_is_admitted_beneath_its_own_admitted_keys`
///   — records named by canonical suite and curve keys reach the typed map
///   beneath those keys; unknown keys are refused with the text.
/// Arrange: canonical `name()` keys for every declared suite and curve, the
///   shipped empty map, and unknown outer and inner keys.
/// Act:     `config` through the crate root, once per case.
/// Assert:  the typed map equals the independently expected values and the
///   unknown-key errors are complete.
/// Boundary: the public call `config`; route `layers`, `admit_selections`,
///   `admit_statements`, `kind_named`, `canonical_value`, typed key admission
///   through `CONTRACT_SUITE_IDENTIFIERS` and `PAIRING_CURVES`, and the
///   constructors, then `config`.
/// Mocked:  none.
#[test]
fn each_deployment_record_is_admitted_beneath_its_own_admitted_keys() {
    // Arrange — canonical keys for every suite and curve.
    let mut assignments = Vec::new();
    let mut expected = BTreeMap::new();
    for (suite_index, suite) in harness_crypto::CONTRACT_SUITE_IDENTIFIERS
        .iter()
        .enumerate()
    {
        let mut suite_expected = BTreeMap::new();
        for (curve_index, curve) in PAIRING_CURVES.iter().enumerate() {
            let byte = u8::try_from(suite_index * PAIRING_CURVES.len() + curve_index + 1)
                .expect("the generated byte fits");
            assignments.extend(fixed_bytes20_record_assignments(*suite, *curve, byte));
            suite_expected.insert(*curve, CanonicalFieldValue::FixedBytes20([byte; 20]));
        }
        expected.insert(*suite, suite_expected);
    }

    // Act / Assert — every record beneath its typed keys.
    let configuration = configured(&assignments);
    assert_eq!(configuration.deployment_records, expected);

    // Arrange / Act / Assert — the shipped empty map.
    assert!(configured(&[]).deployment_records.is_empty());

    // Arrange / Act / Assert — unknown keys.
    assert_eq!(
        statements_error(run_config(&[
            "deployment_records.other_suite.bn254.kind=\"fixed_bytes20\"".to_string(),
            "deployment_records.other_suite.bn254.value=\"0x00\"".to_string(),
        ])),
        AdmitStatementsErrorReturn::DeploymentSuite {
            text: "other_suite".to_string()
        }
    );
    assert_eq!(
        statements_error(run_config(&[
            "deployment_records.evm.curve_z.kind=\"fixed_bytes20\"".to_string(),
            "deployment_records.evm.curve_z.value=\"0x00\"".to_string(),
        ])),
        AdmitStatementsErrorReturn::DeploymentCurve {
            suite: ContractSuiteIdentifier::Evm,
            text: "curve_z".to_string()
        }
    );
    // each_deployment_record_is_admitted_beneath_its_own_admitted_keys
}

/// Contract: carried entry `a_malformed_deployment_record_is_refused_with_its_admitted_keys`
///   — an unknown kind beneath each real curve returns `DeploymentRecord`
///   carrying that typed curve and the complete `UnknownKind` refusal.
/// Arrange: each real `PairingCurve` key with kind `unknown`.
/// Act:     `config` through the crate root, once per curve.
/// Assert:  each result equals the complete nested typed-key error.
/// Boundary: the public call `config`; route `layers`, `admit_selections`,
///   `admit_statements`, `kind_named`, `canonical_value`, typed key admission
///   through `CONTRACT_SUITE_IDENTIFIERS` and `PAIRING_CURVES`, and the
///   constructors, then `config`.
/// Mocked:  none.
#[test]
fn a_malformed_deployment_record_is_refused_with_its_admitted_keys() {
    // Arrange / Act / Assert
    for curve in PAIRING_CURVES {
        assert_eq!(
            statements_error(run_config(&[
                format!("deployment_records.evm.{}.kind=\"unknown\"", curve.name()),
                format!("deployment_records.evm.{}.value=\"0x\"", curve.name()),
            ])),
            AdmitStatementsErrorReturn::DeploymentRecord {
                suite: ContractSuiteIdentifier::Evm,
                curve: *curve,
                refusal: CanonicalValueRefusal::UnknownKind {
                    text: "unknown".to_string()
                }
            }
        );
    }
    // a_malformed_deployment_record_is_refused_with_its_admitted_keys
}

/// Contract: carried entry `every_declared_kind_is_admitted_to_its_own_configuration`
///   — every declared generate kind reaches the configuration as its own
///   `VectorKindConfiguration` with the document's quantities, beside the
///   member's default selection.
/// Arrange: each generate concrete and each vector kind with count `2`,
///   terms `4`, and message length `32` supplied by canonical `name()` keys.
/// Act:     `config` through the crate root, once per member and kind.
/// Assert:  the kind's entry in `generate.kinds` holds the independently
///   built quantities and the selection and identifier equal the member.
/// Boundary: the public call `config`; route `layers`, `admit_generate` with
///   `ADMIT_GENERATE_DEPS`, `member_named`, `admit_generate_selection`,
///   `VectorKind` admission over `VECTOR_KINDS`, `VectorCount::try_new`, and
///   `MsmTermCount::try_new`, then `config`.
/// Mocked:  none.
#[test]
fn every_declared_kind_is_admitted_to_its_own_configuration() {
    // Arrange / Act / Assert
    for member in GENERATE_CONCRETES {
        for kind in VECTOR_KINDS {
            let configuration = configured(&[
                format!("selections.generate={}", quoted(member.name())),
                format!(
                    "generate.kinds={{{}={{count=2,terms=4,message_length=32}}}}",
                    kind.name()
                ),
            ]);
            let expected_quantities = build_vector_kind_quantities(VectorKindQuantitiesOverrides {
                count: Some(Some(build_vector_count(
                    VectorCountConstructorParamsOverrides { count: Some(2) },
                ))),
                terms: Some(Some(build_msm_term_count(
                    MsmTermCountConstructorParamsOverrides { count: Some(4) },
                ))),
                message_length: Some(Some(32)),
            });
            let expected = build_vector_kind_configuration(VectorKindConfigurationOverrides {
                kind: Some(*kind),
                quantities: Some(expected_quantities),
            });
            let actual = configuration
                .generate
                .kinds
                .iter()
                .find(|configuration| configuration.kind == *kind)
                .expect("the declared kind is admitted");
            assert_eq!(actual, &expected);
            assert_eq!(
                configuration.generate.concrete,
                build_generate_concrete(*member, Default::default())
            );
            assert_eq!(configuration.generate.identifier, *member);
        }
    }
    // every_declared_kind_is_admitted_to_its_own_configuration
}

/// Contract: carried entry `an_undeclared_name_is_never_admitted` — canonical
///   mock generate text and an unknown kind key are refused with their text.
/// Arrange: selection `mock` and kind key `unknown`.
/// Act:     `config` through the crate root, once per case.
/// Assert:  each result equals the complete nested `Generate` or `Kind` error.
/// Boundary: the public call `config`; route `layers`, `admit_generate` with
///   `ADMIT_GENERATE_DEPS`, `member_named`, `admit_generate_selection`,
///   `VectorKind` admission over `VECTOR_KINDS`, `VectorCount::try_new`, and
///   `MsmTermCount::try_new`, then `config`.
/// Mocked:  none.
#[test]
fn an_undeclared_name_is_never_admitted() {
    // Arrange / Act / Assert
    assert_eq!(
        generate_error(run_config(&["selections.generate=\"mock\"".to_string()])),
        AdmitGenerateErrorReturn::Generate {
            text: "mock".to_string()
        }
    );
    assert_eq!(
        generate_error(run_config(&[
            "generate.kinds={unknown={count=2}}".to_string()
        ])),
        AdmitGenerateErrorReturn::Kind {
            text: "unknown".to_string()
        }
    );
    // an_undeclared_name_is_never_admitted
}

/// Contract: carried entry `every_declared_destination_kind_is_admitted_to_its_own_variant`
///   — each destination kind reaches output and report destinations as its
///   own variant, file carrying each list's path.
/// Arrange: each member of `DESTINATION_KINDS` in both destination lists,
///   distinct file paths.
/// Act:     `config` through the crate root, once per member.
/// Assert:  both admitted lists equal the independently expected destination.
/// Boundary: the public call `config`; route `layers`, `admit_output`, then `config`.
/// Mocked:  none.
#[test]
fn every_declared_destination_kind_is_admitted_to_its_own_variant() {
    // Arrange / Act / Assert
    for member in DESTINATION_KINDS {
        let kind = quoted(member.name());
        let (output_entry, report_entry, expected_output, expected_report) = match member {
            DestinationKind::StandardOutput => (
                format!("{{kind={kind}}}"),
                format!("{{kind={kind}}}"),
                OutputDestination::StandardOutput,
                ReportDestination::StandardOutput,
            ),
            DestinationKind::File => (
                format!("{{kind={kind},path=\"outcome.txt\"}}"),
                format!("{{kind={kind},path=\"report.json\"}}"),
                OutputDestination::File {
                    path: PathBuf::from("outcome.txt"),
                },
                ReportDestination::File {
                    path: PathBuf::from("report.json"),
                },
            ),
        };
        let configuration = configured(&[
            format!("output.destinations=[{output_entry}]"),
            format!("report.destinations=[{report_entry}]"),
        ]);
        assert_eq!(configuration.output.destinations, vec![expected_output]);
        assert_eq!(
            configuration.output.report_destinations,
            vec![expected_report]
        );
    }
    // every_declared_destination_kind_is_admitted_to_its_own_variant
}

/// Contract: carried entry `a_destination_list_keeps_the_order_the_document_holds`
///   — both destination lists keep the document's entry order, each file with
///   its own path.
/// Arrange: every destination kind in declared order and reverse order in both lists.
/// Act:     `config` through the crate root, once per order.
/// Assert:  both admitted lists equal the expected destinations in order.
/// Boundary: the public call `config`; route `layers`, `admit_output`, then `config`.
/// Mocked:  none.
#[test]
fn a_destination_list_keeps_the_order_the_document_holds() {
    // Arrange / Act / Assert
    for reverse in [false, true] {
        let mut order = DESTINATION_KINDS.to_vec();
        if reverse {
            order.reverse();
        }
        let entry = |member: &DestinationKind, prefix: &str, index: usize| {
            let kind = quoted(member.name());
            match member {
                DestinationKind::StandardOutput => format!("{{kind={kind}}}"),
                DestinationKind::File => format!("{{kind={kind},path=\"{prefix}-{index}\"}}"),
            }
        };
        let output_entries = order
            .iter()
            .enumerate()
            .map(|(index, member)| entry(member, "output", index))
            .collect::<Vec<_>>()
            .join(",");
        let report_entries = order
            .iter()
            .enumerate()
            .map(|(index, member)| entry(member, "report", index))
            .collect::<Vec<_>>()
            .join(",");
        let configuration = configured(&[
            format!("output.destinations=[{output_entries}]"),
            format!("report.destinations=[{report_entries}]"),
        ]);
        let expected_output = order
            .iter()
            .enumerate()
            .map(|(index, member)| match member {
                DestinationKind::StandardOutput => OutputDestination::StandardOutput,
                DestinationKind::File => OutputDestination::File {
                    path: PathBuf::from(format!("output-{index}")),
                },
            })
            .collect::<Vec<_>>();
        let expected_report = order
            .iter()
            .enumerate()
            .map(|(index, member)| match member {
                DestinationKind::StandardOutput => ReportDestination::StandardOutput,
                DestinationKind::File => ReportDestination::File {
                    path: PathBuf::from(format!("report-{index}")),
                },
            })
            .collect::<Vec<_>>();
        assert_eq!(configuration.output.destinations, expected_output);
        assert_eq!(configuration.output.report_destinations, expected_report);
    }
    // a_destination_list_keeps_the_order_the_document_holds
}

/// Contract: carried entry `an_unadmissible_destination_list_is_never_admitted`
///   — an empty list, unknown kind, or file without a path in either list is
///   refused with the list variant, index, and text where applicable.
/// Arrange: the three refusals for the output list and the report list in turn.
/// Act:     `config` through the crate root, once per payload.
/// Assert:  each result equals the complete nested output error.
/// Boundary: the public call `config`; route `layers`, `admit_output`, then `config`.
/// Mocked:  none.
#[test]
fn an_unadmissible_destination_list_is_never_admitted() {
    // Arrange / Act / Assert — output list.
    assert_eq!(
        output_error(run_config(&["output.destinations=[]".to_string()])),
        AdmitOutputErrorReturn::OutputDestinationsEmpty
    );
    assert_eq!(
        output_error(run_config(&[
            "output.destinations=[{kind=\"unknown\"}]".to_string()
        ])),
        AdmitOutputErrorReturn::OutputDestinationKind {
            index: 0,
            text: "unknown".to_string()
        }
    );
    assert_eq!(
        output_error(run_config(&[format!(
            "output.destinations=[{{kind={}}}]",
            quoted(DestinationKind::File.name())
        )])),
        AdmitOutputErrorReturn::OutputDestinationPath { index: 0 }
    );

    // Arrange / Act / Assert — report list.
    assert_eq!(
        output_error(run_config(&["report.destinations=[]".to_string()])),
        AdmitOutputErrorReturn::ReportDestinationsEmpty
    );
    assert_eq!(
        output_error(run_config(&[
            "report.destinations=[{kind=\"unknown\"}]".to_string()
        ])),
        AdmitOutputErrorReturn::ReportDestinationKind {
            index: 0,
            text: "unknown".to_string()
        }
    );
    assert_eq!(
        output_error(run_config(&[format!(
            "report.destinations=[{{kind={}}}]",
            quoted(DestinationKind::File.name())
        )])),
        AdmitOutputErrorReturn::ReportDestinationPath { index: 0 }
    );
    // an_unadmissible_destination_list_is_never_admitted
}

// Public-surface enumeration — every own and carried entry and the block that proves it:
//   the_shipped_defaults_configure_the_harness → the_shipped_defaults_configure_the_harness
//   a_file_and_a_flag_each_replace_a_shipped_default → a_file_and_a_flag_each_replace_a_shipped_default
//   an_unadmissible_value_is_refused_by_the_function_that_admits_it → an_unadmissible_value_is_refused_by_the_function_that_admits_it
//   a_value_this_function_admits_is_refused_with_its_own_variant → a_value_this_function_admits_is_refused_with_its_own_variant
//   the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them → the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them
//   the_first_refusal_is_returned_in_the_stated_order → the_first_refusal_is_returned_in_the_stated_order
//   layered_sources_merge_in_command_line_order → layered_sources_merge_in_command_line_order
//   every_member_of_every_declared_set_is_admitted_by_its_own_name → every_member_of_every_declared_set_is_admitted_by_its_own_name
//   a_mock_selections_name_is_never_admitted → a_mock_selections_name_is_never_admitted
//   every_declared_kind_admits_its_value_text_to_its_own_variant → every_declared_kind_admits_its_value_text_to_its_own_variant
//   a_kind_outside_the_declared_sets_is_never_admitted → a_kind_outside_the_declared_sets_is_never_admitted
//   identities_are_admitted_under_the_scope_the_payload_names → identities_are_admitted_under_the_scope_the_payload_names
//   each_deployment_record_is_admitted_beneath_its_own_admitted_keys → each_deployment_record_is_admitted_beneath_its_own_admitted_keys
//   a_malformed_deployment_record_is_refused_with_its_admitted_keys → a_malformed_deployment_record_is_refused_with_its_admitted_keys
//   every_declared_kind_is_admitted_to_its_own_configuration → every_declared_kind_is_admitted_to_its_own_configuration
//   an_undeclared_name_is_never_admitted → an_undeclared_name_is_never_admitted
//   every_declared_destination_kind_is_admitted_to_its_own_variant → every_declared_destination_kind_is_admitted_to_its_own_variant
//   a_destination_list_keeps_the_order_the_document_holds → a_destination_list_keeps_the_order_the_document_holds
//   an_unadmissible_destination_list_is_never_admitted → an_unadmissible_destination_list_is_never_admitted
