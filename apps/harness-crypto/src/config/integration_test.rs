#![allow(clippy::expect_used)]

use core::num::NonZeroU32;
use std::env::temp_dir;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS,
    build_chain_selection,
};
use chain_forms::{CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS};
use encoding::{CanonicalFieldValue, ENCODING_CONCRETES};
use envelope::{ENVELOPE_ALGEBRAS, KEY_AGREEMENT_CONCRETES};
use hash_to_scalar::HASH_TO_SCALAR_CONCRETES;
use kem::{IDENTITY_SCOPES, IdentityScope, KEM_CONCRETES};
use pairing::{PAIRING_CONCRETES, PairingCurve, TARGET_GROUP_ENCODING_IDENTIFIERS};
use proof::{DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_IDENTIFIERS};
use random::RANDOM_SOURCE_KINDS;

use super::admit_generate::provides::{AdmitGenerateErrorReturn, admit_generate};
use super::admit_output::provides::{AdmitOutputErrorReturn, OutputDestination, admit_output};
use super::admit_selections::provides::{
    AdmitSelectionsErrorReturn, AdmittedChain, AdmittedChainForms, AdmittedDeliveryProof,
    AdmittedEncoding, AdmittedHashToScalar, AdmittedKem, AdmittedKeyAgreement, AdmittedSelections,
    AdmittedVerifier, admit_selections,
};
use super::admit_statements::provides::{
    AdmitStatementsErrorReturn, AdmittedIdentity, CanonicalValueRefusal, admit_statements,
};
use super::config;
use super::interface::{
    ConfigDeps, ConfigErrorReturn, ConfigParams, ConfigPayload, HarnessConfiguration,
    MeasurementSettings, ReportSettings, SHIPPED_DEFAULTS,
};
use super::layers::provides::{LayersErrorReturn, layers};
use crate::generate::provides::{
    ContractSuiteIdentifier, GenerateConcrete, LookupGenerateDeclarationDeps,
    LookupGenerateDeclarationParams, LookupGenerateDeclarationPayload,
    MsmTermCountConstructorParamsOverrides, VectorCountConstructorParamsOverrides, VectorKind,
    VectorKindConfiguration, VectorKindQuantities, build_generate_concrete, build_msm_term_count,
    build_vector_count, lookup_generate_declaration,
};
use crate::report::provides::{
    ReportDefaults, ReportDestination, ReportTextConstructorParamsOverrides,
    ReportTextTryNewErrorReturn, build_report_text,
};
use crate::verifier::provides::{
    VERIFIER_CONCRETES, VerifierConcreteOverrides, build_verifier_concrete,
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

fn program_arguments(assignments: &[&str]) -> Vec<OsString> {
    let mut arguments = vec![OsString::from("harness-crypto")];
    for assignment in assignments {
        arguments.push(OsString::from("--set"));
        arguments.push(OsString::from(assignment));
    }
    arguments
}

fn fixed_bytes20_record_assignments(curve: PairingCurve, byte: u8) -> [String; 2] {
    let digits = format!("{byte:02x}");
    [
        format!(
            "deployment_records.evm.{}.kind=\"fixed_bytes20\"",
            curve.name()
        ),
        format!(
            "deployment_records.evm.{}.value=\"0x{}\"",
            curve.name(),
            digits.repeat(20)
        ),
    ]
}

/// Contract: own entry `the_shipped_defaults_configure_the_harness` —
///   `config` over `SHIPPED_DEFAULTS` and the program name alone, every
///   callee real, returns `Ok` whose configuration holds every real declared
///   selection at its declared defaults, the corrected Base settings, an
///   empty typed deployment-record map, statements with purposes `1` and
///   `2`, the Solidity generate selection with all fourteen kind
///   configurations including `CellValues`, canonical destinations, counts,
///   and `PairingCurve::Bls12381` as the report primary curve.
/// Arrange: the program name alone over `SHIPPED_DEFAULTS`; the expected
///   selections and Base selection built from the families' declared sets,
///   the expected generate selection and kind configurations built
///   independently from the generate declaration and the document's counts,
///   and the expected identities, destinations, counts, conditions, and
///   typed report settings.
/// Act:     `config`, once.
/// Assert:  the result is `Ok` and each configuration field equals the
///   expected value.
/// Boundary: the private call `config` and the real composed functions
///   `layers`, `admit_selections`, `admit_statements`, `admit_generate`
///   with `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and
///   `ReportText::try_new`, all over `SHIPPED_DEFAULTS`.
/// Mocked:  none; the command line names no file, so the filesystem is
///   never read.
#[test]
fn the_shipped_defaults_configure_the_harness() {
    // Arrange
    let deps = real_deps();
    let params = ConfigParams {
        arguments: vec![OsString::from("harness-crypto")],
    };
    let payload = shipped_payload();
    let expected_selections = AdmittedSelections {
        random_source: RANDOM_SOURCE_KINDS[0],
        hash_to_scalar: AdmittedHashToScalar {
            concrete: HASH_TO_SCALAR_CONCRETES[0],
        },
        chain: AdmittedChain {
            selection: build_chain_selection(
                DECLARED_CHAIN_MEMBERS[0],
                ChainSelectionOverrides::default(),
            ),
            identifier: DECLARED_CHAIN_MEMBERS[0],
        },
        chain_forms: AdmittedChainForms {
            concrete: CHAIN_FORMS_CONCRETES[0],
            identifier: CHAIN_FORMS_IDENTIFIERS[0],
        },
        kem: AdmittedKem {
            concrete: KEM_CONCRETES[0],
            scope: IDENTITY_SCOPES[0],
        },
        key_agreement: AdmittedKeyAgreement {
            concrete: KEY_AGREEMENT_CONCRETES[0],
            algebra: ENVELOPE_ALGEBRAS[0],
        },
        delivery_proof: AdmittedDeliveryProof {
            concrete: DELIVERY_PROOF_CONCRETES[0],
            algebra: ENVELOPE_ALGEBRAS[0],
            statement_version: DELIVERY_STATEMENT_VERSION_IDENTIFIERS[0],
        },
        verifier: AdmittedVerifier {
            concrete: build_verifier_concrete(
                VERIFIER_CONCRETES[0],
                VerifierConcreteOverrides::default(),
            ),
            identifier: VERIFIER_CONCRETES[0],
        },
        pairing_concretes: PAIRING_CONCRETES.to_vec(),
        target_group_encodings: TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec(),
        encodings: ENCODING_CONCRETES
            .iter()
            .copied()
            .map(|concrete| AdmittedEncoding { concrete })
            .collect(),
    };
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
    let expected_kinds: Vec<VectorKindConfiguration> = declaration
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
                | VectorKind::TransferProof => VectorKindQuantities {
                    count,
                    terms: None,
                    message_length: None,
                },
                VectorKind::G1MultiScalarMultiplication
                | VectorKind::G2MultiScalarMultiplication => VectorKindQuantities {
                    count,
                    terms,
                    message_length: None,
                },
                VectorKind::HashToScalar => VectorKindQuantities {
                    count,
                    terms: None,
                    message_length: Some(32),
                },
                VectorKind::DecodeRejection
                | VectorKind::IdentityMapping
                | VectorKind::CellValues => VectorKindQuantities {
                    count: None,
                    terms: None,
                    message_length: None,
                },
            };
            VectorKindConfiguration {
                kind: declared.kind,
                quantities,
            }
        })
        .collect();
    let expected_measurement = MeasurementSettings {
        iterations: NonZeroU32::MIN.saturating_add(99),
        conditions: build_report_text(ReportTextConstructorParamsOverrides {
            text: Some(
                "Base Sepolia verifier, L1 data fee as Sepolia's, one idle machine".to_string(),
            ),
        }),
    };
    let expected_report = ReportSettings {
        defaults: ReportDefaults {
            piece_group_size: NonZeroU32::MIN.saturating_add(16_383),
            primary_curve: PairingCurve::Bls12381,
        },
        adjustment: None,
    };

    // Act
    let configuration = config(&deps, params, payload)
        .expect("the shipped defaults configure")
        .configuration;

    // Assert
    assert_eq!(configuration.selections, expected_selections);
    let settings = match &configuration.selections.chain.selection {
        ChainSelection::Base { settings } => Some(settings),
        _ => None,
    }
    .expect("the chain selection is Base");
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
        configuration.identities.proof,
        AdmittedIdentity::Entitlement {
            canonical: vec![0x55; 32]
        }
    );
    assert_eq!(
        configuration.identities.mapping,
        vec![
            AdmittedIdentity::Entitlement {
                canonical: vec![0x66; 32]
            },
            AdmittedIdentity::Entitlement {
                canonical: vec![0x77; 32]
            },
        ]
    );
    assert_eq!(
        configuration.generate.concrete,
        build_generate_concrete(GenerateConcrete::Solidity, Default::default())
    );
    assert_eq!(
        configuration.generate.identifier,
        GenerateConcrete::Solidity
    );
    assert_eq!(configuration.generate.kinds, expected_kinds);
    assert_eq!(configuration.generate.kinds.len(), 14);
    assert!(
        configuration
            .generate
            .kinds
            .iter()
            .any(|configuration| configuration.kind == VectorKind::CellValues),
        "the kind configurations include CellValues"
    );
    assert_eq!(
        configuration.output.destinations,
        vec![OutputDestination::StandardOutput]
    );
    assert_eq!(
        configuration.output.report_destinations,
        vec![ReportDestination::File {
            path: PathBuf::from("harness-report.json")
        }]
    );
    assert_eq!(
        configuration.benchmark_iterations,
        NonZeroU32::MIN.saturating_add(99)
    );
    assert_eq!(configuration.measurement, expected_measurement);
    assert_eq!(configuration.report, expected_report);
    // the_shipped_defaults_configure_the_harness
}

/// Contract: own entry `a_file_and_a_flag_each_replace_a_shipped_default` —
///   `config` over `SHIPPED_DEFAULTS`, a `--config` file, a `--set`
///   assignment, or both in each command-line order returns `Ok` whose
///   admitted scalar, table-key, and whole-array values are those of the
///   last layer naming each key.
/// Arrange: a real temporary directory removed before the act; file and
///   flag layers over `benchmark.iterations`, `selections.identity_scope`,
///   and `selections.pairing_concretes` in the three interleavings file
///   then flag, flag then file, and file alone; the pairing array texts
///   use canonical `name()` spellings.
/// Act:     `config`, once per interleaving per key.
/// Assert:  each result is `Ok` and the admitted value equals the value of
///   the last layer that named its key.
/// Boundary: the private call `config` and the real composed functions the
///   private surface names over `SHIPPED_DEFAULTS` and the real files.
/// Mocked:  the filesystem is a real directory beneath the operating
///   system's temporary directory; nothing else.
#[test]
fn a_file_and_a_flag_each_replace_a_shipped_default() {
    // Arrange
    let directory: PathBuf = temp_dir().join(format!(
        "chaintorrent-config-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("the directory is created");
    let deps = real_deps();
    let payload = shipped_payload();
    let program = OsString::from("harness-crypto");
    let config_flag = OsString::from("--config");
    let set_flag = OsString::from("--set");

    // The scalar `benchmark.iterations`: the file holds 3, the flag 4.
    let benchmark_file = directory.join("benchmark.toml");
    fs::write(&benchmark_file, "benchmark.iterations = 3\n")
        .expect("the benchmark file is written");
    let benchmark_path = benchmark_file.into_os_string();
    let benchmark_set = OsString::from("benchmark.iterations=4");
    for (arguments, expected) in [
        (
            vec![
                program.clone(),
                config_flag.clone(),
                benchmark_path.clone(),
                set_flag.clone(),
                benchmark_set.clone(),
            ],
            4,
        ),
        (
            vec![
                program.clone(),
                set_flag.clone(),
                benchmark_set.clone(),
                config_flag.clone(),
                benchmark_path.clone(),
            ],
            3,
        ),
        (
            vec![program.clone(), config_flag.clone(), benchmark_path.clone()],
            3,
        ),
    ] {
        // Act
        let configuration = config(&deps, ConfigParams { arguments }, payload.clone())
            .expect("the layered scalar configures")
            .configuration;
        // Assert
        assert_eq!(configuration.benchmark_iterations.get(), expected);
    }

    // The table key `selections.identity_scope`: file asset, flag entitlement.
    let asset = IdentityScope::Asset.name();
    let entitlement = IdentityScope::Entitlement.name();
    let scope_file = directory.join("scope.toml");
    fs::write(
        &scope_file,
        format!("selections.identity_scope = \"{asset}\"\n"),
    )
    .expect("the scope file is written");
    let scope_path = scope_file.into_os_string();
    let scope_set = OsString::from(format!("selections.identity_scope=\"{entitlement}\""));
    for (arguments, expected) in [
        (
            vec![
                program.clone(),
                config_flag.clone(),
                scope_path.clone(),
                set_flag.clone(),
                scope_set.clone(),
            ],
            IdentityScope::Entitlement,
        ),
        (
            vec![
                program.clone(),
                set_flag.clone(),
                scope_set.clone(),
                config_flag.clone(),
                scope_path.clone(),
            ],
            IdentityScope::Asset,
        ),
        (
            vec![program.clone(), config_flag.clone(), scope_path.clone()],
            IdentityScope::Asset,
        ),
    ] {
        // Act
        let configuration = config(&deps, ConfigParams { arguments }, payload.clone())
            .expect("the layered table key configures")
            .configuration;
        // Assert
        assert_eq!(configuration.selections.kem.scope, expected);
        match expected {
            IdentityScope::Entitlement => assert!(
                matches!(
                    configuration.identities.proof,
                    AdmittedIdentity::Entitlement { .. }
                ),
                "the proof identity is an entitlement identity"
            ),
            IdentityScope::Asset => assert!(
                matches!(
                    configuration.identities.proof,
                    AdmittedIdentity::Asset { .. }
                ),
                "the proof identity is an asset identity"
            ),
        }
    }

    // The array `selections.pairing_concretes`: the file reverses two members;
    // the flag narrows the list to one member. Each layer replaces whole.
    let first = PAIRING_CONCRETES[0];
    let second = PAIRING_CONCRETES[1];
    let pairing_file = directory.join("pairing.toml");
    fs::write(
        &pairing_file,
        format!(
            "selections.pairing_concretes = [\"{}\", \"{}\"]\n",
            second.name(),
            first.name()
        ),
    )
    .expect("the pairing file is written");
    let pairing_path = pairing_file.into_os_string();
    let pairing_set = OsString::from(format!(
        "selections.pairing_concretes=[\"{}\"]",
        first.name()
    ));
    let file_pairings = vec![second, first];
    let flag_pairings = vec![first];
    for (arguments, expected) in [
        (
            vec![
                program.clone(),
                config_flag.clone(),
                pairing_path.clone(),
                set_flag.clone(),
                pairing_set.clone(),
            ],
            flag_pairings.clone(),
        ),
        (
            vec![
                program.clone(),
                set_flag.clone(),
                pairing_set.clone(),
                config_flag.clone(),
                pairing_path.clone(),
            ],
            file_pairings.clone(),
        ),
        (
            vec![program.clone(), config_flag.clone(), pairing_path.clone()],
            file_pairings.clone(),
        ),
    ] {
        // Act
        let configuration = config(&deps, ConfigParams { arguments }, payload.clone())
            .expect("the layered array configures")
            .configuration;
        // Assert
        assert_eq!(configuration.selections.pairing_concretes, expected);
    }
    // a_file_and_a_flag_each_replace_a_shipped_default
}

/// Contract: own entry `an_unadmissible_value_is_refused_by_the_function_
///   that_admits_it` — one overridden value is refused by the real function
///   that admits it, whose complete nested refusal reaches `ConfigErrorReturn`
///   inside that function's variant.
/// Arrange: an unknown argument and an undeclared document key for `Layers`,
///   canonical `"mock"` in `selections.kem` for `Selections`, an unknown kind
///   in `deployment_records.evm.bn254.kind` for `Statements`, an unknown
///   `selections.generate` for `Generate`, and an empty
///   `output.destinations` for `Output`.
/// Act:     `config`, once per variation.
/// Assert:  each result is `Err` of the stated variant and, where the error
///   type is comparable, equals the complete independently built nested
///   refusal.
/// Boundary: the private call `config` and the real composed functions the
///   private surface names over `SHIPPED_DEFAULTS`.
/// Mocked:  none.
#[test]
fn an_unadmissible_value_is_refused_by_the_function_that_admits_it() {
    // Arrange
    let deps = real_deps();
    let payload = shipped_payload();

    // Act / Assert — Layers: an unknown argument.
    let result = config(
        &deps,
        ConfigParams {
            arguments: vec![
                OsString::from("harness-crypto"),
                OsString::from("--unknown-flag"),
            ],
        },
        payload.clone(),
    );
    assert!(
        matches!(
            result,
            Err(ConfigErrorReturn::Layers(LayersErrorReturn::Arguments(_)))
        ),
        "the refusal is Layers(Arguments)"
    );

    // Act / Assert — Layers: an undeclared document key.
    let result = config(
        &deps,
        ConfigParams {
            arguments: program_arguments(&["undeclared=1"]),
        },
        payload.clone(),
    );
    assert!(
        matches!(
            result,
            Err(ConfigErrorReturn::Layers(LayersErrorReturn::Document(_)))
        ),
        "the refusal is Layers(Document)"
    );

    // Act / Assert — Selections: canonical mock text.
    let result = config(
        &deps,
        ConfigParams {
            arguments: program_arguments(&["selections.kem=\"mock\""]),
        },
        payload.clone(),
    );
    let error = match result {
        Err(ConfigErrorReturn::Selections(error)) => Some(error),
        _ => None,
    }
    .expect("the refusal is Selections");
    assert_eq!(
        error,
        AdmitSelectionsErrorReturn::Kem {
            text: "mock".to_string()
        }
    );

    // Act / Assert — Statements: an unknown deployment-record kind.
    let result = config(
        &deps,
        ConfigParams {
            arguments: program_arguments(&[
                "deployment_records.evm.bn254.kind=\"unknown\"",
                "deployment_records.evm.bn254.value=\"0x00\"",
            ]),
        },
        payload.clone(),
    );
    let error = match result {
        Err(ConfigErrorReturn::Statements(error)) => Some(error),
        _ => None,
    }
    .expect("the refusal is Statements");
    assert_eq!(
        error,
        AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::UnknownKind {
                text: "unknown".to_string()
            }
        }
    );

    // Act / Assert — Generate: an unknown selection.
    let result = config(
        &deps,
        ConfigParams {
            arguments: program_arguments(&["selections.generate=\"unknown\""]),
        },
        payload.clone(),
    );
    let error = match result {
        Err(ConfigErrorReturn::Generate(error)) => Some(error),
        _ => None,
    }
    .expect("the refusal is Generate");
    assert_eq!(
        error,
        AdmitGenerateErrorReturn::Generate {
            text: "unknown".to_string()
        }
    );

    // Act / Assert — Output: an empty destination list.
    let result = config(
        &deps,
        ConfigParams {
            arguments: program_arguments(&["output.destinations=[]"]),
        },
        payload.clone(),
    );
    let error = match result {
        Err(ConfigErrorReturn::Output(error)) => Some(error),
        _ => None,
    }
    .expect("the refusal is Output");
    assert_eq!(error, AdmitOutputErrorReturn::OutputDestinationsEmpty);
    // an_unadmissible_value_is_refused_by_the_function_that_admits_it
}

/// Contract: own entry `a_value_this_function_admits_is_refused_with_its_own_variant`
///   — a zero count, whitespace conditions text, or unknown primary-curve text
///   returns the variant naming its own document path.
/// Arrange: zero for `benchmark.iterations`, `measurement.iterations`,
///   `report.piece_group_size`, and `report.adjustment.piece_group_size`;
///   whitespace alone for `measurement.conditions`; unknown text for
///   `report.primary_curve` and `report.adjustment.primary_curve`.
/// Act:     `config`, once per variation.
/// Assert:  each result is `Err` of the variant that names the document
///   path, the curve variants carrying the complete unknown text.
/// Boundary: the private call `config` and the real composed functions the
///   private surface names over `SHIPPED_DEFAULTS`.
/// Mocked:  none.
#[test]
fn a_value_this_function_admits_is_refused_with_its_own_variant() {
    // Arrange
    let deps = real_deps();
    let payload = shipped_payload();
    let run = |assignment: &str| {
        config(
            &deps,
            ConfigParams {
                arguments: program_arguments(&[assignment]),
            },
            payload.clone(),
        )
    };

    // Act / Assert — zero counts.
    assert!(
        matches!(
            run("benchmark.iterations=0"),
            Err(ConfigErrorReturn::BenchmarkIterations)
        ),
        "the refusal is BenchmarkIterations"
    );
    assert!(
        matches!(
            run("measurement.iterations=0"),
            Err(ConfigErrorReturn::MeasurementIterations)
        ),
        "the refusal is MeasurementIterations"
    );
    assert!(
        matches!(
            run("report.piece_group_size=0"),
            Err(ConfigErrorReturn::ReportPieceGroupSize)
        ),
        "the refusal is ReportPieceGroupSize"
    );
    assert!(
        matches!(
            run("report.adjustment.piece_group_size=0"),
            Err(ConfigErrorReturn::AdjustmentPieceGroupSize)
        ),
        "the refusal is AdjustmentPieceGroupSize"
    );

    // Act / Assert — whitespace conditions.
    assert!(
        matches!(
            run("measurement.conditions=\" \""),
            Err(ConfigErrorReturn::MeasurementConditions(
                ReportTextTryNewErrorReturn::Empty
            ))
        ),
        "the refusal is MeasurementConditions(Empty)"
    );

    // Act / Assert — unknown primary curves, the text carried whole.
    let unknown = "unknown_curve";
    let result = run("report.primary_curve=\"unknown_curve\"");
    let text = match result {
        Err(ConfigErrorReturn::ReportPrimaryCurve { text }) => Some(text),
        _ => None,
    }
    .expect("the refusal is ReportPrimaryCurve");
    assert_eq!(text, unknown);
    let result = run("report.adjustment.primary_curve=\"unknown_curve\"");
    let text = match result {
        Err(ConfigErrorReturn::AdjustmentPrimaryCurve { text }) => Some(text),
        _ => None,
    }
    .expect("the refusal is AdjustmentPrimaryCurve");
    assert_eq!(text, unknown);
    // a_value_this_function_admits_is_refused_with_its_own_variant
}

/// Contract: own entry `the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them`
///   — each Base setting override under `chain.members.base` reaches the
///   admitted `ChainSelection` beside `ChainMemberIdentifier::Base`, and each
///   deployment-record override reaches the typed map beneath
///   `ContractSuiteIdentifier::Evm` and its `PairingCurve` key.
/// Arrange: each Base setting overridden alone; the `bn254` and `bls12381`
///   records each overridden alone and both together over the shipped empty
///   map, each with canonical fixed-bytes20 values independently expected.
/// Act:     `config`, once per variation.
/// Assert:  every result is `Ok`; the selection and typed deployment map
///   equal the values the member admissions returned.
/// Boundary: the private call `config` and the real composed functions the
///   private surface names over `SHIPPED_DEFAULTS`.
/// Mocked:  none.
#[test]
fn the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them()
 {
    // Arrange
    let deps = real_deps();
    let payload = shipped_payload();
    let run = |assignments: &[&str]| {
        config(
            &deps,
            ConfigParams {
                arguments: program_arguments(assignments),
            },
            payload.clone(),
        )
        .expect("the member settings configure")
        .configuration
    };
    let base_settings = |configuration: &HarnessConfiguration| {
        match &configuration.selections.chain.selection {
            ChainSelection::Base { settings } => Some(settings.clone()),
            _ => None,
        }
        .expect("the chain selection is Base")
    };

    // Act / Assert — each Base setting alone.
    let configuration = run(&["chain.members.base.endpoint=\"http://localhost:8545\""]);
    assert_eq!(
        configuration.selections.chain.identifier,
        ChainMemberIdentifier::Base
    );
    assert_eq!(
        base_settings(&configuration).endpoint.text,
        "http://localhost:8545"
    );

    let configuration = run(&["chain.members.base.settlement_endpoint=\"http://settlement.test\""]);
    let settings = base_settings(&configuration);
    assert_eq!(settings.settlement_endpoint.text, "http://settlement.test");

    let configuration = run(&["chain.members.base.chain_identifier=\"84532\""]);
    let settings = base_settings(&configuration);
    let mut chain_identifier = [0u8; 32];
    chain_identifier[29] = 0x01;
    chain_identifier[30] = 0x4a;
    chain_identifier[31] = 0x34;
    assert_eq!(settings.chain_identifier, chain_identifier);

    let configuration =
        run(&["chain.members.base.registry=\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""]);
    let settings = base_settings(&configuration);
    assert_eq!(settings.registry, [0xaa; 20]);

    let configuration = run(&[
        "chain.members.base.entitlement_contract=\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"",
    ]);
    let settings = base_settings(&configuration);
    assert_eq!(settings.entitlement_contract, [0xbb; 20]);

    let configuration = run(&[
        "chain.members.base.anchor_state_registry=\"0xcccccccccccccccccccccccccccccccccccccccc\"",
    ]);
    let settings = base_settings(&configuration);
    assert_eq!(settings.anchor_state_registry, [0xcc; 20]);

    let configuration = run(&["chain.members.base.batch_page_limit=\"128\""]);
    let settings = base_settings(&configuration);
    assert_eq!(settings.batch_page_limit, 128);

    // Act / Assert — each deployment record alone, then both together.
    let bn254 = fixed_bytes20_record_assignments(PairingCurve::Bn254, 0x11);
    let bn254_refs = [bn254[0].as_str(), bn254[1].as_str()];
    let configuration = run(&bn254_refs);
    assert_eq!(
        configuration
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .and_then(|records| records.get(&PairingCurve::Bn254)),
        Some(&CanonicalFieldValue::FixedBytes20([0x11; 20]))
    );
    assert!(
        !configuration
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .is_some_and(|records| records.contains_key(&PairingCurve::Bls12381)),
        "the bn254-only layer admits no bls12381 record"
    );

    let bls12381 = fixed_bytes20_record_assignments(PairingCurve::Bls12381, 0x22);
    let bls12381_refs = [bls12381[0].as_str(), bls12381[1].as_str()];
    let configuration = run(&bls12381_refs);
    assert_eq!(
        configuration
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .and_then(|records| records.get(&PairingCurve::Bls12381)),
        Some(&CanonicalFieldValue::FixedBytes20([0x22; 20]))
    );
    assert!(
        !configuration
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .is_some_and(|records| records.contains_key(&PairingCurve::Bn254)),
        "the bls12381-only layer admits no bn254 record"
    );

    let both_refs = [
        bn254[0].as_str(),
        bn254[1].as_str(),
        bls12381[0].as_str(),
        bls12381[1].as_str(),
    ];
    let configuration = run(&both_refs);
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
///   with a refused value in two consecutive steps, `config` returns the
///   earlier step's refusal.
/// Arrange: pairs `Layers` before `Selections`, `Selections` before
///   `Statements`, `Statements` before `Generate`, `Generate` before
///   `Output`, `Output` before `BenchmarkIterations`, `BenchmarkIterations`
///   before `MeasurementIterations`, `MeasurementIterations` before
///   `ReportPieceGroupSize`, and `ReportPieceGroupSize` before report
///   adjustment.
/// Act:     `config`, once per pair.
/// Assert:  each result is `Err` of the earlier step's variant.
/// Boundary: the private call `config` and the real composed functions the
///   private surface names over `SHIPPED_DEFAULTS`.
/// Mocked:  none.
#[test]
fn the_first_refusal_is_returned_in_the_stated_order() {
    // Arrange
    let deps = real_deps();
    let payload = shipped_payload();
    let run = |assignments: &[&str]| {
        config(
            &deps,
            ConfigParams {
                arguments: program_arguments(assignments),
            },
            payload.clone(),
        )
    };

    // Act / Assert
    let result = config(
        &deps,
        ConfigParams {
            arguments: vec![
                OsString::from("harness-crypto"),
                OsString::from("--unknown-flag"),
                OsString::from("--set"),
                OsString::from("selections.kem=\"mock\""),
            ],
        },
        payload.clone(),
    );
    assert!(
        matches!(
            result,
            Err(ConfigErrorReturn::Layers(LayersErrorReturn::Arguments(_)))
        ),
        "Layers returns before Selections"
    );

    assert!(
        matches!(
            run(&[
                "selections.kem=\"mock\"",
                "deployment_records.evm.bn254.kind=\"unknown\"",
                "deployment_records.evm.bn254.value=\"0x00\"",
            ]),
            Err(ConfigErrorReturn::Selections(
                AdmitSelectionsErrorReturn::Kem { .. }
            ))
        ),
        "Selections returns before Statements"
    );
    assert!(
        matches!(
            run(&[
                "deployment_records.evm.bn254.kind=\"unknown\"",
                "deployment_records.evm.bn254.value=\"0x00\"",
                "selections.generate=\"unknown\"",
            ]),
            Err(ConfigErrorReturn::Statements(
                AdmitStatementsErrorReturn::DeploymentRecord { .. }
            ))
        ),
        "Statements returns before Generate"
    );
    assert!(
        matches!(
            run(&["selections.generate=\"unknown\"", "output.destinations=[]"]),
            Err(ConfigErrorReturn::Generate(
                AdmitGenerateErrorReturn::Generate { .. }
            ))
        ),
        "Generate returns before Output"
    );
    assert!(
        matches!(
            run(&["output.destinations=[]", "benchmark.iterations=0"]),
            Err(ConfigErrorReturn::Output(
                AdmitOutputErrorReturn::OutputDestinationsEmpty
            ))
        ),
        "Output returns before BenchmarkIterations"
    );
    assert!(
        matches!(
            run(&["benchmark.iterations=0", "measurement.iterations=0"]),
            Err(ConfigErrorReturn::BenchmarkIterations)
        ),
        "BenchmarkIterations returns before MeasurementIterations"
    );
    assert!(
        matches!(
            run(&["measurement.iterations=0", "report.piece_group_size=0"]),
            Err(ConfigErrorReturn::MeasurementIterations)
        ),
        "MeasurementIterations returns before ReportPieceGroupSize"
    );
    assert!(
        matches!(
            run(&[
                "report.piece_group_size=0",
                "report.adjustment.piece_group_size=0",
            ]),
            Err(ConfigErrorReturn::ReportPieceGroupSize)
        ),
        "ReportPieceGroupSize returns before report adjustment"
    );
    // the_first_refusal_is_returned_in_the_stated_order
}

// Private-surface enumeration — every own entry and the block that proves it:
//   the_shipped_defaults_configure_the_harness
//     → the_shipped_defaults_configure_the_harness
//   a_file_and_a_flag_each_replace_a_shipped_default
//     → a_file_and_a_flag_each_replace_a_shipped_default
//   an_unadmissible_value_is_refused_by_the_function_that_admits_it
//     → an_unadmissible_value_is_refused_by_the_function_that_admits_it
//   a_value_this_function_admits_is_refused_with_its_own_variant
//     → a_value_this_function_admits_is_refused_with_its_own_variant
//   the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them
//     → the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them
//   the_first_refusal_is_returned_in_the_stated_order
//     → the_first_refusal_is_returned_in_the_stated_order
//
// Carried-entry disposition — each carried entry is proven by the public
// integration block of the same name in `apps/harness-crypto/tests/config_integration_test.rs`:
//   layered_sources_merge_in_command_line_order;
//   every_member_of_every_declared_set_is_admitted_by_its_own_name;
//   a_mock_selections_name_is_never_admitted;
//   every_declared_kind_admits_its_value_text_to_its_own_variant;
//   a_kind_outside_the_declared_sets_is_never_admitted;
//   identities_are_admitted_under_the_scope_the_payload_names;
//   each_deployment_record_is_admitted_beneath_its_own_admitted_keys;
//   a_malformed_deployment_record_is_refused_with_its_admitted_keys;
//   every_declared_kind_is_admitted_to_its_own_configuration;
//   an_undeclared_name_is_never_admitted;
//   every_declared_destination_kind_is_admitted_to_its_own_variant;
//   a_destination_list_keeps_the_order_the_document_holds;
//   an_unadmissible_destination_list_is_never_admitted.
