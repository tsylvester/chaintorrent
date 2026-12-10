#![cfg(feature = "mocks")]
#![allow(clippy::expect_used)]

use chain::{
    ChainMemberIdentifier, CreateChainParams, CreateChainParamsOverrides, DECLARED_CHAIN_MEMBERS,
    IChainAdapter, LookupChainDeclarationDeps, LookupChainDeclarationParams,
    LookupChainDeclarationPayload, build_chain_selection, build_create_chain_params,
    lookup_chain_declaration,
};
use chain_forms::ChainFormsConcrete;
use core::num::NonZeroU32;
use domain::{Secret, SecretConstructorParams};
use encoding::{
    CreateEncodingParamsOverrides, EncodingConcrete, IDecoderAdapter, IEncoderAdapter,
    LookupEncodingDeclarationDeps, LookupEncodingDeclarationParams,
    LookupEncodingDeclarationPayload, build_create_encoding_params, lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementParamsOverrides, IKeyAgreementAdapter, KeyAgreementConcrete,
    build_create_key_agreement_params,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HashToScalarConcrete, IHashToScalarAdapter,
    build_create_hash_to_scalar_params,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParams, CreateKemParamsOverrides, ICredentialKemAdapter, IdentityScope, KEM_CONCRETES,
    KemConcrete, LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    SetupScope, build_create_kem_params, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, EncodeG1Params, EncodeG1Payload, EncodeG2Params, EncodeG2Payload,
    EncodeScalarParams, EncodeScalarPayload, G1GeneratorParams, G1GeneratorPayload,
    G2GeneratorParams, G2GeneratorPayload, IPairingArithmetic, IPairingReference,
    ISampleUniformScalar, PAIRING_CONCRETES, PairingConcrete, PairingCurve,
    SampleUniformScalarParams, SampleUniformScalarPayload, VerifierGroupArithmetic,
    build_create_pairing_params,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER,
    DeliveryProofConcrete, IDeliveryProofAdapter, MintPurpose, TransferPurpose,
    build_create_delivery_proof_params, build_delivery_context,
};
use random::{
    CreateRandomSourceParamsOverrides, IRandomSourceAdapter, RANDOM_SOURCE_KINDS, RandomSourceKind,
    build_create_random_source_params,
};
use serde_json::{Value, json};
use std::env::temp_dir;
use std::fs;

use harness_crypto::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, CreateVerifierParamsOverrides,
    DeliveryMeasurement, IMeasureCaseConsumer, IVerifierAdapter, LookupVerifierDeclarationDeps,
    LookupVerifierDeclarationParams, LookupVerifierDeclarationPayload, MeasureCaseParams,
    MeasureCaseParamsOverrides, MeasureChainFormsCaseParamsOverrides, MeasureErrorReturn,
    MeasureParamsOverrides, MeasurePayloadOverrides, MintAdapter, MockIVerifierAdapterFailureMode,
    ReportAdjustmentOverrides, ReportDestination, ReportParamsOverrides, ReportPayloadOverrides,
    ReportReturn, TransferAdapter, VerifierConcrete, VerifierConcreteKind,
    build_create_verifier_params, build_generate_declaration, build_measure_case_deps,
    build_measure_case_params, build_measure_case_payload, build_measure_chain_forms_case_params,
    build_measure_deps, build_measure_params, build_measure_payload, build_report_adjustment,
    build_report_deps, build_report_params, build_report_payload, lookup_verifier_declaration,
    measure, report, run_measure_case,
};

struct ReportOutcome {
    report: ReportReturn,
    file: String,
    measurement: DeliveryMeasurement,
    curve: PairingCurve,
    pairing_concrete: PairingConcrete,
    encoding: EncodingConcrete,
    capsule: usize,
    envelope: usize,
    mint_proof: usize,
    transfer_proof: usize,
}

struct Consumer {
    iterations: NonZeroU32,
    encoding: EncodingConcrete,
}

impl IMeasureCaseConsumer for Consumer {
    type Output = Result<ReportOutcome, MeasureErrorReturn>;

    fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
        &self,
        _params: ConsumeMeasureCaseParams,
        payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter + IDecoderAdapter,
        C: IChainAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
        V: IVerifierAdapter<DeliveryProof = D>,
        R: IRandomSourceAdapter,
        I: IRandomSourceAdapter,
    {
        let pairing_declaration = payload.pairing_declaration;
        let pairing = payload.pairing;
        let kem = payload.kem;
        let key_agreement = payload.key_agreement;
        let delivery_proof = payload.delivery_proof;
        let verifier = payload.verifier;
        let random = payload.random;
        let identity = payload.identity;
        // Arrange
        let encoding = lookup_encoding_declaration(
            &LookupEncodingDeclarationDeps,
            LookupEncodingDeclarationParams {
                concrete: self.encoding,
            },
            LookupEncodingDeclarationPayload,
        )
        .expect("the encoding declaration lookup succeeds")
        .declaration
        .concrete;
        let mint_context = build_delivery_context::<C::Forms, MintPurpose>(
            DELIVERY_PURPOSE_MINT,
            Default::default(),
        );
        let transfer_context = build_delivery_context::<C::Forms, TransferPurpose>(
            DELIVERY_PURPOSE_TRANSFER,
            Default::default(),
        );
        let Ok(g1) = pairing.g1_generator(G1GeneratorParams, G1GeneratorPayload);
        let Ok(g2) = pairing.g2_generator(G2GeneratorParams, G2GeneratorPayload);
        let Ok(g1_encoded) = pairing.encode_g1(
            EncodeG1Params,
            EncodeG1Payload {
                point: g1.point.clone(),
            },
        );
        let Ok(g2_encoded) = pairing.encode_g2(
            EncodeG2Params,
            EncodeG2Payload {
                point: g2.point.clone(),
            },
        );
        let Ok(uniform) = Secret::try_new(SecretConstructorParams {
            value: vec![0x07; <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH],
        });
        let sampled = <P::Scalar as ISampleUniformScalar>::sample_from_uniform_bytes(
            SampleUniformScalarParams,
            SampleUniformScalarPayload { uniform },
        )
        .expect("a uniform of the declared length samples");
        let Ok(scalar_encoded) = pairing.encode_scalar(
            EncodeScalarParams,
            EncodeScalarPayload {
                scalar: sampled.scalar.expose().clone(),
            },
        );
        let g1_length = g1_encoded.bytes.as_ref().len();
        let g2_length = g2_encoded.bytes.as_ref().len();
        let scalar_length = scalar_encoded.bytes.expose().as_ref().len();
        let capsule = match identity.setup_scope {
            SetupScope::Entitlement => g2_length + 2 * g1_length,
            SetupScope::Asset { .. } => g2_length + g1_length,
        };
        let envelope = 2 * g1_length + 2 * g2_length;
        let first_messages = match pairing_declaration.verifier_group_arithmetic {
            VerifierGroupArithmetic::FirstGroupOnly => 3 * g2_length,
            VerifierGroupArithmetic::BothGroups => 0,
        };
        let mint_proof = 5 * scalar_length + first_messages;
        let transfer_proof = 6 * scalar_length + first_messages;
        let measured = measure(
            &build_measure_deps(
                pairing,
                kem,
                key_agreement,
                delivery_proof,
                verifier,
                random,
                &MintAdapter,
                &TransferAdapter,
                Default::default(),
            ),
            build_measure_params(MeasureParamsOverrides {
                iterations: Some(self.iterations),
            }),
            build_measure_payload(
                &mint_context,
                &transfer_context,
                MeasurePayloadOverrides {
                    identity: Some(identity),
                },
            ),
        );
        let success = measured?;
        let directory = temp_dir().join(format!(
            "chaintorrent-report-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("the directory is created");
        let file = directory.join("report.json");
        // Act
        let reported = report(
            &build_report_deps(Default::default()),
            build_report_params(ReportParamsOverrides {
                destinations: Some(vec![ReportDestination::File { path: file.clone() }]),
            }),
            build_report_payload(ReportPayloadOverrides {
                measurement: Some(success.measurement.clone()),
                curve: Some(pairing_declaration.curve),
                pairing_concrete: Some(pairing_declaration.concrete),
                encoding: Some(encoding),
                adjustment: Some(Some(build_report_adjustment(ReportAdjustmentOverrides {
                    piece_group_size: Some(None),
                    primary_curve: Some(Some(pairing_declaration.curve)),
                }))),
                ..Default::default()
            }),
        );
        let text = match &reported {
            Ok(_) => fs::read_to_string(&file).expect("the destination file reads"),
            Err(_) => String::new(),
        };
        Ok(ReportOutcome {
            report: reported,
            file: text,
            measurement: success.measurement,
            curve: pairing_declaration.curve,
            pairing_concrete: pairing_declaration.concrete,
            encoding,
            capsule,
            envelope,
            mint_proof,
            transfer_proof,
        })
    }
}

fn verifier_chain_member() -> ChainMemberIdentifier {
    let Ok(looked_up) = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams {
            identifier: VerifierConcreteKind::Mock,
        },
        LookupVerifierDeclarationPayload,
    );
    let required = looked_up.declaration.chain_value_identifier;
    *DECLARED_CHAIN_MEMBERS
        .iter()
        .find(|&&member| {
            let Ok(chain_looked_up) = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams { identifier: member },
                LookupChainDeclarationPayload,
            );
            chain_looked_up.declaration.value_identifier == required
        })
        .expect("a declared chain member provides the verifier's required chain value")
}

fn chain_params_for(chain_member: ChainMemberIdentifier) -> CreateChainParams {
    build_create_chain_params(CreateChainParamsOverrides {
        selection: Some(build_chain_selection(chain_member, Default::default())),
    })
}

fn default_kem_params() -> CreateKemParams {
    build_create_kem_params(CreateKemParamsOverrides {
        concrete: Some(KemConcrete::Bb1DepthOne),
        scope: Some(IdentityScope::Entitlement),
    })
}

fn declared_kem_selections() -> Vec<CreateKemParams> {
    let mut selections = Vec::new();
    for concrete in KEM_CONCRETES {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: *concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            selections.push(CreateKemParams {
                concrete: *concrete,
                scope: *scope,
            });
        }
    }
    selections
}

fn case_params(
    pairing_concrete: PairingConcrete,
    random_kind: RandomSourceKind,
    kem: CreateKemParams,
) -> MeasureCaseParams {
    build_measure_case_params(MeasureCaseParamsOverrides {
        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(pairing_concrete),
            ..Default::default()
        })),
        hash_to_scalar: Some(build_create_hash_to_scalar_params(
            CreateHashToScalarParamsOverrides {
                concrete: Some(HashToScalarConcrete::Keccak256),
            },
        )),
        encoding: Some(build_create_encoding_params(
            CreateEncodingParamsOverrides {
                selection: Some(EncodingConcrete::Abi),
            },
        )),
        chain_forms: Some(build_measure_chain_forms_case_params(
            MeasureChainFormsCaseParamsOverrides {
                concrete: Some(ChainFormsConcrete::Evm),
                ..Default::default()
            },
        )),
        chain: Some(chain_params_for(verifier_chain_member())),
        kem: Some(kem),
        key_agreement: Some(build_create_key_agreement_params(
            CreateKeyAgreementParamsOverrides {
                concrete: Some(KeyAgreementConcrete::PairingElGamal),
            },
        )),
        delivery_proof: Some(build_create_delivery_proof_params(
            CreateDeliveryProofParamsOverrides {
                concrete: Some(DeliveryProofConcrete::SchnorrFs),
                ..Default::default()
            },
        )),
        verifier: Some(build_create_verifier_params(
            CreateVerifierParamsOverrides {
                concrete: Some(VerifierConcrete::Mock(
                    MockIVerifierAdapterFailureMode::NoFailure,
                )),
                ..Default::default()
            },
        )),
        random_source: Some(build_create_random_source_params(
            CreateRandomSourceParamsOverrides {
                kind: Some(random_kind),
            },
        )),
    })
}

fn run_report_case(
    pairing_concrete: PairingConcrete,
    random_kind: RandomSourceKind,
    kem: CreateKemParams,
    iterations: NonZeroU32,
) -> ReportOutcome {
    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let returned = run_measure_case(
        &build_measure_case_deps(
            Consumer {
                iterations,
                encoding: EncodingConcrete::Abi,
            },
            Default::default(),
        ),
        case_params(pairing_concrete, random_kind, kem),
        build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
    )
    .expect("the case runs");
    returned.output.expect("the subject's calls succeed")
}

fn expected_cost() -> Value {
    json!({
        "description": {
            "entries": [
                { "name": "execution_gas", "unit": "gas", "quantity": "1" },
                { "name": "l1_data_fee", "unit": "wei", "quantity": "2" }
            ]
        }
    })
}

/// Contract: own entry `the_document_records_every_value_a_measurement_holds`.
/// Arrange: each member of `PAIRING_CONCRETES` with each member of
///   `RANDOM_SOURCE_KINDS`, the verifier family's mock concrete under
///   `NoFailure`, an iteration count of one, a payload whose `curve` and
///   `pairing_concrete` are the `curve` and `concrete` of
///   `ConsumePairingPayload.declaration` and whose `encoding` is the `concrete`
///   `lookup_encoding_declaration` returns for the case's selected member, and
///   a file destination beneath a directory removed before the act.
/// Act:     `measure` then `report`, once per pairing and member, in the case
///   consumer's method.
/// Assert:  the result is `Ok`, the file equals the returned document, and the
///   parsed document's `iterations`, `timings`, `sizes_bytes`, `curve`,
///   `pairing_concrete`, `encoding`, and `costs` equal the `json!` literal
///   built in Arrange from the measurement's values and the declared `name()`
///   spellings, the `costs` the independently stated `execution_gas` `gas`
///   quantity `1` and `l1_data_fee` `wei` quantity `2` description.
/// Boundary: the public call `report` over the measurement the public call
///   `measure` returned, with `create_random_source`, `create_pairing`,
///   `create_hash_to_scalar`, `create_encoding`, `create_chain_forms`,
///   `create_chain` over `CreateChainPayload { forms }` carrying
///   `ConsumeChainFormsPayload.declaration`, `create_kem`,
///   `create_key_agreement` with `lookup_envelope_declaration`,
///   `create_delivery_proof`, and `create_verifier` over the five declarations
///   standing on the case runner's route.
/// Mocked:  the verifier family's mock concrete, the outer edge, by
///   configuration; each declared member's generator and the monotonic clock
///   run real.
#[test]
fn the_document_records_every_value_a_measurement_holds() {
    for pairing_concrete in PAIRING_CONCRETES {
        for random_kind in RANDOM_SOURCE_KINDS {
            // Act
            let outcome = run_report_case(
                *pairing_concrete,
                *random_kind,
                default_kem_params(),
                NonZeroU32::MIN,
            );
            // Assert
            let success = outcome.report.expect("the report call succeeds");
            assert_eq!(outcome.file, success.document);
            let parsed: Value =
                serde_json::from_str(&success.document).expect("the document parses");
            let measurement = outcome.measurement;
            let timings = &measurement.timings;
            let sizes = &measurement.sizes;
            let expected = json!({
                "curve": outcome.curve.name(),
                "pairing_concrete": outcome.pairing_concrete.name(),
                "encoding": outcome.encoding.name(),
                "conditions": "conditions-a",
                "iterations": measurement.iterations.get(),
                "timings": {
                    "prove_mint": {
                        "seconds": timings.prove_mint.as_secs(),
                        "subsec_nanos": timings.prove_mint.subsec_nanos()
                    },
                    "prove_transfer": {
                        "seconds": timings.prove_transfer.as_secs(),
                        "subsec_nanos": timings.prove_transfer.subsec_nanos()
                    },
                    "verify_mint": {
                        "seconds": timings.verify_mint.as_secs(),
                        "subsec_nanos": timings.verify_mint.subsec_nanos()
                    },
                    "verify_transfer": {
                        "seconds": timings.verify_transfer.as_secs(),
                        "subsec_nanos": timings.verify_transfer.subsec_nanos()
                    },
                    "decapsulate": {
                        "seconds": timings.decapsulate.as_secs(),
                        "subsec_nanos": timings.decapsulate.subsec_nanos()
                    }
                },
                "sizes_bytes": {
                    "capsule": sizes.capsule,
                    "envelope": sizes.envelope,
                    "mint_proof": sizes.mint_proof,
                    "transfer_proof": sizes.transfer_proof
                },
                "costs": {
                    "mint": expected_cost(),
                    "transfer": expected_cost()
                },
                "defaults_in_force": {
                    "piece_group_size_bytes": 1,
                    "primary_curve": "bls12381"
                },
                "adjustment": {
                    "piece_group_size_bytes": null,
                    "primary_curve": outcome.curve.name()
                }
            });
            assert_eq!(parsed, expected);
        }
    }
    // the_document_records_every_value_a_measurement_holds
}

/// Contract: carried `measure` entry `every_operation_is_timed_on_every_concrete`.
/// Arrange: each member of `PAIRING_CONCRETES` with each member of
///   `RANDOM_SOURCE_KINDS` and the verifier family's mock concrete under
///   `NoFailure`.
/// Act:     `measure` then `report`, once per member.
/// Assert:  each of the five recorded timings has seconds or subsecond
///   nanoseconds greater than zero.
/// Boundary and Mocked: as `the_document_records_every_value_a_measurement_holds`.
#[test]
fn every_operation_is_timed_on_every_concrete() {
    for pairing_concrete in PAIRING_CONCRETES {
        for random_kind in RANDOM_SOURCE_KINDS {
            // Act
            let outcome = run_report_case(
                *pairing_concrete,
                *random_kind,
                default_kem_params(),
                NonZeroU32::MIN,
            );
            // Assert
            let success = outcome.report.expect("the report call succeeds");
            let parsed: Value =
                serde_json::from_str(&success.document).expect("the document parses");
            for timing in [
                "prove_mint",
                "prove_transfer",
                "verify_mint",
                "verify_transfer",
                "decapsulate",
            ] {
                let seconds = parsed["timings"][timing]["seconds"]
                    .as_u64()
                    .expect("a timing's seconds is a number");
                let nanos = parsed["timings"][timing]["subsec_nanos"]
                    .as_u64()
                    .expect("a timing's nanos is a number");
                assert!(seconds > 0 || nanos > 0);
            }
        }
    }
    // every_operation_is_timed_on_every_concrete
}

/// Contract: carried `measure` entry
///   `the_measurement_carries_the_iteration_count_its_means_were_computed_from`.
/// Arrange: iteration counts of `3` and `1` over each member of
///   `PAIRING_CONCRETES`.
/// Act:     `measure` then `report`, once per count and member.
/// Assert:  the parsed document's `iterations` equals each count.
/// Boundary and Mocked: as the first block.
#[test]
fn the_measurement_carries_the_iteration_count_its_means_were_computed_from() {
    for pairing_concrete in PAIRING_CONCRETES {
        for count in [3u32, 1] {
            let iterations = NonZeroU32::new(count).expect("the count is nonzero");
            // Act
            let outcome = run_report_case(
                *pairing_concrete,
                RandomSourceKind::OperatingSystem,
                default_kem_params(),
                iterations,
            );
            // Assert
            let success = outcome.report.expect("the report call succeeds");
            let parsed: Value =
                serde_json::from_str(&success.document).expect("the document parses");
            assert_eq!(parsed["iterations"], json!(count));
        }
    }
    // the_measurement_carries_the_iteration_count_its_means_were_computed_from
}

/// Contract: carried `measure` entry
///   `every_object_is_sized_by_the_encodings_of_its_elements`.
/// Arrange: each member of `PAIRING_CONCRETES` crossed with both identity
///   scopes and the verifier form each pairing declares, each expected size
///   computed through the received pairing's encoders over its generators and
///   a scalar its sampling bound samples.
/// Act:     `measure` then `report`, once per case.
/// Assert:  the parsed document's four sizes equal the expected sizes.
/// Boundary and Mocked: as the first block.
#[test]
fn every_object_is_sized_by_the_encodings_of_its_elements() {
    for pairing_concrete in PAIRING_CONCRETES {
        for kem_selection in declared_kem_selections() {
            // Act
            let outcome = run_report_case(
                *pairing_concrete,
                RandomSourceKind::OperatingSystem,
                kem_selection,
                NonZeroU32::MIN,
            );
            // Assert
            let success = outcome.report.expect("the report call succeeds");
            let parsed: Value =
                serde_json::from_str(&success.document).expect("the document parses");
            assert_eq!(parsed["sizes_bytes"]["capsule"], json!(outcome.capsule));
            assert_eq!(parsed["sizes_bytes"]["envelope"], json!(outcome.envelope));
            assert_eq!(
                parsed["sizes_bytes"]["mint_proof"],
                json!(outcome.mint_proof)
            );
            assert_eq!(
                parsed["sizes_bytes"]["transfer_proof"],
                json!(outcome.transfer_proof)
            );
        }
    }
    // every_object_is_sized_by_the_encodings_of_its_elements
}

/// Contract: carried `measure` entry
///   `every_accepted_delivery_reports_the_cost_the_verifier_returned`.
/// Arrange: each member of `PAIRING_CONCRETES` with the verifier family's
///   mock concrete under `NoFailure`.
/// Act:     `measure` then `report`, once per member.
/// Assert:  the parsed document's `costs.mint` and `costs.transfer` each
///   equal the independently stated `execution_gas` `gas` quantity `1` and
///   `l1_data_fee` `wei` quantity `2` description.
/// Boundary and Mocked: as the first block.
#[test]
fn every_accepted_delivery_reports_the_cost_the_verifier_returned() {
    for pairing_concrete in PAIRING_CONCRETES {
        // Act
        let outcome = run_report_case(
            *pairing_concrete,
            RandomSourceKind::OperatingSystem,
            default_kem_params(),
            NonZeroU32::MIN,
        );
        // Assert
        let success = outcome.report.expect("the report call succeeds");
        let parsed: Value = serde_json::from_str(&success.document).expect("the document parses");
        assert_eq!(parsed["costs"]["mint"], expected_cost());
        assert_eq!(parsed["costs"]["transfer"], expected_cost());
    }
    // every_accepted_delivery_reports_the_cost_the_verifier_returned
}
