#![allow(clippy::expect_used)]

use chain::{
    ChainMemberIdentifier, CreateChainParamsOverrides, DECLARED_CHAIN_MEMBERS, IChainAdapter,
    LookupChainDeclarationDeps, LookupChainDeclarationParams, LookupChainDeclarationPayload,
    build_chain_selection, build_create_chain_params, lookup_chain_declaration,
};
use chain_forms::{CHAIN_FORMS_CONCRETES, ChainFormsIdentifier};
use core::num::NonZeroU32;
use encoding::{
    CreateEncodingParamsOverrides, ENCODING_CONCRETES, EncodingConcrete, EncodingIdentifier,
    IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload,
    build_create_encoding_params, lookup_encoding_declaration,
};
use envelope::{CreateKeyAgreementParams, IKeyAgreementAdapter, KEY_AGREEMENT_CONCRETES};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarIdentifier, IHashToScalarAdapter, LookupHashToScalarDeclarationDeps,
    LookupHashToScalarDeclarationParams, LookupHashToScalarDeclarationPayload,
    build_create_hash_to_scalar_params, lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParams, ICredentialKemAdapter, KEM_CONCRETES, LookupKemDeclarationDeps,
    LookupKemDeclarationParams, LookupKemDeclarationPayload, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    PairingConcrete, PairingCurve, build_create_pairing_params,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PROOF_CONCRETES, DELIVERY_PURPOSE_MINT,
    DELIVERY_PURPOSE_TRANSFER, IDeliveryProofAdapter, MintPurpose, TransferPurpose,
    build_create_delivery_proof_params, build_delivery_context,
};
use random::{
    CreateRandomSourceParamsOverrides, IRandomSourceAdapter, RANDOM_SOURCE_KINDS,
    build_create_random_source_params,
};
use serde_json::{Value, json};
use std::env::temp_dir;
use std::fs;

use super::interface::{ReportDestination, ReportReturn};
use super::mock::{
    ReportParamsOverrides, ReportPayloadOverrides, build_report_deps, build_report_params,
    build_report_payload,
};
use super::report;
use crate::delivery::provides::{MintAdapter, TransferAdapter};
use crate::generate::provides::build_generate_declaration;
use crate::measure::provides::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, DeliveryMeasurement, IMeasureCaseConsumer,
    MeasureCaseParamsOverrides, MeasureChainFormsCaseParamsOverrides, MeasureErrorReturn,
    MeasureParamsOverrides, MeasurePayloadOverrides, build_measure_case_deps,
    build_measure_case_params, build_measure_case_payload, build_measure_chain_forms_case_params,
    build_measure_deps, build_measure_params, build_measure_payload, measure, run_measure_case,
};
use crate::verifier::provides::{
    CreateVerifierParamsOverrides, IVerifierAdapter, LookupVerifierDeclarationDeps,
    LookupVerifierDeclarationParams, LookupVerifierDeclarationPayload,
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
    build_create_verifier_params, lookup_verifier_declaration,
};

fn verifier_chain_member(kind: VerifierConcreteKind) -> ChainMemberIdentifier {
    let Ok(looked_up) = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams { identifier: kind },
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

fn hash_to_scalar_declares_keccak(concrete: HashToScalarConcrete) -> bool {
    let Ok(looked_up) = lookup_hash_to_scalar_declaration(
        &LookupHashToScalarDeclarationDeps,
        LookupHashToScalarDeclarationParams { concrete },
        LookupHashToScalarDeclarationPayload,
    );
    looked_up.declaration.identifier == HashToScalarIdentifier::Keccak256V1
}

fn encoding_declares_ethereum_abi(concrete: EncodingConcrete) -> bool {
    let Ok(looked_up) = lookup_encoding_declaration(
        &LookupEncodingDeclarationDeps,
        LookupEncodingDeclarationParams { concrete },
        LookupEncodingDeclarationPayload,
    );
    looked_up.declaration.identifier == EncodingIdentifier::EthereumAbiV1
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

/// Contract: own entry `the_document_records_every_value_a_measurement_holds`
///   — `report` over the measurement the real `measure` returned for a case
///   with an iteration count of one, every adapter real, the source
///   `create_random_source` returns for each member of `RANDOM_SOURCE_KINDS`
///   running real, and the verifier family's mock concrete under `NoFailure`,
///   returns `Ok` whose document the destination file's text equals and whose
///   parsed values equal the measurement and the typed identifiers' declared
///   `name()` spellings.
/// Arrange: every member of `PAIRING_CONCRETES` crossed with the selections
///   the other families declare and with the verifier form
///   `ConsumePairingPayload.declaration` declares, so every cell and both
///   verifier forms run; a file destination beneath a directory removed
///   before each act.
/// Act:     `measure` then `report`, once per case, in the case consumer's
///   method.
/// Assert:  the file's text equals the returned document, and the parsed
///   document equals the `json!` object built from the measurement's values
///   field by field, the identifiers' declared `name()` spellings, and the
///   independently stated cost description.
/// Boundary: `create_random_source` for each member of
///   `RANDOM_SOURCE_KINDS`, `create_pairing`, the arm's concrete through its
///   `try_new`, `create_hash_to_scalar`, `create_encoding`,
///   `create_chain_forms`, `create_chain` over `CreateChainPayload { forms }`
///   carrying `ConsumeChainFormsPayload.declaration`, `create_kem`,
///   `create_key_agreement` with `lookup_envelope_declaration`,
///   `create_delivery_proof` over `CreateDeliveryProofPayload {
///   envelope_declaration, pairing_declaration }`, `create_verifier` over the
///   chain-forms, chain, pairing, encoding, and generate declarations,
///   `measure`, `mint`, `transfer`, every adapter method those functions call,
///   `report`, and the `Secret` of `domain`, all running for real.
/// Mocked:  the verifier family's mock concrete under `NoFailure`; each
///   declared member's generator and monotonic clock and the filesystem run
///   real.
#[test]
fn the_document_records_every_value_a_measurement_holds() {
    struct Outcome {
        report: ReportReturn,
        file: String,
        measurement: DeliveryMeasurement,
        curve: PairingCurve,
        pairing_concrete: PairingConcrete,
        encoding: EncodingConcrete,
    }

    struct Consumer {
        encoding: EncodingConcrete,
    }

    impl IMeasureCaseConsumer for Consumer {
        type Output = Result<Outcome, MeasureErrorReturn>;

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
                    iterations: Some(NonZeroU32::MIN),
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
                    ..Default::default()
                }),
            );
            let text = match &reported {
                Ok(_) => fs::read_to_string(&file).expect("the destination file reads"),
                Err(_) => String::new(),
            };
            Ok(Outcome {
                report: reported,
                file: text,
                measurement: success.measurement,
                curve: pairing_declaration.curve,
                pairing_concrete: pairing_declaration.concrete,
                encoding,
            })
        }
    }

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let chain_member = verifier_chain_member(VerifierConcreteKind::Mock);
    for random_kind in RANDOM_SOURCE_KINDS {
        for pairing_concrete in PAIRING_CONCRETES {
            for h2s_concrete in HASH_TO_SCALAR_CONCRETES
                .iter()
                .filter(|concrete| hash_to_scalar_declares_keccak(**concrete))
            {
                for encoding_concrete in ENCODING_CONCRETES
                    .iter()
                    .filter(|concrete| encoding_declares_ethereum_abi(**concrete))
                {
                    for forms_concrete in CHAIN_FORMS_CONCRETES {
                        for kem_selection in declared_kem_selections() {
                            for key_agreement_concrete in KEY_AGREEMENT_CONCRETES {
                                for proof_concrete in DELIVERY_PROOF_CONCRETES {
                                    // Act
                                    let returned = run_measure_case(
                                        &build_measure_case_deps(
                                            Consumer {
                                                encoding: *encoding_concrete,
                                            },
                                            Default::default(),
                                        ),
                                        build_measure_case_params(MeasureCaseParamsOverrides {
                                            pairing: Some(build_create_pairing_params(
                                                CreatePairingParamsOverrides {
                                                    concrete: Some(*pairing_concrete),
                                                    ..Default::default()
                                                },
                                            )),
                                            hash_to_scalar: Some(
                                                build_create_hash_to_scalar_params(
                                                    CreateHashToScalarParamsOverrides {
                                                        concrete: Some(*h2s_concrete),
                                                    },
                                                ),
                                            ),
                                            encoding: Some(build_create_encoding_params(
                                                CreateEncodingParamsOverrides {
                                                    selection: Some(*encoding_concrete),
                                                },
                                            )),
                                            chain_forms: Some(
                                                build_measure_chain_forms_case_params(
                                                    MeasureChainFormsCaseParamsOverrides {
                                                        concrete: Some(*forms_concrete),
                                                        identifier: Some(
                                                            ChainFormsIdentifier::EvmV1,
                                                        ),
                                                    },
                                                ),
                                            ),
                                            chain: Some(build_create_chain_params(
                                                CreateChainParamsOverrides {
                                                    selection: Some(build_chain_selection(
                                                        chain_member,
                                                        Default::default(),
                                                    )),
                                                },
                                            )),
                                            kem: Some(kem_selection),
                                            key_agreement: Some(CreateKeyAgreementParams {
                                                concrete: *key_agreement_concrete,
                                            }),
                                            delivery_proof: Some(
                                                build_create_delivery_proof_params(
                                                    CreateDeliveryProofParamsOverrides {
                                                        concrete: Some(*proof_concrete),
                                                        ..Default::default()
                                                    },
                                                ),
                                            ),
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
                                                    kind: Some(*random_kind),
                                                },
                                            )),
                                        }),
                                        build_measure_case_payload(
                                            b"pkg@1.0.0#1",
                                            &root,
                                            &generate,
                                            Default::default(),
                                        ),
                                    )
                                    .expect("the case runs");
                                    // Assert
                                    let outcome =
                                        returned.output.expect("the subject's calls succeed");
                                    let success = outcome.report.expect("the report call succeeds");
                                    assert_eq!(outcome.file, success.document);
                                    let parsed: Value = serde_json::from_str(&success.document)
                                        .expect("the document parses");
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
                                            "mint": {
                                                "description": {
                                                    "entries": [
                                                        {
                                                            "name": "execution_gas",
                                                            "unit": "gas",
                                                            "quantity": "1"
                                                        },
                                                        {
                                                            "name": "l1_data_fee",
                                                            "unit": "wei",
                                                            "quantity": "2"
                                                        }
                                                    ]
                                                }
                                            },
                                            "transfer": {
                                                "description": {
                                                    "entries": [
                                                        {
                                                            "name": "execution_gas",
                                                            "unit": "gas",
                                                            "quantity": "1"
                                                        },
                                                        {
                                                            "name": "l1_data_fee",
                                                            "unit": "wei",
                                                            "quantity": "2"
                                                        }
                                                    ]
                                                }
                                            }
                                        },
                                        "defaults_in_force": {
                                            "piece_group_size_bytes": 1,
                                            "primary_curve": "bls12381"
                                        },
                                        "adjustment": null
                                    });
                                    assert_eq!(parsed, expected);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // the_document_records_every_value_a_measurement_holds
}
