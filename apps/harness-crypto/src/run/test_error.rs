#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{build_mock_i_create_chain_adapter, build_mock_i_lookup_chain_declaration_adapter};
use chain_forms::build_mock_i_create_chain_forms_adapter;
use encoding::{CanonicalFieldValue, EncodingConcrete, build_mock_i_create_encoding_adapter};
use envelope::{
    build_mock_i_create_key_agreement_adapter, build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::build_mock_i_create_hash_to_scalar_adapter;
use kem::build_mock_i_create_kem_adapter;
use pairing::{
    AdmitPairingCompositionErrorReturn, CreatePairingErrorReturn,
    MockICreatePairingAdapterFailureMode, MockICreatePairingAdapterOverrides,
    MockILookupPairingDeclarationAdapterFailureMode, MockILookupPairingDeclarationAdapterOverrides,
    MockIPairingAdapterFailureMode, PAIRING_CONCRETES, PairingConcrete, PairingCurve,
    PairingDisagreement, SampleUniformScalarErrorReturn, TARGET_GROUP_ENCODING_IDENTIFIERS,
    TargetGroupEncodingIdentifier, build_mock_i_create_pairing_adapter,
    build_mock_i_lookup_pairing_declaration_adapter,
};
use proof::{DeliveryRelation, build_mock_i_create_delivery_proof_adapter};
use random::{
    CreateRandomSourceErrorReturn, FillBytesErrorReturn, MockICreateRandomSourceAdapterFailureMode,
    MockICreateRandomSourceAdapterOverrides, MockIRandomSourceAdapterFailureMode, RandomSourceKind,
    build_mock_i_create_random_source_adapter,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

use super::interface::{
    CellOutcome, PairOutcome, RunCellRefusal, RunErrorReturn, RunPairRefusal, RunSuccessReturn,
};
use super::mock::{
    RunDepsOverrides, RunParamsOverrides, build_run_deps, build_run_params, build_run_payload,
};
use super::run;
use crate::benchmark::provides::PairingBenchmarkErrorReturn;
use crate::config::provides::{AdmittedVerifierOverrides, build_admitted_verifier};
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    ContractSuiteIdentifier, build_mock_i_admit_generate_composition_adapter,
    build_mock_i_create_generate_adapter, build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::{
    MeasureErrorReturn, MockIMeasureAdapterFailureMode, MockIMeasureAdapterOverrides,
    build_mock_i_measure_adapter,
};
use crate::report::provides::{
    MockIReportAdapterFailureMode, MockIReportAdapterOverrides, ReportDestination,
    ReportErrorReturn, build_mock_i_report_adapter,
};
use crate::run::provides::{
    ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn, DeliveryProofConsumerErrorReturn,
    EncodingConsumerErrorReturn, KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
    PairingConsumerErrorReturn, build_mock_i_admit_contexts_adapter,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VerifierConcrete, VerifierConcreteKind, VerifyOnChainErrorReturn,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
    build_mock_i_lookup_verifier_declaration_adapter,
};

#[test]
fn run_returns_the_random_source_factorys_refusal_whole() {
    // Arrange
    let create_random_source =
        build_mock_i_create_random_source_adapter(MockICreateRandomSourceAdapterOverrides {
            failure_mode: Some(MockICreateRandomSourceAdapterFailureMode::Refused),
        });
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );

    // Act
    let result = run(
        &deps,
        build_run_params(RunParamsOverrides),
        build_run_payload(Default::default()),
    );

    // Assert
    let Err(RunErrorReturn::RandomSource(error)) = result else {
        panic!("expected RandomSource refusal");
    };
    assert_eq!(
        error,
        CreateRandomSourceErrorReturn::MockICreateRandomSourceAdapter
    );
    // run_returns_the_random_source_factorys_refusal_whole
}

#[test]
fn run_reports_each_pair_and_cell_whose_encoding_the_concrete_does_not_declare_as_incompatible() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(MockICreatePairingAdapterOverrides {
        failure_mode: Some(
            MockICreatePairingAdapterFailureMode::IncompatibleWhenTargetGroupEncodingDisagrees,
        ),
    });
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.target_group_encodings =
        vec![TargetGroupEncodingIdentifier::Bls12381V1];

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let expected_refusal =
        CreatePairingErrorReturn::Composition(AdmitPairingCompositionErrorReturn::Incompatible {
            identifier: PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds),
            disagreements: vec![PairingDisagreement::TargetGroupEncoding {
                declared: TargetGroupEncodingIdentifier::Bn254V1,
                required: TargetGroupEncodingIdentifier::Bls12381V1,
            }],
        });
    let Ok(RunSuccessReturn { benchmarks, cells }) = result else {
        panic!("incompatible pairs and cells do not refuse the run");
    };
    assert_eq!(benchmarks.len(), 1);
    let PairOutcome::Incompatible { refusal, .. } = &benchmarks[0] else {
        panic!("the pair is incompatible");
    };
    assert_eq!(refusal, &expected_refusal);
    assert_eq!(cells.len(), 1);
    for cell in cells {
        let CellOutcome::Incompatible { refusal, .. } = cell else {
            panic!("the cell is incompatible");
        };
        assert_eq!(refusal, expected_refusal);
    }
    // run_reports_each_pair_and_cell_whose_encoding_the_concrete_does_not_declare_as_incompatible
}

#[test]
fn run_collects_the_benchmarks_sampling_refusal_as_the_pairs_outcome() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.pairing_concretes = vec![PairingConcrete::Mock(
        MockIPairingAdapterFailureMode::SampleScalarWrongLength,
    )];

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let Err(RunErrorReturn::Cells { benchmarks, cells }) = result else {
        panic!("the refused benchmark is collected with every cell outcome");
    };
    assert_eq!(
        benchmarks,
        vec![PairOutcome::Refused {
            concrete: PairingConcrete::Mock(
                MockIPairingAdapterFailureMode::SampleScalarWrongLength
            ),
            target_group_encoding: TargetGroupEncodingIdentifier::Bn254V1,
            refusal: RunPairRefusal::Benchmark(PairingBenchmarkErrorReturn::SampleScalar(
                SampleUniformScalarErrorReturn::WrongLength {
                    expected: 64,
                    actual: 64,
                }
            )),
        }]
    );
    assert_eq!(cells.len(), 1);
    // run_collects_the_benchmarks_sampling_refusal_as_the_pairs_outcome
}

#[test]
fn run_collects_the_benchmarks_draw_refusal_as_the_pairs_outcome() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.random_source =
        RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused);

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let Err(RunErrorReturn::Cells { benchmarks, .. }) = result else {
        panic!("the refused draw is the pair's outcome");
    };
    assert_eq!(
        benchmarks,
        vec![PairOutcome::Refused {
            concrete: PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds),
            target_group_encoding: TargetGroupEncodingIdentifier::Bn254V1,
            refusal: RunPairRefusal::Benchmark(PairingBenchmarkErrorReturn::FillBytes(
                FillBytesErrorReturn::MockIRandomSourceAdapter
            )),
        }]
    );
    // run_collects_the_benchmarks_draw_refusal_as_the_pairs_outcome
}

#[test]
fn run_collects_the_consumers_refusal_for_each_cell_whose_verifier_refuses() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(MockIMeasureAdapterOverrides {
        failure_mode: Some(MockIMeasureAdapterFailureMode::VerifierRpcRefused),
    });
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.verifier =
        build_admitted_verifier(AdmittedVerifierOverrides {
            concrete: Some(VerifierConcrete::Mock(
                MockIVerifierAdapterFailureMode::RpcRefused,
            )),
            identifier: Some(VerifierConcreteKind::Mock),
        });

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let Err(RunErrorReturn::Cells { cells, .. }) = result else {
        panic!("every refused cell is collected");
    };
    assert_eq!(cells.len(), 1);
    for cell in cells {
        let CellOutcome::Refused {
            concrete,
            target_group_encoding,
            encoding,
            refusal:
                RunCellRefusal::PairingConsumer(PairingConsumerErrorReturn::EncodingConsumer(
                    EncodingConsumerErrorReturn::ChainFormsConsumer(
                        ChainFormsConsumerErrorReturn::ChainConsumer(
                            ChainConsumerErrorReturn::KemConsumer(
                                KemConsumerErrorReturn::KeyAgreementConsumer(
                                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                        DeliveryProofConsumerErrorReturn::Measure(
                                            MeasureErrorReturn::Verifier {
                                                relation,
                                                error: VerifyOnChainErrorReturn::Mock(error),
                                            },
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                )),
        } = cell
        else {
            panic!("the cell carries its consumer's verifier refusal");
        };
        assert_eq!(
            concrete,
            PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds)
        );
        assert_eq!(
            target_group_encoding,
            TargetGroupEncodingIdentifier::Bn254V1
        );
        assert_eq!(encoding.concrete, EncodingConcrete::Mock);
        assert_eq!(relation, DeliveryRelation::Mint);
        assert_eq!(
            error,
            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
        );
    }
    // run_collects_the_consumers_refusal_for_each_cell_whose_verifier_refuses
}

#[test]
fn run_collects_the_refusal_of_each_cell_of_the_unrecorded_curve_and_the_later_cells_still_run() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration = build_mock_i_lookup_pairing_declaration_adapter(
        MockILookupPairingDeclarationAdapterOverrides {
            failure_mode: Some(MockILookupPairingDeclarationAdapterFailureMode::ByCurve),
        },
    );
    let create_pairing = build_mock_i_create_pairing_adapter(MockICreatePairingAdapterOverrides {
        failure_mode: Some(
            MockICreatePairingAdapterFailureMode::IncompatibleWhenTargetGroupEncodingDisagrees,
        ),
    });
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.pairing_concretes = vec![
        PAIRING_CONCRETES[0],
        PAIRING_CONCRETES[PAIRING_CONCRETES.len() - 1],
    ];
    payload.configuration.selections.target_group_encodings =
        TARGET_GROUP_ENCODING_IDENTIFIERS.to_vec();
    payload.configuration.deployment_records = BTreeMap::from([(
        ContractSuiteIdentifier::Evm,
        BTreeMap::from([(
            PairingCurve::Bls12381,
            CanonicalFieldValue::FixedBytes20([0x11; 20]),
        )]),
    )]);

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let Err(RunErrorReturn::Cells { cells, .. }) = result else {
        panic!("the unrecorded curve's refusal is collected with every cell");
    };
    assert_eq!(cells.len(), 4);
    match &cells[0] {
        CellOutcome::Refused {
            refusal:
                RunCellRefusal::PairingConsumer(PairingConsumerErrorReturn::EncodingConsumer(
                    EncodingConsumerErrorReturn::ChainFormsConsumer(
                        ChainFormsConsumerErrorReturn::ChainConsumer(
                            ChainConsumerErrorReturn::KemConsumer(
                                KemConsumerErrorReturn::KeyAgreementConsumer(
                                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                        DeliveryProofConsumerErrorReturn::MissingDeploymentRecord {
                                            curve,
                                        },
                                    ),
                                ),
                            ),
                        ),
                    ),
                )),
            ..
        } => assert_eq!(*curve, PairingCurve::Bn254),
        other => panic!("expected the unrecorded curve's refusal, got {other:?}"),
    }
    assert!(matches!(cells[1], CellOutcome::Incompatible { .. }));
    assert!(matches!(cells[2], CellOutcome::Incompatible { .. }));
    assert!(matches!(cells[3], CellOutcome::Completed(..)));
    // run_collects_the_refusal_of_each_cell_of_the_unrecorded_curve_and_the_later_cells_still_run
}

#[test]
fn run_reports_the_cell_whose_identifier_its_concrete_does_not_declare_as_incompatible() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(MockICreatePairingAdapterOverrides {
        failure_mode: Some(
            MockICreatePairingAdapterFailureMode::IncompatibleWhenTargetGroupEncodingDisagrees,
        ),
    });
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.target_group_encodings = vec![
        TargetGroupEncodingIdentifier::Bls12381V1,
        TargetGroupEncodingIdentifier::Bn254V1,
    ];

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let expected_refusal =
        CreatePairingErrorReturn::Composition(AdmitPairingCompositionErrorReturn::Incompatible {
            identifier: PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds),
            disagreements: vec![PairingDisagreement::TargetGroupEncoding {
                declared: TargetGroupEncodingIdentifier::Bn254V1,
                required: TargetGroupEncodingIdentifier::Bls12381V1,
            }],
        });
    let Ok(RunSuccessReturn { benchmarks, cells }) = result else {
        panic!("an incompatible cell does not refuse the run");
    };
    assert_eq!(benchmarks.len(), 2);
    match &benchmarks[0] {
        PairOutcome::Incompatible {
            target_group_encoding,
            refusal,
            ..
        } => {
            assert_eq!(
                *target_group_encoding,
                TargetGroupEncodingIdentifier::Bls12381V1
            );
            assert_eq!(refusal, &expected_refusal);
        }
        other => panic!("expected the incompatible pair, got {other:?}"),
    }
    assert!(matches!(benchmarks[1], PairOutcome::Completed(..)));
    assert_eq!(cells.len(), 2);
    match &cells[0] {
        CellOutcome::Incompatible {
            concrete,
            target_group_encoding,
            encoding,
            refusal,
        } => {
            assert_eq!(
                *concrete,
                PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds)
            );
            assert_eq!(
                *target_group_encoding,
                TargetGroupEncodingIdentifier::Bls12381V1
            );
            assert_eq!(encoding.concrete, EncodingConcrete::Mock);
            assert_eq!(refusal, &expected_refusal);
        }
        other => panic!("expected the incompatible cell, got {other:?}"),
    }
    assert!(matches!(cells[1], CellOutcome::Completed(..)));
    // run_reports_the_cell_whose_identifier_its_concrete_does_not_declare_as_incompatible
}

#[test]
fn run_collects_the_reports_refusal_as_each_cells_outcome() {
    // Arrange
    let report_path = PathBuf::from("missing-report.txt");
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(MockIReportAdapterOverrides {
        failure_mode: Some(MockIReportAdapterFailureMode::FileRefused),
    });
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.output.report_destinations = vec![ReportDestination::File {
        path: report_path.clone(),
    }];

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let Err(RunErrorReturn::Cells { cells, .. }) = result else {
        panic!("every report refusal is collected as its cell's outcome");
    };
    assert_eq!(cells.len(), 1);
    for cell in cells {
        let CellOutcome::Refused {
            refusal: RunCellRefusal::Report(ReportErrorReturn::File { path, error }),
            ..
        } = cell
        else {
            panic!("the cell carries its report refusal");
        };
        assert_eq!(path, report_path);
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }
    // run_collects_the_reports_refusal_as_each_cells_outcome
}

#[test]
fn run_collects_the_pairs_refusal_and_each_cells_outcome_once_in_iteration_order() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(MockIMeasureAdapterOverrides {
        failure_mode: Some(MockIMeasureAdapterFailureMode::VerifierRpcRefused),
    });
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.selections.pairing_concretes = vec![PairingConcrete::Mock(
        MockIPairingAdapterFailureMode::SampleScalarWrongLength,
    )];

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let Err(RunErrorReturn::Cells { benchmarks, cells }) = result else {
        panic!("the pair and its cells each carry their own refusal");
    };
    assert_eq!(benchmarks.len(), 1);
    match &benchmarks[0] {
        PairOutcome::Refused {
            concrete,
            target_group_encoding,
            refusal: RunPairRefusal::Benchmark(..),
        } => {
            assert_eq!(
                *concrete,
                PairingConcrete::Mock(MockIPairingAdapterFailureMode::SampleScalarWrongLength)
            );
            assert_eq!(
                *target_group_encoding,
                TargetGroupEncodingIdentifier::Bn254V1
            );
        }
        other => panic!("expected the pair's benchmark refusal, got {other:?}"),
    }
    assert_eq!(cells.len(), 1);
    match &cells[0] {
        CellOutcome::Refused {
            concrete,
            target_group_encoding,
            encoding,
            refusal: RunCellRefusal::PairingConsumer(..),
        } => {
            assert_eq!(
                *concrete,
                PairingConcrete::Mock(MockIPairingAdapterFailureMode::SampleScalarWrongLength)
            );
            assert_eq!(
                *target_group_encoding,
                TargetGroupEncodingIdentifier::Bn254V1
            );
            assert_eq!(encoding.concrete, EncodingConcrete::Mock);
        }
        other => panic!("expected the cell's consumer refusal, got {other:?}"),
    }
    // run_collects_the_pairs_refusal_and_each_cells_outcome_once_in_iteration_order
}
