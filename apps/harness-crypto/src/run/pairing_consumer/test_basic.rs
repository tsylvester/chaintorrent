#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use chain::{
    ChainMemberIdentifier, ChainSelectionOverrides, FeeDescription, FeeDescriptionOverrides,
    FeeEntry, FeeEntryOverrides, FeeQuantity, build_chain_selection, build_fee_description,
    build_fee_entry, build_mock_i_create_chain_adapter,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS, ChainFormsConcrete, ChainFormsIdentifier,
    build_chain_forms_concrete, build_mock_i_create_chain_forms_adapter,
};
use core::num::NonZeroU32;
use encoding::{
    CanonicalFieldValue, ENCODING_CONCRETES, EncodingConcrete, IDecoderAdapter,
    build_encoding_concrete, build_mock_i_create_encoding_adapter,
};
use envelope::{
    EnvelopeAlgebra, KeyAgreementConcrete, build_mock_i_create_key_agreement_adapter,
    build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::{
    HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete, MockIHashToScalarAdapterFailureMode,
    build_hash_to_scalar_concrete, build_mock_i_create_hash_to_scalar_adapter,
};
use kem::{IdentityScope, KemConcrete, build_mock_i_create_kem_adapter};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, CreatePairingPayload, CreatePairingSuccessReturn, PairingCurve,
    admit_pairing_composition, build_create_pairing_deps, build_create_pairing_params,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    MockIDeliveryProofAdapterFailureMode, build_mock_i_create_delivery_proof_adapter,
};
use random::IRandomSourceAdapter;

use super::interface::{
    ConsumePairingConsumerCaseParams, ConsumePairingConsumerCasePayload,
    IPairingConsumerCaseConsumer, PairingConsumer,
};
use super::mock::{
    PairingConsumerConstructorParamsOverrides, build_pairing_consumer,
    build_pairing_consumer_case_deps, build_pairing_consumer_case_params,
    build_pairing_consumer_case_payload, build_pairing_consumer_constructor_params,
    run_pairing_consumer_case,
};
use crate::config::provides::{
    AdmittedChainForms, AdmittedDeploymentRecords, AdmittedEncoding, AdmittedGenerate,
    AdmittedHashToScalar, AdmittedKem, AdmittedKeyAgreement, AdmittedVerifier,
    build_admitted_identities, build_admitted_statements,
};
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    ContractSuiteIdentifier, EmittedFileOverrides, GenerateConcrete,
    GenerateKindConfigurationsOverrides, GenerateSelection, MockIGenerateAdapterFailureMode,
    VectorKind, build_emitted_file, build_generate_kind_configurations,
    build_mock_i_admit_generate_composition_adapter, build_mock_i_create_generate_adapter,
    build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::build_mock_i_measure_adapter;
use crate::run::provides::{
    DeliveryProofConsumerSuccessReturn, build_mock_i_admit_contexts_adapter,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind, VerifyCostOverrides,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
    build_mock_i_lookup_verifier_declaration_adapter, build_verify_cost,
};

/// Contract: Consumed → the files the mock generate concrete returns and the
///   measurement the verifier step returns are the output whole, the files in
///   write order and the measurement's iteration count the consumer's and its
///   costs the verifier's accepted cost.
/// Arrange: the default params (with `chain` defaulting to
///   `DECLARED_CHAIN_MEMBERS[0]` and the mock hash-to-scalar, encoding,
///   forms, KEM, key agreement, delivery proof, generate, and verifier
///   concretes under `NoFailure`); `iterations` of `3`, a count other than
///   the builder's default; expected `EmittedFile` records built by
///   `build_emitted_file` with `kind` `Some(VectorKind::G1Addition)`,
///   `Some(VectorKind::G1MultiScalarMultiplication)`,
///   `Some(VectorKind::HashToScalar)`, `Some(VectorKind::DecodeRejection)`,
///   and `Some(VectorKind::IdentityMapping)` and independent `PathBuf::from`
///   literal paths `"G1Addition"`, `"G1MultiScalarMultiplication"`,
///   `"HashToScalar"`, `"DecodeRejection"`, and `"IdentityMapping"`, and
///   the expected `VerifyCost` built independently with `FeeDescription`
///   entries `execution_gas` in `gas` `1` and `l1_data_fee` in `wei` `2`
///   rather than `build_verify_cost(Default::default())`.
/// Act:     `create_pairing`, once.
/// Assert:  the result matches `Ok(CreatePairingSuccessReturn { output:
///   Ok(DeliveryProofConsumerSuccessReturn { files, measurement }) })`,
///   `files` equals the expected files in that order by `assert_eq!`,
///   `measurement.iterations.get()` equals `3`, and `measurement.costs.mint`
///   and `measurement.costs.transfer` each equal the expected cost.
#[test]
fn consume_pairing_returns_the_files_and_the_measurement_both_steps_computed() {
    struct Case;
    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();
        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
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
            let create_delivery_proof =
                build_mock_i_create_delivery_proof_adapter(Default::default());
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let create_chain = build_mock_i_create_chain_adapter(Default::default());
            let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
            let create_hash_to_scalar =
                build_mock_i_create_hash_to_scalar_adapter(Default::default());
            let lookup_verifier_declaration =
                build_mock_i_lookup_verifier_declaration_adapter(Default::default());
            let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let deployment_records: AdmittedDeploymentRecords = BTreeMap::from([(
                ContractSuiteIdentifier::Evm,
                BTreeMap::from([(
                    PairingCurve::Bn254,
                    CanonicalFieldValue::FixedBytes20([1u8; 20]),
                )]),
            )]);
            let consumer = build_pairing_consumer(
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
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
                &admitted_statements,
                &admitted_identities,
                &deployment_records,
                PairingConsumerConstructorParamsOverrides {
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            );
            let expected_files = vec![
                build_emitted_file(EmittedFileOverrides {
                    kind: Some(Some(VectorKind::G1Addition)),
                    path: Some(PathBuf::from("G1Addition")),
                    purposes: None,
                }),
                build_emitted_file(EmittedFileOverrides {
                    kind: Some(Some(VectorKind::G1MultiScalarMultiplication)),
                    path: Some(PathBuf::from("G1MultiScalarMultiplication")),
                    purposes: None,
                }),
                build_emitted_file(EmittedFileOverrides {
                    kind: Some(Some(VectorKind::HashToScalar)),
                    path: Some(PathBuf::from("HashToScalar")),
                    purposes: None,
                }),
                build_emitted_file(EmittedFileOverrides {
                    kind: Some(Some(VectorKind::DecodeRejection)),
                    path: Some(PathBuf::from("DecodeRejection")),
                    purposes: None,
                }),
                build_emitted_file(EmittedFileOverrides {
                    kind: Some(Some(VectorKind::IdentityMapping)),
                    path: Some(PathBuf::from("IdentityMapping")),
                    purposes: None,
                }),
            ];
            let expected_entries: Vec<FeeEntry> = vec![
                build_fee_entry(FeeEntryOverrides {
                    name: Some("execution_gas"),
                    unit: Some("gas"),
                    quantity: Some(FeeQuantity { value: 1 }),
                }),
                build_fee_entry(FeeEntryOverrides {
                    name: Some("l1_data_fee"),
                    unit: Some("wei"),
                    quantity: Some(FeeQuantity { value: 2 }),
                }),
            ];
            let expected_description: FeeDescription =
                build_fee_description(FeeDescriptionOverrides {
                    entries: Some(expected_entries),
                });
            let expected_cost = build_verify_cost(VerifyCostOverrides {
                description: Some(expected_description),
            });

            // Act
            let result = create_pairing(
                &build_create_pairing_deps(
                    consumer,
                    lookup_pairing_declaration,
                    admit_pairing_composition,
                    ADMIT_PAIRING_COMPOSITION_DEPS,
                    Default::default(),
                ),
                build_create_pairing_params(Default::default()),
                CreatePairingPayload,
            );

            // Assert
            let output = result
                .expect("the factory admits the mock concrete and runs the consumer")
                .output
                .expect("the consumer calls the hash-to-scalar and encoding factories and the chain beneath them");
            assert_eq!(output.files, expected_files);
            assert_eq!(output.measurement.iterations.get(), 3);
            assert_eq!(output.measurement.costs.mint, expected_cost);
            assert_eq!(output.measurement.costs.transfer, expected_cost);
        }
    }
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(Default::default()),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner constructs the randomness source and decoders");
    // consume_pairing_returns_the_files_and_the_measurement_both_steps_computed
}

/// Contract: Construction → the consumer holds the randomness source, the
///   admitted statements, the admitted identities, the deployment records,
///   and the configured values it is constructed with.
/// Arrange: `params` built via `build_pairing_consumer_constructor_params` over
///   `AdmittedStatements` and `AdmittedIdentities` built with
///   `build_admitted_statements` and `build_admitted_identities` at their
///   defaults, `payload.random` received from `run_pairing_consumer_case`,
///   `deployment_records` keyed by typed `ContractSuiteIdentifier::Evm` and
///   `PairingCurve::Bn254` holding a `CanonicalFieldValue::FixedBytes20`
///   record, `chain` overridden to
///   `build_chain_selection(ChainMemberIdentifier::Mock, ChainSelectionOverrides::default())`,
///   `statement_version` set to `DELIVERY_STATEMENT_VERSION_ONE`, and
///   `iterations` of `7`.
/// Act:     `PairingConsumer::try_new(params)`, once, inside the case
///   consumer's method, destructuring its infallible `Ok(consumer)`.
/// Assert:  the consumer's `statements` and `identities` are the built
///   values' borrows by `core::ptr::eq`, its `random` is the received borrow
///   by `core::ptr::addr_eq`, its `deployment_records` is the received
///   records' borrow by `core::ptr::eq`, its `statement_version` equals
///   `DeliveryStatementVersionIdentifier::V1`, its `iterations.get()` equals
///   `7`, the consumer's `chain` equals the built selection, and its
///   `hash_to_scalar`, `encoding`, `chain_forms`, `kem`, `key_agreement`,
///   `delivery_proof`, `generate`, and `verifier` equal independently
///   constructed expected values rather than builder defaults.
#[test]
fn try_new_holds_every_value_it_is_handed() {
    struct Case;
    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();
        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let random = payload.random;
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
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
            let create_delivery_proof =
                build_mock_i_create_delivery_proof_adapter(Default::default());
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let create_chain = build_mock_i_create_chain_adapter(Default::default());
            let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
            let create_hash_to_scalar =
                build_mock_i_create_hash_to_scalar_adapter(Default::default());
            let lookup_verifier_declaration =
                build_mock_i_lookup_verifier_declaration_adapter(Default::default());
            let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let deployment_records: AdmittedDeploymentRecords = BTreeMap::from([(
                ContractSuiteIdentifier::Evm,
                BTreeMap::from([(
                    PairingCurve::Bn254,
                    CanonicalFieldValue::FixedBytes20([1u8; 20]),
                )]),
            )]);
            let expected_chain =
                build_chain_selection(ChainMemberIdentifier::Mock, ChainSelectionOverrides);
            let params = build_pairing_consumer_constructor_params(
                random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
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
                &admitted_statements,
                &admitted_identities,
                &deployment_records,
                PairingConsumerConstructorParamsOverrides {
                    chain: Some(expected_chain.clone()),
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    iterations: NonZeroU32::new(7),
                    ..Default::default()
                },
            );

            // Act
            let Ok(consumer) = PairingConsumer::try_new(params);

            // Assert
            assert!(core::ptr::eq(consumer.statements, &admitted_statements));
            assert!(core::ptr::eq(consumer.identities, &admitted_identities));
            assert!(core::ptr::eq(consumer.random, random));
            assert!(core::ptr::eq(consumer.mint_adapter, &mint_adapter));
            assert!(core::ptr::eq(consumer.transfer_adapter, &transfer_adapter));
            assert!(core::ptr::eq(consumer.measure, &measure_adapter));
            assert!(core::ptr::eq(
                consumer.lookup_generate_declaration,
                &lookup_generate_declaration
            ));
            assert!(core::ptr::eq(
                consumer.admit_verifier_composition,
                &admit_verifier_composition
            ));
            assert!(core::ptr::eq(
                consumer.admit_generate_composition,
                &admit_generate_composition
            ));
            assert!(core::ptr::eq(consumer.create_generate, &create_generate));
            assert!(core::ptr::eq(consumer.create_verifier, &create_verifier));
            assert!(core::ptr::eq(
                consumer.lookup_envelope_declaration,
                &lookup_envelope_declaration
            ));
            assert!(core::ptr::eq(
                consumer.create_delivery_proof,
                &create_delivery_proof
            ));
            assert!(core::ptr::eq(
                consumer.create_key_agreement,
                &create_key_agreement
            ));
            assert!(core::ptr::eq(consumer.admit_contexts, &admit_contexts));
            assert!(core::ptr::eq(consumer.create_kem, &create_kem));
            assert!(core::ptr::eq(consumer.create_chain, &create_chain));
            assert!(core::ptr::eq(
                consumer.create_chain_forms,
                &create_chain_forms
            ));
            assert!(core::ptr::eq(
                consumer.create_hash_to_scalar,
                &create_hash_to_scalar
            ));
            assert!(core::ptr::eq(
                consumer.lookup_verifier_declaration,
                &lookup_verifier_declaration
            ));
            assert!(core::ptr::eq(consumer.create_encoding, &create_encoding));
            assert!(core::ptr::eq(
                consumer.deployment_records,
                &deployment_records
            ));
            assert_eq!(
                consumer.statement_version,
                DeliveryStatementVersionIdentifier::V1
            );
            assert_eq!(consumer.iterations.get(), 7);
            assert_eq!(consumer.chain, expected_chain);
            assert_eq!(
                consumer.hash_to_scalar,
                AdmittedHashToScalar {
                    concrete: HashToScalarConcrete::Mock(
                        MockIHashToScalarAdapterFailureMode::Succeeds,
                    ),
                },
            );
            assert_eq!(
                consumer.encoding,
                AdmittedEncoding {
                    concrete: EncodingConcrete::Mock,
                },
            );
            assert_eq!(
                consumer.chain_forms,
                AdmittedChainForms {
                    concrete: ChainFormsConcrete::Mock,
                    identifier: ChainFormsIdentifier::EvmV1,
                },
            );
            assert_eq!(
                consumer.kem,
                AdmittedKem {
                    concrete: KemConcrete::Bb1DepthOne,
                    scope: IdentityScope::Entitlement,
                },
            );
            assert_eq!(
                consumer.key_agreement,
                AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::PairingElGamal,
                    algebra: EnvelopeAlgebra::PairingElGamal,
                },
            );
            assert_eq!(
                consumer.delivery_proof,
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
            );
            assert_eq!(
                consumer.generate,
                AdmittedGenerate {
                    concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::NoFailure),
                    identifier: GenerateConcrete::Mock,
                    kinds: build_generate_kind_configurations(
                        GenerateConcrete::Mock,
                        GenerateKindConfigurationsOverrides,
                    ),
                },
            );
            assert_eq!(
                consumer.verifier,
                AdmittedVerifier {
                    concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
                    identifier: VerifierConcreteKind::Mock,
                },
            );
        }
    }
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(Default::default()),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner constructs the randomness source and decoders");
    // try_new_holds_every_value_it_is_handed
}

/// Contract: Selection → the hash-to-scalar factory is called with the held
///   selection's `concrete`, so a selection the factory admits constructs.
/// Arrange: the consumer constructed with `hash_to_scalar` as
///   `AdmittedHashToScalar { concrete: build_hash_to_scalar_concrete(HASH_TO_SCALAR_CONCRETES[0], Default::default()) }`,
///   with the builder's defaults elsewhere.
/// Act:     `create_pairing`, once.
/// Assert:  the result matches `Ok(CreatePairingSuccessReturn { output:
///   Ok(DeliveryProofConsumerSuccessReturn { .. }) })`; the block is paired
///   with the refusal block of `test_error.rs`, which a consumer that ignored
///   the held selection does not satisfy.
#[test]
fn consume_pairing_passes_the_held_hash_to_scalar_selection_to_the_factory() {
    struct Case;
    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();
        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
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
            let create_delivery_proof =
                build_mock_i_create_delivery_proof_adapter(Default::default());
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let create_chain = build_mock_i_create_chain_adapter(Default::default());
            let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
            let create_hash_to_scalar =
                build_mock_i_create_hash_to_scalar_adapter(Default::default());
            let lookup_verifier_declaration =
                build_mock_i_lookup_verifier_declaration_adapter(Default::default());
            let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let deployment_records: AdmittedDeploymentRecords = BTreeMap::from([(
                ContractSuiteIdentifier::Evm,
                BTreeMap::from([(
                    PairingCurve::Bn254,
                    CanonicalFieldValue::FixedBytes20([1u8; 20]),
                )]),
            )]);
            let consumer = build_pairing_consumer(
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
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
                &admitted_statements,
                &admitted_identities,
                &deployment_records,
                PairingConsumerConstructorParamsOverrides {
                    hash_to_scalar: Some(AdmittedHashToScalar {
                        concrete: build_hash_to_scalar_concrete(
                            HASH_TO_SCALAR_CONCRETES[0],
                            Default::default(),
                        ),
                    }),
                    ..Default::default()
                },
            );

            // Act
            let result = create_pairing(
                &build_create_pairing_deps(
                    consumer,
                    lookup_pairing_declaration,
                    admit_pairing_composition,
                    ADMIT_PAIRING_COMPOSITION_DEPS,
                    Default::default(),
                ),
                build_create_pairing_params(Default::default()),
                CreatePairingPayload,
            );

            // Assert
            assert!(matches!(
                result,
                Ok(CreatePairingSuccessReturn {
                    output: Ok(DeliveryProofConsumerSuccessReturn { .. })
                })
            ));
        }
    }
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(Default::default()),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner constructs the randomness source and decoders");
    // consume_pairing_passes_the_held_hash_to_scalar_selection_to_the_factory
}

/// Contract: Selection → the encoding factory is called with the held
///   selection's `concrete`, so a selection the factory admits over the forms
///   concrete that requires its identifier constructs.
/// Arrange: the consumer constructed with `encoding` as
///   `AdmittedEncoding { concrete: build_encoding_concrete(ENCODING_CONCRETES[0], Default::default()) }`
///   and `chain_forms` as
///   `AdmittedChainForms { concrete: build_chain_forms_concrete(CHAIN_FORMS_CONCRETES[0], Default::default()), identifier: CHAIN_FORMS_IDENTIFIERS[0] }`,
///   with the builder's defaults elsewhere.
/// Act:     `create_pairing`, once.
/// Assert:  the result matches `Ok(CreatePairingSuccessReturn { output:
///   Ok(DeliveryProofConsumerSuccessReturn { .. }) })`.
#[test]
fn consume_pairing_passes_the_held_encoding_selection_to_the_factory() {
    struct Case;
    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();
        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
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
            let create_delivery_proof =
                build_mock_i_create_delivery_proof_adapter(Default::default());
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let create_chain = build_mock_i_create_chain_adapter(Default::default());
            let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
            let create_hash_to_scalar =
                build_mock_i_create_hash_to_scalar_adapter(Default::default());
            let lookup_verifier_declaration =
                build_mock_i_lookup_verifier_declaration_adapter(Default::default());
            let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let deployment_records: AdmittedDeploymentRecords = BTreeMap::from([(
                ContractSuiteIdentifier::Evm,
                BTreeMap::from([(
                    PairingCurve::Bn254,
                    CanonicalFieldValue::FixedBytes20([1u8; 20]),
                )]),
            )]);
            let consumer = build_pairing_consumer(
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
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
                &admitted_statements,
                &admitted_identities,
                &deployment_records,
                PairingConsumerConstructorParamsOverrides {
                    encoding: Some(AdmittedEncoding {
                        concrete: build_encoding_concrete(
                            ENCODING_CONCRETES[0],
                            Default::default(),
                        ),
                    }),
                    chain_forms: Some(AdmittedChainForms {
                        concrete: build_chain_forms_concrete(
                            CHAIN_FORMS_CONCRETES[0],
                            Default::default(),
                        ),
                        identifier: CHAIN_FORMS_IDENTIFIERS[0],
                    }),
                    ..Default::default()
                },
            );

            // Act
            let result = create_pairing(
                &build_create_pairing_deps(
                    consumer,
                    lookup_pairing_declaration,
                    admit_pairing_composition,
                    ADMIT_PAIRING_COMPOSITION_DEPS,
                    Default::default(),
                ),
                build_create_pairing_params(Default::default()),
                CreatePairingPayload,
            );

            // Assert
            assert!(matches!(
                result,
                Ok(CreatePairingSuccessReturn {
                    output: Ok(DeliveryProofConsumerSuccessReturn { .. })
                })
            ));
        }
    }
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(Default::default()),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner constructs the randomness source and decoders");
    // consume_pairing_passes_the_held_encoding_selection_to_the_factory
}
