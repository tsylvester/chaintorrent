#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use chain::build_mock_i_create_chain_adapter;
use chain_forms::build_mock_i_create_chain_forms_adapter;
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, CreateEncodingErrorReturn, FromFieldErrorReturn,
    IDecoderAdapter, MockICreateEncodingAdapterFailureMode, MockICreateEncodingAdapterOverrides,
    build_mock_i_create_encoding_adapter,
};
use envelope::{
    build_mock_i_create_key_agreement_adapter, build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::{
    CreateHashToScalarErrorReturn, MockICreateHashToScalarAdapterFailureMode,
    MockICreateHashToScalarAdapterOverrides, build_mock_i_create_hash_to_scalar_adapter,
};
use kem::build_mock_i_create_kem_adapter;
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, CreatePairingPayload, CreatePairingSuccessReturn, PairingCurve,
    admit_pairing_composition, build_create_pairing_deps, build_create_pairing_params,
    create_pairing, lookup_pairing_declaration,
};
use proof::build_mock_i_create_delivery_proof_adapter;
use random::{FillBytesErrorReturn, IRandomSourceAdapter};

use super::interface::{
    ConsumePairingConsumerCaseParams, ConsumePairingConsumerCasePayload,
    IPairingConsumerCaseConsumer, PairingConsumerErrorReturn,
};
use super::mock::{
    PairingConsumerConstructorParamsOverrides, build_pairing_consumer,
    build_pairing_consumer_case_deps, build_pairing_consumer_case_params,
    build_pairing_consumer_case_payload, run_pairing_consumer_case,
};
use crate::config::provides::{
    AdmittedDeploymentRecords, AdmittedVerifier, build_admitted_identities,
    build_admitted_statements,
};
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    ContractSuiteIdentifier, build_mock_i_admit_generate_composition_adapter,
    build_mock_i_create_generate_adapter, build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::{
    MeasureErrorReturn, MockIMeasureAdapterFailureMode, MockIMeasureAdapterOverrides,
    build_mock_i_measure_adapter,
};
use crate::run::provides::{
    AdmitContextsErrorReturn, ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn,
    DeliveryContextField, DeliveryProofConsumerErrorReturn, EncodingConsumerErrorReturn,
    KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn, MockIAdmitContextsAdapterFailureMode,
    MockIAdmitContextsAdapterOverrides, build_mock_i_admit_contexts_adapter,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
    build_mock_i_lookup_verifier_declaration_adapter,
};

#[test]
fn consume_pairing_returns_the_hash_to_scalar_factorys_refusal_whole() {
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
            let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(
                MockICreateHashToScalarAdapterOverrides {
                    failure_mode: Some(MockICreateHashToScalarAdapterFailureMode::Refused),
                },
            );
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
                PairingConsumerConstructorParamsOverrides::default(),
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
            let Ok(CreatePairingSuccessReturn {
                output: Err(PairingConsumerErrorReturn::HashToScalar(error)),
            }) = result
            else {
                panic!("expected HashToScalar factory refusal");
            };
            assert_eq!(
                error,
                CreateHashToScalarErrorReturn::MockICreateHashToScalarAdapter
            );
        }
    }
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(Default::default()),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner constructs the randomness source and decoders");
    // consume_pairing_returns_the_hash_to_scalar_factorys_refusal_whole
}

#[test]
fn consume_pairing_returns_the_encoding_factorys_refusal_whole() {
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
            let create_encoding =
                build_mock_i_create_encoding_adapter(MockICreateEncodingAdapterOverrides {
                    failure_mode: Some(MockICreateEncodingAdapterFailureMode::Refused),
                });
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
                PairingConsumerConstructorParamsOverrides::default(),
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
            let Ok(CreatePairingSuccessReturn {
                output: Err(PairingConsumerErrorReturn::Encoding(error)),
            }) = result
            else {
                panic!("expected Encoding factory refusal");
            };
            assert_eq!(error, CreateEncodingErrorReturn::MockICreateEncodingAdapter);
        }
    }
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(Default::default()),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner constructs the randomness source and decoders");
    // consume_pairing_returns_the_encoding_factorys_refusal_whole
}

#[test]
fn consume_pairing_returns_the_forms_consumers_refusal_whole() {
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
            let admit_contexts =
                build_mock_i_admit_contexts_adapter(MockIAdmitContextsAdapterOverrides {
                    failure_mode: Some(MockIAdmitContextsAdapterFailureMode::MintRefused),
                });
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
                PairingConsumerConstructorParamsOverrides::default(),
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
            let Ok(CreatePairingSuccessReturn {
                output:
                    Err(PairingConsumerErrorReturn::EncodingConsumer(
                        EncodingConsumerErrorReturn::ChainFormsConsumer(
                            ChainFormsConsumerErrorReturn::ChainConsumer(
                                ChainConsumerErrorReturn::MintContext(error),
                            ),
                        ),
                    )),
            }) = result
            else {
                panic!("expected MintContext refusal");
            };
            assert_eq!(
                error,
                AdmitContextsErrorReturn::Field {
                    field: DeliveryContextField::SourceEntitlement,
                    error: FromFieldErrorReturn::WrongKind {
                        expected: CanonicalFieldKind::Unsigned256,
                    },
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
    // consume_pairing_returns_the_forms_consumers_refusal_whole
}

#[test]
fn consume_pairing_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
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
            let measure_adapter = build_mock_i_measure_adapter(MockIMeasureAdapterOverrides {
                failure_mode: Some(MockIMeasureAdapterFailureMode::RandomSourceRefused),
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
                PairingConsumerConstructorParamsOverrides::default(),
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
                    output: Err(PairingConsumerErrorReturn::EncodingConsumer(
                        EncodingConsumerErrorReturn::ChainFormsConsumer(
                            ChainFormsConsumerErrorReturn::ChainConsumer(
                                ChainConsumerErrorReturn::KemConsumer(
                                    KemConsumerErrorReturn::KeyAgreementConsumer(
                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                            DeliveryProofConsumerErrorReturn::Measure(
                                                MeasureErrorReturn::RandomSource(
                                                    FillBytesErrorReturn::MockIRandomSourceAdapter
                                                )
                                            )
                                        )
                                    )
                                )
                            )
                        )
                    ))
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
    // consume_pairing_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

#[test]
fn consume_pairing_returns_the_refusal_naming_the_curve_the_records_hold_no_record_for() {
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
                    PairingCurve::Bls12381,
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
                    verifier: Some(AdmittedVerifier {
                        concrete: VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::RpcRefused,
                        ),
                        identifier: VerifierConcreteKind::Mock,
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
            let Ok(CreatePairingSuccessReturn {
                output:
                    Err(PairingConsumerErrorReturn::EncodingConsumer(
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
            }) = result
            else {
                panic!("expected MissingDeploymentRecord refusal");
            };
            assert_eq!(curve, PairingCurve::Bn254);
        }
    }
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(Default::default()),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner constructs the randomness source and decoders");
    // consume_pairing_returns_the_refusal_naming_the_curve_the_records_hold_no_record_for
}
