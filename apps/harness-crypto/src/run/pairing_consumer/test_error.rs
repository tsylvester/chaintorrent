#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, FromFieldErrorReturn, IDecoderAdapter,
};
use hash_to_scalar::{
    HashToScalarConcrete, HashToScalarErrorReturn, MockIHashToScalarAdapterFailureMode,
};
use kem::DeriveIdentityErrorReturn;
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, CreatePairingPayload, CreatePairingSuccessReturn,
    PairingCurve, SampleUniformScalarErrorReturn, admit_pairing_composition,
    build_create_pairing_deps, build_create_pairing_params, create_pairing,
    lookup_pairing_declaration,
};
use proof::DeliveryRelation;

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
    AdmittedDeploymentRecords, AdmittedHashToScalar, AdmittedStatementsOverrides, AdmittedVerifier,
    CanonicalDeliveryContextOverrides, build_admitted_identities, build_admitted_statements,
    build_canonical_delivery_context,
};
use crate::delivery::provides::MintErrorReturn;
use crate::generate::provides::ContractSuiteIdentifier;
use crate::measure::provides::MeasureErrorReturn;
use crate::run::provides::{
    AdmitContextsErrorReturn, ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn,
    DeliveryContextField, DeliveryProofConsumerErrorReturn, EncodingConsumerErrorReturn,
    KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VerifierConcrete, VerifierConcreteKind, VerifyOnChainErrorReturn,
};

/// Contract: Encoding consumer refused (hash-to-scalar sampling) → a
///   `SamplingRefused` hash-to-scalar selection reaches
///   `create_hash_to_scalar` and returns whole inside
///   `PairingConsumerErrorReturn::EncodingConsumer`.
/// Arrange: the consumer constructed with `hash_to_scalar` as
///   `AdmittedHashToScalar { concrete: HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::SamplingRefused) }`,
///   with the builder's defaults elsewhere.
/// Act:     `create_pairing`, once.
/// Assert:  destructure `Ok(CreatePairingSuccessReturn { output:
///   Err(PairingConsumerErrorReturn::EncodingConsumer(
///   EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::KemDerivation(error)))))))))) })` and assert `error`
///   equals `DeriveIdentityErrorReturn::HashToScalar(
///   HashToScalarErrorReturn::Sampling(
///   SampleUniformScalarErrorReturn::WrongLength { expected: 48, actual: 0 }))`
///   by `assert_eq!`.
#[test]
fn consume_pairing_returns_the_hash_to_scalar_sampling_refusal_whole() {
    struct Case;
    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();
        fn consume_pairing_consumer_case<D1: IDecoderAdapter, D2: IDecoderAdapter>(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, D1, D2>,
        ) -> Self::Output {
            // Arrange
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
                &admitted_statements,
                &admitted_identities,
                &deployment_records,
                PairingConsumerConstructorParamsOverrides {
                    hash_to_scalar: Some(AdmittedHashToScalar {
                        concrete: HashToScalarConcrete::Mock(
                            MockIHashToScalarAdapterFailureMode::SamplingRefused,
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
            let Ok(CreatePairingSuccessReturn {
                output:
                    Err(PairingConsumerErrorReturn::EncodingConsumer(
                        EncodingConsumerErrorReturn::ChainFormsConsumer(
                            ChainFormsConsumerErrorReturn::ChainConsumer(
                                ChainConsumerErrorReturn::KemConsumer(
                                    KemConsumerErrorReturn::KeyAgreementConsumer(
                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                            DeliveryProofConsumerErrorReturn::Measure(
                                                MeasureErrorReturn::Mint(
                                                    MintErrorReturn::KemDerivation(error),
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    )),
            }) = result
            else {
                panic!("expected KemDerivation sampling refusal");
            };
            assert_eq!(
                error,
                DeriveIdentityErrorReturn::HashToScalar(HashToScalarErrorReturn::Sampling(
                    SampleUniformScalarErrorReturn::WrongLength {
                        expected: 48,
                        actual: 0,
                    },
                )),
            );
        }
    }
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(Default::default()),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner constructs the randomness source and decoders");
    // consume_pairing_returns_the_hash_to_scalar_sampling_refusal_whole
}

/// Contract: Forms consumer refused → the refusal the `ChainFormsConsumer`
///   returns reaches the output whole, inside
///   `PairingConsumerErrorReturn::EncodingConsumer`.
/// Arrange: `AdmittedStatements` whose `mint` is
///   `build_canonical_delivery_context` overriding `seller` with a
///   `CanonicalFieldValue::Text` and whose `transfer` is the builder at its
///   defaults, with the builder's defaults elsewhere.
/// Act:     `create_pairing`, once.
/// Assert:  destructure `Ok(CreatePairingSuccessReturn { output:
///   Err(PairingConsumerErrorReturn::EncodingConsumer(
///   EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::MintContext(error))))) })` and assert `error`
///   equals `AdmitContextsErrorReturn::Field { field:
///   DeliveryContextField::Seller, error: FromFieldErrorReturn::WrongKind {
///   expected: CanonicalFieldKind::FixedBytes20 } }` by `assert_eq!`.
#[test]
fn consume_pairing_returns_the_forms_consumers_refusal_whole() {
    struct Case;
    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();
        fn consume_pairing_consumer_case<D1: IDecoderAdapter, D2: IDecoderAdapter>(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                mint: Some(build_canonical_delivery_context(
                    CanonicalDeliveryContextOverrides {
                        seller: Some(CanonicalFieldValue::Text("refused".to_string())),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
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
                panic!("expected MintContext seller refusal");
            };
            assert_eq!(
                error,
                AdmitContextsErrorReturn::Field {
                    field: DeliveryContextField::Seller,
                    error: FromFieldErrorReturn::WrongKind {
                        expected: CanonicalFieldKind::FixedBytes20,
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

/// Contract: Measurement refused → the refusal `measure` returns reaches the
///   output whole, inside `PairingConsumerErrorReturn::EncodingConsumer`.
/// Arrange: the consumer constructed with `verifier`
///   `AdmittedVerifier { concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused), identifier: VerifierConcreteKind::Mock }`
///   and the builder's defaults elsewhere.
/// Act:     `create_pairing`, once.
/// Assert:  the result matches `Ok(CreatePairingSuccessReturn { output:
///   Err(PairingConsumerErrorReturn::EncodingConsumer(
///   EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier {
///   relation: DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) })))))))) })`.
#[test]
fn consume_pairing_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    struct Case;
    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();
        fn consume_pairing_consumer_case<D1: IDecoderAdapter, D2: IDecoderAdapter>(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, D1, D2>,
        ) -> Self::Output {
            // Arrange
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
                                                MeasureErrorReturn::Verifier {
                                                    relation: DeliveryRelation::Mint,
                                                    error: VerifyOnChainErrorReturn::Mock(
                                                        MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                                                    ),
                                                }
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

/// Contract: Deployment record absent → the held deployment records carry no
///   record beneath the held verifier member's `contract_suite` and the typed
///   `PairingCurve` (`payload.declaration.curve`), so the lookup hands no
///   record inward and the refusal carrying `PairingCurve` the delivery proof
///   consumer returns is the output whole inside
///   `PairingConsumerErrorReturn::EncodingConsumer`.
/// Arrange: the consumer constructed with `deployment_records` populated
///   beneath `ContractSuiteIdentifier::Evm` with a record keyed only by
///   `PairingCurve::Bls12381` (leaving `PairingCurve::Bn254`, which the mock
///   pairing declares, absent), `verifier` the `AdmittedVerifier` form under
///   `RpcRefused`, the mode proving the verifier is never reached, and the
///   builder's defaults elsewhere.
/// Act:     `create_pairing`, once.
/// Assert:  destructure `Ok(CreatePairingSuccessReturn { output:
///   Err(PairingConsumerErrorReturn::EncodingConsumer(
///   EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve })))))))
///   })` and assert `curve` equals `PairingCurve::Bn254` by `assert_eq!`.
#[test]
fn consume_pairing_returns_the_refusal_naming_the_curve_the_records_hold_no_record_for() {
    struct Case;
    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();
        fn consume_pairing_consumer_case<D1: IDecoderAdapter, D2: IDecoderAdapter>(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, D1, D2>,
        ) -> Self::Output {
            // Arrange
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
