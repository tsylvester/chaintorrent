#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use chain::{ChainMemberIdentifier, ChainSelectionOverrides, build_chain_selection};
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, CreateEncodingDepsOverrides, CreateEncodingReturn,
    CreateEncodingSuccessReturn, FromFieldErrorReturn, IDecoderAdapter, build_create_encoding_deps,
    build_create_encoding_params, build_create_encoding_payload, create_encoding,
    lookup_encoding_declaration,
};
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::DeliveryRelation;

use super::interface::{
    ConsumeEncodingConsumerCaseParams, ConsumeEncodingConsumerCasePayload,
    EncodingConsumerErrorReturn, EncodingConsumerReturn, IEncodingConsumerCaseConsumer,
};
use super::mock::{
    EncodingConsumerConstructorParamsOverrides, build_encoding_consumer,
    build_encoding_consumer_case_deps, build_encoding_consumer_case_params,
    build_encoding_consumer_case_payload, run_encoding_consumer_case,
};
use crate::config::provides::{
    AdmittedStatementsOverrides, AdmittedVerifier, CanonicalDeliveryContextOverrides,
    build_admitted_identities, build_admitted_statements, build_canonical_delivery_context,
};
use crate::measure::provides::MeasureErrorReturn;
use crate::run::provides::{
    AdmitContextsErrorReturn, ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn,
    DeliveryContextField, DeliveryProofConsumerErrorReturn, KemConsumerErrorReturn,
    KeyAgreementConsumerErrorReturn,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionErrorReturn, ChainMemberIdentifierDisagreementOverrides,
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VerifierConcrete, VerifierConcreteKind, VerifyOnChainErrorReturn,
    build_chain_member_identifier_disagreement,
};

/// Contract: Forms consumer refused → the refusal the `ChainFormsConsumer`
///   returns is the output whole, inside
///   `EncodingConsumerErrorReturn::ChainFormsConsumer`, and is neither
///   converted nor summarized.
/// Arrange: `AdmittedStatements` whose `mint` is
///   `build_canonical_delivery_context` overriding `seller` with a
///   `CanonicalFieldValue::Text` and whose `transfer` is the builder at its
///   defaults, with the builder's defaults elsewhere.
/// Act:     `create_encoding`, once, inside the consumer.
/// Assert:  destructure `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::MintContext(error)))) })` and assert `error`
///   equals `AdmitContextsErrorReturn::Field { field:
///   DeliveryContextField::Seller, error: FromFieldErrorReturn::WrongKind {
///   expected: CanonicalFieldKind::FixedBytes20 } }` by `assert_eq!`.
#[test]
fn consume_encoding_returns_the_forms_consumers_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, E>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IDecoderAdapter,
        {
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
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    ..Default::default()
                },
            );
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(Default::default()),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let deps = build_encoding_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_encoding_consumer_case(
        &deps,
        build_encoding_consumer_case_params(Default::default()),
        build_encoding_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result.expect("the case composes").output;
    let Ok(CreateEncodingSuccessReturn {
        output:
            Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                ChainFormsConsumerErrorReturn::ChainConsumer(
                    ChainConsumerErrorReturn::MintContext(error),
                ),
            )),
    }) = output
    else {
        panic!("expected mint context refusal");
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
    // consume_encoding_returns_the_forms_consumers_refusal_whole
}

/// Contract: Measurement refused → the refusal `measure` returns reaches the
///   output whole, inside `EncodingConsumerErrorReturn::ChainFormsConsumer`.
/// Arrange: the consumer constructed with `verifier` `AdmittedVerifier {
///   concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }` and the builder's defaults
///   elsewhere.
/// Act:     `create_encoding`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier {
///   relation: DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) }))))))) })`.
#[test]
fn consume_encoding_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, E>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    verifier: Some(AdmittedVerifier {
                        concrete: VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::RpcRefused,
                        ),
                        identifier: VerifierConcreteKind::Mock,
                    }),
                    ..Default::default()
                },
            );
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(Default::default()),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let deps = build_encoding_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_encoding_consumer_case(
        &deps,
        build_encoding_consumer_case_params(Default::default()),
        build_encoding_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result.expect("the case composes").output;
    assert!(matches!(
        output,
        Ok(CreateEncodingSuccessReturn {
            output: Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                ChainFormsConsumerErrorReturn::ChainConsumer(
                    ChainConsumerErrorReturn::KemConsumer(
                        KemConsumerErrorReturn::KeyAgreementConsumer(
                            KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::Measure(
                                    MeasureErrorReturn::Verifier {
                                        relation: DeliveryRelation::Mint,
                                        error: VerifyOnChainErrorReturn::Mock(
                                            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                                        )
                                    }
                                )
                            )
                        )
                    )
                )
            )),
        })
    ));
    // consume_encoding_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

/// Contract: No deployment record → the refusal carrying the typed
///   `PairingCurve` the forms consumer returns is the output whole, inside
///   `EncodingConsumerErrorReturn::ChainFormsConsumer`.
/// Arrange: the consumer constructed with `deployment_record` `None`,
///   `verifier` `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused), identifier:
///   VerifierConcreteKind::Mock }`, the mode proving the verifier is never
///   reached, and the builder's defaults elsewhere.
/// Act:     `create_encoding`, once, inside the consumer.
/// Assert:  destructure `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve }))))))
///   })` and assert `curve` equals `PairingCurve::Bn254` by `assert_eq!`.
#[test]
fn consume_encoding_returns_the_deployment_record_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, E>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    deployment_record: Some(None),
                    verifier: Some(AdmittedVerifier {
                        concrete: VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::RpcRefused,
                        ),
                        identifier: VerifierConcreteKind::Mock,
                    }),
                    ..Default::default()
                },
            );
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(Default::default()),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let deps = build_encoding_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_encoding_consumer_case(
        &deps,
        build_encoding_consumer_case_params(Default::default()),
        build_encoding_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result.expect("the case composes").output;
    let Ok(CreateEncodingSuccessReturn {
        output:
            Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                ChainFormsConsumerErrorReturn::ChainConsumer(
                    ChainConsumerErrorReturn::KemConsumer(
                        KemConsumerErrorReturn::KeyAgreementConsumer(
                            KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve },
                            ),
                        ),
                    ),
                ),
            )),
    }) = output
    else {
        panic!("expected missing deployment record refusal");
    };
    assert_eq!(curve, PairingCurve::Bn254);
    // consume_encoding_returns_the_deployment_record_refusal_whole
}

/// Contract: Forms consumer refused (verifier composition) → the verifier
///   composition refusal reaches the output whole inside
///   `EncodingConsumerErrorReturn::ChainFormsConsumer`, with no file written.
/// Arrange: the consumer constructed with `chain` overridden to
///   `Some(build_chain_selection(ChainMemberIdentifier::Mock,
///   ChainSelectionOverrides::default()))` and the builder's defaults elsewhere.
/// Act:     `create_encoding`, once, inside the consumer.
/// Assert:  destructure `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::VerifierComposition(error))))))) })`,
///   assert `error` equals the independently built
///   `AdmitVerifierCompositionErrorReturn::Incompatible` carrying
///   `chain_member: Some(build_chain_member_identifier_disagreement(
///   ChainMemberIdentifierDisagreementOverrides { required:
///   Some(ChainMemberIdentifier::Base), declared:
///   Some(ChainMemberIdentifier::Mock) }))` and `None` elsewhere by
///   `assert_eq!`, and assert no emitted file exists.
#[test]
fn consume_encoding_returns_the_verifier_composition_refusal_when_the_chain_member_disagrees() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, E>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain: Some(build_chain_selection(
                        ChainMemberIdentifier::Mock,
                        ChainSelectionOverrides::default(),
                    )),
                    ..Default::default()
                },
            );
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(Default::default()),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let deps = build_encoding_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_encoding_consumer_case(
        &deps,
        build_encoding_consumer_case_params(Default::default()),
        build_encoding_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result.expect("the case composes").output;
    let Ok(CreateEncodingSuccessReturn {
        output:
            Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                ChainFormsConsumerErrorReturn::ChainConsumer(
                    ChainConsumerErrorReturn::KemConsumer(
                        KemConsumerErrorReturn::KeyAgreementConsumer(
                            KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::VerifierComposition(error),
                            ),
                        ),
                    ),
                ),
            )),
    }) = output
    else {
        panic!("expected verifier composition refusal");
    };
    assert_eq!(
        error,
        AdmitVerifierCompositionErrorReturn::Incompatible {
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
        },
    );
    for path in [
        "g1_addition",
        "g1_multi_scalar_multiplication",
        "hash_to_scalar",
        "decode_rejection",
        "identity_mapping",
    ] {
        assert!(!Path::new(path).exists());
    }
    // consume_encoding_returns_the_verifier_composition_refusal_when_the_chain_member_disagrees
}
