#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use chain::{ChainMemberIdentifier, ChainSelectionOverrides, build_chain_selection};
use chain_forms::{
    CreateChainFormsParamsOverrides, CreateChainFormsReturn, CreateChainFormsSuccessReturn,
    build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms,
};
use encoding::{IDecoderAdapter, IEncoderAdapter};
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::DeliveryRelation;

use super::interface::{
    ChainFormsConsumerErrorReturn, ChainFormsConsumerReturn, ConsumeChainFormsConsumerCaseParams,
    ConsumeChainFormsConsumerCasePayload, IChainFormsConsumerCaseConsumer,
};
use super::mock::{
    ChainFormsConsumerConstructorParamsOverrides, build_chain_forms_consumer,
    build_chain_forms_consumer_case_deps, build_chain_forms_consumer_case_params,
    build_chain_forms_consumer_case_payload, run_chain_forms_consumer_case,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedVerifier, build_admitted_identities, build_admitted_statements,
};
use crate::generate::provides::{
    EmitErrorReturn, GenerateConcrete, GenerateSelection, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode, build_create_generate_params,
};
use crate::measure::provides::MeasureErrorReturn;
use crate::run::provides::{
    ChainConsumerErrorReturn, DeliveryProofConsumerErrorReturn, KemConsumerErrorReturn,
    KeyAgreementConsumerErrorReturn,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionErrorReturn, ChainMemberIdentifierDisagreementOverrides,
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VerifierConcrete, VerifierConcreteKind, VerifyOnChainErrorReturn,
    build_chain_member_identifier_disagreement,
};

/// Contract: Chain consumer refused (verifier composition) → the verifier
///   composition refusal reaches the output whole inside
///   `ChainFormsConsumerErrorReturn::ChainConsumer`, with no file written.
/// Arrange: the consumer constructed with `chain` overridden to
///   `Some(build_chain_selection(ChainMemberIdentifier::Mock,
///   ChainSelectionOverrides::default()))` and the builder's defaults
///   elsewhere.
/// Act:     `create_chain_forms`, once, inside the consumer.
/// Assert:  destructure `Ok(CreateChainFormsSuccessReturn { output:
///   Err(ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::
///   KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::
///   DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::
///   VerifierComposition(error)))))) })`, assert `error` equals the
///   independently built `AdmitVerifierCompositionErrorReturn::Incompatible`
///   carrying `chain_member: Some(build_chain_member_identifier_disagreement(
///   ChainMemberIdentifierDisagreementOverrides { required:
///   Some(ChainMemberIdentifier::Base), declared:
///   Some(ChainMemberIdentifier::Mock) }))` and `None` elsewhere by
///   `assert_eq!`, and assert no emitted file exists.
#[test]
fn consume_chain_forms_returns_the_verifier_composition_refusal_when_the_chain_member_disagrees() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, E>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    chain: Some(build_chain_selection(
                        ChainMemberIdentifier::Mock,
                        ChainSelectionOverrides::default(),
                    )),
                    ..Default::default()
                },
            );

            // Act
            create_chain_forms(
                &build_create_chain_forms_deps(consumer, payload.encoder, Default::default()),
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    encoder: Some(payload.encoding_declaration.concrete),
                    ..Default::default()
                }),
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    let deps = build_chain_forms_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_forms_consumer_case(
        &deps,
        build_chain_forms_consumer_case_params(Default::default()),
        build_chain_forms_consumer_case_payload(Default::default()),
    );

    // Assert
    let Ok(CreateChainFormsSuccessReturn {
        output:
            Err(ChainFormsConsumerErrorReturn::ChainConsumer(ChainConsumerErrorReturn::KemConsumer(
                KemConsumerErrorReturn::KeyAgreementConsumer(
                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                        DeliveryProofConsumerErrorReturn::VerifierComposition(error),
                    ),
                ),
            ))),
    }) = result.expect("the case composes").output
    else {
        panic!("the verifier composition refusal reaches the output");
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
        }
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
    // consume_chain_forms_returns_the_verifier_composition_refusal_when_the_chain_member_disagrees
}

/// Contract: Chain consumer refused → the refusal the chain consumer returns
///   is the output whole, inside `ChainFormsConsumerErrorReturn::ChainConsumer`.
/// Arrange: the consumer constructed with `generate` `AdmittedGenerate {
///   concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::
///   WriteRefused), identifier: GenerateConcrete::Mock, kinds }`, `kinds` the
///   `kinds` of `build_create_generate_params(Default::default())`, and
///   `verifier` `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused), identifier:
///   VerifierConcreteKind::Mock }`.
/// Act:     `create_chain_forms`, once, inside the consumer.
/// Assert:  destructure `Ok(CreateChainFormsSuccessReturn { output:
///   Err(ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::
///   KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::
///   DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::
///   GenerateConsumer(EmitErrorReturn::Mock(error))))))) })` and assert
///   `error` equals `MockIGenerateAdapterEmitErrorReturn::WriteRefused` by
///   `assert_eq!`.
#[test]
fn consume_chain_forms_returns_the_chain_consumers_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, E>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    generate: Some(AdmittedGenerate {
                        concrete: GenerateSelection::Mock(
                            MockIGenerateAdapterFailureMode::WriteRefused,
                        ),
                        identifier: GenerateConcrete::Mock,
                        kinds: build_create_generate_params(Default::default()).kinds,
                    }),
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
            create_chain_forms(
                &build_create_chain_forms_deps(consumer, payload.encoder, Default::default()),
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    encoder: Some(payload.encoding_declaration.concrete),
                    ..Default::default()
                }),
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    let deps = build_chain_forms_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_forms_consumer_case(
        &deps,
        build_chain_forms_consumer_case_params(Default::default()),
        build_chain_forms_consumer_case_payload(Default::default()),
    );

    // Assert
    let Ok(CreateChainFormsSuccessReturn {
        output:
            Err(ChainFormsConsumerErrorReturn::ChainConsumer(ChainConsumerErrorReturn::KemConsumer(
                KemConsumerErrorReturn::KeyAgreementConsumer(
                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                        DeliveryProofConsumerErrorReturn::GenerateConsumer(EmitErrorReturn::Mock(
                            error,
                        )),
                    ),
                ),
            ))),
    }) = result.expect("the case composes").output
    else {
        panic!("the chain consumer's refusal reaches the output");
    };
    assert_eq!(error, MockIGenerateAdapterEmitErrorReturn::WriteRefused);
    // consume_chain_forms_returns_the_chain_consumers_refusal_whole
}

/// Contract: Measurement refused → the refusal `measure` returns reaches the
///   output whole, neither converted nor summarized.
/// Arrange: the consumer constructed with `verifier` `AdmittedVerifier {
///   concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::
///   RpcRefused), identifier: VerifierConcreteKind::Mock }` and the builder's
///   defaults elsewhere.
/// Act:     `create_chain_forms`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateChainFormsSuccessReturn { output:
///   Err(ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::
///   KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::
///   DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(
///   MeasureErrorReturn::Verifier { relation: DeliveryRelation::Mint, error:
///   VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) })))))) })`.
#[test]
fn consume_chain_forms_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, E>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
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
            create_chain_forms(
                &build_create_chain_forms_deps(consumer, payload.encoder, Default::default()),
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    encoder: Some(payload.encoding_declaration.concrete),
                    ..Default::default()
                }),
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    let deps = build_chain_forms_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_forms_consumer_case(
        &deps,
        build_chain_forms_consumer_case_params(Default::default()),
        build_chain_forms_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result.expect("the case composes").output;
    assert!(matches!(
        output,
        Ok(CreateChainFormsSuccessReturn {
            output: Err(ChainFormsConsumerErrorReturn::ChainConsumer(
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
                            ),
                        ),
                    ),
                ),
            )),
        })
    ));
    // consume_chain_forms_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

/// Contract: No deployment record → the refusal carrying the typed
///   `PairingCurve` the chain consumer returns is the output whole, inside
///   `ChainFormsConsumerErrorReturn::ChainConsumer`.
/// Arrange: the consumer constructed with `deployment_record` `None`,
///   `verifier` `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused), identifier:
///   VerifierConcreteKind::Mock }`, the mode proving the verifier is never
///   reached, and the builder's defaults elsewhere.
/// Act:     `create_chain_forms`, once, inside the consumer.
/// Assert:  destructure `Ok(CreateChainFormsSuccessReturn { output:
///   Err(ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::
///   KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::
///   DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::
///   MissingDeploymentRecord { curve }))))) })` and assert `curve` equals
///   `PairingCurve::Bn254` by `assert_eq!`.
#[test]
fn consume_chain_forms_returns_the_deployment_record_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, E>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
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

            // Act
            create_chain_forms(
                &build_create_chain_forms_deps(consumer, payload.encoder, Default::default()),
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    encoder: Some(payload.encoding_declaration.concrete),
                    ..Default::default()
                }),
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    let deps = build_chain_forms_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_forms_consumer_case(
        &deps,
        build_chain_forms_consumer_case_params(Default::default()),
        build_chain_forms_consumer_case_payload(Default::default()),
    );

    // Assert
    let Ok(CreateChainFormsSuccessReturn {
        output:
            Err(ChainFormsConsumerErrorReturn::ChainConsumer(ChainConsumerErrorReturn::KemConsumer(
                KemConsumerErrorReturn::KeyAgreementConsumer(
                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                        DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve },
                    ),
                ),
            ))),
    }) = result.expect("the case composes").output
    else {
        panic!("the deployment-record refusal reaches the output");
    };
    assert_eq!(curve, PairingCurve::Bn254);
    // consume_chain_forms_returns_the_deployment_record_refusal_whole
}
