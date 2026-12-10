#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{
    AdmitChainCompositionErrorReturn, ChainFormsIdentifierDisagreement, CreateChainErrorReturn,
    MockICreateChainAdapterFailureMode, MockICreateChainAdapterOverrides,
    build_mock_i_create_chain_adapter,
};
use chain_forms::{
    ChainFormsIdentifier, CreateChainFormsParamsOverrides, CreateChainFormsReturn,
    CreateChainFormsSuccessReturn, build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms,
};
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::{
    build_mock_i_create_key_agreement_adapter, build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::IHashToScalarAdapter;
use kem::build_mock_i_create_kem_adapter;
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::build_mock_i_create_delivery_proof_adapter;
use random::{FillBytesErrorReturn, IRandomSourceAdapter};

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
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    EmitErrorReturn, GenerateConcrete, GenerateSelection, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode, build_create_generate_params,
    build_mock_i_admit_generate_composition_adapter, build_mock_i_create_generate_adapter,
    build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::{
    MeasureErrorReturn, MockIMeasureAdapterFailureMode, MockIMeasureAdapterOverrides,
    build_mock_i_measure_adapter,
};
use crate::run::provides::{
    ChainConsumerErrorReturn, DeliveryProofConsumerErrorReturn, KemConsumerErrorReturn,
    KeyAgreementConsumerErrorReturn, build_mock_i_admit_contexts_adapter,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
};

#[test]
fn consume_chain_forms_returns_the_chain_consumers_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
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
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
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

#[test]
fn consume_chain_forms_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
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
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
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
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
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
                                MeasureErrorReturn::RandomSource(
                                    FillBytesErrorReturn::MockIRandomSourceAdapter
                                ),
                            ),
                        ),
                    ),
                ),
            )),
        })
    ));
    // consume_chain_forms_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

#[test]
fn consume_chain_forms_returns_the_deployment_record_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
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
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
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

#[test]
fn consume_chain_forms_returns_the_chain_factorys_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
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
            let create_chain =
                build_mock_i_create_chain_adapter(MockICreateChainAdapterOverrides {
                    failure_mode: Some(MockICreateChainAdapterFailureMode::Incompatible),
                });
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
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
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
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
            Err(ChainFormsConsumerErrorReturn::Chain(CreateChainErrorReturn::Composition(error))),
    }) = result.expect("the case composes").output
    else {
        panic!("the chain factory refusal reaches the output");
    };
    assert_eq!(
        error,
        AdmitChainCompositionErrorReturn::Incompatible {
            forms: ChainFormsIdentifierDisagreement {
                required: ChainFormsIdentifier::EvmV1,
                declared: ChainFormsIdentifier::EvmV1,
            },
        }
    );
}
// consume_chain_forms_returns_the_chain_factorys_refusal_whole
