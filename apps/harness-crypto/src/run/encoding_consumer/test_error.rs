#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::build_mock_i_create_chain_adapter;
use chain_forms::{
    AdmitChainFormsCompositionErrorReturn, ChainFormsConcrete, CreateChainFormsErrorReturn,
    MockICreateChainFormsAdapterFailureMode, MockICreateChainFormsAdapterOverrides,
    build_mock_i_create_chain_forms_adapter,
};
use encoding::{
    CanonicalFieldKind, CreateEncodingDepsOverrides, CreateEncodingReturn,
    CreateEncodingSuccessReturn, FromFieldErrorReturn, IDecoderAdapter, build_create_encoding_deps,
    build_create_encoding_params, build_create_encoding_payload, create_encoding,
    lookup_encoding_declaration,
};
use envelope::{
    build_mock_i_create_key_agreement_adapter, build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::IHashToScalarAdapter;
use kem::build_mock_i_create_kem_adapter;
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::build_mock_i_create_delivery_proof_adapter;
use random::{FillBytesErrorReturn, IRandomSourceAdapter};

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
    AdmittedVerifier, build_admitted_identities, build_admitted_statements,
};
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    build_mock_i_admit_generate_composition_adapter, build_mock_i_create_generate_adapter,
    build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::{
    MeasureErrorReturn, MockIMeasureAdapterFailureMode, MockIMeasureAdapterOverrides,
    build_mock_i_measure_adapter,
};
use crate::run::provides::{
    AdmitContextsErrorReturn, ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn,
    DeliveryContextField, DeliveryProofConsumerErrorReturn, KemConsumerErrorReturn,
    KeyAgreementConsumerErrorReturn, MockIAdmitContextsAdapterFailureMode,
    MockIAdmitContextsAdapterOverrides, build_mock_i_admit_contexts_adapter,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
};

#[test]
fn consume_encoding_returns_the_forms_consumers_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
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
            let admit_contexts =
                build_mock_i_admit_contexts_adapter(MockIAdmitContextsAdapterOverrides {
                    failure_mode: Some(MockIAdmitContextsAdapterFailureMode::MintRefused),
                });
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let create_chain = build_mock_i_create_chain_adapter(Default::default());
            let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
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
            field: DeliveryContextField::SourceEntitlement,
            error: FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned256,
            },
        },
    );
    // consume_encoding_returns_the_forms_consumers_refusal_whole
}

#[test]
fn consume_encoding_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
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
            let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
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
    assert!(matches!(
        output,
        Ok(CreateEncodingSuccessReturn {
            output: Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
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
            )),
        })
    ));
    // consume_encoding_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

#[test]
fn consume_encoding_returns_the_deployment_record_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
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
            let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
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

#[test]
fn consume_encoding_returns_the_chain_forms_factorys_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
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
            let create_chain_forms =
                build_mock_i_create_chain_forms_adapter(MockICreateChainFormsAdapterOverrides {
                    failure_mode: Some(MockICreateChainFormsAdapterFailureMode::Incompatible),
                });
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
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
        output: Err(EncodingConsumerErrorReturn::ChainForms(error)),
    }) = output
    else {
        panic!("expected chain forms factory refusal");
    };
    assert_eq!(
        error,
        CreateChainFormsErrorReturn::Composition(
            AdmitChainFormsCompositionErrorReturn::Incompatible {
                concrete: ChainFormsConcrete::Mock,
                disagreements: Vec::new(),
            }
        )
    );
}
// consume_encoding_returns_the_chain_forms_factorys_refusal_whole
