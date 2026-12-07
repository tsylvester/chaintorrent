#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use chain::{ChainMemberIdentifier, IChainAdapter, IEntitlementStateAdapter};
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::{
    CreateKeyAgreementReturn, CreateKeyAgreementSuccessReturn, build_create_key_agreement_deps,
    build_create_key_agreement_params, build_create_key_agreement_payload, create_key_agreement,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, DeliveryRelation, MintPurpose,
    TransferPurpose, build_delivery_context,
};

use super::interface::{
    ConsumeKeyAgreementConsumerCaseParams, ConsumeKeyAgreementConsumerCasePayload,
    IKeyAgreementConsumerCaseConsumer, KeyAgreementConsumerErrorReturn,
    KeyAgreementConsumerReturn,
};
use super::mock::{
    KeyAgreementConsumerConstructorParamsOverrides, build_key_agreement_consumer,
    build_key_agreement_consumer_case_deps, build_key_agreement_consumer_case_params,
    build_key_agreement_consumer_case_payload, run_key_agreement_consumer_case,
};
use crate::config::provides::{AdmittedGenerate, AdmittedVerifier};
use crate::generate::provides::{
    EmitErrorReturn, GenerateConcrete, GenerateSelection, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode, build_create_generate_params,
};
use crate::measure::provides::MeasureErrorReturn;
use crate::run::provides::DeliveryProofConsumerErrorReturn;
use crate::verifier::provides::{
    AdmitVerifierCompositionErrorReturn, ChainMemberIdentifierDisagreementOverrides,
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VerifierConcrete, VerifierConcreteKind, VerifyOnChainErrorReturn,
    build_chain_member_identifier_disagreement,
};

fn assert_no_mock_emitted_file_exists() {
    for path in [
        "g1_addition",
        "g1_multi_scalar_multiplication",
        "hash_to_scalar",
        "decode_rejection",
        "identity_mapping",
    ] {
        assert!(!Path::new(path).exists());
    }
}

/// Contract: Delivery proof consumer refused (verifier composition) → the
///   verifier composition refusal reaches the output whole inside
///   `KeyAgreementConsumerErrorReturn::DeliveryProofConsumer`, with no file
///   written.
/// Arrange: the consumer constructed with `chain_declaration` overridden to
///   `Some(payload.chain_declaration)` (`ChainMemberIdentifier::Mock` from the
///   default mock chain selection) and the default mock delivery proof,
///   generate, and verifier selections.
/// Act:     `create_key_agreement`, once, inside the consumer.
/// Assert:  the destructured error equals the independently built
///   `AdmitVerifierCompositionErrorReturn::Incompatible` carrying the chain
///   member disagreement of required `ChainMemberIdentifier::Base` against
///   declared `ChainMemberIdentifier::Mock` and `None` elsewhere, and no
///   emitted file exists.
#[test]
fn consume_key_agreement_returns_the_verifier_composition_refusal_before_any_factory_call() {
    // Arrange
    struct CaseConsumer;

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                payload.identities.clone(),
                payload.identities[0],
                KeyAgreementConsumerConstructorParamsOverrides {
                    chain_declaration: Some(payload.chain_declaration),
                    ..Default::default()
                },
            );
            create_key_agreement(
                &build_create_key_agreement_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_key_agreement_params(Default::default()),
                build_create_key_agreement_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];
    let deps = build_key_agreement_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_key_agreement_consumer_case(
        &deps,
        build_key_agreement_consumer_case_params(Default::default()),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    let Ok(CreateKeyAgreementSuccessReturn {
        output:
            Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                DeliveryProofConsumerErrorReturn::VerifierComposition(error),
            )),
    }) = result.expect("the case composes").output
    else {
        panic!("the verifier composition refusal is the output")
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
    assert_no_mock_emitted_file_exists();
    // consume_key_agreement_returns_the_verifier_composition_refusal_before_any_factory_call
}

/// Contract: Delivery proof consumer refused → the refusal the delivery proof
///   consumer returns is the output whole, inside
///   `KeyAgreementConsumerErrorReturn::DeliveryProofConsumer`.
/// Arrange: the consumer constructed with `generate` `AdmittedGenerate {
///   concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::WriteRefused),
///   identifier: GenerateConcrete::Mock, kinds }`, `kinds` the `kinds` of
///   `build_create_generate_params(Default::default())`, and `verifier`
///   `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused), identifier:
///   VerifierConcreteKind::Mock }`.
/// Act:     `create_key_agreement`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateKeyAgreementSuccessReturn { output:
///   Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::GenerateConsumer(EmitErrorReturn::Mock(
///   MockIGenerateAdapterEmitErrorReturn::WriteRefused)))) })`, the pattern
///   naming every field because `KeyAgreementConsumerErrorReturn` omits
///   `PartialEq`.
#[test]
fn consume_key_agreement_returns_the_delivery_proof_consumers_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let kinds = build_create_generate_params(Default::default()).kinds;
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                payload.identities.clone(),
                payload.identities[0],
                KeyAgreementConsumerConstructorParamsOverrides {
                    generate: Some(AdmittedGenerate {
                        concrete: GenerateSelection::Mock(
                            MockIGenerateAdapterFailureMode::WriteRefused,
                        ),
                        identifier: GenerateConcrete::Mock,
                        kinds,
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
            create_key_agreement(
                &build_create_key_agreement_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_key_agreement_params(Default::default()),
                build_create_key_agreement_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];
    let deps = build_key_agreement_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_key_agreement_consumer_case(
        &deps,
        build_key_agreement_consumer_case_params(Default::default()),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    assert!(matches!(
        result.expect("the case composes").output,
        Ok(CreateKeyAgreementSuccessReturn {
            output:
                Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                    DeliveryProofConsumerErrorReturn::GenerateConsumer(EmitErrorReturn::Mock(
                        MockIGenerateAdapterEmitErrorReturn::WriteRefused
                    ))
                )),
        })
    ));
    // consume_key_agreement_returns_the_delivery_proof_consumers_refusal_whole
}

/// Contract: Measurement refused → the refusal `measure` returns reaches the
///   output whole, neither converted nor summarized.
/// Arrange: the consumer constructed with `verifier` `AdmittedVerifier {
///   concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }` and the default mock generate
///   and delivery proof selections.
/// Act:     `create_key_agreement`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateKeyAgreementSuccessReturn { output:
///   Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier {
///   relation: DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) }))) })`, the
///   pattern naming every field.
#[test]
fn consume_key_agreement_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    // Arrange
    struct CaseConsumer;

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                payload.identities.clone(),
                payload.identities[0],
                KeyAgreementConsumerConstructorParamsOverrides {
                    verifier: Some(AdmittedVerifier {
                        concrete: VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::RpcRefused,
                        ),
                        identifier: VerifierConcreteKind::Mock,
                    }),
                    ..Default::default()
                },
            );
            create_key_agreement(
                &build_create_key_agreement_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_key_agreement_params(Default::default()),
                build_create_key_agreement_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];
    let deps = build_key_agreement_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_key_agreement_consumer_case(
        &deps,
        build_key_agreement_consumer_case_params(Default::default()),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    assert!(matches!(
        result.expect("the case composes").output,
        Ok(CreateKeyAgreementSuccessReturn {
            output:
                Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                    DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier {
                        relation: DeliveryRelation::Mint,
                        error: VerifyOnChainErrorReturn::Mock(
                            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                        ),
                    })
                )),
        })
    ));
    // consume_key_agreement_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

/// Contract: No deployment record → the refusal carrying the typed
///   `PairingCurve` the delivery proof consumer returns is the output whole,
///   inside `KeyAgreementConsumerErrorReturn::DeliveryProofConsumer`.
/// Arrange: the consumer constructed with `deployment_record` `None`,
///   `verifier` `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused), identifier:
///   VerifierConcreteKind::Mock }`, the mode proving the verifier is never
///   reached, and the default mock generate and delivery proof selections.
/// Act:     `create_key_agreement`, once, inside the consumer.
/// Assert:  the destructured `curve` equals `PairingCurve::Bn254` by
///   `assert_eq!`.
#[test]
fn consume_key_agreement_returns_the_deployment_record_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                payload.identities.clone(),
                payload.identities[0],
                KeyAgreementConsumerConstructorParamsOverrides {
                    verifier: Some(AdmittedVerifier {
                        concrete: VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::RpcRefused,
                        ),
                        identifier: VerifierConcreteKind::Mock,
                    }),
                    deployment_record: Some(None),
                    ..Default::default()
                },
            );
            create_key_agreement(
                &build_create_key_agreement_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_key_agreement_params(Default::default()),
                build_create_key_agreement_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];
    let deps = build_key_agreement_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_key_agreement_consumer_case(
        &deps,
        build_key_agreement_consumer_case_params(Default::default()),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    let Ok(CreateKeyAgreementSuccessReturn {
        output:
            Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve },
            )),
    }) = result.expect("the case composes").output
    else {
        panic!("the missing deployment-record refusal is the output")
    };
    assert_eq!(curve, PairingCurve::Bn254);
    // consume_key_agreement_returns_the_deployment_record_refusal_whole
}
