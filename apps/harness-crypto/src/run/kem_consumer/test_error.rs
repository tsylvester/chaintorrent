#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{IChainAdapter, IEntitlementStateAdapter};
use encoding::{IDecoderAdapter, IEncoderAdapter};
use kem::{
    CreateKemReturn, CreateKemSuccessReturn, build_create_kem_deps, build_create_kem_params,
    build_create_kem_payload, create_kem,
};
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, DeliveryRelation, MintPurpose,
    TransferPurpose, build_delivery_context,
};

use super::interface::{
    ConsumeKemConsumerCaseParams, ConsumeKemConsumerCasePayload, IKemConsumerCaseConsumer,
    KemConsumerErrorReturn, KemConsumerReturn,
};
use super::mock::{
    KemConsumerConstructorParamsOverrides, build_kem_consumer, build_kem_consumer_case_deps,
    build_kem_consumer_case_params, build_kem_consumer_case_payload, run_kem_consumer_case,
};
use crate::config::provides::{AdmittedGenerate, AdmittedVerifier, build_admitted_identities};
use crate::generate::provides::{
    EmitErrorReturn, GenerateConcrete, GenerateSelection, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode, build_create_generate_params,
};
use crate::measure::provides::MeasureErrorReturn;
use crate::run::provides::{DeliveryProofConsumerErrorReturn, KeyAgreementConsumerErrorReturn};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VerifierConcrete, VerifierConcreteKind, VerifyOnChainErrorReturn,
};

/// Contract: Key agreement consumer refused → the refusal the key agreement
///   consumer returns is the output whole, inside
///   `KemConsumerErrorReturn::KeyAgreementConsumer`.
/// Arrange: the consumer constructed with `generate` `AdmittedGenerate {
///   concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::WriteRefused),
///   identifier: GenerateConcrete::Mock, kinds }`, `kinds` the `kinds` of
///   `build_create_generate_params(Default::default())`, and `verifier`
///   `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused), identifier:
///   VerifierConcreteKind::Mock }`.
/// Act:     `create_kem`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateKemSuccessReturn { output:
///   Err(KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::GenerateConsumer(EmitErrorReturn::Mock(
///   MockIGenerateAdapterEmitErrorReturn::WriteRefused))))) })`, the pattern
///   naming every field because `KemConsumerErrorReturn` omits `PartialEq`.
#[test]
fn consume_kem_returns_the_key_agreement_consumers_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let kinds = build_create_generate_params(Default::default()).kinds;
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_kem_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                &admitted_identities,
                KemConsumerConstructorParamsOverrides {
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
            create_kem(
                &build_create_kem_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    consumer,
                    Default::default(),
                ),
                build_create_kem_params(Default::default()),
                build_create_kem_payload(Default::default()),
            )
        }
    }

    let deps = build_kem_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_kem_consumer_case(
        &deps,
        build_kem_consumer_case_params(Default::default()),
        build_kem_consumer_case_payload(Default::default()),
    );

    // Assert
    assert!(matches!(
        result.expect("the case composes").output,
        Ok(CreateKemSuccessReturn {
            output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                    DeliveryProofConsumerErrorReturn::GenerateConsumer(EmitErrorReturn::Mock(
                        MockIGenerateAdapterEmitErrorReturn::WriteRefused
                    ))
                )
            )),
        })
    ));
    // consume_kem_returns_the_key_agreement_consumers_refusal_whole
}

/// Contract: Measurement refused → the refusal `measure` returns reaches the
///   output whole, neither converted nor summarized.
/// Arrange: the consumer constructed with `verifier` `AdmittedVerifier {
///   concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }` and the default mock selections
///   elsewhere.
/// Act:     `create_kem`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateKemSuccessReturn { output:
///   Err(KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier {
///   relation: DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) })))) })`, the
///   pattern naming every field.
#[test]
fn consume_kem_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    // Arrange
    struct CaseConsumer;

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_kem_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                &admitted_identities,
                KemConsumerConstructorParamsOverrides {
                    verifier: Some(AdmittedVerifier {
                        concrete: VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::RpcRefused,
                        ),
                        identifier: VerifierConcreteKind::Mock,
                    }),
                    ..Default::default()
                },
            );
            create_kem(
                &build_create_kem_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    consumer,
                    Default::default(),
                ),
                build_create_kem_params(Default::default()),
                build_create_kem_payload(Default::default()),
            )
        }
    }

    let deps = build_kem_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_kem_consumer_case(
        &deps,
        build_kem_consumer_case_params(Default::default()),
        build_kem_consumer_case_payload(Default::default()),
    );

    // Assert
    assert!(matches!(
        result.expect("the case composes").output,
        Ok(CreateKemSuccessReturn {
            output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                    DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier {
                        relation: DeliveryRelation::Mint,
                        error: VerifyOnChainErrorReturn::Mock(
                            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                        ),
                    })
                )
            )),
        })
    ));
    // consume_kem_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

/// Contract: No deployment record → the refusal carrying the typed
///   `PairingCurve` the key agreement consumer returns is the output whole,
///   inside `KemConsumerErrorReturn::KeyAgreementConsumer`.
/// Arrange: the consumer constructed with `deployment_record` `None`,
///   `verifier` `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused), identifier:
///   VerifierConcreteKind::Mock }`, the mode proving the verifier is never
///   reached, and the default mock selections elsewhere.
/// Act:     `create_kem`, once, inside the consumer.
/// Assert:  the destructured `curve` equals `PairingCurve::Bn254` by
///   `assert_eq!`.
#[test]
fn consume_kem_returns_the_deployment_record_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_kem_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                &admitted_identities,
                KemConsumerConstructorParamsOverrides {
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
            create_kem(
                &build_create_kem_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    consumer,
                    Default::default(),
                ),
                build_create_kem_params(Default::default()),
                build_create_kem_payload(Default::default()),
            )
        }
    }

    let deps = build_kem_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_kem_consumer_case(
        &deps,
        build_kem_consumer_case_params(Default::default()),
        build_kem_consumer_case_payload(Default::default()),
    );

    // Assert
    let Ok(CreateKemSuccessReturn {
        output:
            Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                    DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve },
                ),
            )),
    }) = result.expect("the case composes").output
    else {
        panic!("the missing deployment-record refusal is the output")
    };
    assert_eq!(curve, PairingCurve::Bn254);
    // consume_kem_returns_the_deployment_record_refusal_whole
}
