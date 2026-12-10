#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{IChainAdapter, IEntitlementStateAdapter};
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::{
    CreateKeyAgreementErrorReturn, MockICreateKeyAgreementAdapterFailureMode,
    MockICreateKeyAgreementAdapterOverrides, build_mock_i_create_key_agreement_adapter,
    build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::{DomainTagTryNewErrorReturn, IHashToScalarAdapter};
use kem::{
    CreateKemReturn, CreateKemSuccessReturn, build_create_kem_deps, build_create_kem_params,
    build_create_kem_payload, create_kem,
};
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, MintPurpose, TransferPurpose,
    build_delivery_context, build_mock_i_create_delivery_proof_adapter,
};
use random::{FillBytesErrorReturn, IRandomSourceAdapter};

use super::interface::{
    ConsumeKemConsumerCaseParams, ConsumeKemConsumerCasePayload, IKemConsumerCaseConsumer,
    KemConsumerErrorReturn, KemConsumerReturn,
};
use super::mock::{
    KemConsumerConstructorParamsOverrides, build_kem_consumer, build_kem_consumer_case_deps,
    build_kem_consumer_case_params, build_kem_consumer_case_payload, run_kem_consumer_case,
};
use crate::config::provides::{AdmittedGenerate, AdmittedVerifier, build_admitted_identities};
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
use crate::run::provides::{DeliveryProofConsumerErrorReturn, KeyAgreementConsumerErrorReturn};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
};

/// Contract: Key agreement consumer refused → the refusal the key agreement
///   consumer returns is the output whole, inside
///   `KemConsumerErrorReturn::KeyAgreementConsumer`.
#[test]
fn consume_kem_returns_the_key_agreement_consumers_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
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
            let kinds = build_create_generate_params(Default::default()).kinds;
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_kem_consumer(
                payload.pairing,
                payload.chain,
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
#[test]
fn consume_kem_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    // Arrange
    struct CaseConsumer;

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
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
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_kem_consumer(
                payload.pairing,
                payload.chain,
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
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                &admitted_identities,
                Default::default(),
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
                    DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::RandomSource(
                        FillBytesErrorReturn::MockIRandomSourceAdapter
                    ))
                )
            )),
        })
    ));
    // consume_kem_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

/// Contract: No deployment record → the refusal carrying the typed
///   `PairingCurve` the key agreement consumer returns is the output whole,
///   inside `KemConsumerErrorReturn::KeyAgreementConsumer`.
#[test]
fn consume_kem_returns_the_deployment_record_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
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
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_kem_consumer(
                payload.pairing,
                payload.chain,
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

/// Contract: Key agreement factory refused → the refusal `create_key_agreement`
///   returns is the output whole, inside
///   `KemConsumerErrorReturn::KeyAgreement`.
#[test]
fn consume_kem_returns_the_key_agreement_factorys_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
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
            let create_key_agreement = build_mock_i_create_key_agreement_adapter(
                MockICreateKeyAgreementAdapterOverrides {
                    failure_mode: Some(MockICreateKeyAgreementAdapterFailureMode::PairingElGamal),
                },
            );
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_kem_consumer(
                payload.pairing,
                payload.chain,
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
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                &admitted_identities,
                Default::default(),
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
        output: Err(KemConsumerErrorReturn::KeyAgreement(error)),
    }) = result.expect("the case composes").output
    else {
        panic!("the key agreement factory refusal is the output")
    };
    assert!(matches!(
        error,
        CreateKeyAgreementErrorReturn::PairingElGamal(_)
    ));
    let CreateKeyAgreementErrorReturn::PairingElGamal(inner) = error;
    let debug = format!("{inner:?}");
    assert!(debug.contains("PossessionG1Tag"));
    let _ = DomainTagTryNewErrorReturn::Empty;
}
// consume_kem_returns_the_key_agreement_factorys_refusal_whole
