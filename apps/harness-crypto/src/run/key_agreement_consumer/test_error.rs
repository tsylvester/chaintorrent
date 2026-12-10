#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{IChainAdapter, IEntitlementStateAdapter};
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::{
    CreateKeyAgreementReturn, CreateKeyAgreementSuccessReturn, build_create_key_agreement_deps,
    build_create_key_agreement_params, build_create_key_agreement_payload,
    build_mock_i_lookup_envelope_declaration_adapter, create_key_agreement,
};
use hash_to_scalar::IHashToScalarAdapter;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve, VerifierGroupArithmetic};
use proof::{
    AdmitProofCompositionErrorReturn, AdmitProofCompositionIncompatible,
    CreateDeliveryProofErrorReturn, DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, MintPurpose,
    MockICreateDeliveryProofAdapterFailureMode, MockICreateDeliveryProofAdapterOverrides,
    TransferPurpose, build_create_delivery_proof_params, build_delivery_context,
    build_mock_i_create_delivery_proof_adapter,
};
use random::IRandomSourceAdapter;

use super::interface::{
    ConsumeKeyAgreementConsumerCaseParams, ConsumeKeyAgreementConsumerCasePayload,
    IKeyAgreementConsumerCaseConsumer, KeyAgreementConsumerErrorReturn, KeyAgreementConsumerReturn,
};
use super::mock::{
    KeyAgreementConsumerConstructorParamsOverrides, build_key_agreement_consumer,
    build_key_agreement_consumer_case_deps, build_key_agreement_consumer_case_params,
    build_key_agreement_consumer_case_payload, run_key_agreement_consumer_case,
};
use crate::config::provides::{AdmittedGenerate, AdmittedVerifier};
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
use crate::run::provides::DeliveryProofConsumerErrorReturn;
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
};
use random::FillBytesErrorReturn;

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

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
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
            let kinds = build_create_generate_params(Default::default()).kinds;
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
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
            output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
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

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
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
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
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
                Default::default(),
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
            output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::RandomSource(
                    FillBytesErrorReturn::MockIRandomSourceAdapter
                ))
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

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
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
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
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

/// Contract: Delivery proof factory refused → the refusal
///   `create_delivery_proof` returns is the output whole, inside
///   `KeyAgreementConsumerErrorReturn::DeliveryProof`.
/// Arrange: `MockICreateDeliveryProofAdapter` under `Incompatible`.
/// Act:     `create_key_agreement`, once, inside the consumer.
/// Assert:  the output matches `Err(KeyAgreementConsumerErrorReturn::
///   DeliveryProof(CreateDeliveryProofErrorReturn::Composition(..)))`.
#[test]
fn consume_key_agreement_returns_the_delivery_proof_factorys_refusal_whole() {
    struct CaseConsumer;

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            // Arrange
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
            let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(
                MockICreateDeliveryProofAdapterOverrides {
                    failure_mode: Some(MockICreateDeliveryProofAdapterFailureMode::Incompatible),
                },
            );
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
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
                Default::default(),
            );
            // Act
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
    let result = run_key_agreement_consumer_case(
        &deps,
        build_key_agreement_consumer_case_params(Default::default()),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    );
    // Assert
    let expected_concrete = build_create_delivery_proof_params(Default::default()).concrete;
    let Ok(CreateKeyAgreementSuccessReturn {
        output: Err(KeyAgreementConsumerErrorReturn::DeliveryProof(error)),
    }) = result.expect("the case composes").output
    else {
        panic!("the delivery proof factory refusal is the output")
    };
    assert_eq!(
        error,
        CreateDeliveryProofErrorReturn::Composition(
            AdmitProofCompositionErrorReturn::Incompatible(
                AdmitProofCompositionIncompatible::VerifierForm {
                    concrete: expected_concrete,
                    supported: &[VerifierGroupArithmetic::FirstGroupOnly],
                    provided: VerifierGroupArithmetic::BothGroups,
                },
            ),
        )
    );
}
// consume_key_agreement_returns_the_delivery_proof_factorys_refusal_whole
