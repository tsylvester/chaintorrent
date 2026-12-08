#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use chain::{ChainMemberIdentifier, IChainAdapter, IEntitlementStateAdapter};
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::IKeyAgreementAdapter;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::{
    CreateDeliveryProofPayloadOverrides, CreateDeliveryProofReturn,
    CreateDeliveryProofSuccessReturn, DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER,
    DeliveryRelation, MintPurpose, TransferPurpose, build_create_delivery_proof_deps,
    build_create_delivery_proof_params, build_create_delivery_proof_payload,
    build_delivery_context, create_delivery_proof,
};

use super::interface::{
    ConsumeDeliveryProofConsumerCaseParams, ConsumeDeliveryProofConsumerCasePayload,
    DeliveryProofConsumerErrorReturn, DeliveryProofConsumerReturn,
    IDeliveryProofConsumerCaseConsumer,
};
use super::mock::{
    DeliveryProofConsumerConstructorParamsOverrides, build_delivery_proof_consumer,
    build_delivery_proof_consumer_case_deps, build_delivery_proof_consumer_case_params,
    build_delivery_proof_consumer_case_payload, run_delivery_proof_consumer_case,
};
use crate::config::provides::{AdmittedGenerate, AdmittedVerifier};
use crate::generate::provides::{
    CreateGenerateErrorReturn, EmitErrorReturn, GenerateConcrete, GenerateSelection,
    MockIGenerateAdapterEmitErrorReturn, MockIGenerateAdapterFailureMode, VectorKind,
    build_create_generate_params,
};
use crate::measure::provides::MeasureErrorReturn;
use crate::verifier::provides::{
    AdmitVerifierCompositionErrorReturn, ChainMemberIdentifierDisagreementOverrides,
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VerifierConcrete, VerifierConcreteKind, VerifyOnChainErrorReturn,
    build_chain_member_identifier_disagreement,
};

fn assert_no_mock_emitted_file_exists() {
    for path in [
        "G1Addition",
        "G1MultiScalarMultiplication",
        "HashToScalar",
        "DecodeRejection",
        "IdentityMapping",
    ] {
        assert!(!Path::new(path).exists());
    }
}

/// Contract: Verifier composition refused → the refusal the verifier family's
///   composition admission returns is the output whole, no factory called and
///   no file written.
/// Arrange: the consumer constructed with `chain_declaration` overridden to
///   `Some(payload.chain_declaration)`, whose identifier is
///   `ChainMemberIdentifier::Mock` from the default mock chain selection,
///   alongside the default mock verifier and generate selections.
/// Act:     `create_delivery_proof`, once, inside the case consumer's method.
/// Assert:  the complete incompatibility names the required and declared chain
///   members and no emitted file exists.
#[test]
fn consume_delivery_proof_returns_the_verifier_composition_refusal_before_any_factory_call() {
    // Arrange
    struct CaseConsumer;

    impl IDeliveryProofConsumerCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofConsumerReturn>;

        fn consume_delivery_proof_consumer_case<P, C, E, K, A>(
            &self,
            _params: ConsumeDeliveryProofConsumerCaseParams,
            payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, E, K, A>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let consumer = build_delivery_proof_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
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
                DeliveryProofConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain_declaration: Some(payload.chain_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    chain_forms_declaration: Some(payload.chain_forms_declaration),
                    kem_concrete: Some(payload.kem_concrete),
                    key_agreement_concrete: Some(payload.key_agreement_concrete),
                    ..Default::default()
                },
            );
            create_delivery_proof(
                &build_create_delivery_proof_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_delivery_proof_params(Default::default()),
                build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                    envelope_declaration: Some(payload.envelope_declaration),
                    pairing_declaration: Some(payload.pairing_declaration),
                }),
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
    let deps = build_delivery_proof_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_delivery_proof_consumer_case(
        &deps,
        build_delivery_proof_consumer_case_params(Default::default()),
        build_delivery_proof_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    let Ok(CreateDeliveryProofSuccessReturn {
        output: Err(DeliveryProofConsumerErrorReturn::VerifierComposition(error)),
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
    // consume_delivery_proof_returns_the_verifier_composition_refusal_before_any_factory_call
}

/// Contract: Generate refused at construction → the refusal `create_generate`
///   returns is the output whole, no file written and the verifier not reached.
/// Arrange: the consumer constructed with an empty kind list under the mock
///   generate selection and the mock verifier under `RpcRefused`.
/// Act:     `create_delivery_proof`, once, inside the case consumer's method.
/// Assert:  the error equals `CreateGenerateErrorReturn::MissingKind` for
///   `VectorKind::G1Addition`, and no emitted file exists.
#[test]
fn consume_delivery_proof_returns_the_generate_factorys_refusal_before_the_verifier_is_reached() {
    // Arrange
    struct CaseConsumer;

    impl IDeliveryProofConsumerCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofConsumerReturn>;

        fn consume_delivery_proof_consumer_case<P, C, E, K, A>(
            &self,
            _params: ConsumeDeliveryProofConsumerCaseParams,
            payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, E, K, A>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let consumer = build_delivery_proof_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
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
                DeliveryProofConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    chain_forms_declaration: Some(payload.chain_forms_declaration),
                    kem_concrete: Some(payload.kem_concrete),
                    key_agreement_concrete: Some(payload.key_agreement_concrete),
                    generate: Some(AdmittedGenerate {
                        concrete: GenerateSelection::Mock(
                            MockIGenerateAdapterFailureMode::NoFailure,
                        ),
                        identifier: GenerateConcrete::Mock,
                        kinds: Vec::new(),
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
            create_delivery_proof(
                &build_create_delivery_proof_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_delivery_proof_params(Default::default()),
                build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                    envelope_declaration: Some(payload.envelope_declaration),
                    pairing_declaration: Some(payload.pairing_declaration),
                }),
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
    let deps = build_delivery_proof_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_delivery_proof_consumer_case(
        &deps,
        build_delivery_proof_consumer_case_params(Default::default()),
        build_delivery_proof_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    let Ok(CreateDeliveryProofSuccessReturn {
        output: Err(DeliveryProofConsumerErrorReturn::Generate(error)),
    }) = result.expect("the case composes").output
    else {
        panic!("the generate factory refusal is the output")
    };
    assert_eq!(
        error,
        CreateGenerateErrorReturn::MissingKind {
            kind: VectorKind::G1Addition,
        }
    );
    assert_no_mock_emitted_file_exists();
    // consume_delivery_proof_returns_the_generate_factorys_refusal_before_the_verifier_is_reached
}

/// Contract: Emission refused → the refusal `emit` returns is the output
///   whole, and the verifier is not reached.
/// Arrange: the consumer constructed with the mock generate selection under
///   `WriteRefused`, full configured kinds, and the mock verifier under
///   `RpcRefused`.
/// Act:     `create_delivery_proof`, once, inside the consumer.
/// Assert:  the output carries `GenerateConsumer` wrapping the mock write
///   refusal, the pattern naming every field.
#[test]
fn consume_delivery_proof_returns_the_generate_steps_refusal_before_the_verifier_is_reached() {
    // Arrange
    struct CaseConsumer;

    impl IDeliveryProofConsumerCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofConsumerReturn>;

        fn consume_delivery_proof_consumer_case<P, C, E, K, A>(
            &self,
            _params: ConsumeDeliveryProofConsumerCaseParams,
            payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, E, K, A>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let kinds = build_create_generate_params(Default::default()).kinds;
            let consumer = build_delivery_proof_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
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
                DeliveryProofConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    chain_forms_declaration: Some(payload.chain_forms_declaration),
                    kem_concrete: Some(payload.kem_concrete),
                    key_agreement_concrete: Some(payload.key_agreement_concrete),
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
            create_delivery_proof(
                &build_create_delivery_proof_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_delivery_proof_params(Default::default()),
                build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                    envelope_declaration: Some(payload.envelope_declaration),
                    pairing_declaration: Some(payload.pairing_declaration),
                }),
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
    let deps = build_delivery_proof_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_delivery_proof_consumer_case(
        &deps,
        build_delivery_proof_consumer_case_params(Default::default()),
        build_delivery_proof_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    assert!(matches!(
        result.expect("the case composes").output,
        Ok(CreateDeliveryProofSuccessReturn {
            output: Err(DeliveryProofConsumerErrorReturn::GenerateConsumer(
                EmitErrorReturn::Mock(MockIGenerateAdapterEmitErrorReturn::WriteRefused)
            )),
        })
    ));
    // consume_delivery_proof_returns_the_generate_steps_refusal_before_the_verifier_is_reached
}

/// Contract: Measurement refused → the refusal `measure` returns is the output
///   whole, neither converted nor summarized.
/// Arrange: the consumer constructed with the mock verifier under `RpcRefused`
///   and the default mock generate selection.
/// Act:     `create_delivery_proof`, once, inside the consumer.
/// Assert:  the output carries `Measure` wrapping the verifier refusal for the
///   mint relation, the pattern naming every field.
#[test]
fn consume_delivery_proof_returns_the_verifiers_refusal_after_the_generate_step_succeeds() {
    // Arrange
    struct CaseConsumer;

    impl IDeliveryProofConsumerCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofConsumerReturn>;

        fn consume_delivery_proof_consumer_case<P, C, E, K, A>(
            &self,
            _params: ConsumeDeliveryProofConsumerCaseParams,
            payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, E, K, A>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let consumer = build_delivery_proof_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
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
                DeliveryProofConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    chain_forms_declaration: Some(payload.chain_forms_declaration),
                    kem_concrete: Some(payload.kem_concrete),
                    key_agreement_concrete: Some(payload.key_agreement_concrete),
                    verifier: Some(AdmittedVerifier {
                        concrete: VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::RpcRefused,
                        ),
                        identifier: VerifierConcreteKind::Mock,
                    }),
                    ..Default::default()
                },
            );
            create_delivery_proof(
                &build_create_delivery_proof_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_delivery_proof_params(Default::default()),
                build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                    envelope_declaration: Some(payload.envelope_declaration),
                    pairing_declaration: Some(payload.pairing_declaration),
                }),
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
    let deps = build_delivery_proof_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_delivery_proof_consumer_case(
        &deps,
        build_delivery_proof_consumer_case_params(Default::default()),
        build_delivery_proof_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    assert!(matches!(
        result.expect("the case composes").output,
        Ok(CreateDeliveryProofSuccessReturn {
            output: Err(DeliveryProofConsumerErrorReturn::Measure(
                MeasureErrorReturn::Verifier {
                    relation: DeliveryRelation::Mint,
                    error: VerifyOnChainErrorReturn::Mock(
                        MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                    ),
                }
            )),
        })
    ));
    // consume_delivery_proof_returns_the_verifiers_refusal_after_the_generate_step_succeeds
}

/// Contract: No deployment record → the refusal carrying the typed
///   `PairingCurve` is the output whole after the generate step ran, the
///   verifier factory not called.
/// Arrange: the consumer constructed with `deployment_record` `None`, the
///   default mock generate selection under `NoFailure`, and the mock verifier
///   under `RpcRefused`, the mode proving the verifier is never reached.
/// Act:     `create_delivery_proof`, once, inside the consumer.
/// Assert:  the curve equals `PairingCurve::Bn254` by `assert_eq!`.
#[test]
fn consume_delivery_proof_returns_the_refusal_naming_the_curve_when_the_cell_has_no_deployment_record()
 {
    // Arrange
    struct CaseConsumer;

    impl IDeliveryProofConsumerCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofConsumerReturn>;

        fn consume_delivery_proof_consumer_case<P, C, E, K, A>(
            &self,
            _params: ConsumeDeliveryProofConsumerCaseParams,
            payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, E, K, A>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
            let consumer = build_delivery_proof_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
                payload.key_agreement,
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
                DeliveryProofConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    chain_forms_declaration: Some(payload.chain_forms_declaration),
                    kem_concrete: Some(payload.kem_concrete),
                    key_agreement_concrete: Some(payload.key_agreement_concrete),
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
            create_delivery_proof(
                &build_create_delivery_proof_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_delivery_proof_params(Default::default()),
                build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                    envelope_declaration: Some(payload.envelope_declaration),
                    pairing_declaration: Some(payload.pairing_declaration),
                }),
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
    let deps = build_delivery_proof_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_delivery_proof_consumer_case(
        &deps,
        build_delivery_proof_consumer_case_params(Default::default()),
        build_delivery_proof_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    let Ok(CreateDeliveryProofSuccessReturn {
        output: Err(DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve }),
    }) = result.expect("the case composes").output
    else {
        panic!("the missing deployment-record refusal is the output")
    };
    assert_eq!(curve, PairingCurve::Bn254);
    // consume_delivery_proof_returns_the_refusal_naming_the_curve_when_the_cell_has_no_deployment_record
}
