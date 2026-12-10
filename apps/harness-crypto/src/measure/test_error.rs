#![allow(clippy::expect_used, clippy::panic)]

use chain::IChainAdapter;
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::IKeyAgreementAdapter;
use hash_to_scalar::IHashToScalarAdapter;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER,
    DeliveryProofConcrete, DeliveryRelation, IDeliveryProofAdapter, MintPurpose,
    MockIDeliveryProofAdapterFailureMode, MockIDeliveryProofAdapterProveMintErrorReturn,
    ProveMintErrorReturn, TransferPurpose, build_create_delivery_proof_params,
    build_delivery_context,
};
use random::{
    CreateRandomSourceParamsOverrides, FillBytesErrorReturn, IRandomSourceAdapter,
    MockIRandomSourceAdapterFailureMode, RandomSourceKind, build_create_random_source_params,
};

use super::interface::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, IMeasureCaseConsumer, MeasureErrorReturn,
    MeasureReturn,
};
use super::measure;
use super::mock::{
    MeasureCaseParamsOverrides, MeasurePayloadOverrides, build_measure_case_deps,
    build_measure_case_params, build_measure_case_payload, build_measure_deps,
    build_measure_params, build_measure_payload, run_measure_case,
};
use crate::delivery::provides::{
    MintErrorReturn, MockIMintAdapterFailureMode, MockIMintAdapterOverrides,
    MockITransferAdapterFailureMode, MockITransferAdapterOverrides, TransferErrorReturn,
    build_mock_i_mint_adapter, build_mock_i_transfer_adapter,
};
use crate::generate::provides::build_generate_declaration;
use crate::verifier::provides::{
    CreateVerifierParamsOverrides, IVerifierAdapter, MockIVerifierAdapterFailureMode,
    MockIVerifierAdapterVerifyOnChainErrorReturn, VerifierConcrete, VerifyOnChainErrorReturn,
    build_create_verifier_params,
};

/// Contract: Delivery pair → a refused draw from `mint` is
///   `Err(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(..)))` unchanged.
/// Arrange: `MockIMintAdapter` under `MockIMintAdapterFailureMode::
///   RandomSourceRefused`.
/// Act:     `measure`, once, in the case consumer's method.
/// Assert:  the result destructures to `Err(MeasureErrorReturn::Mint(
///   MintErrorReturn::RandomSource(inner)))`, `inner` compared whole by
///   `assert_eq!` to `FillBytesErrorReturn::MockIRandomSourceAdapter`.
#[test]
fn measure_returns_a_refused_draw_inside_the_mint_variant() {
    struct Consumer;

    impl IMeasureCaseConsumer for Consumer {
        type Output = MeasureReturn;

        fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
            &self,
            _params: ConsumeMeasureCaseParams,
            payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            C: IChainAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
            V: IVerifierAdapter<DeliveryProof = D>,
            R: IRandomSourceAdapter,
            I: IRandomSourceAdapter,
        {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(MockIMintAdapterOverrides {
                failure_mode: Some(MockIMintAdapterFailureMode::RandomSourceRefused),
            });
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let mint_context = build_delivery_context::<C::Forms, MintPurpose>(
                DELIVERY_PURPOSE_MINT,
                Default::default(),
            );
            let transfer_context = build_delivery_context::<C::Forms, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            // Act
            measure(
                &build_measure_deps(
                    payload.pairing,
                    payload.kem,
                    payload.key_agreement,
                    payload.delivery_proof,
                    payload.verifier,
                    payload.random,
                    &mint_adapter,
                    &transfer_adapter,
                    Default::default(),
                ),
                build_measure_params(Default::default()),
                build_measure_payload(
                    &mint_context,
                    &transfer_context,
                    MeasurePayloadOverrides {
                        identity: Some(payload.identity),
                    },
                ),
            )
        }
    }

    let case = run_measure_case(
        &build_measure_case_deps(Consumer, Default::default()),
        build_measure_case_params(Default::default()),
        build_measure_case_payload(
            b"pkg@1.0.0#1",
            &build_root(RootConstructorParamsOverrides {
                bytes: Some([0x44; 32]),
            }),
            &build_generate_declaration(Default::default()),
            Default::default(),
        ),
    )
    .expect("the case runs");
    // Assert
    let Err(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(inner))) = case.output else {
        panic!("the refused draw reaches the caller inside the mint variant")
    };
    assert_eq!(inner, FillBytesErrorReturn::MockIRandomSourceAdapter);
    // measure_returns_a_refused_draw_inside_the_mint_variant
}

/// Contract: Delivery pair → a refused proof nonce is
///   `Err(MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(..)))` unchanged.
/// Arrange: the delivery proof `MockIDeliveryProofAdapterFailureMode::
///   NonceDrawRefused`, selected through `build_create_delivery_proof_params`.
/// Act:     `measure`, once, in the case consumer's method.
/// Assert:  the result destructures to `Err(MeasureErrorReturn::Mint(
///   MintErrorReturn::DeliveryProof(inner)))`, `inner` compared whole by
///   `assert_eq!` to `ProveMintErrorReturn::Mock(
///   MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)`.
/// Collaborators: every family's mock concrete, reached through its factory
///   at the defaults of its params builder, except the delivery proof, the
///   delivery-proof family's mock concrete under `NonceDrawRefused`,
///   selected through the delivery-proof params.
#[test]
fn measure_returns_a_refused_nonce_draw_inside_the_mint_variant() {
    struct Consumer;

    impl IMeasureCaseConsumer for Consumer {
        type Output = MeasureReturn;

        fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
            &self,
            _params: ConsumeMeasureCaseParams,
            payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            C: IChainAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
            V: IVerifierAdapter<DeliveryProof = D>,
            R: IRandomSourceAdapter,
            I: IRandomSourceAdapter,
        {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let mint_context = build_delivery_context::<C::Forms, MintPurpose>(
                DELIVERY_PURPOSE_MINT,
                Default::default(),
            );
            let transfer_context = build_delivery_context::<C::Forms, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            // Act
            measure(
                &build_measure_deps(
                    payload.pairing,
                    payload.kem,
                    payload.key_agreement,
                    payload.delivery_proof,
                    payload.verifier,
                    payload.random,
                    &mint_adapter,
                    &transfer_adapter,
                    Default::default(),
                ),
                build_measure_params(Default::default()),
                build_measure_payload(
                    &mint_context,
                    &transfer_context,
                    MeasurePayloadOverrides {
                        identity: Some(payload.identity),
                    },
                ),
            )
        }
    }

    let case = run_measure_case(
        &build_measure_case_deps(Consumer, Default::default()),
        build_measure_case_params(MeasureCaseParamsOverrides {
            delivery_proof: Some(build_create_delivery_proof_params(
                CreateDeliveryProofParamsOverrides {
                    concrete: Some(DeliveryProofConcrete::Mock(
                        MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_measure_case_payload(
            b"pkg@1.0.0#1",
            &build_root(RootConstructorParamsOverrides {
                bytes: Some([0x44; 32]),
            }),
            &build_generate_declaration(Default::default()),
            Default::default(),
        ),
    )
    .expect("the case runs");
    // Assert
    let Err(MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(inner))) = case.output else {
        panic!("the refused nonce draw reaches the caller inside the mint variant")
    };
    assert_eq!(
        inner,
        ProveMintErrorReturn::Mock(MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)
    );
    // measure_returns_a_refused_nonce_draw_inside_the_mint_variant
}

/// Contract: Costed pair → the verifier's own refusal is
///   `Err(MeasureErrorReturn::Verifier { relation, error })` unchanged.
/// Arrange: the verifier `VerifierConcrete::Mock(MockIVerifierAdapterFailure
///   Mode::RpcRefused)`, selected through `build_create_verifier_params`.
/// Act:     `measure`, once, in the case consumer's method.
/// Assert:  the result destructures to `Err(MeasureErrorReturn::Verifier {
///   relation, error })`, `relation` asserted `DeliveryRelation::Mint` and
///   `error` matched as `VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused)`.
/// Collaborators: every family's mock concrete, reached through its factory
///   at the defaults of its params builder, except the verifier, the
///   verifier family's mock concrete under `RpcRefused`, selected through
///   the verifier params.
#[test]
fn measure_returns_a_refused_chain_read_with_the_relation_it_submitted() {
    struct Consumer;

    impl IMeasureCaseConsumer for Consumer {
        type Output = MeasureReturn;

        fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
            &self,
            _params: ConsumeMeasureCaseParams,
            payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            C: IChainAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
            V: IVerifierAdapter<DeliveryProof = D>,
            R: IRandomSourceAdapter,
            I: IRandomSourceAdapter,
        {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let mint_context = build_delivery_context::<C::Forms, MintPurpose>(
                DELIVERY_PURPOSE_MINT,
                Default::default(),
            );
            let transfer_context = build_delivery_context::<C::Forms, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            // Act
            measure(
                &build_measure_deps(
                    payload.pairing,
                    payload.kem,
                    payload.key_agreement,
                    payload.delivery_proof,
                    payload.verifier,
                    payload.random,
                    &mint_adapter,
                    &transfer_adapter,
                    Default::default(),
                ),
                build_measure_params(Default::default()),
                build_measure_payload(
                    &mint_context,
                    &transfer_context,
                    MeasurePayloadOverrides {
                        identity: Some(payload.identity),
                    },
                ),
            )
        }
    }

    let case = run_measure_case(
        &build_measure_case_deps(Consumer, Default::default()),
        build_measure_case_params(MeasureCaseParamsOverrides {
            verifier: Some(build_create_verifier_params(
                CreateVerifierParamsOverrides {
                    concrete: Some(VerifierConcrete::Mock(
                        MockIVerifierAdapterFailureMode::RpcRefused,
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_measure_case_payload(
            b"pkg@1.0.0#1",
            &build_root(RootConstructorParamsOverrides {
                bytes: Some([0x44; 32]),
            }),
            &build_generate_declaration(Default::default()),
            Default::default(),
        ),
    )
    .expect("the case runs");
    // Assert
    let Err(MeasureErrorReturn::Verifier { relation, error }) = case.output else {
        panic!("the verifier refusal reaches the caller inside the verifier variant")
    };
    assert_eq!(relation, DeliveryRelation::Mint);
    assert!(matches!(
        error,
        VerifyOnChainErrorReturn::Mock(MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused)
    ));
    // measure_returns_a_refused_chain_read_with_the_relation_it_submitted
}

/// Contract: Capsule draw → a refused draw from `deps.random` is
///   `Err(MeasureErrorReturn::RandomSource(..))` unchanged.
/// Arrange: the source `create_random_source` returns for
///   `RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::
///   FillBytesRefused)` while `mint` and `transfer` run at their mock defaults.
/// Act:     `measure`, once, in the case consumer's method.
/// Assert:  the result destructures to `Err(MeasureErrorReturn::RandomSource(
///   inner))`, `inner` compared whole by `assert_eq!` to
///   `FillBytesErrorReturn::MockIRandomSourceAdapter`.
#[test]
fn measure_returns_a_refused_capsule_draw_inside_the_random_source_variant() {
    struct Consumer;

    impl IMeasureCaseConsumer for Consumer {
        type Output = MeasureReturn;

        fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
            &self,
            _params: ConsumeMeasureCaseParams,
            payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            C: IChainAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
            V: IVerifierAdapter<DeliveryProof = D>,
            R: IRandomSourceAdapter,
            I: IRandomSourceAdapter,
        {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let mint_context = build_delivery_context::<C::Forms, MintPurpose>(
                DELIVERY_PURPOSE_MINT,
                Default::default(),
            );
            let transfer_context = build_delivery_context::<C::Forms, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            // Act
            measure(
                &build_measure_deps(
                    payload.pairing,
                    payload.kem,
                    payload.key_agreement,
                    payload.delivery_proof,
                    payload.verifier,
                    payload.random,
                    &mint_adapter,
                    &transfer_adapter,
                    Default::default(),
                ),
                build_measure_params(Default::default()),
                build_measure_payload(
                    &mint_context,
                    &transfer_context,
                    MeasurePayloadOverrides {
                        identity: Some(payload.identity),
                    },
                ),
            )
        }
    }

    let case = run_measure_case(
        &build_measure_case_deps(Consumer, Default::default()),
        build_measure_case_params(MeasureCaseParamsOverrides {
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::Mock(
                        MockIRandomSourceAdapterFailureMode::FillBytesRefused,
                    )),
                },
            )),
            ..Default::default()
        }),
        build_measure_case_payload(
            b"pkg@1.0.0#1",
            &build_root(RootConstructorParamsOverrides {
                bytes: Some([0x44; 32]),
            }),
            &build_generate_declaration(Default::default()),
            Default::default(),
        ),
    )
    .expect("the case runs");
    // Assert
    let Err(MeasureErrorReturn::RandomSource(inner)) = case.output else {
        panic!("the refused capsule draw reaches the caller inside the random_source variant")
    };
    assert_eq!(inner, FillBytesErrorReturn::MockIRandomSourceAdapter);
}
// measure_returns_a_refused_capsule_draw_inside_the_random_source_variant

/// Contract: Delivery pair → a refusal from `deps.transfer` is
///   `Err(MeasureErrorReturn::Transfer(..))` unchanged.
/// Arrange: `MockITransferAdapter` under `MockITransferAdapterFailureMode::
///   RandomSourceRefused`.
/// Act:     `measure`, once, in the case consumer's method.
/// Assert:  the result destructures to `Err(MeasureErrorReturn::Transfer(
///   inner))`, `inner` compared whole by `assert_eq!` to
///   `TransferErrorReturn::RandomSource(FillBytesErrorReturn::
///   MockIRandomSourceAdapter)`.
#[test]
fn measure_returns_a_transfer_refusal_inside_the_transfer_variant() {
    struct Consumer;

    impl IMeasureCaseConsumer for Consumer {
        type Output = MeasureReturn;

        fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
            &self,
            _params: ConsumeMeasureCaseParams,
            payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            C: IChainAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
            V: IVerifierAdapter<DeliveryProof = D>,
            R: IRandomSourceAdapter,
            I: IRandomSourceAdapter,
        {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(MockITransferAdapterOverrides {
                failure_mode: Some(MockITransferAdapterFailureMode::RandomSourceRefused),
            });
            let mint_context = build_delivery_context::<C::Forms, MintPurpose>(
                DELIVERY_PURPOSE_MINT,
                Default::default(),
            );
            let transfer_context = build_delivery_context::<C::Forms, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            // Act
            measure(
                &build_measure_deps(
                    payload.pairing,
                    payload.kem,
                    payload.key_agreement,
                    payload.delivery_proof,
                    payload.verifier,
                    payload.random,
                    &mint_adapter,
                    &transfer_adapter,
                    Default::default(),
                ),
                build_measure_params(Default::default()),
                build_measure_payload(
                    &mint_context,
                    &transfer_context,
                    MeasurePayloadOverrides {
                        identity: Some(payload.identity),
                    },
                ),
            )
        }
    }

    let case = run_measure_case(
        &build_measure_case_deps(Consumer, Default::default()),
        build_measure_case_params(Default::default()),
        build_measure_case_payload(
            b"pkg@1.0.0#1",
            &build_root(RootConstructorParamsOverrides {
                bytes: Some([0x44; 32]),
            }),
            &build_generate_declaration(Default::default()),
            Default::default(),
        ),
    )
    .expect("the case runs");
    // Assert
    let Err(MeasureErrorReturn::Transfer(inner)) = case.output else {
        panic!("the transfer refusal reaches the caller inside the transfer variant")
    };
    assert_eq!(
        inner,
        TransferErrorReturn::RandomSource(FillBytesErrorReturn::MockIRandomSourceAdapter)
    );
}
// measure_returns_a_transfer_refusal_inside_the_transfer_variant
