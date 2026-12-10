#![cfg(feature = "mocks")]
#![allow(clippy::expect_used, clippy::panic)]

use chain::{
    ChainMemberIdentifier, CreateChainParams, CreateChainParamsOverrides, DECLARED_CHAIN_MEMBERS,
    IChainAdapter, LookupChainDeclarationDeps, LookupChainDeclarationParams,
    LookupChainDeclarationPayload, build_chain_selection, build_create_chain_params,
    lookup_chain_declaration,
};
use chain_forms::ChainFormsConcrete;
use core::time::Duration;
use encoding::{
    CreateEncodingParamsOverrides, EncodingConcrete, IDecoderAdapter, IEncoderAdapter,
    build_create_encoding_params,
};
use envelope::{
    CreateKeyAgreementParamsOverrides, IKeyAgreementAdapter, KeyAgreementConcrete,
    build_create_key_agreement_params,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HashToScalarConcrete, IHashToScalarAdapter,
    build_create_hash_to_scalar_params,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParams, CreateKemParamsOverrides, ICredentialKemAdapter, KEM_CONCRETES, KemConcrete,
    LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    build_create_kem_params, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    build_create_pairing_params,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER,
    DeliveryProofConcrete, DeliveryRelation, IDeliveryProofAdapter, MintPurpose, TransferPurpose,
    build_create_delivery_proof_params, build_delivery_context,
};
use random::{
    CreateRandomSourceParamsOverrides, FillBytesErrorReturn, IRandomSourceAdapter,
    MockIRandomSourceAdapterFailureMode, RANDOM_SOURCE_KINDS, RandomSourceKind,
    build_create_random_source_params,
};

use harness_crypto::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, CreateVerifierParamsOverrides,
    IMeasureCaseConsumer, IVerifierAdapter, LookupVerifierDeclarationDeps,
    LookupVerifierDeclarationParams, LookupVerifierDeclarationPayload, MeasureCaseParamsOverrides,
    MeasureChainFormsCaseParamsOverrides, MeasureErrorReturn, MeasurePayloadOverrides,
    MeasureReturn, MintAdapter, MintErrorReturn, MockIVerifierAdapterFailureMode,
    MockIVerifierAdapterVerifyOnChainErrorReturn, TransferAdapter, VerifierConcrete,
    VerifierConcreteKind, VerifyOnChainErrorReturn, build_create_verifier_params,
    build_generate_declaration, build_measure_case_deps, build_measure_case_params,
    build_measure_case_payload, build_measure_chain_forms_case_params, build_measure_deps,
    build_measure_params, build_measure_payload, lookup_verifier_declaration, measure,
    run_measure_case,
};

fn verifier_chain_member() -> ChainMemberIdentifier {
    let Ok(looked_up) = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams {
            identifier: VerifierConcreteKind::Mock,
        },
        LookupVerifierDeclarationPayload,
    );
    let required = looked_up.declaration.chain_value_identifier;
    *DECLARED_CHAIN_MEMBERS
        .iter()
        .find(|&&member| {
            let Ok(chain_looked_up) = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams { identifier: member },
                LookupChainDeclarationPayload,
            );
            chain_looked_up.declaration.value_identifier == required
        })
        .expect("a declared chain member provides the verifier's required chain value")
}

fn chain_params_for(chain_member: ChainMemberIdentifier) -> CreateChainParams {
    build_create_chain_params(CreateChainParamsOverrides {
        selection: Some(build_chain_selection(chain_member, Default::default())),
    })
}

/// Contract: own entry `every_operation_is_timed_on_every_concrete` —
///   `measure` over a case with an iteration count of one, every adapter
///   real, each member of `RANDOM_SOURCE_KINDS` running real, and the
///   verifier family's mock concrete under `NoFailure`, returns `Ok` whose
///   timings for `prove_mint`, `prove_transfer`, `verify_mint`,
///   `verify_transfer`, and `decapsulate` are each greater than
///   `Duration::ZERO`.
/// Arrange: each member of `PAIRING_CONCRETES` with each member of
///   `RANDOM_SOURCE_KINDS` and the verifier family's mock concrete under
///   `NoFailure`, an iteration count of one.
/// Act:     `measure`, once per pairing and member, in the case consumer's
///   method.
/// Assert:  the result is `Ok` and each of the five timings is greater than
///   `Duration::ZERO`.
/// Boundary: the public call `measure` through the crate barrel over the
///   case runner's corrected declaration routes.
/// Mocked:  the verifier family's mock concrete, the outer edge, by
///   configuration; each declared member's generator and the monotonic clock
///   run real.
#[test]
fn every_operation_is_timed_on_every_concrete() {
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
                    &MintAdapter,
                    &TransferAdapter,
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

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let chain_member = verifier_chain_member();
    for pairing_concrete in PAIRING_CONCRETES {
        for random_kind in RANDOM_SOURCE_KINDS {
            // Act
            let returned = run_measure_case(
                &build_measure_case_deps(Consumer, Default::default()),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(HashToScalarConcrete::Keccak256),
                        },
                    )),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(EncodingConcrete::Abi),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(ChainFormsConcrete::Evm),
                            ..Default::default()
                        },
                    )),
                    chain: Some(chain_params_for(chain_member)),
                    kem: Some(build_create_kem_params(CreateKemParamsOverrides {
                        concrete: Some(KemConcrete::Bb1DepthOne),
                        ..Default::default()
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(KeyAgreementConcrete::PairingElGamal),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(DeliveryProofConcrete::SchnorrFs),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(
                        CreateVerifierParamsOverrides {
                            concrete: Some(VerifierConcrete::Mock(
                                MockIVerifierAdapterFailureMode::NoFailure,
                            )),
                            ..Default::default()
                        },
                    )),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(*random_kind),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            // Assert
            let success = returned.output.expect("the subject's calls succeed");
            let timings = success.measurement.timings;
            assert!(timings.prove_mint > Duration::ZERO);
            assert!(timings.prove_transfer > Duration::ZERO);
            assert!(timings.verify_mint > Duration::ZERO);
            assert!(timings.verify_transfer > Duration::ZERO);
            assert!(timings.decapsulate > Duration::ZERO);
        }
    }
    // every_operation_is_timed_on_every_concrete
}

/// Contract: own entry `a_draw_refusal_reaches_the_caller_whole` and the
///   absorbed `delivery/mint` entry `a_refused_draw_reaches_the_caller_whole`
///   — the refusing source returns `Err(MeasureErrorReturn::Mint(
///   MintErrorReturn::RandomSource(FillBytesErrorReturn::
///   MockIRandomSourceAdapter)))`, before any timing.
/// Arrange: each member of `KEM_CONCRETES` with each scope its looked-up
///   declaration provides over every member of `PAIRING_CONCRETES`, the
///   refusing mock source and, as the counterfactual, each member of
///   `RANDOM_SOURCE_KINDS`.
/// Act:     `measure`, once per source and member, in the case consumer's
///   method.
/// Assert:  the refusal destructures to its outer variant, the complete inner
///   error compares equal, and each counterfactual result `is_ok()`.
/// Boundary: the public call `measure` through the crate barrel.
/// Mocked:  the randomness source by configuration; the verifier family's
///   mock concrete under `NoFailure`.
#[test]
fn a_draw_refusal_reaches_the_caller_whole() {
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
                    &MintAdapter,
                    &TransferAdapter,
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

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let chain_member = verifier_chain_member();
    let refusing = RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused);
    for pairing_concrete in PAIRING_CONCRETES {
        for kem_concrete in KEM_CONCRETES {
            let Ok(kem_declaration) = lookup_kem_declaration(
                &LookupKemDeclarationDeps,
                LookupKemDeclarationParams {
                    concrete: *kem_concrete,
                },
                LookupKemDeclarationPayload,
            );
            for scope in kem_declaration.declaration.identity_scopes {
                for random_kind in [refusing]
                    .into_iter()
                    .chain(RANDOM_SOURCE_KINDS.iter().copied())
                {
                    // Act
                    let returned = run_measure_case(
                        &build_measure_case_deps(Consumer, Default::default()),
                        build_measure_case_params(MeasureCaseParamsOverrides {
                            pairing: Some(build_create_pairing_params(
                                CreatePairingParamsOverrides {
                                    concrete: Some(*pairing_concrete),
                                    ..Default::default()
                                },
                            )),
                            hash_to_scalar: Some(build_create_hash_to_scalar_params(
                                CreateHashToScalarParamsOverrides {
                                    concrete: Some(HashToScalarConcrete::Keccak256),
                                },
                            )),
                            encoding: Some(build_create_encoding_params(
                                CreateEncodingParamsOverrides {
                                    selection: Some(EncodingConcrete::Abi),
                                },
                            )),
                            chain_forms: Some(build_measure_chain_forms_case_params(
                                MeasureChainFormsCaseParamsOverrides {
                                    concrete: Some(ChainFormsConcrete::Evm),
                                    ..Default::default()
                                },
                            )),
                            chain: Some(chain_params_for(chain_member)),
                            kem: Some(CreateKemParams {
                                concrete: *kem_concrete,
                                scope: *scope,
                            }),
                            key_agreement: Some(build_create_key_agreement_params(
                                CreateKeyAgreementParamsOverrides {
                                    concrete: Some(KeyAgreementConcrete::PairingElGamal),
                                },
                            )),
                            delivery_proof: Some(build_create_delivery_proof_params(
                                CreateDeliveryProofParamsOverrides {
                                    concrete: Some(DeliveryProofConcrete::SchnorrFs),
                                    ..Default::default()
                                },
                            )),
                            verifier: Some(build_create_verifier_params(
                                CreateVerifierParamsOverrides {
                                    concrete: Some(VerifierConcrete::Mock(
                                        MockIVerifierAdapterFailureMode::NoFailure,
                                    )),
                                    ..Default::default()
                                },
                            )),
                            random_source: Some(build_create_random_source_params(
                                CreateRandomSourceParamsOverrides {
                                    kind: Some(random_kind),
                                },
                            )),
                        }),
                        build_measure_case_payload(
                            b"pkg@1.0.0#1",
                            &root,
                            &generate,
                            Default::default(),
                        ),
                    )
                    .expect("the case runs");
                    // Assert
                    if random_kind == refusing {
                        let Err(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(inner))) =
                            returned.output
                        else {
                            panic!("the draw refusal reaches the caller")
                        };
                        assert_eq!(inner, FillBytesErrorReturn::MockIRandomSourceAdapter);
                    } else {
                        assert!(returned.output.is_ok());
                    }
                }
            }
        }
    }
    // a_draw_refusal_reaches_the_caller_whole
}

/// Contract: own entry
///   `a_refused_chain_read_reaches_the_caller_whole_with_the_relation_it_submitted`
///   and the absorbed verifier-family entry
///   `a_refused_read_returns_the_mock_concretes_own_error` — the refusing
///   verifier returns `Err(MeasureErrorReturn::Verifier { relation:
///   DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) })`, its own
///   error unchanged with the relation it concerned; the transfer is not
///   submitted.
/// Arrange: every member of `PAIRING_CONCRETES`, the verifier under
///   `RpcRefused` and, as the counterfactual, under `NoFailure`.
/// Act:     `measure`, once per mode, in the case consumer's method.
/// Assert:  the refusal destructures to `MeasureErrorReturn::Verifier` with
///   no field elided and the counterfactual result `is_ok()`.
/// Boundary: the public call `measure` through the crate barrel.
/// Mocked:  the verifier family's mock concrete, selected by configuration.
#[test]
fn a_refused_chain_read_reaches_the_caller_whole_with_the_relation_it_submitted() {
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
                    &MintAdapter,
                    &TransferAdapter,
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

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let chain_member = verifier_chain_member();
    for pairing_concrete in PAIRING_CONCRETES {
        for mode in [
            MockIVerifierAdapterFailureMode::RpcRefused,
            MockIVerifierAdapterFailureMode::NoFailure,
        ] {
            // Act
            let returned = run_measure_case(
                &build_measure_case_deps(Consumer, Default::default()),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(HashToScalarConcrete::Keccak256),
                        },
                    )),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(EncodingConcrete::Abi),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(ChainFormsConcrete::Evm),
                            ..Default::default()
                        },
                    )),
                    chain: Some(chain_params_for(chain_member)),
                    kem: Some(build_create_kem_params(CreateKemParamsOverrides {
                        concrete: Some(KemConcrete::Bb1DepthOne),
                        ..Default::default()
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(KeyAgreementConcrete::PairingElGamal),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(DeliveryProofConcrete::SchnorrFs),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(
                        CreateVerifierParamsOverrides {
                            concrete: Some(VerifierConcrete::Mock(mode)),
                            ..Default::default()
                        },
                    )),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(RandomSourceKind::OperatingSystem),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            // Assert
            if mode == MockIVerifierAdapterFailureMode::RpcRefused {
                let Err(MeasureErrorReturn::Verifier { relation, error }) = returned.output else {
                    panic!("the verifier refusal reaches the caller")
                };
                assert_eq!(relation, DeliveryRelation::Mint);
                assert!(matches!(
                    error,
                    VerifyOnChainErrorReturn::Mock(
                        MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                    )
                ));
            } else {
                assert!(returned.output.is_ok());
            }
        }
    }
    // a_refused_chain_read_reaches_the_caller_whole_with_the_relation_it_submitted
}
