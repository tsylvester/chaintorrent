#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{
    ChainMemberIdentifier, CreateChainParamsOverrides, DECLARED_CHAIN_MEMBERS,
    FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantityOverrides, IChainAdapter,
    LookupChainDeclarationDeps, LookupChainDeclarationParams, LookupChainDeclarationPayload,
    build_chain_selection, build_create_chain_params, build_fee_description, build_fee_entry,
    build_fee_quantity, lookup_chain_declaration,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsIdentifier, LookupChainFormsDeclarationDeps,
    LookupChainFormsDeclarationParams, LookupChainFormsDeclarationPayload,
    lookup_chain_forms_declaration,
};
use core::num::NonZeroU32;
use core::time::Duration;
use domain::{Secret, SecretConstructorParams};
use encoding::{
    CreateEncodingParamsOverrides, ENCODING_CONCRETES, EncodingConcrete, EncodingIdentifier,
    IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload,
    build_create_encoding_params, lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementParamsOverrides, IKeyAgreementAdapter, KEY_AGREEMENT_CONCRETES,
    build_create_key_agreement_params,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarErrorReturn, HashToScalarIdentifier, IHashToScalarAdapter,
    MockIHashToScalarAdapterFailureMode, build_create_hash_to_scalar_params,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParams, DeriveIdentityErrorReturn, ICredentialKemAdapter, KEM_CONCRETES,
    LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    SetupErrorReturn, SetupScope, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, EncodeG1Params, EncodeG1Payload, EncodeG2Params, EncodeG2Payload,
    EncodeScalarParams, EncodeScalarPayload, G1GeneratorParams, G1GeneratorPayload,
    G2GeneratorParams, G2GeneratorPayload, IPairingArithmetic, IPairingReference,
    ISampleUniformScalar, PAIRING_CONCRETES, SampleUniformScalarErrorReturn,
    SampleUniformScalarParams, SampleUniformScalarPayload, VerifierGroupArithmetic,
    build_create_pairing_params,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PROOF_CONCRETES, DELIVERY_PURPOSE_MINT,
    DELIVERY_PURPOSE_TRANSFER, DeliveryProofConcrete, DeliveryRelation, IDeliveryProofAdapter,
    MintPurpose, MockIDeliveryProofAdapterFailureMode,
    MockIDeliveryProofAdapterProveMintErrorReturn, ProveMintErrorReturn, TransferPurpose,
    build_create_delivery_proof_params, build_delivery_context,
};
use random::{
    CreateRandomSourceParamsOverrides, FillBytesErrorReturn, IRandomSourceAdapter,
    MockIRandomSourceAdapterFailureMode, RANDOM_SOURCE_KINDS, RandomSourceKind,
    build_create_random_source_params,
};

use harness_crypto::{
    AdmitVerifierCompositionDepsOverrides, ConsumeMeasureCaseParams, ConsumeMeasureCasePayload,
    CreateVerifierDepsOverrides, CreateVerifierParams, CreateVerifierParamsOverrides,
    CreateVerifierReturn, CreateVerifierSuccessReturn, IMeasureCaseConsumer, IVerifierAdapter,
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, MeasureAdapter, MeasureCaseParamsOverrides,
    MeasureChainFormsCaseParamsOverrides, MeasureErrorReturn, MintAdapter, MintErrorReturn,
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn, TransferAdapter,
    VerifierConcrete, VerifierConcreteKind, VerifierConsumerConstructorParamsOverrides,
    VerifierConsumerReturn, VerifyCost, VerifyCostOverrides, VerifyOnChainErrorReturn,
    admit_verifier_composition, build_admit_verifier_composition_deps, build_create_verifier_deps,
    build_create_verifier_params, build_create_verifier_payload, build_generate_declaration,
    build_measure_case_deps, build_measure_case_params, build_measure_case_payload,
    build_measure_chain_forms_case_params, build_verifier_consumer, build_verify_cost,
    create_verifier, lookup_verifier_declaration, run_measure_case,
};

fn verifier_chain_member(kind: VerifierConcreteKind) -> ChainMemberIdentifier {
    let Ok(looked_up) = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams { identifier: kind },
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

fn declared_kem_selections() -> Vec<CreateKemParams> {
    let mut selections = Vec::new();
    for concrete in KEM_CONCRETES {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams {
                concrete: *concrete,
            },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            selections.push(CreateKemParams {
                concrete: *concrete,
                scope: *scope,
            });
        }
    }
    selections
}

fn declared_kem_random_selections() -> Vec<(CreateKemParams, RandomSourceKind)> {
    let mut selections = Vec::new();
    for kem in declared_kem_selections() {
        for random_source in RANDOM_SOURCE_KINDS {
            selections.push((kem, *random_source));
        }
    }
    selections
}

fn hash_to_scalar_declares_keccak(concrete: HashToScalarConcrete) -> bool {
    let Ok(looked_up) = hash_to_scalar::lookup_hash_to_scalar_declaration(
        &hash_to_scalar::LookupHashToScalarDeclarationDeps,
        hash_to_scalar::LookupHashToScalarDeclarationParams { concrete },
        hash_to_scalar::LookupHashToScalarDeclarationPayload,
    );
    looked_up.declaration.identifier == HashToScalarIdentifier::Keccak256V1
}

fn declared_hash_to_scalar() -> HashToScalarConcrete {
    *HASH_TO_SCALAR_CONCRETES
        .iter()
        .find(|concrete| hash_to_scalar_declares_keccak(**concrete))
        .expect("a declared hash-to-scalar concrete uses keccak256")
}

fn declared_encoding() -> EncodingConcrete {
    *ENCODING_CONCRETES
        .iter()
        .find(|concrete| {
            let Ok(looked_up) = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: **concrete,
                },
                LookupEncodingDeclarationPayload,
            );
            looked_up.declaration.identifier == EncodingIdentifier::EthereumAbiV1
        })
        .expect("a declared encoding concrete uses Ethereum ABI v1")
}

fn expected_mock_verify_cost() -> VerifyCost {
    build_verify_cost(VerifyCostOverrides {
        description: Some(build_fee_description(FeeDescriptionOverrides {
            entries: Some(vec![
                build_fee_entry(FeeEntryOverrides {
                    name: Some("execution_gas"),
                    unit: Some("gas"),
                    quantity: Some(build_fee_quantity(FeeQuantityOverrides { value: Some(1) })),
                }),
                build_fee_entry(FeeEntryOverrides {
                    name: Some("l1_data_fee"),
                    unit: Some("wei"),
                    quantity: Some(build_fee_quantity(FeeQuantityOverrides { value: Some(2) })),
                }),
            ]),
        })),
    })
}

/// Contract: own entry
///   `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_
///   reports`, as an outside caller observes it — `create_verifier` over the
///   verifier family's mock concrete under `NoFailure` and a `VerifierConsumer`
///   constructed through `VerifierConsumer::try_new` from
///   `VerifierConsumerConstructorParams` with an iteration count other than
///   the builder's default → `Ok` whose output is `Ok(MeasureSuccessReturn)`
///   with `measurement.iterations` equal to the count the consumer was
///   constructed with.
/// Arrange: an iteration count of three and an iteration count of one, over
///   every member of `PAIRING_CONCRETES` and each scope of
///   `declared_kem_selections()`, the operating-system source.
/// Act:     `create_verifier` through the crate root, once per case, inside
///   the case consumer.
/// Assert:  the output is `Ok(CreateVerifierSuccessReturn { output:
///   Ok(MeasureSuccessReturn { measurement }) })` and
///   `measurement.iterations.get()` equals the count.
/// Boundary: the public calls `VerifierConsumer::try_new` and `create_verifier`
///   through the crate root, inside the consumer the measure module's
///   `run_measure_case` hands it under the `mocks` feature, over the route
///   `run_measure_case`, the factories it composes, `create_verifier`, the
///   mock concrete's `try_new`, `VerifierConsumer::try_new`,
///   `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete, the operating system's
///   generator and monotonic clock running real.
#[test]
fn the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports() {
    // Arrange
    struct Consumer {
        iterations: NonZeroU32,
    }

    impl IMeasureCaseConsumer for Consumer {
        type Output = CreateVerifierReturn<VerifierConsumerReturn>;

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
            let pairing = payload.pairing;
            let kem = payload.kem;
            let key_agreement = payload.key_agreement;
            let delivery_proof = payload.delivery_proof;
            let random = payload.random;
            let identity = payload.identity;
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: verifier_chain_member(VerifierConcreteKind::Mock),
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: declared_encoding(),
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let generate = build_generate_declaration(Default::default());
            let consumer = build_verifier_consumer(
                pairing,
                kem,
                key_agreement,
                delivery_proof,
                random,
                &MintAdapter,
                &TransferAdapter,
                &MeasureAdapter,
                build_delivery_context::<C::Forms, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<C::Forms, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                identity,
                VerifierConsumerConstructorParamsOverrides {
                    iterations: Some(self.iterations),
                },
            );
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            create_verifier(
                &build_create_verifier_deps(
                    pairing,
                    payload.chain,
                    delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    &generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(Default::default()),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    for pairing_concrete in PAIRING_CONCRETES {
        for (kem_selection, random_source) in declared_kem_random_selections() {
            for count in [3u32, 1] {
                let iterations = NonZeroU32::new(count).expect("the count is nonzero");
                // Act
                let returned = run_measure_case(
                    &build_measure_case_deps(Consumer { iterations }, Default::default()),
                    build_measure_case_params(MeasureCaseParamsOverrides {
                        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                            concrete: Some(*pairing_concrete),
                            ..Default::default()
                        })),
                        hash_to_scalar: Some(build_create_hash_to_scalar_params(
                            CreateHashToScalarParamsOverrides {
                                concrete: Some(declared_hash_to_scalar()),
                            },
                        )),
                        kem: Some(kem_selection),
                        encoding: Some(build_create_encoding_params(
                            CreateEncodingParamsOverrides {
                                selection: Some(declared_encoding()),
                            },
                        )),
                        chain_forms: Some(build_measure_chain_forms_case_params(
                            MeasureChainFormsCaseParamsOverrides {
                                concrete: Some(
                                    *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                                ),
                                identifier: Some(ChainFormsIdentifier::EvmV1),
                            },
                        )),
                        chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                            selection: Some(build_chain_selection(
                                verifier_chain_member(VerifierConcreteKind::Mock),
                                Default::default(),
                            )),
                        })),
                        key_agreement: Some(build_create_key_agreement_params(
                            CreateKeyAgreementParamsOverrides {
                                concrete: Some(
                                    *KEY_AGREEMENT_CONCRETES
                                        .first()
                                        .expect("key agreement declares"),
                                ),
                            },
                        )),
                        delivery_proof: Some(build_create_delivery_proof_params(
                            CreateDeliveryProofParamsOverrides {
                                concrete: Some(
                                    *DELIVERY_PROOF_CONCRETES
                                        .first()
                                        .expect("delivery proof declares"),
                                ),
                                ..Default::default()
                            },
                        )),
                        verifier: Some(build_create_verifier_params(Default::default())),
                        random_source: Some(build_create_random_source_params(
                            CreateRandomSourceParamsOverrides {
                                kind: Some(random_source),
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
                let success = returned
                    .output
                    .expect("the factory admits the mock concrete and runs the consumer")
                    .output
                    .expect("measure admits the case");
                assert_eq!(success.measurement.iterations, iterations);
            }
        }
    }
    // the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports
}

/// Contract: own entry
///   `the_measurement_measure_returns_reaches_the_caller_of_create_verifier_
///   whole`, as an outside caller observes it — `create_verifier` over the
///   verifier family's mock concrete under `NoFailure` and a `VerifierConsumer`
///   constructed with an iteration count of one → `Ok` whose output is
///   `Ok(MeasureSuccessReturn)` whose timings are each greater than
///   `Duration::ZERO`, whose sizes equal the lengths computed in Arrange
///   through the received pairing's encoders, and whose `costs.mint` and
///   `costs.transfer` each equal the literal cost the verifier family's mock
///   concrete returns.
/// Arrange: an iteration count of one, each identity scope, and the expected
///   sizes computed through the received pairing's encoders over its
///   generators and a scalar its sampling bound samples and the expected cost
///   the mock declaration's independent `execution_gas` and `l1_data_fee` entries,
///   over every member of `PAIRING_CONCRETES` crossed with each scope of
///   `declared_kem_selections()`, the operating-system source.
/// Act:     `create_verifier` through the crate root, once per case, inside
///   the case consumer.
/// Assert:  in place inside the case consumer — the five timings are each
///   greater than `Duration::ZERO`, the four sizes equal the expected sizes,
///   and the two costs equal the expected cost; the block asserts the output
///   is `Ok` holding `Ok`.
/// Boundary: the public calls `VerifierConsumer::try_new` and `create_verifier`
///   through the crate root, over the route `run_measure_case`, the factories
///   it composes, `create_verifier`, the mock concrete's `try_new`,
///   `VerifierConsumer::try_new`, `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete, the operating system's
///   generator and monotonic clock running real.
#[test]
fn the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole() {
    // Arrange
    struct Consumer;

    impl IMeasureCaseConsumer for Consumer {
        type Output = CreateVerifierReturn<VerifierConsumerReturn>;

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
            let pairing = payload.pairing;
            let kem = payload.kem;
            let key_agreement = payload.key_agreement;
            let delivery_proof = payload.delivery_proof;
            let random = payload.random;
            let identity = payload.identity;
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: verifier_chain_member(VerifierConcreteKind::Mock),
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: declared_encoding(),
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let generate = build_generate_declaration(Default::default());
            let consumer = build_verifier_consumer(
                pairing,
                kem,
                key_agreement,
                delivery_proof,
                random,
                &MintAdapter,
                &TransferAdapter,
                &MeasureAdapter,
                build_delivery_context::<C::Forms, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<C::Forms, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                identity,
                VerifierConsumerConstructorParamsOverrides {
                    iterations: NonZeroU32::new(1),
                },
            );
            let expected_cost = expected_mock_verify_cost();
            let Ok(g1) = pairing.g1_generator(G1GeneratorParams, G1GeneratorPayload);
            let Ok(g2) = pairing.g2_generator(G2GeneratorParams, G2GeneratorPayload);
            let Ok(g1_encoded) = pairing.encode_g1(
                EncodeG1Params,
                EncodeG1Payload {
                    point: g1.point.clone(),
                },
            );
            let Ok(g2_encoded) = pairing.encode_g2(
                EncodeG2Params,
                EncodeG2Payload {
                    point: g2.point.clone(),
                },
            );
            let Ok(uniform) = Secret::try_new(SecretConstructorParams {
                value: vec![0x07; <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH],
            });
            let sampled = <P::Scalar as ISampleUniformScalar>::sample_from_uniform_bytes(
                SampleUniformScalarParams,
                SampleUniformScalarPayload { uniform },
            )
            .expect("a uniform of the declared length samples");
            let Ok(scalar_encoded) = pairing.encode_scalar(
                EncodeScalarParams,
                EncodeScalarPayload {
                    scalar: sampled.scalar.expose().clone(),
                },
            );
            let g1_length = g1_encoded.bytes.as_ref().len();
            let g2_length = g2_encoded.bytes.as_ref().len();
            let scalar_length = scalar_encoded.bytes.expose().as_ref().len();
            let expected_capsule = match identity.setup_scope {
                SetupScope::Entitlement => g2_length + 2 * g1_length,
                SetupScope::Asset { .. } => g2_length + g1_length,
            };
            let expected_envelope = 2 * g1_length + 2 * g2_length;
            let first_messages = match payload.pairing_declaration.verifier_group_arithmetic {
                VerifierGroupArithmetic::FirstGroupOnly => 3 * g2_length,
                VerifierGroupArithmetic::BothGroups => 0,
            };
            let expected_mint = 5 * scalar_length + first_messages;
            let expected_transfer = 6 * scalar_length + first_messages;
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            let returned = create_verifier(
                &build_create_verifier_deps(
                    pairing,
                    payload.chain,
                    delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    &generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(Default::default()),
                build_create_verifier_payload(Default::default()),
            );
            let success = returned
                .as_ref()
                .expect("the factory admits the mock concrete and runs the consumer")
                .output
                .as_ref()
                .expect("measure admits the case");
            assert!(success.measurement.timings.prove_mint > Duration::ZERO);
            assert!(success.measurement.timings.prove_transfer > Duration::ZERO);
            assert!(success.measurement.timings.verify_mint > Duration::ZERO);
            assert!(success.measurement.timings.verify_transfer > Duration::ZERO);
            assert!(success.measurement.timings.decapsulate > Duration::ZERO);
            assert_eq!(success.measurement.sizes.capsule, expected_capsule);
            assert_eq!(success.measurement.sizes.envelope, expected_envelope);
            assert_eq!(success.measurement.sizes.mint_proof, expected_mint);
            assert_eq!(success.measurement.sizes.transfer_proof, expected_transfer);
            assert_eq!(success.measurement.costs.mint, expected_cost);
            assert_eq!(success.measurement.costs.transfer, expected_cost);
            returned
        }
    }

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    for pairing_concrete in PAIRING_CONCRETES {
        for (kem_selection, random_source) in declared_kem_random_selections() {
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
                            concrete: Some(declared_hash_to_scalar()),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(
                                *DELIVERY_PROOF_CONCRETES
                                    .first()
                                    .expect("delivery proof declares"),
                            ),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(random_source),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            // Assert
            assert!(matches!(
                returned.output,
                Ok(CreateVerifierSuccessReturn { output: Ok(_) })
            ));
        }
    }
    // the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole
}

/// Contract: own entry
///   `a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_
///   consumer`, as an outside caller observes it — `create_verifier` over the
///   verifier family's mock concrete under `NoFailure` and a `VerifierConsumer`
///   constructed with the source `create_random_source` returns for
///   `RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::
///   FillBytesRefused)`, selected through the case params → `Ok` whose output
///   is `Err(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(
///   FillBytesErrorReturn::MockIRandomSourceAdapter)))`.
/// Arrange: each scope of `declared_kem_selections()` over every member of
///   `PAIRING_CONCRETES`, the refusing source selected through the
///   random-source params and the operating-system source as the
///   counterfactual.
/// Act:     `create_verifier` through the crate root, once per source, inside
///   the case consumer.
/// Assert:  the output under the refusing source matches
///   `Ok(CreateVerifierSuccessReturn { output: Err(MeasureErrorReturn::Mint(
///   MintErrorReturn::RandomSource(FillBytesErrorReturn::MockIRandomSource
///   Adapter))) })` and the output under the operating-system source is `Ok`
///   holding `Ok`.
/// Boundary: the public calls `VerifierConsumer::try_new` and `create_verifier`
///   through the crate root, over the route `run_measure_case`, the factories
///   it composes, `create_verifier`, the mock concrete's `try_new`,
///   `VerifierConsumer::try_new`, `consume_verifier`, `measure`, and `mint`.
/// Mocked:  the randomness family's mock concrete, selected by configuration;
///   the operating system's generator and monotonic clock run real in the
///   counterfactual run.
#[test]
fn a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer() {
    // Arrange
    struct Consumer;

    impl IMeasureCaseConsumer for Consumer {
        type Output = CreateVerifierReturn<VerifierConsumerReturn>;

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
            let pairing = payload.pairing;
            let kem = payload.kem;
            let key_agreement = payload.key_agreement;
            let delivery_proof = payload.delivery_proof;
            let random = payload.random;
            let identity = payload.identity;
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: verifier_chain_member(VerifierConcreteKind::Mock),
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: declared_encoding(),
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let generate = build_generate_declaration(Default::default());
            let consumer = build_verifier_consumer(
                pairing,
                kem,
                key_agreement,
                delivery_proof,
                random,
                &MintAdapter,
                &TransferAdapter,
                &MeasureAdapter,
                build_delivery_context::<C::Forms, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<C::Forms, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                identity,
                Default::default(),
            );
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            create_verifier(
                &build_create_verifier_deps(
                    pairing,
                    payload.chain,
                    delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    &generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(Default::default()),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    for pairing_concrete in PAIRING_CONCRETES {
        for (kem_selection, random_source) in declared_kem_random_selections() {
            // Act
            let refused = run_measure_case(
                &build_measure_case_deps(Consumer, Default::default()),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(declared_hash_to_scalar()),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(
                                *DELIVERY_PROOF_CONCRETES
                                    .first()
                                    .expect("delivery proof declares"),
                            ),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(RandomSourceKind::Mock(
                                MockIRandomSourceAdapterFailureMode::FillBytesRefused,
                            )),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            let accepted = run_measure_case(
                &build_measure_case_deps(Consumer, Default::default()),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(declared_hash_to_scalar()),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(
                                *DELIVERY_PROOF_CONCRETES
                                    .first()
                                    .expect("delivery proof declares"),
                            ),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(random_source),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            // Assert
            let Ok(CreateVerifierSuccessReturn {
                output: Err(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(error))),
            }) = refused.output
            else {
                panic!("the draw refusal reaches the caller")
            };
            assert_eq!(error, FillBytesErrorReturn::MockIRandomSourceAdapter);
            assert!(matches!(
                accepted.output,
                Ok(CreateVerifierSuccessReturn { output: Ok(_) })
            ));
        }
    }
    // a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer
}

/// Contract: own entry
///   `a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_
///   the_relation_it_submitted`, as an outside caller observes it —
///   `create_verifier` over `VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused)`, selected through the
///   verifier params, and a `VerifierConsumer` constructed as above → `Ok`
///   whose output is `Err(MeasureErrorReturn::Verifier { relation:
///   DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) })`.
/// Arrange: `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::
///   RpcRefused)` selected through `build_create_verifier_params`, then
///   `NoFailure` as the counterfactual, over every member of
///   `PAIRING_CONCRETES` and each scope of `declared_kem_selections()`, the
///   operating-system source.
/// Act:     `create_verifier` through the crate root, once per mode, inside
///   the case consumer.
/// Assert:  the output under the refusing mode matches
///   `Ok(CreateVerifierSuccessReturn { output: Err(MeasureErrorReturn::
///   Verifier { relation: DeliveryRelation::Mint, error:
///   VerifyOnChainErrorReturn::Mock(MockIVerifierAdapterVerifyOnChainError
///   Return::RpcRefused) }) })` and the output under `NoFailure` is `Ok`
///   holding `Ok`.
/// Boundary: the public calls `VerifierConsumer::try_new` and `create_verifier`
///   through the crate root, over the route `run_measure_case`, the factories
///   it composes, `create_verifier`, the mock concrete's `try_new`,
///   `VerifierConsumer::try_new`, `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete under its failure mode,
///   selected by configuration.
#[test]
fn a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted()
{
    // Arrange
    struct Consumer {
        params: CreateVerifierParams,
    }

    impl IMeasureCaseConsumer for Consumer {
        type Output = CreateVerifierReturn<VerifierConsumerReturn>;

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
            let pairing = payload.pairing;
            let kem = payload.kem;
            let key_agreement = payload.key_agreement;
            let delivery_proof = payload.delivery_proof;
            let random = payload.random;
            let identity = payload.identity;
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: verifier_chain_member(VerifierConcreteKind::Mock),
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: declared_encoding(),
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let generate = build_generate_declaration(Default::default());
            let consumer = build_verifier_consumer(
                pairing,
                kem,
                key_agreement,
                delivery_proof,
                random,
                &MintAdapter,
                &TransferAdapter,
                &MeasureAdapter,
                build_delivery_context::<C::Forms, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<C::Forms, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                identity,
                Default::default(),
            );
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            create_verifier(
                &build_create_verifier_deps(
                    pairing,
                    payload.chain,
                    delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    &generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                self.params.clone(),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    for pairing_concrete in PAIRING_CONCRETES {
        for (kem_selection, random_source) in declared_kem_random_selections() {
            // Act
            let refused = run_measure_case(
                &build_measure_case_deps(
                    Consumer {
                        params: build_create_verifier_params(CreateVerifierParamsOverrides {
                            concrete: Some(VerifierConcrete::Mock(
                                MockIVerifierAdapterFailureMode::RpcRefused,
                            )),
                            ..Default::default()
                        }),
                    },
                    Default::default(),
                ),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(declared_hash_to_scalar()),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(
                                *DELIVERY_PROOF_CONCRETES
                                    .first()
                                    .expect("delivery proof declares"),
                            ),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(random_source),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            let accepted = run_measure_case(
                &build_measure_case_deps(
                    Consumer {
                        params: build_create_verifier_params(Default::default()),
                    },
                    Default::default(),
                ),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(declared_hash_to_scalar()),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(
                                *DELIVERY_PROOF_CONCRETES
                                    .first()
                                    .expect("delivery proof declares"),
                            ),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(random_source),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            // Assert
            let Ok(CreateVerifierSuccessReturn {
                output:
                    Err(MeasureErrorReturn::Verifier {
                        relation,
                        error: VerifyOnChainErrorReturn::Mock(error),
                    }),
            }) = refused.output
            else {
                panic!("the verifier refusal reaches the caller")
            };
            assert_eq!(relation, DeliveryRelation::Mint);
            assert_eq!(
                error,
                MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
            );
            assert!(matches!(
                accepted.output,
                Ok(CreateVerifierSuccessReturn { output: Ok(_) })
            ));
        }
    }
    // a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted
}

/// Contract: carried entry `a_hash_to_scalar_refusal_reaches_the_caller_whole`
///   of `harness-crypto/measure`, as an outside caller observes it through
///   this consumer — `create_verifier` over a case whose hash-to-scalar
///   adapter is the family's mock concrete under
///   `MockIHashToScalarAdapterFailureMode::SamplingRefused`, selected through
///   the case params → `Ok` whose output is `Err(MeasureErrorReturn::Mint(
///   MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::HashToScalar(
///   error))))` under the entitlement scope and `Err(MeasureErrorReturn::
///   Mint(MintErrorReturn::KemSetup(SetupErrorReturn::HashToScalar(error))))`
///   under the asset scope, `error` `HashToScalarErrorReturn::Sampling(
///   SampleUniformScalarErrorReturn::WrongLength { expected, actual: 0 })`
///   with `expected` the scalar's `UNIFORM_BYTES_LENGTH`, unconverted.
/// Arrange: the hash-to-scalar selection through the case params, each scope
///   of `declared_kem_selections()` over every member of `PAIRING_CONCRETES`,
///   the operating-system source.
/// Act:     `create_verifier` through the crate root, once per case, inside
///   the case consumer.
/// Assert:  in place inside the case consumer — the output matches the
///   scope's `Ok(CreateVerifierSuccessReturn { output: Err(...) })` with
///   `expected` `UNIFORM_BYTES_LENGTH` and `actual` `0`; the block asserts the
///   output is `Ok` holding `Err(MeasureErrorReturn::Mint(_))`.
/// Boundary: the public call `create_verifier` with this consumer through the
///   crate root and the route the disposition states — `run_measure_case`,
///   the factories it composes, `create_verifier`, `VerifierConsumer::try_new`,
///   `consume_verifier`, `measure`, and `mint`.
/// Mocked:  the hash-to-scalar family's mock concrete, selected by
///   configuration.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    // Arrange
    struct Consumer {
        expects_refusal: bool,
    }

    impl IMeasureCaseConsumer for Consumer {
        type Output = CreateVerifierReturn<VerifierConsumerReturn>;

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
            let pairing = payload.pairing;
            let kem = payload.kem;
            let key_agreement = payload.key_agreement;
            let delivery_proof = payload.delivery_proof;
            let random = payload.random;
            let identity = payload.identity;
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: verifier_chain_member(VerifierConcreteKind::Mock),
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: declared_encoding(),
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let generate = build_generate_declaration(Default::default());
            let consumer = build_verifier_consumer(
                pairing,
                kem,
                key_agreement,
                delivery_proof,
                random,
                &MintAdapter,
                &TransferAdapter,
                &MeasureAdapter,
                build_delivery_context::<C::Forms, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<C::Forms, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                identity,
                Default::default(),
            );
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            let returned = create_verifier(
                &build_create_verifier_deps(
                    pairing,
                    payload.chain,
                    delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    &generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(Default::default()),
                build_create_verifier_payload(Default::default()),
            );
            if self.expects_refusal {
                let expected_error = HashToScalarErrorReturn::Sampling(
                    SampleUniformScalarErrorReturn::WrongLength {
                        expected: <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH,
                        actual: 0,
                    },
                );
                match identity.setup_scope {
                    SetupScope::Entitlement => {
                        let Ok(CreateVerifierSuccessReturn {
                            output:
                                Err(MeasureErrorReturn::Mint(MintErrorReturn::KemDerivation(
                                    DeriveIdentityErrorReturn::HashToScalar(inner),
                                ))),
                        }) = &returned
                        else {
                            panic!("the refusal reaches the caller through derivation")
                        };
                        assert_eq!(inner, &expected_error);
                    }
                    SetupScope::Asset { .. } => {
                        let Ok(CreateVerifierSuccessReturn {
                            output:
                                Err(MeasureErrorReturn::Mint(MintErrorReturn::KemSetup(
                                    SetupErrorReturn::HashToScalar(inner),
                                ))),
                        }) = &returned
                        else {
                            panic!("the refusal reaches the caller through setup")
                        };
                        assert_eq!(inner, &expected_error);
                    }
                }
            }
            returned
        }
    }

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    for pairing_concrete in PAIRING_CONCRETES {
        for (kem_selection, random_source) in declared_kem_random_selections() {
            // Act
            let returned = run_measure_case(
                &build_measure_case_deps(
                    Consumer {
                        expects_refusal: true,
                    },
                    Default::default(),
                ),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(HashToScalarConcrete::Mock(
                                MockIHashToScalarAdapterFailureMode::SamplingRefused,
                            )),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(
                                *DELIVERY_PROOF_CONCRETES
                                    .first()
                                    .expect("delivery proof declares"),
                            ),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(random_source),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            // Assert
            assert!(matches!(
                returned.output,
                Ok(CreateVerifierSuccessReturn {
                    output: Err(MeasureErrorReturn::Mint(_))
                })
            ));
            let accepted = run_measure_case(
                &build_measure_case_deps(
                    Consumer {
                        expects_refusal: false,
                    },
                    Default::default(),
                ),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(declared_hash_to_scalar()),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(
                                *DELIVERY_PROOF_CONCRETES
                                    .first()
                                    .expect("delivery proof declares"),
                            ),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(random_source),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            assert!(matches!(
                accepted.output,
                Ok(CreateVerifierSuccessReturn { output: Ok(_) })
            ));
        }
    }
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract: carried entry `a_nonce_draw_refusal_reaches_the_caller_whole` of
///   `harness-crypto/measure`, as an outside caller observes it through this
///   consumer — `create_verifier` over a case whose delivery proof is the
///   family's mock concrete under `MockIDeliveryProofAdapterFailureMode::
///   NonceDrawRefused`, selected through the case params → `Ok` whose output
///   is `Err(MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(
///   ProveMintErrorReturn::Mock(MockIDeliveryProofAdapterProveMintError
///   Return::NonceDrawRefused))))`, unconverted.
/// Arrange: the delivery-proof selection through the case params, each scope
///   of `declared_kem_selections()` over every member of `PAIRING_CONCRETES`,
///   the operating-system source.
/// Act:     `create_verifier` through the crate root, once per case, inside
///   the case consumer.
/// Assert:  the output matches `Ok(CreateVerifierSuccessReturn { output:
///   Err(MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(
///   ProveMintErrorReturn::Mock(MockIDeliveryProofAdapterProveMintError
///   Return::NonceDrawRefused)))) })`, the pattern naming every field.
/// Boundary: the public call `create_verifier` with this consumer through the
///   crate root and the route the disposition states — `run_measure_case`,
///   the factories it composes, `create_verifier`, `VerifierConsumer::try_new`,
///   `consume_verifier`, `measure`, and `mint`.
/// Mocked:  the delivery-proof family's mock concrete, selected by
///   configuration.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    // Arrange
    struct Consumer;

    impl IMeasureCaseConsumer for Consumer {
        type Output = CreateVerifierReturn<VerifierConsumerReturn>;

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
            let pairing = payload.pairing;
            let kem = payload.kem;
            let key_agreement = payload.key_agreement;
            let delivery_proof = payload.delivery_proof;
            let random = payload.random;
            let identity = payload.identity;
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: verifier_chain_member(VerifierConcreteKind::Mock),
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: declared_encoding(),
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let generate = build_generate_declaration(Default::default());
            let consumer = build_verifier_consumer(
                pairing,
                kem,
                key_agreement,
                delivery_proof,
                random,
                &MintAdapter,
                &TransferAdapter,
                &MeasureAdapter,
                build_delivery_context::<C::Forms, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<C::Forms, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                identity,
                Default::default(),
            );
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            create_verifier(
                &build_create_verifier_deps(
                    pairing,
                    payload.chain,
                    delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    &generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(Default::default()),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    for pairing_concrete in PAIRING_CONCRETES {
        for (kem_selection, random_source) in declared_kem_random_selections() {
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
                            concrete: Some(declared_hash_to_scalar()),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(DeliveryProofConcrete::Mock(
                                MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                            )),
                            ..Default::default()
                        },
                    )),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(random_source),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            // Assert
            let Ok(CreateVerifierSuccessReturn {
                output: Err(MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(error))),
            }) = returned.output
            else {
                panic!("the nonce refusal reaches the caller")
            };
            assert_eq!(
                error,
                ProveMintErrorReturn::Mock(
                    MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused
                )
            );
            let accepted = run_measure_case(
                &build_measure_case_deps(Consumer, Default::default()),
                build_measure_case_params(MeasureCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(*pairing_concrete),
                        ..Default::default()
                    })),
                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                        CreateHashToScalarParamsOverrides {
                            concrete: Some(declared_hash_to_scalar()),
                        },
                    )),
                    kem: Some(kem_selection),
                    encoding: Some(build_create_encoding_params(
                        CreateEncodingParamsOverrides {
                            selection: Some(declared_encoding()),
                        },
                    )),
                    chain_forms: Some(build_measure_chain_forms_case_params(
                        MeasureChainFormsCaseParamsOverrides {
                            concrete: Some(
                                *CHAIN_FORMS_CONCRETES.first().expect("chain forms declare"),
                            ),
                            identifier: Some(ChainFormsIdentifier::EvmV1),
                        },
                    )),
                    chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(
                            verifier_chain_member(VerifierConcreteKind::Mock),
                            Default::default(),
                        )),
                    })),
                    key_agreement: Some(build_create_key_agreement_params(
                        CreateKeyAgreementParamsOverrides {
                            concrete: Some(
                                *KEY_AGREEMENT_CONCRETES
                                    .first()
                                    .expect("key agreement declares"),
                            ),
                        },
                    )),
                    delivery_proof: Some(build_create_delivery_proof_params(
                        CreateDeliveryProofParamsOverrides {
                            concrete: Some(
                                *DELIVERY_PROOF_CONCRETES
                                    .first()
                                    .expect("delivery proof declares"),
                            ),
                            ..Default::default()
                        },
                    )),
                    verifier: Some(build_create_verifier_params(Default::default())),
                    random_source: Some(build_create_random_source_params(
                        CreateRandomSourceParamsOverrides {
                            kind: Some(random_source),
                        },
                    )),
                }),
                build_measure_case_payload(b"pkg@1.0.0#1", &root, &generate, Default::default()),
            )
            .expect("the case runs");
            assert!(matches!(
                accepted.output,
                Ok(CreateVerifierSuccessReturn { output: Ok(_) })
            ));
        }
    }
    // a_nonce_draw_refusal_reaches_the_caller_whole
}

// Public surface enumeration — every entry of the spec's public surface and
// the block that proves it:
//   the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports
//     → the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports
//   the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole
//     → the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole
//   a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer
//     → a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer
//   a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted
//     → a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted
//   a_hash_to_scalar_refusal_reaches_the_caller_whole (carried from `harness-crypto/measure`)
//     → a_hash_to_scalar_refusal_reaches_the_caller_whole
//   a_nonce_draw_refusal_reaches_the_caller_whole (carried from `harness-crypto/measure`)
//     → a_nonce_draw_refusal_reaches_the_caller_whole
