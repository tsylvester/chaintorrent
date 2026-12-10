#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{
    ChainMemberIdentifier, CreateChainParamsOverrides, DECLARED_CHAIN_MEMBERS,
    FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantityOverrides, IChainAdapter,
    LookupChainDeclarationDeps, LookupChainDeclarationParams, LookupChainDeclarationPayload,
    build_chain_selection, build_create_chain_params, build_fee_description, build_fee_entry,
    build_fee_quantity, lookup_chain_declaration,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsIdentifier,
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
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
    KeyAgreementConcrete, build_create_key_agreement_params,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarIdentifier, IHashToScalarAdapter, LookupHashToScalarDeclarationDeps,
    LookupHashToScalarDeclarationParams, LookupHashToScalarDeclarationPayload,
    build_create_hash_to_scalar_params, lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParams, ICredentialKemAdapter, KEM_CONCRETES, LookupKemDeclarationDeps,
    LookupKemDeclarationParams, LookupKemDeclarationPayload, SetupScope, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, EncodeG1Params, EncodeG1Payload, EncodeG2Params, EncodeG2Payload,
    EncodeScalarParams, EncodeScalarPayload, G1GeneratorParams, G1GeneratorPayload,
    G2GeneratorParams, G2GeneratorPayload, IPairingArithmetic, IPairingReference,
    ISampleUniformScalar, PAIRING_CONCRETES, PairingConcrete, SampleUniformScalarParams,
    SampleUniformScalarPayload, VerifierGroupArithmetic, build_create_pairing_params,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PROOF_CONCRETES, DELIVERY_PURPOSE_MINT,
    DELIVERY_PURPOSE_TRANSFER, DeliveryProofConcrete, DeliveryRelation, IDeliveryProofAdapter,
    MintPurpose, TransferPurpose, build_create_delivery_proof_params, build_delivery_context,
};
use random::{
    CreateRandomSourceParamsOverrides, FillBytesErrorReturn, IRandomSourceAdapter,
    MockIRandomSourceAdapterFailureMode, RANDOM_SOURCE_KINDS, RandomSourceKind,
    build_create_random_source_params,
};

use super::interface::VerifierConsumerReturn;
use super::mock::{VerifierConsumerConstructorParamsOverrides, build_verifier_consumer};
use crate::delivery::provides::{MintAdapter, MintErrorReturn, TransferAdapter};
use crate::generate::provides::{GenerateDeclaration, build_generate_declaration};
use crate::measure::provides::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, IMeasureCaseConsumer, MeasureAdapter,
    MeasureCaseParamsOverrides, MeasureChainFormsCaseParamsOverrides, MeasureErrorReturn,
    build_measure_case_deps, build_measure_case_params, build_measure_case_payload,
    build_measure_chain_forms_case_params, run_measure_case,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionDepsOverrides, CreateVerifierDepsOverrides,
    CreateVerifierParamsOverrides, CreateVerifierReturn, CreateVerifierSuccessReturn,
    IVerifierAdapter, LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, MockIVerifierAdapterFailureMode,
    MockIVerifierAdapterVerifyOnChainErrorReturn, VerifierConcrete, VerifierConcreteKind,
    VerifyCost, VerifyCostOverrides, VerifyOnChainErrorReturn, admit_verifier_composition,
    build_admit_verifier_composition_deps, build_create_verifier_deps,
    build_create_verifier_params, build_create_verifier_payload, build_verify_cost,
    create_verifier, lookup_verifier_declaration,
};

fn verifier_kind(concrete: &VerifierConcrete) -> VerifierConcreteKind {
    match concrete {
        VerifierConcrete::Evm => VerifierConcreteKind::Evm,
        VerifierConcrete::Mock(_) => VerifierConcreteKind::Mock,
    }
}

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

fn hash_to_scalar_declares_keccak(concrete: HashToScalarConcrete) -> bool {
    let Ok(looked_up) = lookup_hash_to_scalar_declaration(
        &LookupHashToScalarDeclarationDeps,
        LookupHashToScalarDeclarationParams { concrete },
        LookupHashToScalarDeclarationPayload,
    );
    looked_up.declaration.identifier == HashToScalarIdentifier::Keccak256V1
}

fn encoding_declares_ethereum_abi(concrete: EncodingConcrete) -> bool {
    let Ok(looked_up) = lookup_encoding_declaration(
        &LookupEncodingDeclarationDeps,
        LookupEncodingDeclarationParams { concrete },
        LookupEncodingDeclarationPayload,
    );
    looked_up.declaration.identifier == EncodingIdentifier::EthereumAbiV1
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

#[derive(Clone)]
struct CaseSelections {
    pairing: PairingConcrete,
    hash_to_scalar: HashToScalarConcrete,
    encoding: EncodingConcrete,
    chain_forms: ChainFormsConcrete,
    chain_member: ChainMemberIdentifier,
    kem: CreateKemParams,
    key_agreement: KeyAgreementConcrete,
    delivery_proof: DeliveryProofConcrete,
    verifier: VerifierConcrete,
    random_source: RandomSourceKind,
}

fn case_selections(
    verifier: VerifierConcrete,
    random_source: RandomSourceKind,
) -> Vec<CaseSelections> {
    let chain_member = verifier_chain_member(verifier_kind(&verifier));
    let kem_selections = declared_kem_selections();
    let mut selections = Vec::new();
    for pairing in PAIRING_CONCRETES {
        for hash_to_scalar in HASH_TO_SCALAR_CONCRETES
            .iter()
            .filter(|concrete| hash_to_scalar_declares_keccak(**concrete))
        {
            for encoding in ENCODING_CONCRETES
                .iter()
                .filter(|concrete| encoding_declares_ethereum_abi(**concrete))
            {
                for chain_forms in CHAIN_FORMS_CONCRETES {
                    for kem in &kem_selections {
                        for key_agreement in KEY_AGREEMENT_CONCRETES {
                            for delivery_proof in DELIVERY_PROOF_CONCRETES {
                                selections.push(CaseSelections {
                                    pairing: *pairing,
                                    hash_to_scalar: *hash_to_scalar,
                                    encoding: *encoding,
                                    chain_forms: *chain_forms,
                                    chain_member,
                                    kem: *kem,
                                    key_agreement: *key_agreement,
                                    delivery_proof: *delivery_proof,
                                    verifier: verifier.clone(),
                                    random_source,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    selections
}

fn measure_case_params(selections: &CaseSelections) -> crate::measure::provides::MeasureCaseParams {
    build_measure_case_params(MeasureCaseParamsOverrides {
        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(selections.pairing),
            ..Default::default()
        })),
        hash_to_scalar: Some(build_create_hash_to_scalar_params(
            CreateHashToScalarParamsOverrides {
                concrete: Some(selections.hash_to_scalar),
            },
        )),
        encoding: Some(build_create_encoding_params(
            CreateEncodingParamsOverrides {
                selection: Some(selections.encoding),
            },
        )),
        chain_forms: Some(build_measure_chain_forms_case_params(
            MeasureChainFormsCaseParamsOverrides {
                concrete: Some(selections.chain_forms),
                identifier: Some(ChainFormsIdentifier::EvmV1),
            },
        )),
        chain: Some(build_create_chain_params(CreateChainParamsOverrides {
            selection: Some(build_chain_selection(
                selections.chain_member,
                Default::default(),
            )),
        })),
        kem: Some(selections.kem),
        key_agreement: Some(build_create_key_agreement_params(
            CreateKeyAgreementParamsOverrides {
                concrete: Some(selections.key_agreement),
            },
        )),
        delivery_proof: Some(build_create_delivery_proof_params(
            CreateDeliveryProofParamsOverrides {
                concrete: Some(selections.delivery_proof),
                ..Default::default()
            },
        )),
        verifier: Some(build_create_verifier_params(
            CreateVerifierParamsOverrides {
                concrete: Some(selections.verifier.clone()),
                ..Default::default()
            },
        )),
        random_source: Some(build_create_random_source_params(
            CreateRandomSourceParamsOverrides {
                kind: Some(selections.random_source),
            },
        )),
    })
}

/// Contract: own entry
///   `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports`
///   and absorbed `the_measurement_carries_the_iteration_count_its_means_were_computed_from` —
///   `create_verifier` over the verifier family's mock concrete under
///   `NoFailure` and a consumer constructed from the adapters, typed contexts,
///   and admitted identity the case runner hands → `Ok` whose output is
///   `Ok(MeasureSuccessReturn)` with `measurement.iterations` equal to the
///   count the consumer was constructed with.
/// Arrange: iteration counts of three and one over every member of
///   `PAIRING_CONCRETES` and every member of `KEM_CONCRETES` with each scope
///   `lookup_kem_declaration` provides, the hash-to-scalar declarations
///   filtered to `HashToScalarIdentifier::Keccak256V1`, the encoding
///   declarations filtered to `EncodingIdentifier::EthereumAbiV1`,
///   `CHAIN_FORMS_CONCRETES`, `KEY_AGREEMENT_CONCRETES`,
///   `DELIVERY_PROOF_CONCRETES`, and `RANDOM_SOURCE_KINDS`.
/// Act:     `create_verifier`, once per case, inside the case consumer.
/// Assert:  the output is `Ok(CreateVerifierSuccessReturn { output:
///   Ok(MeasureSuccessReturn { measurement }) })` and
///   `measurement.iterations.get()` equals the count.
/// Boundary: `run_measure_case` over the corrected chain stage and
///   declarations, `create_verifier`, `VerifierConsumer::try_new`,
///   `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete; the operating system's
///   generator and monotonic clock running real.
#[test]
fn the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports() {
    // Arrange
    struct Consumer<'a> {
        iterations: NonZeroU32,
        generate: &'a GenerateDeclaration,
        chain_forms: ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        encoding: EncodingConcrete,
        verifier: VerifierConcrete,
    }

    impl IMeasureCaseConsumer for Consumer<'_> {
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
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: self.chain_forms,
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: self.chain_member,
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: self.encoding,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let consumer = build_verifier_consumer(
                payload.pairing,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.random,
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
                payload.identity,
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
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    self.generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.verifier.clone()),
                    ..Default::default()
                }),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let canonical: &[u8] = b"pkg@1.0.0#1";
    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let verifier = VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure);
    for random_source in RANDOM_SOURCE_KINDS {
        for selections in case_selections(verifier.clone(), *random_source) {
            for count in [3u32, 1] {
                let iterations = NonZeroU32::new(count).expect("the count is nonzero");
                let consumer = Consumer {
                    iterations,
                    generate: &generate,
                    chain_forms: selections.chain_forms,
                    chain_member: selections.chain_member,
                    encoding: selections.encoding,
                    verifier: selections.verifier.clone(),
                };

                // Act
                let result = run_measure_case(
                    &build_measure_case_deps(consumer, Default::default()),
                    measure_case_params(&selections),
                    build_measure_case_payload(canonical, &root, &generate, Default::default()),
                );

                // Assert
                let output = result.expect("the case composes").output;
                let Ok(CreateVerifierSuccessReturn {
                    output: Ok(success),
                }) = output
                else {
                    panic!("the measurement reaches the caller of create_verifier")
                };
                assert_eq!(success.measurement.iterations, iterations);
            }
        }
    }
    // the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports
}

/// Contract: own entry
///   `the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole`
///   and absorbed `every_operation_is_timed_on_every_concrete`,
///   `every_object_is_sized_by_the_encodings_of_its_elements`, and
///   `every_accepted_delivery_reports_the_cost_the_verifier_returned` — the
///   measurement `measure` computes reaches the caller of `create_verifier`
///   whole.
/// Arrange: an iteration count of one, `KEM_CONCRETES` with looked-up scopes,
///   expected sizes computed through the received pairing's encoders using
///   `payload.pairing_declaration.verifier_group_arithmetic`, and
///   independently built `VerifyCost` values declaring `execution_gas` in
///   `gas` with quantity `1` and `l1_data_fee` in `wei` with quantity `2`.
/// Act:     `create_verifier`, once per case, inside the case consumer.
/// Assert:  the five timings are each greater than `Duration::ZERO`, the
///   four sizes equal the expected sizes, and the two costs equal the
///   independently expected `VerifyCost`; the returned output is `Ok` holding
///   `Ok`.
/// Boundary: `run_measure_case` over the corrected chain stage and
///   declarations, `create_verifier`, `VerifierConsumer::try_new`,
///   `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete; the operating system's
///   generator and monotonic clock running real.
#[test]
fn the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole() {
    // Arrange
    struct Consumer<'a> {
        generate: &'a GenerateDeclaration,
        chain_forms: ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        encoding: EncodingConcrete,
        verifier: VerifierConcrete,
    }

    impl IMeasureCaseConsumer for Consumer<'_> {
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
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: self.chain_forms,
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: self.chain_member,
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: self.encoding,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let consumer = build_verifier_consumer(
                payload.pairing,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.random,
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
                payload.identity,
                VerifierConsumerConstructorParamsOverrides {
                    iterations: NonZeroU32::new(1),
                },
            );
            let expected_cost = expected_mock_verify_cost();
            let Ok(g1) = payload
                .pairing
                .g1_generator(G1GeneratorParams, G1GeneratorPayload);
            let Ok(g2) = payload
                .pairing
                .g2_generator(G2GeneratorParams, G2GeneratorPayload);
            let Ok(g1_encoded) = payload.pairing.encode_g1(
                EncodeG1Params,
                EncodeG1Payload {
                    point: g1.point.clone(),
                },
            );
            let Ok(g2_encoded) = payload.pairing.encode_g2(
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
            let Ok(scalar_encoded) = payload.pairing.encode_scalar(
                EncodeScalarParams,
                EncodeScalarPayload {
                    scalar: sampled.scalar.expose().clone(),
                },
            );
            let g1_length = g1_encoded.bytes.as_ref().len();
            let g2_length = g2_encoded.bytes.as_ref().len();
            let scalar_length = scalar_encoded.bytes.expose().as_ref().len();
            let expected_capsule = match payload.identity.setup_scope {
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
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    self.generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.verifier.clone()),
                    ..Default::default()
                }),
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

    let canonical: &[u8] = b"pkg@1.0.0#1";
    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let verifier = VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure);
    for random_source in RANDOM_SOURCE_KINDS {
        for selections in case_selections(verifier.clone(), *random_source) {
            let consumer = Consumer {
                generate: &generate,
                chain_forms: selections.chain_forms,
                chain_member: selections.chain_member,
                encoding: selections.encoding,
                verifier: selections.verifier.clone(),
            };

            // Act
            let result = run_measure_case(
                &build_measure_case_deps(consumer, Default::default()),
                measure_case_params(&selections),
                build_measure_case_payload(canonical, &root, &generate, Default::default()),
            );

            // Assert
            let output = result.expect("the case composes").output;
            assert!(matches!(
                output,
                Ok(CreateVerifierSuccessReturn { output: Ok(_) })
            ));
        }
    }
    // the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole
}

/// Contract: own entry
///   `a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer`
///   and absorbed `a_draw_refusal_reaches_the_caller_whole` /
///   `a_refused_draw_reaches_the_caller_whole` — the refusal of the consumer's
///   held randomness source reaches the caller of `create_verifier` inside
///   `MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(...))`, whole.
/// Arrange: `RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused)`
///   selected through the case params over `KEM_CONCRETES` with looked-up
///   scopes, then each member of `RANDOM_SOURCE_KINDS` as the successful
///   counterfactual.
/// Act:     `create_verifier`, once per source, inside the case consumer.
/// Assert:  `Ok(CreateVerifierSuccessReturn { output:
///   Err(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(error))) })`
///   with `error` equal to `FillBytesErrorReturn::MockIRandomSourceAdapter`,
///   and `Ok` holding `Ok` under each counterfactual.
/// Boundary: `run_measure_case` over the corrected chain stage and
///   declarations, `create_verifier`, `VerifierConsumer::try_new`,
///   `consume_verifier`, `measure`, and `mint`.
/// Mocked:  the randomness family's mock concrete and the verifier family's
///   mock concrete.
#[test]
fn a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer() {
    // Arrange
    struct Consumer<'a> {
        generate: &'a GenerateDeclaration,
        chain_forms: ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        encoding: EncodingConcrete,
        verifier: VerifierConcrete,
    }

    impl IMeasureCaseConsumer for Consumer<'_> {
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
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: self.chain_forms,
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: self.chain_member,
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: self.encoding,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let consumer = build_verifier_consumer(
                payload.pairing,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.random,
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
                payload.identity,
                Default::default(),
            );
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    self.generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.verifier.clone()),
                    ..Default::default()
                }),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let canonical: &[u8] = b"pkg@1.0.0#1";
    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let verifier = VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure);
    let sources = core::iter::once(RandomSourceKind::Mock(
        MockIRandomSourceAdapterFailureMode::FillBytesRefused,
    ))
    .chain(RANDOM_SOURCE_KINDS.iter().copied());
    for random_source in sources {
        for selections in case_selections(verifier.clone(), random_source) {
            let consumer = Consumer {
                generate: &generate,
                chain_forms: selections.chain_forms,
                chain_member: selections.chain_member,
                encoding: selections.encoding,
                verifier: selections.verifier.clone(),
            };

            // Act
            let result = run_measure_case(
                &build_measure_case_deps(consumer, Default::default()),
                measure_case_params(&selections),
                build_measure_case_payload(canonical, &root, &generate, Default::default()),
            );

            // Assert
            let output = result.expect("the case composes").output;
            match random_source {
                RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused) => {
                    let Ok(CreateVerifierSuccessReturn {
                        output: Err(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(error))),
                    }) = output
                    else {
                        panic!("the draw refusal reaches the caller of create_verifier")
                    };
                    assert_eq!(error, FillBytesErrorReturn::MockIRandomSourceAdapter);
                }
                _ => assert!(matches!(
                    output,
                    Ok(CreateVerifierSuccessReturn { output: Ok(_) })
                )),
            }
        }
    }
    // a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer
}

/// Contract: own entry
///   `a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted`
///   and absorbed `a_refused_chain_read_reaches_the_caller_whole_with_the_relation_it_submitted`
///   / `a_refused_read_returns_the_mock_concretes_own_error` — the mock
///   verifier concrete's refusal reaches the caller of `create_verifier`
///   inside `MeasureErrorReturn::Verifier`, unconverted, with the relation it
///   submitted.
/// Arrange: `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused)`
///   selected through `build_create_verifier_params`, then `NoFailure` as the
///   counterfactual, over every member of `PAIRING_CONCRETES`.
/// Act:     `create_verifier`, once per mode, inside the case consumer.
/// Assert:  `Ok(CreateVerifierSuccessReturn { output:
///   Err(MeasureErrorReturn::Verifier { relation, error }) })` with
///   `relation` equal to `DeliveryRelation::Mint` and the mock inner error
///   equal to `MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused`;
///   `Ok` holding `Ok` under `NoFailure`.
/// Boundary: `run_measure_case` over the corrected chain stage and
///   declarations, `create_verifier`, `VerifierConsumer::try_new`,
///   `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete under its failure mode.
#[test]
fn a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted()
{
    // Arrange
    struct Consumer<'a> {
        generate: &'a GenerateDeclaration,
        chain_forms: ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        encoding: EncodingConcrete,
        verifier: VerifierConcrete,
    }

    impl IMeasureCaseConsumer for Consumer<'_> {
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
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: self.chain_forms,
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the selected chain forms concrete declares")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: self.chain_member,
                },
                LookupChainDeclarationPayload,
            )
            .expect("the selected chain member declares")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: self.encoding,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the selected encoding concrete declares")
            .declaration;
            let consumer = build_verifier_consumer(
                payload.pairing,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.random,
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
                payload.identity,
                Default::default(),
            );
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    self.generate,
                    consumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.verifier.clone()),
                    ..Default::default()
                }),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let canonical: &[u8] = b"pkg@1.0.0#1";
    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    for random_source in RANDOM_SOURCE_KINDS {
        for mode in [
            MockIVerifierAdapterFailureMode::RpcRefused,
            MockIVerifierAdapterFailureMode::NoFailure,
        ] {
            let verifier = VerifierConcrete::Mock(mode);
            for selections in case_selections(verifier, *random_source) {
                let consumer = Consumer {
                    generate: &generate,
                    chain_forms: selections.chain_forms,
                    chain_member: selections.chain_member,
                    encoding: selections.encoding,
                    verifier: selections.verifier.clone(),
                };

                // Act
                let result = run_measure_case(
                    &build_measure_case_deps(consumer, Default::default()),
                    measure_case_params(&selections),
                    build_measure_case_payload(canonical, &root, &generate, Default::default()),
                );

                // Assert
                let output = result.expect("the case composes").output;
                match mode {
                    MockIVerifierAdapterFailureMode::RpcRefused => {
                        let Ok(CreateVerifierSuccessReturn {
                            output: Err(MeasureErrorReturn::Verifier { relation, error }),
                        }) = output
                        else {
                            panic!("the chain-read refusal reaches the caller of create_verifier")
                        };
                        assert_eq!(relation, DeliveryRelation::Mint);
                        let VerifyOnChainErrorReturn::Mock(inner) = error else {
                            panic!("the mock concrete returns its own error")
                        };
                        assert_eq!(
                            inner,
                            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                        );
                    }
                    MockIVerifierAdapterFailureMode::NoFailure => {
                        assert!(matches!(
                            output,
                            Ok(CreateVerifierSuccessReturn { output: Ok(_) })
                        ));
                    }
                }
            }
        }
    }
    // a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted
}

// Private-surface enumeration: the own entries
//   `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports`,
//   `the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole`,
//   `a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer`,
//   and `a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted`;
//   the absorbed entries `every_operation_is_timed_on_every_concrete` and
//   `every_object_is_sized_by_the_encodings_of_its_elements` and
//   `every_accepted_delivery_reports_the_cost_the_verifier_returned`, proven by
//   `the_measurement_measure_returns_reaches_the_caller_of_create_verifier_whole`;
//   `the_measurement_carries_the_iteration_count_its_means_were_computed_from`,
//   proven by `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports`;
//   `a_draw_refusal_reaches_the_caller_whole` /
//   `a_refused_draw_reaches_the_caller_whole`, proven by
//   `a_refused_draw_reaches_the_caller_of_create_verifier_whole_through_the_consumer`;
//   and `a_refused_chain_read_reaches_the_caller_whole_with_the_relation_it_submitted` /
//   `a_refused_read_returns_the_mock_concretes_own_error`, proven by
//   `a_refused_chain_read_reaches_the_caller_of_create_verifier_whole_with_the_relation_it_submitted`.
