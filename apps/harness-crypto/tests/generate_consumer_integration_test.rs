#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsIdentifier, IChainForms,
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use encoding::{
    CreateEncodingParamsOverrides, ENCODING_CONCRETES, EncodingConcrete, EncodingIdentifier,
    IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload,
    build_create_encoding_params, build_encoding_concrete, lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementParamsOverrides, IKeyAgreementAdapter, KEY_AGREEMENT_CONCRETES,
    build_create_key_agreement_params, build_key_agreement_concrete, lookup_envelope_declaration,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarIdentifier,
    LookupHashToScalarDeclarationDeps, LookupHashToScalarDeclarationParams,
    LookupHashToScalarDeclarationPayload, build_create_hash_to_scalar_params,
    build_hash_to_scalar_concrete, lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParamsOverrides, ICredentialKemAdapter, KEM_CONCRETES, build_create_kem_params,
    build_kem_concrete, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    PairingConcrete, build_create_pairing_params, build_pairing_concrete,
    lookup_pairing_declaration,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PROOF_CONCRETES, IDeliveryProofAdapter,
    MintPurpose, TransferPurpose, build_create_delivery_proof_params, build_delivery_context,
    build_delivery_proof_concrete, lookup_proof_declaration,
};
use random::{
    CreateRandomSourceParamsOverrides, RandomSourceKind, build_create_random_source_params,
    build_random_source_kind,
};

use harness_crypto::{
    ConsumeCreateGenerateCaseParams, ConsumeCreateGenerateCasePayload, CreateGenerateCaseParams,
    CreateGenerateCaseParamsOverrides, CreateGenerateChainFormsCaseParamsOverrides,
    CreateGenerateDepsOverrides, CreateGenerateParams, CreateGenerateParamsOverrides,
    CreateGenerateReturn, EmittedPurpose, GENERATE_CONCRETES, GenerateConcreteOverrides,
    GenerateConsumer, GenerateConsumerReturn, GenerateKindConfigurationsOverrides,
    ICreateGenerateCaseConsumer, VectorCountConstructorParamsOverrides, VectorKind,
    VectorKindConfigurationOverrides, VectorKindQuantitiesOverrides,
    build_create_generate_case_deps, build_create_generate_case_params,
    build_create_generate_case_payload, build_create_generate_chain_forms_case_params,
    build_create_generate_deps, build_create_generate_params, build_create_generate_payload,
    build_generate_concrete, build_generate_consumer, build_generate_kind_configurations,
    build_vector_count, build_vector_kind_configuration, build_vector_kind_quantities,
    create_generate, run_create_generate_case,
};

fn encoding_concrete_for(identifier: EncodingIdentifier) -> EncodingConcrete {
    *ENCODING_CONCRETES
        .iter()
        .find(|concrete| {
            lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: **concrete,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the declared encoding member is admitted")
            .declaration
            .identifier
                == identifier
        })
        .expect("the encoding identifier is declared")
}

fn chain_forms_concrete_for(identifier: ChainFormsIdentifier) -> ChainFormsConcrete {
    *CHAIN_FORMS_CONCRETES
        .iter()
        .find(|concrete| {
            lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: **concrete,
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the declared chain-forms member is admitted")
            .declaration
            .identifier
                == identifier
        })
        .expect("the chain-forms identifier is declared")
}

fn hash_to_scalar_is_keccak(concrete: hash_to_scalar::HashToScalarConcrete) -> bool {
    lookup_hash_to_scalar_declaration(
        &LookupHashToScalarDeclarationDeps,
        LookupHashToScalarDeclarationParams { concrete },
        LookupHashToScalarDeclarationPayload,
    )
    .expect("the declared hash-to-scalar member is admitted")
    .declaration
    .identifier
        == HashToScalarIdentifier::Keccak256V1
}

fn keccak_hash_to_scalar_concrete() -> hash_to_scalar::HashToScalarConcrete {
    *HASH_TO_SCALAR_CONCRETES
        .iter()
        .find(|concrete| hash_to_scalar_is_keccak(**concrete))
        .expect("a keccak256 hash-to-scalar concrete is declared")
}

fn public_create_generate_deps_overrides() -> CreateGenerateDepsOverrides {
    CreateGenerateDepsOverrides {
        lookup_generate_declaration: None,
        lookup_pairing_declaration: Some(lookup_pairing_declaration),
        lookup_encoding_declaration: Some(lookup_encoding_declaration),
        lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
        lookup_kem_declaration: Some(lookup_kem_declaration),
        lookup_envelope_declaration: Some(lookup_envelope_declaration),
        lookup_proof_declaration: Some(lookup_proof_declaration),
        admit_generate_composition: None,
        admit_generate_composition_deps: None,
    }
}

fn public_case_params(pairing: PairingConcrete) -> CreateGenerateCaseParams {
    build_create_generate_case_params(CreateGenerateCaseParamsOverrides {
        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(build_pairing_concrete(pairing, Default::default())),
            ..Default::default()
        })),
        hash_to_scalar: Some(build_create_hash_to_scalar_params(
            CreateHashToScalarParamsOverrides {
                concrete: Some(build_hash_to_scalar_concrete(
                    keccak_hash_to_scalar_concrete(),
                    Default::default(),
                )),
            },
        )),
        encoding: Some(build_create_encoding_params(
            CreateEncodingParamsOverrides {
                selection: Some(build_encoding_concrete(
                    encoding_concrete_for(EncodingIdentifier::EthereumAbiV1),
                    Default::default(),
                )),
            },
        )),
        chain_forms: Some(build_create_generate_chain_forms_case_params(
            CreateGenerateChainFormsCaseParamsOverrides {
                concrete: Some(chain_forms_concrete_for(ChainFormsIdentifier::EvmV1)),
                identifier: Some(ChainFormsIdentifier::EvmV1),
            },
        )),
        kem: Some(build_create_kem_params(CreateKemParamsOverrides {
            concrete: Some(build_kem_concrete(KEM_CONCRETES[0], Default::default())),
            ..Default::default()
        })),
        key_agreement: Some(build_create_key_agreement_params(
            CreateKeyAgreementParamsOverrides {
                concrete: Some(build_key_agreement_concrete(
                    KEY_AGREEMENT_CONCRETES[0],
                    Default::default(),
                )),
            },
        )),
        delivery_proof: Some(build_create_delivery_proof_params(
            CreateDeliveryProofParamsOverrides {
                concrete: Some(build_delivery_proof_concrete(
                    DELIVERY_PROOF_CONCRETES[0],
                    Default::default(),
                )),
                ..Default::default()
            },
        )),
        random_source: Some(build_create_random_source_params(
            CreateRandomSourceParamsOverrides {
                kind: Some(build_random_source_kind(
                    RandomSourceKind::OperatingSystem,
                    Default::default(),
                )),
            },
        )),
    })
}

/// Contract: own entry
///   `the_identities_the_consumer_carries_reach_the_concrete_as_the_records_its_identity_mapping_file_holds`
///   as an outside caller observes it — `create_generate` through the crate
///   root over a member of `GENERATE_CONCRETES` and a `GenerateConsumer`
///   constructed from the typed contexts and the admitted identities the case
///   runner composes → `Ok` whose output holds the `EmittedFile` tagged
///   `Some(VectorKind::IdentityMapping)` whose path's file holds one line for
///   each identity the consumer was constructed with.
/// Arrange: a count of identities of one and a count of identities of three,
///   a case payload of that many canonicals and that many roots, over every
///   member of `GENERATE_CONCRETES` crossed with every member of
///   `PAIRING_CONCRETES`; the hash-to-scalar selection declares
///   `HashToScalarIdentifier::Keccak256V1`, the encoding selection declares
///   `EncodingIdentifier::EthereumAbiV1`, the chain-forms selection declares
///   `ChainFormsIdentifier::EvmV1`, and the random source is
///   `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate` through the crate root, once per case, inside
///   the case consumer.
/// Assert:  the output is `Ok` and the file tagged
///   `Some(VectorKind::IdentityMapping)` holds that many lines.
/// Boundary: the public calls `GenerateConsumer::try_new` and
///   `create_generate` over `run_create_generate_case`, the factories and
///   public declaration lookups they compose, the selected concrete's
///   `try_new`, `consume_generate`, and `emit`.
/// Mocked:  none; the filesystem and the operating system's generator are the
///   outer edges.
#[test]
fn the_identities_the_consumer_carries_reach_the_concrete_as_the_records_its_identity_mapping_file_holds()
 {
    // Arrange
    struct Consumer {
        params: CreateGenerateParams,
    }

    impl ICreateGenerateCaseConsumer for Consumer {
        type Output = CreateGenerateReturn<GenerateConsumerReturn>;

        fn consume_create_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeCreateGenerateCaseParams,
            payload: ConsumeCreateGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let proof_identity = payload.identities[0];
            let consumer: GenerateConsumer<'_, F> = build_generate_consumer(
                build_delivery_context::<F, MintPurpose>(MintPurpose::Mint, Default::default()),
                build_delivery_context::<F, TransferPurpose>(
                    TransferPurpose::Transfer,
                    Default::default(),
                ),
                payload.identities,
                proof_identity,
                Default::default(),
            );
            create_generate(
                &build_create_generate_deps(
                    payload.pairing,
                    payload.pairing_declaration.concrete,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.encoding_declaration.concrete,
                    payload.random,
                    payload.kem,
                    payload.kem_declaration.concrete,
                    payload.key_agreement,
                    payload.key_agreement_declaration.concrete,
                    payload.delivery_proof,
                    payload.proof_declaration.concrete,
                    payload.chain_forms_declaration.concrete,
                    consumer,
                    public_create_generate_deps_overrides(),
                ),
                self.params.clone(),
                build_create_generate_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 3] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
        b"example-package@3.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let third_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x22; 32]),
    });
    let roots = [&first_root, &second_root, &third_root];

    for kind in GENERATE_CONCRETES {
        for pairing in PAIRING_CONCRETES {
            for count in [1usize, 3usize] {
                let consumer = Consumer {
                    params: build_create_generate_params(CreateGenerateParamsOverrides {
                        concrete: Some(build_generate_concrete(*kind, GenerateConcreteOverrides)),
                        kinds: Some(build_generate_kind_configurations(
                            *kind,
                            GenerateKindConfigurationsOverrides,
                        )),
                        ..Default::default()
                    }),
                };
                let case_params = public_case_params(*pairing);

                // Act
                let result = run_create_generate_case(
                    &build_create_generate_case_deps(consumer, Default::default()),
                    case_params,
                    build_create_generate_case_payload(
                        &canonicals[..count],
                        &roots[..count],
                        Default::default(),
                    ),
                );

                // Assert
                let success = result
                    .expect("the case composes")
                    .output
                    .expect("create_generate admits the case")
                    .output
                    .expect("emit admits the case");
                let file = success
                    .files
                    .iter()
                    .find(|file| file.kind == Some(VectorKind::IdentityMapping))
                    .expect("the emit returns the identity-mapping file");
                let text = std::fs::read_to_string(&file.path).expect("the emitted file reads");
                assert_eq!(text.lines().count(), count);
            }
        }
    }
    // the_identities_the_consumer_carries_reach_the_concrete_as_the_records_its_identity_mapping_file_holds
}

/// Contract: own entry
///   `the_contexts_the_consumer_carries_reach_the_concrete_as_the_purposes_its_challenge_file_holds`
///   as an outside caller observes it — `create_generate` through the crate
///   root over a member of `GENERATE_CONCRETES` and a `GenerateConsumer`
///   constructed from a mint context whose purpose is
///   `MintPurpose::Replacement` and a transfer context whose purpose is
///   `TransferPurpose::Grant` → `Ok` whose output holds the `EmittedFile`
///   tagged `Some(VectorKind::Challenge)` whose `purposes` holds
///   `EmittedPurpose::Mint(MintPurpose::Replacement)` exactly as many times as
///   `EmittedPurpose::Transfer(TransferPurpose::Grant)`, that number positive,
///   and neither `EmittedPurpose::Mint(MintPurpose::Mint)` nor
///   `EmittedPurpose::Transfer(TransferPurpose::Transfer)`.
/// Arrange: the mint context over `MintPurpose::Replacement` and the transfer
///   context over `TransferPurpose::Grant`, over every member of
///   `GENERATE_CONCRETES` crossed with every member of `PAIRING_CONCRETES`;
///   the hash-to-scalar selection declares `HashToScalarIdentifier::Keccak256V1`,
///   the encoding selection declares `EncodingIdentifier::EthereumAbiV1`, the
///   chain-forms selection declares `ChainFormsIdentifier::EvmV1`, and the
///   random source is `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate` through the crate root, once per case, inside
///   the case consumer.
/// Assert:  in place inside the case consumer, the output is `Ok` and the
///   challenge file's typed purposes satisfy the contract's counts and
///   exclusions; the block asserts the factory result is `Ok`.
/// Boundary: the public calls `GenerateConsumer::try_new` and
///   `create_generate` over `run_create_generate_case`, the factories and
///   public declaration lookups they compose, the selected concrete's
///   `try_new`, `consume_generate`, and `emit`.
/// Mocked:  none; the filesystem and the operating system's generator are the
///   outer edges.
#[test]
fn the_contexts_the_consumer_carries_reach_the_concrete_as_the_purposes_its_challenge_file_holds() {
    // Arrange
    struct Consumer {
        params: CreateGenerateParams,
    }

    impl ICreateGenerateCaseConsumer for Consumer {
        type Output = CreateGenerateReturn<GenerateConsumerReturn>;

        fn consume_create_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeCreateGenerateCaseParams,
            payload: ConsumeCreateGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let proof_identity = payload.identities[0];
            let consumer: GenerateConsumer<'_, F> = build_generate_consumer(
                build_delivery_context::<F, MintPurpose>(
                    MintPurpose::Replacement,
                    Default::default(),
                ),
                build_delivery_context::<F, TransferPurpose>(
                    TransferPurpose::Grant,
                    Default::default(),
                ),
                payload.identities,
                proof_identity,
                Default::default(),
            );
            let result = create_generate(
                &build_create_generate_deps(
                    payload.pairing,
                    payload.pairing_declaration.concrete,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.encoding_declaration.concrete,
                    payload.random,
                    payload.kem,
                    payload.kem_declaration.concrete,
                    payload.key_agreement,
                    payload.key_agreement_declaration.concrete,
                    payload.delivery_proof,
                    payload.proof_declaration.concrete,
                    payload.chain_forms_declaration.concrete,
                    consumer,
                    public_create_generate_deps_overrides(),
                ),
                self.params.clone(),
                build_create_generate_payload(Default::default()),
            );

            // Assert
            let Ok(created) = &result else {
                panic!("the factory admits the concrete")
            };
            let Ok(emitted) = &created.output else {
                panic!("emit admits the case")
            };
            let file = emitted
                .files
                .iter()
                .find(|file| file.kind == Some(VectorKind::Challenge))
                .expect("the emit returns the challenge file");
            let purposes = &file.purposes;
            let replacements = purposes
                .iter()
                .copied()
                .filter(|purpose| *purpose == EmittedPurpose::Mint(MintPurpose::Replacement))
                .count();
            let grants = purposes
                .iter()
                .copied()
                .filter(|purpose| *purpose == EmittedPurpose::Transfer(TransferPurpose::Grant))
                .count();
            assert_eq!(replacements, grants);
            assert!(replacements > 0);
            assert!(purposes.iter().all(|purpose| {
                *purpose != EmittedPurpose::Mint(MintPurpose::Mint)
                    && *purpose != EmittedPurpose::Transfer(TransferPurpose::Transfer)
            }));
            result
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

    for kind in GENERATE_CONCRETES {
        for pairing in PAIRING_CONCRETES {
            let consumer = Consumer {
                params: build_create_generate_params(CreateGenerateParamsOverrides {
                    concrete: Some(build_generate_concrete(*kind, GenerateConcreteOverrides)),
                    kinds: Some(build_generate_kind_configurations(
                        *kind,
                        GenerateKindConfigurationsOverrides,
                    )),
                    ..Default::default()
                }),
            };
            let case_params = public_case_params(*pairing);

            // Act
            let result = run_create_generate_case(
                &build_create_generate_case_deps(consumer, Default::default()),
                case_params,
                build_create_generate_case_payload(&canonicals, &roots, Default::default()),
            );

            // Assert
            assert!(result.expect("the case composes").output.is_ok());
        }
    }
    // the_contexts_the_consumer_carries_reach_the_concrete_as_the_purposes_its_challenge_file_holds
}

/// Contract: carried entry
///   `a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds`
///   of `harness-crypto/generate/factory`, as an outside caller observes it
///   through this consumer — `create_generate` through the crate root over
///   the selection `build_generate_concrete` returns for a member of
///   `GENERATE_CONCRETES` and `kinds` the configuration
///   `build_generate_kind_configurations` returns for it, reversed, the
///   possession entry's count overridden → `Ok` whose output is
///   `Ok(EmitSuccessReturn)` whose `EmittedFile` tagged
///   `Some(VectorKind::Possession)` holds a path whose file holds exactly the
///   configured count of lines.
/// Arrange: the generate selection and the per-kind configuration reversed,
///   the possession entry's count overridden through
///   `build_vector_kind_configuration` and `build_vector_kind_quantities` to a
///   `build_vector_count` value other than the default and than every other
///   entry's count; every member of `GENERATE_CONCRETES` crossed with every
///   member of `PAIRING_CONCRETES`; the hash-to-scalar selection declares
///   `HashToScalarIdentifier::Keccak256V1`, the encoding selection declares
///   `EncodingIdentifier::EthereumAbiV1`, the chain-forms selection declares
///   `ChainFormsIdentifier::EvmV1`, and the random source is
///   `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate` through the crate root, once per case, inside
///   the case consumer.
/// Assert:  the file whose `kind` is `Some(VectorKind::Possession)` is read
///   by `std::fs::read_to_string` and its line count equals the configured
///   count.
/// Boundary: the public call `create_generate` with this consumer over
///   `run_create_generate_case`, the factories and public declaration lookups
///   they compose, the selected concrete's `try_new`, `consume_generate`, and
///   `emit`.
/// Mocked:  none; the filesystem and the operating system's generator are the
///   outer edges.
#[test]
fn a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds() {
    // Arrange
    struct Consumer {
        params: CreateGenerateParams,
    }

    impl ICreateGenerateCaseConsumer for Consumer {
        type Output = CreateGenerateReturn<GenerateConsumerReturn>;

        fn consume_create_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeCreateGenerateCaseParams,
            payload: ConsumeCreateGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let proof_identity = payload.identities[0];
            let consumer: GenerateConsumer<'_, F> = build_generate_consumer(
                build_delivery_context::<F, MintPurpose>(MintPurpose::Mint, Default::default()),
                build_delivery_context::<F, TransferPurpose>(
                    TransferPurpose::Transfer,
                    Default::default(),
                ),
                payload.identities,
                proof_identity,
                Default::default(),
            );
            create_generate(
                &build_create_generate_deps(
                    payload.pairing,
                    payload.pairing_declaration.concrete,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.encoding_declaration.concrete,
                    payload.random,
                    payload.kem,
                    payload.kem_declaration.concrete,
                    payload.key_agreement,
                    payload.key_agreement_declaration.concrete,
                    payload.delivery_proof,
                    payload.proof_declaration.concrete,
                    payload.chain_forms_declaration.concrete,
                    consumer,
                    public_create_generate_deps_overrides(),
                ),
                self.params.clone(),
                build_create_generate_payload(Default::default()),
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
    let count = build_vector_count(VectorCountConstructorParamsOverrides { count: Some(7) });

    for kind in GENERATE_CONCRETES {
        for pairing in PAIRING_CONCRETES {
            let entries: Vec<_> =
                build_generate_kind_configurations(*kind, GenerateKindConfigurationsOverrides)
                    .into_iter()
                    .rev()
                    .map(|entry| {
                        if entry.kind == VectorKind::Possession {
                            build_vector_kind_configuration(VectorKindConfigurationOverrides {
                                kind: Some(VectorKind::Possession),
                                quantities: Some(build_vector_kind_quantities(
                                    VectorKindQuantitiesOverrides {
                                        count: Some(Some(count)),
                                        ..Default::default()
                                    },
                                )),
                            })
                        } else {
                            entry
                        }
                    })
                    .collect();
            let consumer = Consumer {
                params: build_create_generate_params(CreateGenerateParamsOverrides {
                    concrete: Some(build_generate_concrete(*kind, GenerateConcreteOverrides)),
                    kinds: Some(entries),
                    ..Default::default()
                }),
            };
            let case_params = public_case_params(*pairing);

            // Act
            let result = run_create_generate_case(
                &build_create_generate_case_deps(consumer, Default::default()),
                case_params,
                build_create_generate_case_payload(&canonicals, &roots, Default::default()),
            );

            // Assert
            let success = result
                .expect("the case composes")
                .output
                .expect("create_generate admits the case")
                .output
                .expect("emit admits the case");
            let file = success
                .files
                .iter()
                .find(|file| file.kind == Some(VectorKind::Possession))
                .expect("the emit returns the possession file");
            let text = std::fs::read_to_string(&file.path).expect("the emitted file reads");
            assert_eq!(
                text.lines().count(),
                usize::try_from(count.get())
                    .expect("a u32 count fits a usize on every supported target")
            );
        }
    }
    // a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
}

// Public-surface enumeration: the own entries
//   `the_identities_the_consumer_carries_reach_the_concrete_as_the_records_its_identity_mapping_file_holds`
//   and `the_contexts_the_consumer_carries_reach_the_concrete_as_the_purposes_its_challenge_file_holds`,
//   and the carried entry
//   `a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds`,
//   each proven by the block of the same name above.
