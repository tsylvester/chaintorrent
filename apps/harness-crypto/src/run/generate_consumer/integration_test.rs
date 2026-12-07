#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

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
    KeyAgreementConcrete, build_create_key_agreement_params, build_key_agreement_concrete,
    lookup_envelope_declaration,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarIdentifier,
    LookupHashToScalarDeclarationDeps, LookupHashToScalarDeclarationParams,
    LookupHashToScalarDeclarationPayload, build_create_hash_to_scalar_params,
    build_hash_to_scalar_concrete, lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParamsOverrides, ICredentialKemAdapter, KEM_CONCRETES, KemConcrete,
    build_create_kem_params, build_kem_concrete, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    PairingConcrete, build_create_pairing_params, build_pairing_concrete,
    lookup_pairing_declaration,
};
use proof::{
    CreateDeliveryProofParamsOverrides, DELIVERY_PROOF_CONCRETES, DeliveryProofConcrete,
    IDeliveryProofAdapter, MintPurpose, TransferPurpose, build_create_delivery_proof_params,
    build_delivery_context, build_delivery_proof_concrete, lookup_proof_declaration,
};
use random::{
    CreateRandomSourceParamsOverrides, RandomSourceKind, build_create_random_source_params,
    build_random_source_kind,
};

use super::interface::GenerateConsumerReturn;
use super::mock::build_generate_consumer;
use crate::generate::provides::{
    AdmitGenerateCompositionDepsOverrides, ConsumeCreateGenerateCaseParams,
    ConsumeCreateGenerateCasePayload, CreateGenerateCaseParams, CreateGenerateCaseParamsOverrides,
    CreateGenerateChainFormsCaseParams, CreateGenerateChainFormsCaseParamsOverrides,
    CreateGenerateDepsOverrides, CreateGenerateParams, CreateGenerateParamsOverrides,
    CreateGenerateReturn, EmitErrorReturn, EmittedPurpose, GENERATE_CONCRETES, GenerateConcrete,
    GenerateConcreteOverrides, GenerateDeclaration, GenerateKindConfigurationsOverrides,
    GenerateSelection, ICreateGenerateCaseConsumer, LookupGenerateDeclarationDeps,
    LookupGenerateDeclarationParams, LookupGenerateDeclarationPayload,
    MockIGenerateAdapterEmitErrorReturn, MockIGenerateAdapterFailureMode, VectorKind,
    admit_generate_composition, build_admit_generate_composition_deps,
    build_create_generate_case_deps, build_create_generate_case_params,
    build_create_generate_case_payload, build_create_generate_chain_forms_case_params,
    build_create_generate_deps, build_create_generate_params, build_create_generate_payload,
    build_generate_concrete, build_generate_kind_configurations, create_generate,
    lookup_generate_declaration, run_create_generate_case,
};
fn real_generate_declaration(identifier: GenerateConcrete) -> GenerateDeclaration {
    lookup_generate_declaration(
        &LookupGenerateDeclarationDeps,
        LookupGenerateDeclarationParams { identifier },
        LookupGenerateDeclarationPayload,
    )
    .expect("the declared generate member is admitted")
    .declaration
}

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
        .expect("the generate declaration's encoding identifier is declared")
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
        .expect("the generate declaration's chain-forms identifier is declared")
}

fn chain_forms_case_params_for(
    identifier: ChainFormsIdentifier,
) -> CreateGenerateChainFormsCaseParams {
    let concrete = chain_forms_concrete_for(identifier);
    build_create_generate_chain_forms_case_params(CreateGenerateChainFormsCaseParamsOverrides {
        concrete: Some(concrete),
        identifier: Some(identifier),
    })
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

fn real_create_generate_deps_overrides() -> CreateGenerateDepsOverrides {
    CreateGenerateDepsOverrides {
        lookup_generate_declaration: Some(lookup_generate_declaration),
        lookup_pairing_declaration: Some(lookup_pairing_declaration),
        lookup_encoding_declaration: Some(lookup_encoding_declaration),
        lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
        lookup_kem_declaration: Some(lookup_kem_declaration),
        lookup_envelope_declaration: Some(lookup_envelope_declaration),
        lookup_proof_declaration: Some(lookup_proof_declaration),
        admit_generate_composition: Some(admit_generate_composition),
        admit_generate_composition_deps: Some(build_admit_generate_composition_deps(
            AdmitGenerateCompositionDepsOverrides {
                lookup_generate_declaration: Some(lookup_generate_declaration),
            },
        )),
    }
}

fn real_case_params(
    member: GenerateConcrete,
    pairing: PairingConcrete,
    kem: KemConcrete,
    key_agreement: KeyAgreementConcrete,
    delivery_proof: DeliveryProofConcrete,
) -> CreateGenerateCaseParams {
    let declaration = real_generate_declaration(member);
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
                    encoding_concrete_for(declaration.encoding_identifier),
                    Default::default(),
                )),
            },
        )),
        chain_forms: Some(chain_forms_case_params_for(
            declaration.chain_forms_identifier,
        )),
        kem: Some(build_create_kem_params(CreateKemParamsOverrides {
            concrete: Some(build_kem_concrete(kem, Default::default())),
            ..Default::default()
        })),
        key_agreement: Some(build_create_key_agreement_params(
            CreateKeyAgreementParamsOverrides {
                concrete: Some(build_key_agreement_concrete(
                    key_agreement,
                    Default::default(),
                )),
            },
        )),
        delivery_proof: Some(build_create_delivery_proof_params(
            CreateDeliveryProofParamsOverrides {
                concrete: Some(build_delivery_proof_concrete(
                    delivery_proof,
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
///   `the_identities_the_consumer_carries_reach_the_concrete_as_the_records_its_identity_mapping_file_holds` —
///   `create_generate` over a member of `GENERATE_CONCRETES` and a consumer
///   constructed from the typed contexts and the admitted identities the case
///   runner composes, the identities a count other than the drawn kinds'
///   configured count → `Ok` whose output holds the `EmittedFile` tagged
///   `Some(VectorKind::IdentityMapping)` whose path's file holds one line for
///   each identity the consumer was constructed with.
/// Arrange: a count of identities of one and a count of identities of three,
///   a case payload of that many canonicals and that many roots, over every
///   member of `GENERATE_CONCRETES` crossed with every member of
///   `PAIRING_CONCRETES` and each scope of `KEM_CONCRETES`; the
///   hash-to-scalar selection a member of `HASH_TO_SCALAR_CONCRETES` whose
///   declaration names `HashToScalarIdentifier::Keccak256V1`, the encoding and
///   chain-forms, key-agreement, and delivery-proof selections the declared
///   sets' first members, the random source
///   `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate`, once per case, inside the case consumer.
/// Assert:  the output is `Ok` and the file tagged
///   `Some(VectorKind::IdentityMapping)` holds that many lines.
/// Boundary: `run_create_generate_case`, the factories it composes,
///   `create_generate`, the selected concrete's `try_new`,
///   `GenerateConsumer::try_new`, `consume_generate`, and `emit`.
/// Mocked:  nothing; the filesystem and the operating system's generator are
///   the outer edges.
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
            let consumer = build_generate_consumer(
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
                    real_create_generate_deps_overrides(),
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
        let declaration = real_generate_declaration(*kind);
        for pairing in PAIRING_CONCRETES {
            for kem in KEM_CONCRETES {
                for count in [1usize, 3usize] {
                    let consumer = Consumer {
                        params: build_create_generate_params(CreateGenerateParamsOverrides {
                            concrete: Some(build_generate_concrete(
                                *kind,
                                GenerateConcreteOverrides,
                            )),
                            kinds: Some(build_generate_kind_configurations(
                                *kind,
                                GenerateKindConfigurationsOverrides,
                            )),
                            ..Default::default()
                        }),
                    };
                    let case_params =
                        build_create_generate_case_params(CreateGenerateCaseParamsOverrides {
                            pairing: Some(build_create_pairing_params(
                                CreatePairingParamsOverrides {
                                    concrete: Some(build_pairing_concrete(
                                        *pairing,
                                        Default::default(),
                                    )),
                                    ..Default::default()
                                },
                            )),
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
                                        encoding_concrete_for(declaration.encoding_identifier),
                                        Default::default(),
                                    )),
                                },
                            )),
                            chain_forms: Some(chain_forms_case_params_for(
                                declaration.chain_forms_identifier,
                            )),
                            kem: Some(build_create_kem_params(CreateKemParamsOverrides {
                                concrete: Some(build_kem_concrete(*kem, Default::default())),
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
                        });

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
    }
    // the_identities_the_consumer_carries_reach_the_concrete_as_the_records_its_identity_mapping_file_holds
}

/// Contract: own entry
///   `the_contexts_the_consumer_carries_reach_the_concrete_as_the_purposes_its_challenge_file_holds` —
///   `create_generate` over a member of `GENERATE_CONCRETES` and a consumer
///   constructed from a mint context whose purpose is
///   `MintPurpose::Replacement` and a transfer context whose purpose is
///   `TransferPurpose::Grant` → `Ok` whose output holds the `EmittedFile`
///   tagged `Some(VectorKind::Challenge)` whose `purposes` holds
///   `EmittedPurpose::Mint(MintPurpose::Replacement)` exactly as many times as
///   `EmittedPurpose::Transfer(TransferPurpose::Grant)`, that number positive,
///   and neither `EmittedPurpose::Mint(MintPurpose::Mint)` nor
///   `EmittedPurpose::Transfer(TransferPurpose::Transfer)`.
/// Arrange: the mint context over `MintPurpose::Replacement` and the
///   transfer context over `TransferPurpose::Grant`, purposes other than the
///   builder defaults, over every member of `GENERATE_CONCRETES` crossed with
///   every member of `PAIRING_CONCRETES`; the other families' selections the
///   declared sets' first members, the hash-to-scalar selection a member
///   declaring `HashToScalarIdentifier::Keccak256V1`, the random source
///   `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate`, once per case, inside the case consumer.
/// Assert:  in place inside the case consumer — the output is `Ok`, its
///   `EmittedFile` tagged `Some(VectorKind::Challenge)` holds
///   `EmittedPurpose::Mint(MintPurpose::Replacement)` exactly as many times as
///   `EmittedPurpose::Transfer(TransferPurpose::Grant)`, that number positive,
///   and neither `EmittedPurpose::Mint(MintPurpose::Mint)` nor
///   `EmittedPurpose::Transfer(TransferPurpose::Transfer)`.
/// Boundary: `run_create_generate_case`, the factories it composes,
///   `create_generate`, the selected concrete's `try_new`,
///   `GenerateConsumer::try_new`, `consume_generate`, and `emit`.
/// Mocked:  nothing; the filesystem and the operating system's generator are
///   the outer edges.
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
            let consumer = build_generate_consumer(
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
                    real_create_generate_deps_overrides(),
                ),
                self.params.clone(),
                build_create_generate_payload(Default::default()),
            );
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
        let declaration = real_generate_declaration(*kind);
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
            let case_params =
                build_create_generate_case_params(CreateGenerateCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(build_pairing_concrete(*pairing, Default::default())),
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
                                encoding_concrete_for(declaration.encoding_identifier),
                                Default::default(),
                            )),
                        },
                    )),
                    chain_forms: Some(chain_forms_case_params_for(
                        declaration.chain_forms_identifier,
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
                });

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

/// Contract: own entry
///   `the_consumer_returns_the_files_the_concrete_wrote_whole_over_every_concrete` —
///   `create_generate` over a member of `GENERATE_CONCRETES` with the
///   per-kind configuration `build_generate_kind_configurations` returns for
///   it, and the mock selection under `NoFailure`, with a consumer
///   constructed from the typed contexts and the admitted identities the
///   case runner composes → `Ok` whose output is an
///   `Ok(EmitSuccessReturn)` whose `files` name no path twice, include
///   files tagged `Some(VectorKind::IdentityMapping)`,
///   `Some(VectorKind::Challenge)`, `Some(VectorKind::MintProof)`, and
///   `Some(VectorKind::TransferProof)` for a real concrete, and, for a real
///   concrete, each of whose paths exists on the filesystem.
/// Arrange: every member of `GENERATE_CONCRETES` crossed with every member
///   of `PAIRING_CONCRETES` and each scope of `KEM_CONCRETES`, and
///   the mock selection under `NoFailure`; the other families' selections
///   the declared sets' first members for a real concrete, the hash-to-scalar
///   selection a member declaring `HashToScalarIdentifier::Keccak256V1`, the
///   random source `RandomSourceKind::OperatingSystem`, the mock selection
///   over the mock encoding and chain-forms defaults its declaration admits.
/// Act:     `create_generate`, once per case, inside the case consumer.
/// Assert:  the output is `Ok`, its `files` name no path twice by
///   `assert_eq!` on the unique count, a real concrete's include the files
///   tagged `Some(VectorKind::IdentityMapping)`,
///   `Some(VectorKind::Challenge)`, `Some(VectorKind::MintProof)`, and
///   `Some(VectorKind::TransferProof)`, and each path of a real concrete
///   exists.
/// Boundary: `run_create_generate_case`, the factories it composes,
///   `create_generate`, the selected concrete's `try_new`,
///   `GenerateConsumer::try_new`, `consume_generate`, and `emit`; the mock
///   selection running no filesystem.
/// Mocked:  the family's mock concrete as the mock selection; the
///   filesystem and the operating system's generator the outer edges.
#[test]
fn the_consumer_returns_the_files_the_concrete_wrote_whole_over_every_concrete() {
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
            let consumer = build_generate_consumer(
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
                    real_create_generate_deps_overrides(),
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

    for kind in GENERATE_CONCRETES {
        let declaration = real_generate_declaration(*kind);
        for pairing in PAIRING_CONCRETES {
            for kem in KEM_CONCRETES {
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
                let case_params =
                    build_create_generate_case_params(CreateGenerateCaseParamsOverrides {
                        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                            concrete: Some(build_pairing_concrete(*pairing, Default::default())),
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
                                    encoding_concrete_for(declaration.encoding_identifier),
                                    Default::default(),
                                )),
                            },
                        )),
                        chain_forms: Some(chain_forms_case_params_for(
                            declaration.chain_forms_identifier,
                        )),
                        kem: Some(build_create_kem_params(CreateKemParamsOverrides {
                            concrete: Some(build_kem_concrete(*kem, Default::default())),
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
                    });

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
                let paths: Vec<_> = success.files.iter().map(|file| &file.path).collect();
                let unique: HashSet<_> = paths.iter().collect();
                assert_eq!(unique.len(), paths.len());
                for kind in [
                    VectorKind::IdentityMapping,
                    VectorKind::Challenge,
                    VectorKind::MintProof,
                    VectorKind::TransferProof,
                ] {
                    assert!(success.files.iter().any(|file| file.kind == Some(kind)));
                }
                assert!(success.files.iter().all(|file| file.path.exists()));
            }
        }
    }
    let declaration = real_generate_declaration(GenerateConcrete::Mock);
    for pairing in PAIRING_CONCRETES {
        for kem in KEM_CONCRETES {
            let consumer = Consumer {
                params: build_create_generate_params(CreateGenerateParamsOverrides {
                    concrete: Some(GenerateSelection::Mock(
                        MockIGenerateAdapterFailureMode::NoFailure,
                    )),
                    ..Default::default()
                }),
            };
            let case_params =
                build_create_generate_case_params(CreateGenerateCaseParamsOverrides {
                    pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                        concrete: Some(build_pairing_concrete(*pairing, Default::default())),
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
                                encoding_concrete_for(declaration.encoding_identifier),
                                Default::default(),
                            )),
                        },
                    )),
                    chain_forms: Some(chain_forms_case_params_for(
                        declaration.chain_forms_identifier,
                    )),
                    kem: Some(build_create_kem_params(CreateKemParamsOverrides {
                        concrete: Some(build_kem_concrete(*kem, Default::default())),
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
                    ..Default::default()
                });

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
            let paths: Vec<_> = success.files.iter().map(|file| &file.path).collect();
            let unique: HashSet<_> = paths.iter().collect();
            assert_eq!(unique.len(), paths.len());
        }
    }
    // the_consumer_returns_the_files_the_concrete_wrote_whole_over_every_concrete
}

/// Contract: own entry
///   `a_refused_write_reaches_the_caller_of_create_generate_whole_through_the_consumer` —
///   `create_generate` over
///   `GenerateConcrete::Mock(MockIGenerateAdapterFailureMode::WriteRefused)`
///   with a consumer constructed from the typed contexts and the admitted
///   identities the case runner composes → `Ok` whose output is
///   `Err(EmitErrorReturn::Mock(MockIGenerateAdapterEmitErrorReturn::WriteRefused))`,
///   the refusal the concrete's own, neither converted nor summarized.
/// Arrange: the mock selection under `WriteRefused` crossed with every
///   member of `PAIRING_CONCRETES`, of the members of
///   `HASH_TO_SCALAR_CONCRETES` whose declaration names
///   `HashToScalarIdentifier::Keccak256V1`, of `KEM_CONCRETES`, of
///   `KEY_AGREEMENT_CONCRETES`, and of `DELIVERY_PROOF_CONCRETES`,
///   over the mock encoding and chain-forms defaults the mock concrete's
///   declared `encoding_identifier` requires, the random source
///   `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate`, once per case, inside the case consumer.
/// Assert:  the output matches
///   `Err(EmitErrorReturn::Mock(MockIGenerateAdapterEmitErrorReturn::WriteRefused))`,
///   the pattern naming every field because `EmitErrorReturn` omits
///   `PartialEq`.
/// Boundary: `run_create_generate_case`, the factories it composes,
///   `create_generate`, the mock concrete's `try_new`,
///   `GenerateConsumer::try_new`, `consume_generate`, and `emit`.
/// Mocked:  the family's mock concrete under its failure mode, the declared
///   set unable to reach it.
#[test]
fn a_refused_write_reaches_the_caller_of_create_generate_whole_through_the_consumer() {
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
            let consumer = build_generate_consumer(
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
                    real_create_generate_deps_overrides(),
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

    let declaration = real_generate_declaration(GenerateConcrete::Mock);
    for pairing in PAIRING_CONCRETES {
        for hash_to_scalar in HASH_TO_SCALAR_CONCRETES
            .iter()
            .filter(|concrete| hash_to_scalar_is_keccak(**concrete))
        {
            for kem in KEM_CONCRETES {
                for key_agreement in KEY_AGREEMENT_CONCRETES {
                    for delivery_proof in DELIVERY_PROOF_CONCRETES {
                        let consumer = Consumer {
                            params: build_create_generate_params(CreateGenerateParamsOverrides {
                                concrete: Some(GenerateSelection::Mock(
                                    MockIGenerateAdapterFailureMode::WriteRefused,
                                )),
                                ..Default::default()
                            }),
                        };
                        let case_params =
                            build_create_generate_case_params(CreateGenerateCaseParamsOverrides {
                                pairing: Some(build_create_pairing_params(
                                    CreatePairingParamsOverrides {
                                        concrete: Some(build_pairing_concrete(
                                            *pairing,
                                            Default::default(),
                                        )),
                                        ..Default::default()
                                    },
                                )),
                                hash_to_scalar: Some(build_create_hash_to_scalar_params(
                                    CreateHashToScalarParamsOverrides {
                                        concrete: Some(build_hash_to_scalar_concrete(
                                            *hash_to_scalar,
                                            Default::default(),
                                        )),
                                    },
                                )),
                                encoding: Some(build_create_encoding_params(
                                    CreateEncodingParamsOverrides {
                                        selection: Some(build_encoding_concrete(
                                            encoding_concrete_for(declaration.encoding_identifier),
                                            Default::default(),
                                        )),
                                    },
                                )),
                                chain_forms: Some(chain_forms_case_params_for(
                                    declaration.chain_forms_identifier,
                                )),
                                kem: Some(build_create_kem_params(CreateKemParamsOverrides {
                                    concrete: Some(build_kem_concrete(*kem, Default::default())),
                                    ..Default::default()
                                })),
                                key_agreement: Some(build_create_key_agreement_params(
                                    CreateKeyAgreementParamsOverrides {
                                        concrete: Some(build_key_agreement_concrete(
                                            *key_agreement,
                                            Default::default(),
                                        )),
                                    },
                                )),
                                delivery_proof: Some(build_create_delivery_proof_params(
                                    CreateDeliveryProofParamsOverrides {
                                        concrete: Some(build_delivery_proof_concrete(
                                            *delivery_proof,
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
                                ..Default::default()
                            });

                        // Act
                        let result = run_create_generate_case(
                            &build_create_generate_case_deps(consumer, Default::default()),
                            case_params,
                            build_create_generate_case_payload(
                                &canonicals,
                                &roots,
                                Default::default(),
                            ),
                        );

                        // Assert
                        let output = result
                            .expect("the case composes")
                            .output
                            .expect("create_generate admits the case")
                            .output;
                        assert!(matches!(
                            output,
                            Err(EmitErrorReturn::Mock(
                                MockIGenerateAdapterEmitErrorReturn::WriteRefused
                            ))
                        ));
                    }
                }
            }
        }
    }
    // a_refused_write_reaches_the_caller_of_create_generate_whole_through_the_consumer
}

/// Contract: absorbed `harness-crypto/generate/factory` entry
///   `emit_returns_a_distinct_path_for_every_kind_the_declaration_does_not_gate` —
///   `create_generate` over each real member of `GENERATE_CONCRETES` and the
///   mock selection under `NoFailure` → `Ok` whose emitted files hold no path
///   twice and at least as many files as the declaration's kinds whose
///   `requires_second_group_arithmetic` is `false`.
/// Arrange: every member of `GENERATE_CONCRETES` crossed with every member of
///   `PAIRING_CONCRETES` and `KEM_CONCRETES`, and the mock selection under
///   `NoFailure`; two distinct canonicals and roots, the other families'
///   selections real and declaration-filtered, the random source
///   `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate`, once per case, inside the case consumer.
/// Assert:  in place inside the case consumer, the output is `Ok`, no emitted
///   path repeats by `assert_eq!` on the unique count, and the file count is at
///   least the ungated declaration count; the block asserts the factory result
///   is `Ok`.
/// Boundary: `run_create_generate_case`, the factories and real declaration
///   lookups it composes, `create_generate`, `admit_generate_composition`,
///   `lookup_generate_declaration`, the selected concrete's `try_new`,
///   `GenerateConsumer::try_new`, `consume_generate`, and `emit`.
/// Mocked:  the family's mock concrete as the mock selection; the filesystem
///   and the operating system's generator are the outer edges.
#[test]
fn emit_returns_a_distinct_path_for_every_kind_the_declaration_does_not_gate() {
    // Arrange
    struct Consumer {
        params: CreateGenerateParams,
        expected_ungated: usize,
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
            let consumer = build_generate_consumer(
                build_delivery_context::<F, MintPurpose>(MintPurpose::Mint, Default::default()),
                build_delivery_context::<F, TransferPurpose>(
                    TransferPurpose::Transfer,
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
                    real_create_generate_deps_overrides(),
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
            let paths: Vec<_> = emitted.files.iter().map(|file| &file.path).collect();
            let unique: HashSet<_> = paths.iter().collect();
            assert_eq!(unique.len(), paths.len());
            assert!(emitted.files.len() >= self.expected_ungated);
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

    for member in GENERATE_CONCRETES {
        let declaration = real_generate_declaration(*member);
        let expected_ungated = declaration
            .kinds
            .iter()
            .filter(|kind| !kind.requires_second_group_arithmetic)
            .count();
        for pairing in PAIRING_CONCRETES {
            for kem in KEM_CONCRETES {
                let consumer = Consumer {
                    params: build_create_generate_params(CreateGenerateParamsOverrides {
                        concrete: Some(build_generate_concrete(*member, GenerateConcreteOverrides)),
                        kinds: Some(build_generate_kind_configurations(
                            *member,
                            GenerateKindConfigurationsOverrides,
                        )),
                        ..Default::default()
                    }),
                    expected_ungated,
                };
                let case_params = real_case_params(
                    *member,
                    *pairing,
                    *kem,
                    KEY_AGREEMENT_CONCRETES[0],
                    DELIVERY_PROOF_CONCRETES[0],
                );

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
    }

    let declaration = real_generate_declaration(GenerateConcrete::Mock);
    let expected_ungated = declaration
        .kinds
        .iter()
        .filter(|kind| !kind.requires_second_group_arithmetic)
        .count();
    for pairing in PAIRING_CONCRETES {
        for kem in KEM_CONCRETES {
            let consumer = Consumer {
                params: build_create_generate_params(CreateGenerateParamsOverrides {
                    concrete: Some(GenerateSelection::Mock(
                        MockIGenerateAdapterFailureMode::NoFailure,
                    )),
                    ..Default::default()
                }),
                expected_ungated,
            };
            let case_params = real_case_params(
                GenerateConcrete::Mock,
                *pairing,
                *kem,
                KEY_AGREEMENT_CONCRETES[0],
                DELIVERY_PROOF_CONCRETES[0],
            );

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
    // emit_returns_a_distinct_path_for_every_kind_the_declaration_does_not_gate
}

/// Contract: absorbed `harness-crypto/generate/factory` entry
///   `every_declared_member_is_admitted_against_the_identifiers_it_requires` —
///   real composition over each declared generate member succeeds before
///   construction, and the declaration the composition uses carries the
///   selected member and the encoding and chain-forms identifiers it requires.
/// Arrange: every member of `GENERATE_CONCRETES` crossed with every member of
///   `PAIRING_CONCRETES` and `KEM_CONCRETES`, the compatible encoding and
///   chain-forms selections resolved through the real declaration lookups,
///   two distinct canonicals and roots, and the random source
///   `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate`, once per case, inside the case consumer.
/// Assert:  in place inside the case consumer, the independently looked-up
///   declaration's concrete equals the selected member, the case's encoding
///   and chain-forms declarations carry the identifiers that declaration
///   requires, and `create_generate` returns `Ok`; the block asserts the
///   factory result and emission are `Ok`.
/// Boundary: `run_create_generate_case`, the factories and real declaration
///   lookups it composes, `create_generate`, `admit_generate_composition`,
///   `lookup_generate_declaration`, the selected concrete's `try_new`,
///   `GenerateConsumer::try_new`, `consume_generate`, and `emit`.
/// Mocked:  nothing; the filesystem and the operating system's generator are
///   the outer edges.
#[test]
fn every_declared_member_is_admitted_against_the_identifiers_it_requires() {
    // Arrange
    struct Consumer {
        params: CreateGenerateParams,
        member: GenerateConcrete,
        declaration: GenerateDeclaration,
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
            assert_eq!(self.declaration.concrete, self.member);
            assert_eq!(
                payload.encoding_declaration.identifier,
                self.declaration.encoding_identifier
            );
            assert_eq!(
                payload.chain_forms_declaration.identifier,
                self.declaration.chain_forms_identifier
            );
            let proof_identity = payload.identities[0];
            let consumer = build_generate_consumer(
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
                    real_create_generate_deps_overrides(),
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

    for member in GENERATE_CONCRETES {
        let declaration = real_generate_declaration(*member);
        for pairing in PAIRING_CONCRETES {
            for kem in KEM_CONCRETES {
                let consumer = Consumer {
                    params: build_create_generate_params(CreateGenerateParamsOverrides {
                        concrete: Some(build_generate_concrete(*member, GenerateConcreteOverrides)),
                        kinds: Some(build_generate_kind_configurations(
                            *member,
                            GenerateKindConfigurationsOverrides,
                        )),
                        ..Default::default()
                    }),
                    member: *member,
                    declaration,
                };
                let case_params = real_case_params(
                    *member,
                    *pairing,
                    *kem,
                    KEY_AGREEMENT_CONCRETES[0],
                    DELIVERY_PROOF_CONCRETES[0],
                );

                // Act
                let result = run_create_generate_case(
                    &build_create_generate_case_deps(consumer, Default::default()),
                    case_params,
                    build_create_generate_case_payload(&canonicals, &roots, Default::default()),
                );

                // Assert
                let created = result
                    .expect("the case composes")
                    .output
                    .expect("create_generate admits the case");
                assert!(created.output.is_ok());
            }
        }
    }
    // every_declared_member_is_admitted_against_the_identifiers_it_requires
}

/// Contract: absorbed `harness-crypto/generate/factory` entry
///   `a_refused_write_returns_the_mock_concretes_own_error` —
///   `create_generate` over `GenerateSelection::Mock` under `WriteRefused`
///   returns `Ok` whose output is the mock concrete's own
///   `MockIGenerateAdapterEmitErrorReturn::WriteRefused`, against `NoFailure`
///   success.
/// Arrange: `WriteRefused` and `NoFailure`, crossed with every member of
///   `PAIRING_CONCRETES` and `KEM_CONCRETES`; the other families' selections
///   real and declaration-filtered, two distinct canonicals and roots, the
///   random source `RandomSourceKind::OperatingSystem`.
/// Act:     `create_generate`, once per case, inside the case consumer.
/// Assert:  in place inside the case consumer, `WriteRefused` matches
///   `Err(EmitErrorReturn::Mock(MockIGenerateAdapterEmitErrorReturn::WriteRefused))`
///   without elision and `NoFailure` is `Ok`; the block asserts the factory
///   result is `Ok`.
/// Boundary: `run_create_generate_case`, the factories and real declaration
///   lookups it composes, `create_generate`, `admit_generate_composition`,
///   `lookup_generate_declaration`, the mock concrete's `try_new`,
///   `GenerateConsumer::try_new`, `consume_generate`, and `emit`.
/// Mocked:  the family's mock concrete under its failure mode.
#[test]
fn a_refused_write_returns_the_mock_concretes_own_error() {
    // Arrange
    struct Consumer {
        params: CreateGenerateParams,
        write_refused: bool,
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
            let consumer = build_generate_consumer(
                build_delivery_context::<F, MintPurpose>(MintPurpose::Mint, Default::default()),
                build_delivery_context::<F, TransferPurpose>(
                    TransferPurpose::Transfer,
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
                    real_create_generate_deps_overrides(),
                ),
                self.params.clone(),
                build_create_generate_payload(Default::default()),
            );

            // Assert
            let Ok(created) = &result else {
                panic!("the factory admits the concrete")
            };
            if self.write_refused {
                assert!(matches!(
                    &created.output,
                    Err(EmitErrorReturn::Mock(
                        MockIGenerateAdapterEmitErrorReturn::WriteRefused
                    ))
                ));
            } else {
                assert!(created.output.is_ok());
            }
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

    for pairing in PAIRING_CONCRETES {
        for kem in KEM_CONCRETES {
            for write_refused in [true, false] {
                let consumer = Consumer {
                    params: build_create_generate_params(CreateGenerateParamsOverrides {
                        concrete: Some(GenerateSelection::Mock(if write_refused {
                            MockIGenerateAdapterFailureMode::WriteRefused
                        } else {
                            MockIGenerateAdapterFailureMode::NoFailure
                        })),
                        ..Default::default()
                    }),
                    write_refused,
                };
                let case_params = real_case_params(
                    GenerateConcrete::Mock,
                    *pairing,
                    *kem,
                    KEY_AGREEMENT_CONCRETES[0],
                    DELIVERY_PROOF_CONCRETES[0],
                );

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
    }
    // a_refused_write_returns_the_mock_concretes_own_error
}

// Private-surface enumeration: the own entries
//   `the_identities_the_consumer_carries_reach_the_concrete_as_the_records_its_identity_mapping_file_holds`,
//   `the_contexts_the_consumer_carries_reach_the_concrete_as_the_purposes_its_challenge_file_holds`,
//   `the_consumer_returns_the_files_the_concrete_wrote_whole_over_every_concrete`,
//   and `a_refused_write_reaches_the_caller_of_create_generate_whole_through_the_consumer`;
//   the absorbed entries
//   `emit_returns_a_distinct_path_for_every_kind_the_declaration_does_not_gate`,
//   `a_refused_write_returns_the_mock_concretes_own_error`, and
//   `every_declared_member_is_admitted_against_the_identifiers_it_requires`, each
//   proven by the block of the same name above.
