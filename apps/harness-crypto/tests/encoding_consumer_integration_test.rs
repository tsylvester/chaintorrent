#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::path::PathBuf;

use chain::{
    ChainSelection, ChainSelectionOverrides, CreateChainAdapter, DECLARED_CHAIN_MEMBERS,
    FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantity, build_chain_selection,
    build_fee_description, build_fee_entry,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS, ChainFormsConcrete,
    ChainFormsConcreteOverrides, CreateChainFormsAdapter, build_chain_forms_concrete,
};
use core::num::NonZeroU32;
use encoding::{
    CanonicalFieldValue, ConsumeEncodingParams, ConsumeEncodingPayload,
    CreateEncodingDepsOverrides, CreateEncodingParamsOverrides, CreateEncodingReturn,
    CreateEncodingSuccessReturn, DecodeParams, ENCODING_CONCRETES, EncodingConcrete,
    EncodingConcreteOverrides, IDecoderAdapter, IEncoderAdapter, IEncodingConsumer,
    build_create_encoding_deps, build_create_encoding_params, build_create_encoding_payload,
    build_encoding_concrete, create_encoding, lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementAdapter, EnvelopeAlgebra, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete,
    KeyAgreementConcreteOverrides, LookupEnvelopeDeclarationAdapter,
    MockIKeyAgreementAdapterFailureMode, build_key_agreement_concrete,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarConcreteOverrides, HashToScalarErrorReturn, HashToScalarIdentifier,
    IHashToScalarAdapter, LookupHashToScalarDeclarationDeps, LookupHashToScalarDeclarationParams,
    LookupHashToScalarDeclarationPayload, MockIHashToScalarAdapterFailureMode,
    build_create_hash_to_scalar_params, build_hash_to_scalar_concrete,
    lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemAdapter, DeriveIdentityErrorReturn, IdentityScope, KEM_CONCRETES, KemConcrete,
    KemConcreteOverrides, LookupKemDeclarationDeps, LookupKemDeclarationParams,
    LookupKemDeclarationPayload, SetupErrorReturn, build_kem_concrete, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, ISampleUniformScalar,
    PAIRING_CONCRETES, PairingConcreteOverrides, SampleUniformScalarErrorReturn,
    build_create_pairing_params, build_pairing_concrete,
};
use proof::{
    CreateDeliveryProofAdapter, DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_ONE,
    DeliveryProofConcrete, DeliveryProofConcreteOverrides, MintPurpose,
    MockIDeliveryProofAdapterFailureMode, MockIDeliveryProofAdapterProveMintErrorReturn,
    ProveMintErrorReturn, TransferPurpose, build_delivery_proof_concrete,
};
use random::{
    CreateRandomSourceParamsOverrides, IRandomSourceAdapter, RANDOM_SOURCE_KINDS,
    RandomSourceKindOverrides, build_create_random_source_params, build_random_source_kind,
};

use harness_crypto::{
    AdmitContextsAdapter, AdmitGenerateCompositionAdapter, AdmitVerifierCompositionAdapter,
    AdmittedChainForms, AdmittedGenerate, AdmittedIdentities, AdmittedIdentitiesOverrides,
    AdmittedIdentity, AdmittedKem, AdmittedKeyAgreement, AdmittedStatementsOverrides,
    AdmittedVerifier, ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn,
    ChallengeVectorDescription, ChallengeVectorDescriptionConstructorParams,
    ConsumeEncodingConsumerCaseParams, ConsumeEncodingConsumerCasePayload, CreateGenerateAdapter,
    CreateVerifierAdapter, DeliveryProofConsumerErrorReturn, EncodingConsumer,
    EncodingConsumerCaseParamsOverrides, EncodingConsumerConstructorParams,
    EncodingConsumerErrorReturn, EncodingConsumerReturn, GENERATE_CONCRETES, GenerateConcrete,
    GenerateConcreteOverrides, GenerateKindConfigurationsOverrides, GenerateSelection,
    IEncodingConsumerCaseConsumer, KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
    LookupGenerateDeclarationAdapter, MeasureAdapter, MeasureErrorReturn, MintAdapter,
    MintErrorReturn, MockIGenerateAdapterFailureMode, MockIVerifierAdapterFailureMode,
    TransferAdapter, VectorCountConstructorParamsOverrides, VectorKind,
    VectorKindConfigurationOverrides, VectorKindQuantitiesOverrides, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, VerifyCostOverrides, build_admitted_identities,
    build_admitted_statements, build_create_generate_params, build_encoding_consumer_case_deps,
    build_encoding_consumer_case_params, build_encoding_consumer_case_payload,
    build_generate_concrete, build_generate_kind_configurations, build_vector_count,
    build_vector_kind_configuration, build_vector_kind_quantities, build_verify_cost,
    run_encoding_consumer_case,
};

fn identities_for_scope(scope: IdentityScope, count: usize) -> AdmittedIdentities {
    let canonicals: [&[u8]; 3] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
        b"example-package@3.0.0".as_slice(),
    ];
    let roots = [
        build_root(Default::default()),
        build_root(RootConstructorParamsOverrides {
            bytes: Some([0x11; 32]),
        }),
        build_root(RootConstructorParamsOverrides {
            bytes: Some([0x22; 32]),
        }),
    ];
    let converted: Vec<AdmittedIdentity> = match scope {
        IdentityScope::Entitlement => canonicals[..count]
            .iter()
            .map(|canonical| AdmittedIdentity::Entitlement {
                canonical: canonical.to_vec(),
            })
            .collect(),
        IdentityScope::Asset => roots[..count]
            .iter()
            .map(|root| AdmittedIdentity::Asset { root: *root })
            .collect(),
    };
    build_admitted_identities(AdmittedIdentitiesOverrides {
        proof: Some(converted[0].clone()),
        mapping: Some(converted),
    })
}

fn expected_verify_cost() -> VerifyCost {
    build_verify_cost(VerifyCostOverrides {
        description: Some(build_fee_description(FeeDescriptionOverrides {
            entries: Some(vec![
                build_fee_entry(FeeEntryOverrides {
                    name: Some("execution_gas"),
                    unit: Some("gas"),
                    quantity: Some(FeeQuantity { value: 1 }),
                }),
                build_fee_entry(FeeEntryOverrides {
                    name: Some("l1_data_fee"),
                    unit: Some("wei"),
                    quantity: Some(FeeQuantity { value: 2 }),
                }),
            ]),
        })),
    })
}

fn keccak256_concretes() -> Vec<HashToScalarConcrete> {
    HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            let Ok(found) = lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            );
            found.declaration.identifier == HashToScalarIdentifier::Keccak256V1
        })
        .map(|concrete| build_hash_to_scalar_concrete(concrete, HashToScalarConcreteOverrides))
        .collect()
}

fn kem_scopes(concrete: KemConcrete) -> &'static [IdentityScope] {
    let Ok(found) = lookup_kem_declaration(
        &LookupKemDeclarationDeps,
        LookupKemDeclarationParams { concrete },
        LookupKemDeclarationPayload,
    );
    found.declaration.identity_scopes
}

fn mock_generate() -> AdmittedGenerate {
    AdmittedGenerate {
        concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::NoFailure),
        identifier: GenerateConcrete::Mock,
        kinds: build_create_generate_params(Default::default()).kinds,
    }
}

fn mock_verifier(mode: MockIVerifierAdapterFailureMode) -> AdmittedVerifier {
    AdmittedVerifier {
        concrete: VerifierConcrete::Mock(mode),
        identifier: VerifierConcreteKind::Mock,
    }
}

fn admitted_generate_for(kind: Option<GenerateConcrete>) -> AdmittedGenerate {
    match kind {
        Some(kind) => AdmittedGenerate {
            concrete: build_generate_concrete(kind, GenerateConcreteOverrides),
            identifier: kind,
            kinds: build_generate_kind_configurations(kind, GenerateKindConfigurationsOverrides),
        },
        None => mock_generate(),
    }
}

fn default_deployment_record() -> Option<CanonicalFieldValue> {
    Some(CanonicalFieldValue::FixedBytes20([0x11; 20]))
}

/// Contract: own entry
///   `the_files_and_the_measurement_reach_the_caller_of_create_encoding_whole`,
///   as an outside caller observes it — `create_encoding` over
///   `ENCODING_CONCRETES` and `EncodingConcrete::Mock` paired with
///   `CHAIN_FORMS_CONCRETES` and `ChainFormsConcrete::Mock`, with an
///   `EncodingConsumer` constructed through `EncodingConsumer::try_new` from
///   `EncodingConsumerConstructorParams` → `Ok` whose output is
///   `Ok(DeliveryProofConsumerSuccessReturn)` whose `files` name no path
///   twice, match `VectorKind::name()` mock paths or include for a real
///   generate concrete `Some(VectorKind::IdentityMapping)`,
///   `Some(VectorKind::Challenge)`, `Some(VectorKind::MintProof)`, and
///   `Some(VectorKind::TransferProof)` existing on disk, and whose
///   `measurement.iterations` equals the held count and both costs equal
///   independently built `VerifyCost` values (`execution_gas` in `gas` `1` and
///   `l1_data_fee` in `wei` `2`).
/// Arrange: each member of `GENERATE_CONCRETES` and the mock generate
///   selection, each member of `DELIVERY_PROOF_CONCRETES` and the mock
///   selection, `KEY_AGREEMENT_CONCRETES` and the mock selection,
///   `KEM_CONCRETES` (with looked-up scopes) and the mock KEM selection,
///   `DECLARED_CHAIN_MEMBERS` (via `build_chain_selection`), and
///   `ENCODING_CONCRETES` and `EncodingConcrete::Mock` crossed with
///   `CHAIN_FORMS_CONCRETES` and `ChainFormsConcrete::Mock`, crossed with
///   `PAIRING_CONCRETES`, declaration-filtered `HASH_TO_SCALAR_CONCRETES`, and
///   `RANDOM_SOURCE_KINDS`, with `verifier` the `AdmittedVerifier` form under
///   `NoFailure`.
/// Act:     `encoding::create_encoding` once per case, inside the case
///   consumer.
/// Assert:  the output is `Ok` holding `Ok(DeliveryProofConsumerSuccessReturn)`,
///   its `files` name no path twice (mock paths via `VectorKind::name()`, a
///   real concrete's including the four tagged files existing on disk),
///   `measurement.iterations` equals the held count, and both costs equal
///   independently built `VerifyCost` values.
/// Boundary: the public calls `EncodingConsumer::try_new` and
///   `encoding::create_encoding` and the route the entry states.
/// Mocked:  the verifier family's mock concrete; the filesystem and the
///   operating system's generator and monotonic clock running real.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_encoding_whole() {
    // Arrange
    struct Consumer {
        chain_forms: AdmittedChainForms,
        chain: ChainSelection,
        encoding: EncodingConcrete,
        kem: AdmittedKem,
        key_agreement: AdmittedKeyAgreement,
        delivery_proof: DeliveryProofConcrete,
        generate: AdmittedGenerate,
    }

    impl IEncodingConsumerCaseConsumer for Consumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = identities_for_scope(self.kem.scope, 2);
            let Ok(consumer) = EncodingConsumer::try_new(EncodingConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                random: payload.random,
                mint_adapter: &MintAdapter,
                transfer_adapter: &TransferAdapter,
                measure: &MeasureAdapter,
                lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
                admit_verifier_composition: &AdmitVerifierCompositionAdapter,
                admit_generate_composition: &AdmitGenerateCompositionAdapter,
                create_generate: &CreateGenerateAdapter,
                create_verifier: &CreateVerifierAdapter,
                lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
                create_delivery_proof: &CreateDeliveryProofAdapter,
                create_key_agreement: &CreateKeyAgreementAdapter,
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                create_chain_forms: &CreateChainFormsAdapter,
                pairing_declaration: payload.pairing_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain_forms: self.chain_forms,
                chain: self.chain.clone(),
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                generate: self.generate.clone(),
                verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
                deployment_record: default_deployment_record(),
                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                iterations: NonZeroU32::new(3).expect("three is nonzero"),
            });
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(CreateEncodingParamsOverrides {
                    selection: Some(self.encoding),
                }),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let expected_cost = expected_verify_cost();
    let encoding_selections: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .map(|concrete| build_encoding_concrete(*concrete, EncodingConcreteOverrides))
        .chain(core::iter::once(EncodingConcrete::Mock))
        .collect();
    let forms_selections: Vec<AdmittedChainForms> = CHAIN_FORMS_CONCRETES
        .iter()
        .map(|concrete| AdmittedChainForms {
            concrete: build_chain_forms_concrete(*concrete, ChainFormsConcreteOverrides),
            identifier: CHAIN_FORMS_IDENTIFIERS[0],
        })
        .chain(core::iter::once(AdmittedChainForms {
            concrete: ChainFormsConcrete::Mock,
            identifier: CHAIN_FORMS_IDENTIFIERS[0],
        }))
        .collect();
    let generate_selections: Vec<Option<GenerateConcrete>> = GENERATE_CONCRETES
        .iter()
        .map(|kind| Some(*kind))
        .chain(core::iter::once(None))
        .collect();
    let mut kem_selections: Vec<AdmittedKem> = Vec::new();
    for concrete in KEM_CONCRETES {
        let built = build_kem_concrete(*concrete, KemConcreteOverrides);
        for scope in kem_scopes(built) {
            kem_selections.push(AdmittedKem {
                concrete: built,
                scope: *scope,
            });
        }
    }
    kem_selections.push(AdmittedKem {
        concrete: KemConcrete::Mock,
        scope: IdentityScope::Entitlement,
    });
    let delivery_proofs: Vec<DeliveryProofConcrete> = DELIVERY_PROOF_CONCRETES
        .iter()
        .map(|concrete| build_delivery_proof_concrete(*concrete, DeliveryProofConcreteOverrides))
        .chain(core::iter::once(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NoFailure,
        )))
        .collect();
    let key_agreements: Vec<AdmittedKeyAgreement> = KEY_AGREEMENT_CONCRETES
        .iter()
        .map(|concrete| AdmittedKeyAgreement {
            concrete: build_key_agreement_concrete(*concrete, KeyAgreementConcreteOverrides),
            algebra: EnvelopeAlgebra::PairingElGamal,
        })
        .chain(core::iter::once(AdmittedKeyAgreement {
            concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
            algebra: EnvelopeAlgebra::PairingElGamal,
        }))
        .collect();
    let hash_to_scalars = keccak256_concretes();

    for encoding_selection in &encoding_selections {
        for forms in &forms_selections {
            for selection in &generate_selections {
                let generate = admitted_generate_for(*selection);
                for chain_member in DECLARED_CHAIN_MEMBERS {
                    let chain = build_chain_selection(*chain_member, ChainSelectionOverrides);
                    for pairing_concrete in PAIRING_CONCRETES {
                        for hash_to_scalar in &hash_to_scalars {
                            for random_kind in RANDOM_SOURCE_KINDS {
                                for kem_selection in &kem_selections {
                                    for delivery_proof in &delivery_proofs {
                                        for key_agreement in &key_agreements {
                                            let consumer = Consumer {
                                                chain_forms: *forms,
                                                chain: chain.clone(),
                                                encoding: *encoding_selection,
                                                kem: *kem_selection,
                                                key_agreement: *key_agreement,
                                                delivery_proof: *delivery_proof,
                                                generate: generate.clone(),
                                            };
                                            let case_params = build_encoding_consumer_case_params(
                                                EncodingConsumerCaseParamsOverrides {
                                                    pairing: Some(build_create_pairing_params(
                                                        CreatePairingParamsOverrides {
                                                            concrete: Some(build_pairing_concrete(
                                                                *pairing_concrete,
                                                                PairingConcreteOverrides,
                                                            )),
                                                            ..Default::default()
                                                        },
                                                    )),
                                                    hash_to_scalar: Some(
                                                        build_create_hash_to_scalar_params(
                                                            CreateHashToScalarParamsOverrides {
                                                                concrete: Some(*hash_to_scalar),
                                                            },
                                                        ),
                                                    ),
                                                    encoding: Some(build_create_encoding_params(
                                                        CreateEncodingParamsOverrides {
                                                            selection: Some(*encoding_selection),
                                                        },
                                                    )),
                                                    random_source: Some(
                                                        build_create_random_source_params(
                                                            CreateRandomSourceParamsOverrides {
                                                                kind: Some(
                                                                    build_random_source_kind(
                                                                        *random_kind,
                                                                        RandomSourceKindOverrides,
                                                                    ),
                                                                ),
                                                            },
                                                        ),
                                                    ),
                                                },
                                            );

                                            // Act
                                            let result = run_encoding_consumer_case(
                                                &build_encoding_consumer_case_deps(
                                                    consumer,
                                                    Default::default(),
                                                ),
                                                case_params,
                                                build_encoding_consumer_case_payload(
                                                    Default::default(),
                                                ),
                                            );

                                            // Assert
                                            let success = result
                                                .expect("the case composes")
                                                .output
                                                .expect(
                                                    "the factory admits the concrete and runs the consumer",
                                                )
                                                .output
                                                .expect("the consumer emits and measures");
                                            let mut paths = HashSet::new();
                                            for file in &success.files {
                                                assert!(
                                                    paths.insert(file.path.clone()),
                                                    "no file path is named twice"
                                                );
                                            }
                                            if selection.is_some() {
                                                for tag in [
                                                    VectorKind::IdentityMapping,
                                                    VectorKind::Challenge,
                                                    VectorKind::MintProof,
                                                    VectorKind::TransferProof,
                                                ] {
                                                    assert!(
                                                        success
                                                            .files
                                                            .iter()
                                                            .any(|file| file.kind == Some(tag)),
                                                        "a real concrete emits the tagged file"
                                                    );
                                                }
                                                for file in &success.files {
                                                    assert!(
                                                        file.path.exists(),
                                                        "a real concrete's path exists"
                                                    );
                                                }
                                            } else {
                                                for file in &success.files {
                                                    let kind = file.kind.expect(
                                                        "mock emitted file names a vector kind",
                                                    );
                                                    assert_eq!(
                                                        file.path,
                                                        PathBuf::from(kind.name()),
                                                    );
                                                }
                                            }
                                            assert_eq!(success.measurement.iterations.get(), 3);
                                            assert_eq!(
                                                success.measurement.costs.mint,
                                                expected_cost
                                            );
                                            assert_eq!(
                                                success.measurement.costs.transfer,
                                                expected_cost
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // the_files_and_the_measurement_reach_the_caller_of_create_encoding_whole
}

/// Contract: own entry
///   `the_encoder_the_factory_hands_the_consumer_is_the_encoder_the_files_are_encoded_with`,
///   as an outside caller observes it — `create_encoding` over the encoding
///   selection the case names → the lines of the file tagged
///   `Some(VectorKind::Challenge)` decode to `ChallengeVector`s under the
///   decoder of the selection passed to `create_encoding` and are refused by
///   the decoder of the other encoding selection.
/// Arrange: `ENCODING_CONCRETES` (via `build_encoding_concrete`) against
///   `EncodingConcrete::Mock`, with `DECLARED_CHAIN_MEMBERS` via
///   `build_chain_selection`, a member of `GENERATE_CONCRETES`, the mock KEM,
///   key agreement, and delivery proof selections, and `verifier` the
///   `AdmittedVerifier` form under `NoFailure`, over every member of
///   `PAIRING_CONCRETES` and declaration-filtered `HASH_TO_SCALAR_CONCRETES`.
/// Act:     `encoding::create_encoding` once per case, inside the case
///   consumer.
/// Assert:  each line of the file tagged `Some(VectorKind::Challenge)`, its
///   hex after `0x` read back into bytes, decodes through the received
///   decoder's `decode` over `DecodeParams { description: &description }` with
///   `description` the `ChallengeVectorDescription` built by its `try_new`
///   unpacked irrefutably, to `ChallengeVector`s, and the same bytes decoded
///   through the decoder of the other pairing's encoding selection are refused.
/// Boundary: the public calls `EncodingConsumer::try_new` and
///   `encoding::create_encoding` and the route the own entry states.
/// Mocked:  the verifier family's mock concrete; the filesystem and the
///   operating system's generator and monotonic clock running real.
#[test]
fn the_encoder_the_factory_hands_the_consumer_is_the_encoder_the_files_are_encoded_with() {
    // Arrange
    struct DecodeConsumer<'a> {
        lines: &'a [Vec<u8>],
        description: &'a ChallengeVectorDescription,
    }

    impl IEncodingConsumer for DecodeConsumer<'_> {
        type Output = Vec<bool>;

        fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeEncodingParams,
            payload: ConsumeEncodingPayload<E>,
        ) -> Self::Output {
            self.lines
                .iter()
                .map(|bytes| {
                    payload
                        .adapter
                        .decode(
                            DecodeParams {
                                description: self.description,
                            },
                            bytes,
                        )
                        .is_err()
                })
                .collect()
        }
    }

    struct Consumer {
        chain_forms: AdmittedChainForms,
        chain: ChainSelection,
        encoding: EncodingConcrete,
        other_encoding: EncodingConcrete,
        generate: AdmittedGenerate,
    }

    impl IEncodingConsumerCaseConsumer for Consumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = identities_for_scope(IdentityScope::Entitlement, 2);
            let Ok(consumer) = EncodingConsumer::try_new(EncodingConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                random: payload.random,
                mint_adapter: &MintAdapter,
                transfer_adapter: &TransferAdapter,
                measure: &MeasureAdapter,
                lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
                admit_verifier_composition: &AdmitVerifierCompositionAdapter,
                admit_generate_composition: &AdmitGenerateCompositionAdapter,
                create_generate: &CreateGenerateAdapter,
                create_verifier: &CreateVerifierAdapter,
                lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
                create_delivery_proof: &CreateDeliveryProofAdapter,
                create_key_agreement: &CreateKeyAgreementAdapter,
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                create_chain_forms: &CreateChainFormsAdapter,
                pairing_declaration: payload.pairing_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain_forms: self.chain_forms,
                chain: self.chain.clone(),
                kem: AdmittedKem {
                    concrete: KemConcrete::Mock,
                    scope: IdentityScope::Entitlement,
                },
                key_agreement: AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NoFailure,
                    ),
                    algebra: EnvelopeAlgebra::PairingElGamal,
                },
                delivery_proof: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                ),
                generate: self.generate.clone(),
                verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
                deployment_record: default_deployment_record(),
                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                iterations: NonZeroU32::MIN,
            });
            let result = create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(CreateEncodingParamsOverrides {
                    selection: Some(self.encoding),
                }),
                build_create_encoding_payload(Default::default()),
            );
            let Ok(created) = &result else {
                panic!("the factory admits the concrete")
            };
            let Ok(success) = &created.output else {
                panic!("the consumer emits and measures")
            };
            let challenge = success
                .files
                .iter()
                .find(|file| file.kind == Some(VectorKind::Challenge))
                .expect("the emit returns the challenge file");
            let text = std::fs::read_to_string(&challenge.path).expect("the emitted file reads");
            let Ok(description) =
                ChallengeVectorDescription::try_new(ChallengeVectorDescriptionConstructorParams);
            let lines: Vec<Vec<u8>> = text
                .lines()
                .map(|line| {
                    let hex = line
                        .strip_prefix("0x")
                        .expect("a vector line carries the 0x prefix");
                    let bytes: Vec<u8> = (0..hex.len())
                        .step_by(2)
                        .map(|index| {
                            u8::from_str_radix(&hex[index..index + 2], 16)
                                .expect("every written line is hex")
                        })
                        .collect();
                    payload
                        .decoder
                        .decode(
                            DecodeParams {
                                description: &description,
                            },
                            &bytes,
                        )
                        .expect("each line decodes under the received decoder");
                    bytes
                })
                .collect();
            assert!(!lines.is_empty(), "the challenge file holds lines");
            let probe = DecodeConsumer {
                lines: &lines,
                description: &description,
            };
            let refused = create_encoding(
                &build_create_encoding_deps(
                    probe,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(CreateEncodingParamsOverrides {
                    selection: Some(self.other_encoding),
                }),
                build_create_encoding_payload(Default::default()),
            )
            .expect("the factory admits the other selection")
            .output;
            assert!(
                refused.iter().all(|outcome| *outcome),
                "the other selection's decoder refuses the bytes"
            );
            result
        }
    }

    let hash_to_scalars = keccak256_concretes();
    let forms = AdmittedChainForms {
        concrete: build_chain_forms_concrete(CHAIN_FORMS_CONCRETES[0], ChainFormsConcreteOverrides),
        identifier: CHAIN_FORMS_IDENTIFIERS[0],
    };

    for concrete in ENCODING_CONCRETES {
        let declared_encoding = build_encoding_concrete(*concrete, EncodingConcreteOverrides);
        for (encoding_selection, other_encoding) in [
            (declared_encoding, EncodingConcrete::Mock),
            (EncodingConcrete::Mock, declared_encoding),
        ] {
            for chain_member in DECLARED_CHAIN_MEMBERS {
                let chain = build_chain_selection(*chain_member, ChainSelectionOverrides);
                for kind in GENERATE_CONCRETES {
                    let generate = admitted_generate_for(Some(*kind));
                    for pairing_concrete in PAIRING_CONCRETES {
                        for hash_to_scalar in &hash_to_scalars {
                            let consumer = Consumer {
                                chain_forms: forms,
                                chain: chain.clone(),
                                encoding: encoding_selection,
                                other_encoding,
                                generate: generate.clone(),
                            };
                            let case_params = build_encoding_consumer_case_params(
                                EncodingConsumerCaseParamsOverrides {
                                    pairing: Some(build_create_pairing_params(
                                        CreatePairingParamsOverrides {
                                            concrete: Some(build_pairing_concrete(
                                                *pairing_concrete,
                                                PairingConcreteOverrides,
                                            )),
                                            ..Default::default()
                                        },
                                    )),
                                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                                        CreateHashToScalarParamsOverrides {
                                            concrete: Some(*hash_to_scalar),
                                        },
                                    )),
                                    encoding: Some(build_create_encoding_params(
                                        CreateEncodingParamsOverrides {
                                            selection: Some(encoding_selection),
                                        },
                                    )),
                                    random_source: Some(build_create_random_source_params(
                                        CreateRandomSourceParamsOverrides {
                                            kind: Some(build_random_source_kind(
                                                RANDOM_SOURCE_KINDS[0],
                                                RandomSourceKindOverrides,
                                            )),
                                        },
                                    )),
                                },
                            );

                            // Act
                            let result = run_encoding_consumer_case(
                                &build_encoding_consumer_case_deps(consumer, Default::default()),
                                case_params,
                                build_encoding_consumer_case_payload(Default::default()),
                            );

                            // Assert
                            let output = result.expect("the case composes").output;
                            assert!(matches!(
                                output,
                                Ok(CreateEncodingSuccessReturn { output: Ok(_) })
                            ));
                        }
                    }
                }
            }
        }
    }
    // the_encoder_the_factory_hands_the_consumer_is_the_encoder_the_files_are_encoded_with
}

/// Contract: carried entry
///   `the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold`
///   of `harness-crypto/run/chain_forms_consumer`, as an outside caller
///   observes it through this consumer — the statements and identities this
///   consumer holds reach the forms consumer it constructs, and through it
///   the files, as records.
/// Arrange: for counts of one and three across `KEM_CONCRETES` and looked-up
///   scopes, an `AdmittedIdentities` whose `mapping` holds that many
///   identities of the scope's variant and `AdmittedStatements` with
///   `MintPurpose::Replacement` and `TransferPurpose::Grant`, over
///   `GENERATE_CONCRETES`, `CHAIN_FORMS_CONCRETES`, `DECLARED_CHAIN_MEMBERS`,
///   `ENCODING_CONCRETES`, `PAIRING_CONCRETES`, and declaration-filtered
///   `HASH_TO_SCALAR_CONCRETES`.
/// Act:     `encoding::create_encoding`, once per case, inside the case
///   consumer.
/// Assert:  in place inside the case consumer — the file tagged
///   `Some(VectorKind::IdentityMapping)` holds that many lines and each line
///   of the file tagged `Some(VectorKind::Challenge)`, its hex after `0x`
///   read back into bytes, decodes through the received decoder's `decode`
///   over `DecodeParams { description: &description }` with `description`
///   the `ChallengeVectorDescription` built by its `try_new` unpacked
///   irrefutably, to `ChallengeVector`s with `purpose` `4` as often as `3`
///   (positive) and never `1` or `2`; the block asserts the output is `Ok`
///   holding `Ok`.
/// Boundary: `encoding::create_encoding` and route.
/// Mocked:  the verifier family's mock concrete.
#[test]
fn the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold()
 {
    // Arrange
    struct Consumer {
        chain_forms: AdmittedChainForms,
        chain: ChainSelection,
        encoding: EncodingConcrete,
        kem: AdmittedKem,
        generate: AdmittedGenerate,
        count: usize,
    }

    impl IEncodingConsumerCaseConsumer for Consumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                mint_purpose: Some(MintPurpose::Replacement),
                transfer_purpose: Some(TransferPurpose::Grant),
                ..Default::default()
            });
            let admitted_identities = identities_for_scope(self.kem.scope, self.count);
            let mapping_count = admitted_identities.mapping.len();
            let Ok(consumer) = EncodingConsumer::try_new(EncodingConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                random: payload.random,
                mint_adapter: &MintAdapter,
                transfer_adapter: &TransferAdapter,
                measure: &MeasureAdapter,
                lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
                admit_verifier_composition: &AdmitVerifierCompositionAdapter,
                admit_generate_composition: &AdmitGenerateCompositionAdapter,
                create_generate: &CreateGenerateAdapter,
                create_verifier: &CreateVerifierAdapter,
                lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
                create_delivery_proof: &CreateDeliveryProofAdapter,
                create_key_agreement: &CreateKeyAgreementAdapter,
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                create_chain_forms: &CreateChainFormsAdapter,
                pairing_declaration: payload.pairing_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain_forms: self.chain_forms,
                chain: self.chain.clone(),
                kem: self.kem,
                key_agreement: AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NoFailure,
                    ),
                    algebra: EnvelopeAlgebra::PairingElGamal,
                },
                delivery_proof: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                ),
                generate: self.generate.clone(),
                verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
                deployment_record: default_deployment_record(),
                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                iterations: NonZeroU32::MIN,
            });
            let result = create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(CreateEncodingParamsOverrides {
                    selection: Some(self.encoding),
                }),
                build_create_encoding_payload(Default::default()),
            );
            let Ok(created) = &result else {
                panic!("the factory admits the concrete")
            };
            let Ok(success) = &created.output else {
                panic!("the consumer emits and measures")
            };
            let mapping = success
                .files
                .iter()
                .find(|file| file.kind == Some(VectorKind::IdentityMapping))
                .expect("the emit returns the identity-mapping file");
            let text = std::fs::read_to_string(&mapping.path).expect("the emitted file reads");
            assert_eq!(text.lines().count(), mapping_count);
            let challenge = success
                .files
                .iter()
                .find(|file| file.kind == Some(VectorKind::Challenge))
                .expect("the emit returns the challenge file");
            let text = std::fs::read_to_string(&challenge.path).expect("the emitted file reads");
            let Ok(description) =
                ChallengeVectorDescription::try_new(ChallengeVectorDescriptionConstructorParams);
            let purposes: Vec<u16> = text
                .lines()
                .map(|line| {
                    let hex = line
                        .strip_prefix("0x")
                        .expect("a vector line carries the 0x prefix");
                    let bytes: Vec<u8> = (0..hex.len())
                        .step_by(2)
                        .map(|index| {
                            u8::from_str_radix(&hex[index..index + 2], 16)
                                .expect("every written line is hex")
                        })
                        .collect();
                    payload
                        .decoder
                        .decode(
                            DecodeParams {
                                description: &description,
                            },
                            &bytes,
                        )
                        .expect("each line decodes")
                        .described
                        .purpose
                })
                .collect();
            let replacements = purposes.iter().filter(|purpose| **purpose == 4).count();
            let grants = purposes.iter().filter(|purpose| **purpose == 3).count();
            assert_eq!(replacements, grants);
            assert!(replacements > 0);
            assert!(
                purposes
                    .iter()
                    .all(|purpose| *purpose != 1 && *purpose != 2)
            );
            result
        }
    }

    let hash_to_scalars = keccak256_concretes();
    let encoding_selection =
        build_encoding_concrete(ENCODING_CONCRETES[0], EncodingConcreteOverrides);
    let forms = AdmittedChainForms {
        concrete: build_chain_forms_concrete(CHAIN_FORMS_CONCRETES[0], ChainFormsConcreteOverrides),
        identifier: CHAIN_FORMS_IDENTIFIERS[0],
    };
    let chain = build_chain_selection(DECLARED_CHAIN_MEMBERS[0], ChainSelectionOverrides);

    for kind in GENERATE_CONCRETES {
        let generate = admitted_generate_for(Some(*kind));
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar in &hash_to_scalars {
                for kem_concrete in KEM_CONCRETES {
                    let built_kem = build_kem_concrete(*kem_concrete, KemConcreteOverrides);
                    for scope in kem_scopes(built_kem) {
                        for count in [1usize, 3usize] {
                            let consumer = Consumer {
                                chain_forms: forms,
                                chain: chain.clone(),
                                encoding: encoding_selection,
                                kem: AdmittedKem {
                                    concrete: built_kem,
                                    scope: *scope,
                                },
                                generate: generate.clone(),
                                count,
                            };
                            let case_params = build_encoding_consumer_case_params(
                                EncodingConsumerCaseParamsOverrides {
                                    pairing: Some(build_create_pairing_params(
                                        CreatePairingParamsOverrides {
                                            concrete: Some(build_pairing_concrete(
                                                *pairing_concrete,
                                                PairingConcreteOverrides,
                                            )),
                                            ..Default::default()
                                        },
                                    )),
                                    hash_to_scalar: Some(build_create_hash_to_scalar_params(
                                        CreateHashToScalarParamsOverrides {
                                            concrete: Some(*hash_to_scalar),
                                        },
                                    )),
                                    encoding: Some(build_create_encoding_params(
                                        CreateEncodingParamsOverrides {
                                            selection: Some(encoding_selection),
                                        },
                                    )),
                                    random_source: Some(build_create_random_source_params(
                                        CreateRandomSourceParamsOverrides {
                                            kind: Some(build_random_source_kind(
                                                RANDOM_SOURCE_KINDS[0],
                                                RandomSourceKindOverrides,
                                            )),
                                        },
                                    )),
                                },
                            );

                            // Act
                            let result = run_encoding_consumer_case(
                                &build_encoding_consumer_case_deps(consumer, Default::default()),
                                case_params,
                                build_encoding_consumer_case_payload(Default::default()),
                            );

                            // Assert
                            let output = result.expect("the case composes").output;
                            assert!(matches!(
                                output,
                                Ok(CreateEncodingSuccessReturn { output: Ok(_) })
                            ));
                        }
                    }
                }
            }
        }
    }
    // the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
}

/// Contract: carried entry
///   `a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds`
///   of `harness-crypto/run/chain_forms_consumer`, as an outside caller
///   observes it through this consumer — `consume_encoding` passes the held
///   per-kind configuration, inside the held `AdmittedGenerate`, to the forms
///   consumer it constructs, so the file tagged `Some(VectorKind::Possession)`
///   holds the configured count of lines.
/// Arrange: the generate selection over `GENERATE_CONCRETES` via
///   `build_generate_concrete`, reversed `build_generate_kind_configurations`,
///   `VectorKind::Possession`'s count overridden via
///   `build_vector_kind_configuration`, `build_vector_kind_quantities`, and a
///   distinct `build_vector_count`, and `verifier` under `NoFailure`, over
///   `PAIRING_CONCRETES` and declaration-filtered `HASH_TO_SCALAR_CONCRETES`.
/// Act:     `encoding::create_encoding`, once per case, inside the case
///   consumer.
/// Assert:  the `Some(VectorKind::Possession)` file read by
///   `std::fs::read_to_string` has line count `usize::try_from(count.get())`.
/// Boundary: `encoding::create_encoding` and route.
/// Mocked:  the verifier family's mock concrete.
#[test]
fn a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds() {
    // Arrange
    struct Consumer {
        chain_forms: AdmittedChainForms,
        chain: ChainSelection,
        encoding: EncodingConcrete,
        generate: AdmittedGenerate,
    }

    impl IEncodingConsumerCaseConsumer for Consumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = identities_for_scope(IdentityScope::Entitlement, 2);
            let Ok(consumer) = EncodingConsumer::try_new(EncodingConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                random: payload.random,
                mint_adapter: &MintAdapter,
                transfer_adapter: &TransferAdapter,
                measure: &MeasureAdapter,
                lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
                admit_verifier_composition: &AdmitVerifierCompositionAdapter,
                admit_generate_composition: &AdmitGenerateCompositionAdapter,
                create_generate: &CreateGenerateAdapter,
                create_verifier: &CreateVerifierAdapter,
                lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
                create_delivery_proof: &CreateDeliveryProofAdapter,
                create_key_agreement: &CreateKeyAgreementAdapter,
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                create_chain_forms: &CreateChainFormsAdapter,
                pairing_declaration: payload.pairing_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain_forms: self.chain_forms,
                chain: self.chain.clone(),
                kem: AdmittedKem {
                    concrete: KemConcrete::Mock,
                    scope: IdentityScope::Entitlement,
                },
                key_agreement: AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NoFailure,
                    ),
                    algebra: EnvelopeAlgebra::PairingElGamal,
                },
                delivery_proof: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                ),
                generate: self.generate.clone(),
                verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
                deployment_record: default_deployment_record(),
                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                iterations: NonZeroU32::MIN,
            });
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(CreateEncodingParamsOverrides {
                    selection: Some(self.encoding),
                }),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let hash_to_scalars = keccak256_concretes();
    let encoding_selection =
        build_encoding_concrete(ENCODING_CONCRETES[0], EncodingConcreteOverrides);
    let forms = AdmittedChainForms {
        concrete: build_chain_forms_concrete(CHAIN_FORMS_CONCRETES[0], ChainFormsConcreteOverrides),
        identifier: CHAIN_FORMS_IDENTIFIERS[0],
    };
    let chain = build_chain_selection(DECLARED_CHAIN_MEMBERS[0], ChainSelectionOverrides);

    for kind in GENERATE_CONCRETES {
        let mut kinds =
            build_generate_kind_configurations(*kind, GenerateKindConfigurationsOverrides);
        kinds.reverse();
        let expected: u32 = kinds
            .iter()
            .filter_map(|configuration| configuration.quantities.count.map(|count| count.get()))
            .max()
            .unwrap_or(0)
            .max(2)
            + 1;
        let count = build_vector_count(VectorCountConstructorParamsOverrides {
            count: Some(expected),
        });
        for configuration in kinds.iter_mut() {
            if configuration.kind == VectorKind::Possession {
                *configuration =
                    build_vector_kind_configuration(VectorKindConfigurationOverrides {
                        kind: Some(VectorKind::Possession),
                        quantities: Some(build_vector_kind_quantities(
                            VectorKindQuantitiesOverrides {
                                count: Some(Some(count)),
                                terms: Some(configuration.quantities.terms),
                                message_length: Some(configuration.quantities.message_length),
                            },
                        )),
                    });
            }
        }
        let generate = AdmittedGenerate {
            concrete: build_generate_concrete(*kind, GenerateConcreteOverrides),
            identifier: *kind,
            kinds,
        };
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar in &hash_to_scalars {
                let consumer = Consumer {
                    chain_forms: forms,
                    chain: chain.clone(),
                    encoding: encoding_selection,
                    generate: generate.clone(),
                };
                let case_params =
                    build_encoding_consumer_case_params(EncodingConsumerCaseParamsOverrides {
                        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                            concrete: Some(build_pairing_concrete(
                                *pairing_concrete,
                                PairingConcreteOverrides,
                            )),
                            ..Default::default()
                        })),
                        hash_to_scalar: Some(build_create_hash_to_scalar_params(
                            CreateHashToScalarParamsOverrides {
                                concrete: Some(*hash_to_scalar),
                            },
                        )),
                        encoding: Some(build_create_encoding_params(
                            CreateEncodingParamsOverrides {
                                selection: Some(encoding_selection),
                            },
                        )),
                        random_source: Some(build_create_random_source_params(
                            CreateRandomSourceParamsOverrides {
                                kind: Some(build_random_source_kind(
                                    RANDOM_SOURCE_KINDS[0],
                                    RandomSourceKindOverrides,
                                )),
                            },
                        )),
                    });

                // Act
                let result = run_encoding_consumer_case(
                    &build_encoding_consumer_case_deps(consumer, Default::default()),
                    case_params,
                    build_encoding_consumer_case_payload(Default::default()),
                );

                // Assert
                let success = result
                    .expect("the case composes")
                    .output
                    .expect("the factory admits the concrete and runs the consumer")
                    .output
                    .expect("the consumer emits and measures");
                let file = success
                    .files
                    .iter()
                    .find(|file| file.kind == Some(VectorKind::Possession))
                    .expect("the emit returns the possession file");
                let text = std::fs::read_to_string(&file.path).expect("the emitted file reads");
                assert_eq!(
                    text.lines().count(),
                    usize::try_from(count.get()).expect("the configured count fits in usize")
                );
            }
        }
    }
    // a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
}

/// Contract: carried entry `a_hash_to_scalar_refusal_reaches_the_caller_whole`
///   of `harness-crypto/run/chain_forms_consumer`, as an outside caller
///   observes it through this consumer — `consume_encoding` returns the
///   refusal the forms consumer returns, inside
///   `EncodingConsumerErrorReturn::ChainFormsConsumer`.
/// Arrange: `MockIHashToScalarAdapterFailureMode::SamplingRefused` against
///   `HASH_TO_SCALAR_CONCRETES` counterfactuals over `KEM_CONCRETES` with
///   looked-up scopes and mock generate selection, over every member of
///   `PAIRING_CONCRETES`, with `DECLARED_CHAIN_MEMBERS[0]` and
///   `RANDOM_SOURCE_KINDS[0]`.
/// Act:     `encoding::create_encoding`, once per case, inside the case
///   consumer.
/// Assert:  `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::HashToScalar(
///   error))))))))))) })` (entitlement) or
///   `MintErrorReturn::KemSetup(SetupErrorReturn::HashToScalar(error))`
///   (asset), inner error compared by `assert_eq!`, and `Ok` under
///   `HASH_TO_SCALAR_CONCRETES`.
/// Boundary: `encoding::create_encoding` and route.
/// Mocked:  hash-to-scalar mock concrete.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    // Arrange
    struct Consumer {
        kem: AdmittedKem,
        chain: ChainSelection,
        expect_refusal: bool,
    }

    impl IEncodingConsumerCaseConsumer for Consumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = identities_for_scope(self.kem.scope, 2);
            let Ok(consumer) = EncodingConsumer::try_new(EncodingConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                random: payload.random,
                mint_adapter: &MintAdapter,
                transfer_adapter: &TransferAdapter,
                measure: &MeasureAdapter,
                lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
                admit_verifier_composition: &AdmitVerifierCompositionAdapter,
                admit_generate_composition: &AdmitGenerateCompositionAdapter,
                create_generate: &CreateGenerateAdapter,
                create_verifier: &CreateVerifierAdapter,
                lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
                create_delivery_proof: &CreateDeliveryProofAdapter,
                create_key_agreement: &CreateKeyAgreementAdapter,
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                create_chain_forms: &CreateChainFormsAdapter,
                pairing_declaration: payload.pairing_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain_forms: AdmittedChainForms {
                    concrete: ChainFormsConcrete::Mock,
                    identifier: CHAIN_FORMS_IDENTIFIERS[0],
                },
                chain: self.chain.clone(),
                kem: self.kem,
                key_agreement: AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NoFailure,
                    ),
                    algebra: EnvelopeAlgebra::PairingElGamal,
                },
                delivery_proof: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                ),
                generate: mock_generate(),
                verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
                deployment_record: default_deployment_record(),
                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                iterations: NonZeroU32::MIN,
            });
            let returned = create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(Default::default()),
                build_create_encoding_payload(Default::default()),
            );
            if self.expect_refusal {
                let expected = HashToScalarErrorReturn::Sampling(
                    SampleUniformScalarErrorReturn::WrongLength {
                        expected: <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH,
                        actual: 0,
                    },
                );
                match self.kem.scope {
                    IdentityScope::Entitlement => {
                        let Ok(CreateEncodingSuccessReturn {
                            output:
                                Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                                    ChainFormsConsumerErrorReturn::ChainConsumer(
                                        ChainConsumerErrorReturn::KemConsumer(
                                            KemConsumerErrorReturn::KeyAgreementConsumer(
                                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                    DeliveryProofConsumerErrorReturn::Measure(
                                                        MeasureErrorReturn::Mint(
                                                            MintErrorReturn::KemDerivation(
                                                                DeriveIdentityErrorReturn::HashToScalar(
                                                                    error,
                                                                ),
                                                            ),
                                                        ),
                                                    ),
                                                ),
                                            ),
                                        ),
                                    ),
                                )),
                        }) = &returned
                        else {
                            panic!("expected entitlement hash-to-scalar refusal");
                        };
                        assert_eq!(*error, expected);
                    }
                    IdentityScope::Asset => {
                        let Ok(CreateEncodingSuccessReturn {
                            output:
                                Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                                    ChainFormsConsumerErrorReturn::ChainConsumer(
                                        ChainConsumerErrorReturn::KemConsumer(
                                            KemConsumerErrorReturn::KeyAgreementConsumer(
                                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                    DeliveryProofConsumerErrorReturn::Measure(
                                                        MeasureErrorReturn::Mint(
                                                            MintErrorReturn::KemSetup(
                                                                SetupErrorReturn::HashToScalar(
                                                                    error,
                                                                ),
                                                            ),
                                                        ),
                                                    ),
                                                ),
                                            ),
                                        ),
                                    ),
                                )),
                        }) = &returned
                        else {
                            panic!("expected asset hash-to-scalar refusal");
                        };
                        assert_eq!(*error, expected);
                    }
                }
            }
            returned
        }
    }

    let chain = build_chain_selection(DECLARED_CHAIN_MEMBERS[0], ChainSelectionOverrides);
    let mut hash_to_scalars: Vec<(HashToScalarConcrete, bool)> = vec![(
        HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::SamplingRefused),
        true,
    )];
    for concrete in keccak256_concretes() {
        hash_to_scalars.push((concrete, false));
    }

    for pairing_concrete in PAIRING_CONCRETES {
        for kem_concrete in KEM_CONCRETES {
            let built_kem = build_kem_concrete(*kem_concrete, KemConcreteOverrides);
            for scope in kem_scopes(built_kem) {
                for (hash_to_scalar, expect_refusal) in &hash_to_scalars {
                    let case_params =
                        build_encoding_consumer_case_params(EncodingConsumerCaseParamsOverrides {
                            pairing: Some(build_create_pairing_params(
                                CreatePairingParamsOverrides {
                                    concrete: Some(build_pairing_concrete(
                                        *pairing_concrete,
                                        PairingConcreteOverrides,
                                    )),
                                    ..Default::default()
                                },
                            )),
                            hash_to_scalar: Some(build_create_hash_to_scalar_params(
                                CreateHashToScalarParamsOverrides {
                                    concrete: Some(*hash_to_scalar),
                                },
                            )),
                            encoding: Some(build_create_encoding_params(Default::default())),
                            random_source: Some(build_create_random_source_params(
                                CreateRandomSourceParamsOverrides {
                                    kind: Some(build_random_source_kind(
                                        RANDOM_SOURCE_KINDS[0],
                                        RandomSourceKindOverrides,
                                    )),
                                },
                            )),
                        });

                    // Act
                    let result = run_encoding_consumer_case(
                        &build_encoding_consumer_case_deps(
                            Consumer {
                                kem: AdmittedKem {
                                    concrete: built_kem,
                                    scope: *scope,
                                },
                                chain: chain.clone(),
                                expect_refusal: *expect_refusal,
                            },
                            Default::default(),
                        ),
                        case_params,
                        build_encoding_consumer_case_payload(Default::default()),
                    );

                    // Assert
                    let output = result.expect("the case composes").output;
                    if *expect_refusal {
                        assert!(matches!(
                            output,
                            Ok(CreateEncodingSuccessReturn {
                                output: Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                                    ChainFormsConsumerErrorReturn::ChainConsumer(
                                        ChainConsumerErrorReturn::KemConsumer(
                                            KemConsumerErrorReturn::KeyAgreementConsumer(
                                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                    DeliveryProofConsumerErrorReturn::Measure(
                                                        MeasureErrorReturn::Mint(_)
                                                    )
                                                )
                                            )
                                        )
                                    )
                                )),
                            })
                        ));
                    } else {
                        assert!(matches!(
                            output,
                            Ok(CreateEncodingSuccessReturn { output: Ok(_) })
                        ));
                    }
                }
            }
        }
    }
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract: carried entry `a_nonce_draw_refusal_reaches_the_caller_whole` of
///   `harness-crypto/run/chain_forms_consumer`, as an outside caller observes
///   it through this consumer — `consume_encoding` returns the refusal the
///   forms consumer returns, inside
///   `EncodingConsumerErrorReturn::ChainFormsConsumer`.
/// Arrange: `DeliveryProofConcrete::Mock(
///   MockIDeliveryProofAdapterFailureMode::NonceDrawRefused)` against
///   `DELIVERY_PROOF_CONCRETES` counterfactuals over `KEM_CONCRETES` with
///   looked-up scopes and mock generate selection, over every member of
///   `PAIRING_CONCRETES` and declaration-filtered `HASH_TO_SCALAR_CONCRETES`,
///   with `DECLARED_CHAIN_MEMBERS[0]` and `RANDOM_SOURCE_KINDS[0]`.
/// Act:     `encoding::create_encoding`, once per case, inside the case
///   consumer.
/// Assert:  `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::DeliveryProof(error)))))))))) })` with `error ==
///   ProveMintErrorReturn::Mock(
///   MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)` by
///   `assert_eq!`, and `Ok` under `DELIVERY_PROOF_CONCRETES`.
/// Boundary: `encoding::create_encoding` and route.
/// Mocked:  delivery-proof mock concrete.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    // Arrange
    struct Consumer {
        kem: AdmittedKem,
        chain: ChainSelection,
        delivery_proof: DeliveryProofConcrete,
    }

    impl IEncodingConsumerCaseConsumer for Consumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = identities_for_scope(self.kem.scope, 2);
            let Ok(consumer) = EncodingConsumer::try_new(EncodingConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                random: payload.random,
                mint_adapter: &MintAdapter,
                transfer_adapter: &TransferAdapter,
                measure: &MeasureAdapter,
                lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
                admit_verifier_composition: &AdmitVerifierCompositionAdapter,
                admit_generate_composition: &AdmitGenerateCompositionAdapter,
                create_generate: &CreateGenerateAdapter,
                create_verifier: &CreateVerifierAdapter,
                lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
                create_delivery_proof: &CreateDeliveryProofAdapter,
                create_key_agreement: &CreateKeyAgreementAdapter,
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                create_chain_forms: &CreateChainFormsAdapter,
                pairing_declaration: payload.pairing_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain_forms: AdmittedChainForms {
                    concrete: ChainFormsConcrete::Mock,
                    identifier: CHAIN_FORMS_IDENTIFIERS[0],
                },
                chain: self.chain.clone(),
                kem: self.kem,
                key_agreement: AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NoFailure,
                    ),
                    algebra: EnvelopeAlgebra::PairingElGamal,
                },
                delivery_proof: self.delivery_proof,
                generate: mock_generate(),
                verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
                deployment_record: default_deployment_record(),
                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                iterations: NonZeroU32::MIN,
            });
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(Default::default()),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let hash_to_scalars = keccak256_concretes();
    let chain = build_chain_selection(DECLARED_CHAIN_MEMBERS[0], ChainSelectionOverrides);
    let mut delivery_proofs: Vec<(DeliveryProofConcrete, bool)> = vec![(
        DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NonceDrawRefused),
        true,
    )];
    for concrete in DELIVERY_PROOF_CONCRETES {
        delivery_proofs.push((
            build_delivery_proof_concrete(*concrete, DeliveryProofConcreteOverrides),
            false,
        ));
    }

    for pairing_concrete in PAIRING_CONCRETES {
        for hash_to_scalar in &hash_to_scalars {
            for kem_concrete in KEM_CONCRETES {
                let built_kem = build_kem_concrete(*kem_concrete, KemConcreteOverrides);
                for scope in kem_scopes(built_kem) {
                    for (delivery_proof, expect_refusal) in &delivery_proofs {
                        let case_params = build_encoding_consumer_case_params(
                            EncodingConsumerCaseParamsOverrides {
                                pairing: Some(build_create_pairing_params(
                                    CreatePairingParamsOverrides {
                                        concrete: Some(build_pairing_concrete(
                                            *pairing_concrete,
                                            PairingConcreteOverrides,
                                        )),
                                        ..Default::default()
                                    },
                                )),
                                hash_to_scalar: Some(build_create_hash_to_scalar_params(
                                    CreateHashToScalarParamsOverrides {
                                        concrete: Some(*hash_to_scalar),
                                    },
                                )),
                                encoding: Some(build_create_encoding_params(Default::default())),
                                random_source: Some(build_create_random_source_params(
                                    CreateRandomSourceParamsOverrides {
                                        kind: Some(build_random_source_kind(
                                            RANDOM_SOURCE_KINDS[0],
                                            RandomSourceKindOverrides,
                                        )),
                                    },
                                )),
                            },
                        );

                        // Act
                        let result = run_encoding_consumer_case(
                            &build_encoding_consumer_case_deps(
                                Consumer {
                                    kem: AdmittedKem {
                                        concrete: built_kem,
                                        scope: *scope,
                                    },
                                    chain: chain.clone(),
                                    delivery_proof: *delivery_proof,
                                },
                                Default::default(),
                            ),
                            case_params,
                            build_encoding_consumer_case_payload(Default::default()),
                        );

                        // Assert
                        let output = result.expect("the case composes").output;
                        if *expect_refusal {
                            let Ok(CreateEncodingSuccessReturn {
                                output:
                                    Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                                        ChainFormsConsumerErrorReturn::ChainConsumer(
                                            ChainConsumerErrorReturn::KemConsumer(
                                                KemConsumerErrorReturn::KeyAgreementConsumer(
                                                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                        DeliveryProofConsumerErrorReturn::Measure(
                                                            MeasureErrorReturn::Mint(
                                                                MintErrorReturn::DeliveryProof(
                                                                    error,
                                                                ),
                                                            ),
                                                        ),
                                                    ),
                                                ),
                                            ),
                                        ),
                                    )),
                            }) = output
                            else {
                                panic!("expected nonce draw refusal");
                            };
                            assert_eq!(
                                error,
                                ProveMintErrorReturn::Mock(
                                    MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused,
                                ),
                            );
                        } else {
                            assert!(matches!(
                                output,
                                Ok(CreateEncodingSuccessReturn { output: Ok(_) })
                            ));
                        }
                    }
                }
            }
        }
    }
    // a_nonce_draw_refusal_reaches_the_caller_whole
}

/// Contract: carried entry
///   `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission`
///   of `harness-crypto/run/chain_forms_consumer`, as an outside caller
///   observes it — the refusal of a cell with no deployment record reaches the
///   caller of `create_encoding` inside
///   `EncodingConsumerErrorReturn::ChainFormsConsumer` with `curve` typed
///   `PairingCurve`, after the generate factory's call has written the files.
/// Arrange: `deployment_record` `None`, generate over `GENERATE_CONCRETES` and
///   mock `AdmittedGenerate`, and `verifier` `AdmittedVerifier { concrete:
///   VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }`, over every member of
///   `PAIRING_CONCRETES` and declaration-filtered `HASH_TO_SCALAR_CONCRETES`,
///   with `DECLARED_CHAIN_MEMBERS[0]` and `RANDOM_SOURCE_KINDS[0]`.
/// Act:     `encoding::create_encoding`, once per case, inside the case
///   consumer.
/// Assert:  `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve }))))))
///   })` with `curve == payload.pairing_declaration.curve` (`PairingCurve`) by
///   `assert_eq!`, and each file a real generate concrete emitted exists on
///   disk.
/// Boundary: `encoding::create_encoding` and route.
/// Mocked:  the generate and verifier mock concretes under their failure
///   modes.
#[test]
fn a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission() {
    // Arrange
    struct Consumer {
        chain_forms: AdmittedChainForms,
        chain: ChainSelection,
        encoding: EncodingConcrete,
        generate: AdmittedGenerate,
        deployment_record: Option<CanonicalFieldValue>,
        verifier: AdmittedVerifier,
        expect_missing: bool,
    }

    impl IEncodingConsumerCaseConsumer for Consumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let expected_curve = payload.pairing_declaration.curve;
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = identities_for_scope(IdentityScope::Entitlement, 2);
            let Ok(consumer) = EncodingConsumer::try_new(EncodingConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                random: payload.random,
                mint_adapter: &MintAdapter,
                transfer_adapter: &TransferAdapter,
                measure: &MeasureAdapter,
                lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
                admit_verifier_composition: &AdmitVerifierCompositionAdapter,
                admit_generate_composition: &AdmitGenerateCompositionAdapter,
                create_generate: &CreateGenerateAdapter,
                create_verifier: &CreateVerifierAdapter,
                lookup_envelope_declaration: &LookupEnvelopeDeclarationAdapter,
                create_delivery_proof: &CreateDeliveryProofAdapter,
                create_key_agreement: &CreateKeyAgreementAdapter,
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                create_chain_forms: &CreateChainFormsAdapter,
                pairing_declaration: payload.pairing_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain_forms: self.chain_forms,
                chain: self.chain.clone(),
                kem: AdmittedKem {
                    concrete: KemConcrete::Mock,
                    scope: IdentityScope::Entitlement,
                },
                key_agreement: AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NoFailure,
                    ),
                    algebra: EnvelopeAlgebra::PairingElGamal,
                },
                delivery_proof: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                ),
                generate: self.generate.clone(),
                verifier: self.verifier.clone(),
                deployment_record: self.deployment_record.clone(),
                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                iterations: NonZeroU32::MIN,
            });
            let returned = create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(CreateEncodingParamsOverrides {
                    selection: Some(self.encoding),
                }),
                build_create_encoding_payload(Default::default()),
            );
            if self.expect_missing {
                let Ok(CreateEncodingSuccessReturn {
                    output:
                        Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                            ChainFormsConsumerErrorReturn::ChainConsumer(
                                ChainConsumerErrorReturn::KemConsumer(
                                    KemConsumerErrorReturn::KeyAgreementConsumer(
                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                            DeliveryProofConsumerErrorReturn::MissingDeploymentRecord {
                                                curve,
                                            },
                                        ),
                                    ),
                                ),
                            ),
                        )),
                }) = &returned
                else {
                    panic!("expected missing deployment record refusal");
                };
                assert_eq!(*curve, expected_curve);
            }
            returned
        }
    }

    let hash_to_scalars = keccak256_concretes();
    let encoding_selection =
        build_encoding_concrete(ENCODING_CONCRETES[0], EncodingConcreteOverrides);
    let forms = AdmittedChainForms {
        concrete: build_chain_forms_concrete(CHAIN_FORMS_CONCRETES[0], ChainFormsConcreteOverrides),
        identifier: CHAIN_FORMS_IDENTIFIERS[0],
    };
    let chain = build_chain_selection(DECLARED_CHAIN_MEMBERS[0], ChainSelectionOverrides);
    let generate_selections: Vec<Option<GenerateConcrete>> = GENERATE_CONCRETES
        .iter()
        .map(|kind| Some(*kind))
        .chain(core::iter::once(None))
        .collect();

    for selection in &generate_selections {
        let generate = admitted_generate_for(*selection);
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar in &hash_to_scalars {
                let make_case_params = || {
                    build_encoding_consumer_case_params(EncodingConsumerCaseParamsOverrides {
                        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                            concrete: Some(build_pairing_concrete(
                                *pairing_concrete,
                                PairingConcreteOverrides,
                            )),
                            ..Default::default()
                        })),
                        hash_to_scalar: Some(build_create_hash_to_scalar_params(
                            CreateHashToScalarParamsOverrides {
                                concrete: Some(*hash_to_scalar),
                            },
                        )),
                        encoding: Some(build_create_encoding_params(
                            CreateEncodingParamsOverrides {
                                selection: Some(encoding_selection),
                            },
                        )),
                        random_source: Some(build_create_random_source_params(
                            CreateRandomSourceParamsOverrides {
                                kind: Some(build_random_source_kind(
                                    RANDOM_SOURCE_KINDS[0],
                                    RandomSourceKindOverrides,
                                )),
                            },
                        )),
                    })
                };
                let emitted_paths: Vec<PathBuf> = if selection.is_none() {
                    Vec::new()
                } else {
                    let probe = Consumer {
                        chain_forms: forms,
                        chain: chain.clone(),
                        encoding: encoding_selection,
                        generate: generate.clone(),
                        deployment_record: default_deployment_record(),
                        verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
                        expect_missing: false,
                    };
                    let probe_success = run_encoding_consumer_case(
                        &build_encoding_consumer_case_deps(probe, Default::default()),
                        make_case_params(),
                        build_encoding_consumer_case_payload(Default::default()),
                    )
                    .expect("the probe case composes")
                    .output
                    .expect("the factory admits the concrete")
                    .output
                    .expect("the probe emits and measures");
                    let paths: Vec<PathBuf> = probe_success
                        .files
                        .into_iter()
                        .map(|file| file.path)
                        .collect();
                    for path in &paths {
                        std::fs::remove_file(path)
                            .expect("the probe emitted file is removable before the refusal run");
                        assert!(!path.exists());
                    }
                    paths
                };

                let consumer = Consumer {
                    chain_forms: forms,
                    chain: chain.clone(),
                    encoding: encoding_selection,
                    generate: generate.clone(),
                    deployment_record: None,
                    verifier: mock_verifier(MockIVerifierAdapterFailureMode::RpcRefused),
                    expect_missing: true,
                };

                // Act
                let result = run_encoding_consumer_case(
                    &build_encoding_consumer_case_deps(consumer, Default::default()),
                    make_case_params(),
                    build_encoding_consumer_case_payload(Default::default()),
                );

                // Assert
                let output = result.expect("the case composes").output;
                assert!(matches!(
                    output,
                    Ok(CreateEncodingSuccessReturn {
                        output: Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                            ChainFormsConsumerErrorReturn::ChainConsumer(
                                ChainConsumerErrorReturn::KemConsumer(
                                    KemConsumerErrorReturn::KeyAgreementConsumer(
                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                            DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { .. }
                                        )
                                    )
                                )
                            )
                        )),
                    })
                ));
                for path in &emitted_paths {
                    assert!(
                        path.exists(),
                        "each file a real generate concrete emitted exists on disk"
                    );
                }
            }
        }
    }
    // a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
}

// Public surface enumeration — every entry of the spec's public surface and
// the block that proves it:
//   the_files_and_the_measurement_reach_the_caller_of_create_encoding_whole
//     → the_files_and_the_measurement_reach_the_caller_of_create_encoding_whole
//   the_encoder_the_factory_hands_the_consumer_is_the_encoder_the_files_are_encoded_with
//     → the_encoder_the_factory_hands_the_consumer_is_the_encoder_the_files_are_encoded_with
//   the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold (carried)
//     → the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
//   a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds (carried)
//     → a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
//   a_hash_to_scalar_refusal_reaches_the_caller_whole (carried)
//     → a_hash_to_scalar_refusal_reaches_the_caller_whole
//   a_nonce_draw_refusal_reaches_the_caller_whole (carried)
//     → a_nonce_draw_refusal_reaches_the_caller_whole
//   a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission (carried)
//     → a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
