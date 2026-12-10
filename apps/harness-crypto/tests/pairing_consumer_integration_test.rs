#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashSet};

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, CreateChainAdapter,
    DECLARED_CHAIN_MEMBERS, FeeDescription, FeeEntry, FeeQuantity, LookupChainDeclarationDeps,
    LookupChainDeclarationParams, LookupChainDeclarationPayload, build_chain_selection,
    lookup_chain_declaration,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, CreateChainFormsAdapter,
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, build_chain_forms_concrete, lookup_chain_forms_declaration,
};
use core::num::NonZeroU32;
use encoding::{
    CanonicalFieldValue, CreateEncodingAdapter, CreateEncodingParams, DecodeParams,
    ENCODING_CONCRETES, EncodingConcrete, IDecoderAdapter, build_encoding_concrete,
};
use envelope::{
    CreateKeyAgreementAdapter, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete,
    LookupEnvelopeDeclarationAdapter, LookupEnvelopeDeclarationDeps,
    LookupEnvelopeDeclarationParams, LookupEnvelopeDeclarationPayload,
    MockIKeyAgreementAdapterFailureMode, build_key_agreement_concrete, lookup_envelope_declaration,
};
use hash_to_scalar::{
    CreateHashToScalarAdapter, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarErrorReturn, MockIHashToScalarAdapterFailureMode, build_hash_to_scalar_concrete,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemAdapter, DeriveIdentityErrorReturn, IdentityScope, KEM_CONCRETES, KemConcrete,
    LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    SetupErrorReturn, build_kem_concrete, lookup_kem_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, CreatePairingDeps, CreatePairingParams,
    CreatePairingParamsOverrides, CreatePairingPayload, CreatePairingSuccessReturn,
    IPairingConsumer, LookupPairingDeclarationDeps, LookupPairingDeclarationParams,
    LookupPairingDeclarationPayload, MockIPairingAdapterFailureMode, PAIRING_CONCRETES,
    PairingConcrete, PairingCurve, PairingDeclaration, SampleUniformScalarErrorReturn,
    admit_pairing_composition, build_create_pairing_deps, build_create_pairing_params,
    create_pairing, lookup_pairing_declaration,
};
use proof::{
    CreateDeliveryProofAdapter, DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_ONE,
    DeliveryProofConcrete, MintPurpose, MockIDeliveryProofAdapterFailureMode,
    MockIDeliveryProofAdapterProveMintErrorReturn, ProveMintErrorReturn, TransferPurpose,
    build_delivery_proof_concrete,
};
use random::{
    CreateRandomSourceParamsOverrides, IRandomSourceAdapter, RandomSourceKind,
    build_create_random_source_params,
};

use harness_crypto::{
    AdmitContextsAdapter, AdmitGenerateCompositionAdapter, AdmitVerifierCompositionAdapter,
    AdmittedChainForms, AdmittedDeploymentRecords, AdmittedEncoding, AdmittedGenerate,
    AdmittedHashToScalar, AdmittedIdentities, AdmittedIdentitiesOverrides, AdmittedIdentity,
    AdmittedKem, AdmittedKeyAgreement, AdmittedStatementsOverrides, AdmittedVerifier,
    ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn, ChallengeVector,
    ChallengeVectorDescription, ChallengeVectorDescriptionConstructorParams,
    ConsumePairingConsumerCaseParams, ConsumePairingConsumerCasePayload, CreateGenerateAdapter,
    CreateVerifierAdapter, DeliveryProofConsumerErrorReturn, DeliveryProofConsumerSuccessReturn,
    EncodingConsumerErrorReturn, GENERATE_CONCRETES, GenerateConcrete, GenerateConcreteOverrides,
    GenerateKindConfigurationsOverrides, GenerateSelection, IPairingConsumerCaseConsumer,
    KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn, LookupGenerateDeclarationAdapter,
    LookupVerifierDeclarationAdapter, LookupVerifierDeclarationDeps,
    LookupVerifierDeclarationParams, LookupVerifierDeclarationPayload, MeasureAdapter,
    MeasureErrorReturn, MintAdapter, MintErrorReturn, MockIGenerateAdapterFailureMode,
    MockIVerifierAdapterFailureMode, PairingConsumer, PairingConsumerCaseParamsOverrides,
    PairingConsumerConstructorParams, PairingConsumerErrorReturn, TransferAdapter,
    VERIFIER_CONCRETES, VectorCountConstructorParamsOverrides, VectorKind, VectorKindConfiguration,
    VectorKindConfigurationOverrides, VectorKindQuantitiesOverrides, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, build_admitted_identities, build_admitted_statements,
    build_create_generate_params, build_generate_concrete, build_generate_kind_configurations,
    build_pairing_consumer_case_deps, build_pairing_consumer_case_params,
    build_pairing_consumer_case_payload, build_vector_count, build_vector_kind_configuration,
    build_vector_kind_quantities, lookup_verifier_declaration, run_pairing_consumer_case,
};

fn admitted_identities_of(scope: IdentityScope, count: usize) -> AdmittedIdentities {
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
    let mapping: Vec<AdmittedIdentity> = (0..count)
        .map(|index| match scope {
            IdentityScope::Entitlement => AdmittedIdentity::Entitlement {
                canonical: canonicals[index].to_vec(),
            },
            IdentityScope::Asset => AdmittedIdentity::Asset { root: roots[index] },
        })
        .collect();
    build_admitted_identities(AdmittedIdentitiesOverrides {
        proof: Some(mapping[0].clone()),
        mapping: Some(mapping),
    })
}

fn admitted_chain_forms_of(concrete: ChainFormsConcrete) -> AdmittedChainForms {
    let built = build_chain_forms_concrete(concrete, Default::default());
    let Ok(looked_up) = lookup_chain_forms_declaration(
        &LookupChainFormsDeclarationDeps,
        LookupChainFormsDeclarationParams { concrete: built },
        LookupChainFormsDeclarationPayload,
    );
    AdmittedChainForms {
        concrete: built,
        identifier: looked_up.declaration.identifier,
    }
}

fn admitted_kems_of(concrete: KemConcrete) -> Vec<AdmittedKem> {
    let built = build_kem_concrete(concrete, Default::default());
    let Ok(looked_up) = lookup_kem_declaration(
        &LookupKemDeclarationDeps,
        LookupKemDeclarationParams { concrete: built },
        LookupKemDeclarationPayload,
    );
    looked_up
        .declaration
        .identity_scopes
        .iter()
        .copied()
        .map(|scope| AdmittedKem {
            concrete: built,
            scope,
        })
        .collect()
}

fn admitted_key_agreement_of(concrete: KeyAgreementConcrete) -> AdmittedKeyAgreement {
    let built = build_key_agreement_concrete(concrete, Default::default());
    let Ok(looked_up) = lookup_envelope_declaration(
        &LookupEnvelopeDeclarationDeps,
        LookupEnvelopeDeclarationParams { concrete: built },
        LookupEnvelopeDeclarationPayload,
    );
    AdmittedKeyAgreement {
        concrete: built,
        algebra: looked_up.declaration.algebra,
    }
}

fn admitted_generate_of(kind: GenerateConcrete) -> AdmittedGenerate {
    AdmittedGenerate {
        concrete: build_generate_concrete(kind, GenerateConcreteOverrides),
        identifier: kind,
        kinds: build_generate_kind_configurations(kind, GenerateKindConfigurationsOverrides),
    }
}

fn mock_admitted_generate() -> AdmittedGenerate {
    AdmittedGenerate {
        concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::NoFailure),
        identifier: GenerateConcrete::Mock,
        kinds: build_create_generate_params(Default::default()).kinds,
    }
}

fn pairing_declaration_of(concrete: PairingConcrete) -> PairingDeclaration {
    let Ok(looked_up) = lookup_pairing_declaration(
        &LookupPairingDeclarationDeps,
        LookupPairingDeclarationParams { concrete },
        LookupPairingDeclarationPayload,
    );
    looked_up.declaration
}

fn deployment_records_for(verifier_identifier: VerifierConcreteKind) -> AdmittedDeploymentRecords {
    let Ok(verifier_looked_up) = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams {
            identifier: verifier_identifier,
        },
        LookupVerifierDeclarationPayload,
    );
    let mut curve_records = BTreeMap::new();
    for concrete in
        PAIRING_CONCRETES
            .iter()
            .copied()
            .chain(core::iter::once(PairingConcrete::Mock(
                MockIPairingAdapterFailureMode::Succeeds,
            )))
    {
        curve_records.insert(
            pairing_declaration_of(concrete).curve,
            CanonicalFieldValue::FixedBytes20([0x22; 20]),
        );
    }
    BTreeMap::from([(verifier_looked_up.declaration.contract_suite, curve_records)])
}

fn pairing_deps_for<C: IPairingConsumer>(consumer: C) -> CreatePairingDeps<C> {
    build_create_pairing_deps(
        consumer,
        lookup_pairing_declaration,
        admit_pairing_composition,
        ADMIT_PAIRING_COMPOSITION_DEPS,
        Default::default(),
    )
}

fn pairing_params_for(
    concrete: PairingConcrete,
    chain_member: ChainMemberIdentifier,
) -> CreatePairingParams {
    let pairing_declaration = pairing_declaration_of(concrete);
    let Ok(chain_looked_up) = lookup_chain_declaration(
        &LookupChainDeclarationDeps,
        LookupChainDeclarationParams {
            identifier: chain_member,
        },
        LookupChainDeclarationPayload,
    );
    build_create_pairing_params(CreatePairingParamsOverrides {
        concrete: Some(concrete),
        required_curve: Some(pairing_declaration.curve),
        required_verifier_group_arithmetic: Some(pairing_declaration.verifier_group_arithmetic),
        required_precompile_encodings: Some(
            chain_looked_up.declaration.precompile_encodings.to_vec(),
        ),
        required_target_group_encoding: Some(pairing_declaration.target_group_encoding),
    })
}

/// Contract: own entry
///   `the_files_and_the_measurement_reach_the_caller_of_create_pairing_whole`,
///   as an outside caller observes it — `pairing::create_pairing` over each
///   member of `PAIRING_CONCRETES` and the mock selection, with a consumer
///   constructed through `PairingConsumer::try_new` from
///   `PairingConsumerConstructorParams` → `Ok` whose output is
///   `Ok(DeliveryProofConsumerSuccessReturn)` whose `files` name no path
///   twice, whose mock paths follow `VectorKind::name()`, whose real
///   concrete's include the four tagged files existing on disk, and whose
///   `measurement.iterations` equals the held count and both costs equal
///   independently built `VerifyCost` values.
/// Arrange: each member of `GENERATE_CONCRETES` and the mock generate
///   selection, each member of `DELIVERY_PROOF_CONCRETES` and the mock
///   selection, `KEY_AGREEMENT_CONCRETES` and the mock selection,
///   `KEM_CONCRETES` (with looked-up scopes) and the mock KEM selection,
///   `DECLARED_CHAIN_MEMBERS` (via `build_chain_selection`),
///   `HASH_TO_SCALAR_CONCRETES` and mock, `ENCODING_CONCRETES` and mock,
///   `CHAIN_FORMS_CONCRETES` and mock, and the pairings the entry names,
///   with `verifier` the `AdmittedVerifier` form under `NoFailure`, an
///   iteration count of three, and `payload.random` supplied through
///   `run_pairing_consumer_case` over `RandomSourceKind::OperatingSystem`.
/// Act:     `pairing::create_pairing`, once per case.
/// Assert:  the output is `Ok` holding `Ok(DeliveryProofConsumerSuccessReturn)`,
///   its `files` name no path twice (mock paths via `VectorKind::name()`, a
///   real concrete's including `Some(VectorKind::IdentityMapping)`,
///   `Some(VectorKind::Challenge)`, `Some(VectorKind::MintProof)`, and
///   `Some(VectorKind::TransferProof)` existing on disk), its
///   `measurement.iterations` equals the held count, and both costs equal
///   independently built `VerifyCost` values (`execution_gas` in `gas` `1`
///   and `l1_data_fee` in `wei` `2`) rather than
///   `build_verify_cost(Default::default())`.
/// Boundary: the public calls `PairingConsumer::try_new` and
///   `pairing::create_pairing`, over the route `run_pairing_consumer_case`,
///   `create_pairing`, `lookup_pairing_declaration`,
///   `admit_pairing_composition`, pairing `try_new`, `consume_pairing`,
///   `create_hash_to_scalar`, `lookup_hash_to_scalar_declaration`,
///   `consume_hash_to_scalar`, `lookup_verifier_declaration`,
///   `create_encoding`, `lookup_encoding_declaration`, `consume_encoding`,
///   `create_chain_forms`, `lookup_chain_forms_declaration`,
///   `admit_chain_forms_composition`, `consume_chain_forms`,
///   `admit_chain_composition`, `lookup_chain_declaration`, `create_chain`,
///   `consume_chain`, `admit_contexts`, `create_kem`,
///   `lookup_kem_declaration`, `admit_kem_composition`,
///   `create_key_agreement`, `lookup_envelope_declaration`,
///   `create_delivery_proof`, `lookup_proof_declaration`,
///   `admit_proof_composition`, `consume_delivery_proof`,
///   `lookup_generate_declaration`, `admit_verifier_composition`,
///   `admit_generate_composition`, `create_generate`, `emit`,
///   `create_verifier`, `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete; the filesystem and the
///   operating system's generator and monotonic clock running real.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_pairing_whole() {
    struct Case;

    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();

        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(Default::default());
            let deployment_records = deployment_records_for(VerifierConcreteKind::Mock);
            let expected_cost = VerifyCost {
                description: FeeDescription {
                    entries: vec![
                        FeeEntry {
                            name: "execution_gas",
                            unit: "gas",
                            quantity: FeeQuantity { value: 1 },
                        },
                        FeeEntry {
                            name: "l1_data_fee",
                            unit: "wei",
                            quantity: FeeQuantity { value: 2 },
                        },
                    ],
                },
            };
            let encoding_cases: Vec<(AdmittedEncoding, bool)> = ENCODING_CONCRETES
                .iter()
                .map(|concrete| {
                    (
                        AdmittedEncoding {
                            concrete: build_encoding_concrete(*concrete, Default::default()),
                        },
                        true,
                    )
                })
                .chain(core::iter::once((
                    AdmittedEncoding {
                        concrete: EncodingConcrete::Mock,
                    },
                    false,
                )))
                .collect();
            let forms_cases: Vec<(AdmittedChainForms, bool)> = CHAIN_FORMS_CONCRETES
                .iter()
                .map(|concrete| (admitted_chain_forms_of(*concrete), true))
                .chain(core::iter::once((
                    admitted_chain_forms_of(ChainFormsConcrete::Mock),
                    false,
                )))
                .collect();
            let chain_cases: Vec<(ChainMemberIdentifier, ChainSelection)> = DECLARED_CHAIN_MEMBERS
                .iter()
                .map(|member| {
                    (
                        *member,
                        build_chain_selection(*member, ChainSelectionOverrides),
                    )
                })
                .collect();
            let generate_cases: Vec<(AdmittedGenerate, bool)> = GENERATE_CONCRETES
                .iter()
                .map(|kind| (admitted_generate_of(*kind), true))
                .chain(core::iter::once((mock_admitted_generate(), false)))
                .collect();
            let pairing_cases: Vec<PairingConcrete> = PAIRING_CONCRETES
                .iter()
                .copied()
                .chain(core::iter::once(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )))
                .collect();
            let hash_to_scalar_cases: Vec<AdmittedHashToScalar> = HASH_TO_SCALAR_CONCRETES
                .iter()
                .map(|concrete| AdmittedHashToScalar {
                    concrete: build_hash_to_scalar_concrete(*concrete, Default::default()),
                })
                .chain(core::iter::once(AdmittedHashToScalar {
                    concrete: HashToScalarConcrete::Mock(
                        MockIHashToScalarAdapterFailureMode::Succeeds,
                    ),
                }))
                .collect();
            let kem_cases: Vec<AdmittedKem> = KEM_CONCRETES
                .iter()
                .copied()
                .chain(core::iter::once(KemConcrete::Mock))
                .flat_map(admitted_kems_of)
                .collect();
            let key_agreement_cases: Vec<AdmittedKeyAgreement> = KEY_AGREEMENT_CONCRETES
                .iter()
                .copied()
                .chain(core::iter::once(KeyAgreementConcrete::Mock(
                    MockIKeyAgreementAdapterFailureMode::NoFailure,
                )))
                .map(admitted_key_agreement_of)
                .collect();
            let delivery_cases: Vec<DeliveryProofConcrete> = DELIVERY_PROOF_CONCRETES
                .iter()
                .map(|concrete| build_delivery_proof_concrete(*concrete, Default::default()))
                .chain(core::iter::once(DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                )))
                .collect();

            for (encoding, real_encoding) in &encoding_cases {
                for (forms, real_forms) in &forms_cases {
                    if real_encoding != real_forms {
                        continue;
                    }
                    for (generate, real_generate) in &generate_cases {
                        if real_forms != real_generate {
                            continue;
                        }
                        for (chain_member, chain_selection) in &chain_cases {
                            for pairing_concrete in &pairing_cases {
                                for hash_to_scalar in &hash_to_scalar_cases {
                                    for kem in &kem_cases {
                                        for key_agreement in &key_agreement_cases {
                                            for delivery_proof in &delivery_cases {
                                                let admitted_identities =
                                                    admitted_identities_of(kem.scope, 2);
                                                let Ok(consumer) = PairingConsumer::try_new(
                                                    PairingConsumerConstructorParams {
                                                        random: payload.random,
                                                        mint_adapter: &MintAdapter,
                                                        transfer_adapter: &TransferAdapter,
                                                        measure: &MeasureAdapter,
                                                        lookup_generate_declaration:
                                                            &LookupGenerateDeclarationAdapter,
                                                        admit_verifier_composition:
                                                            &AdmitVerifierCompositionAdapter,
                                                        admit_generate_composition:
                                                            &AdmitGenerateCompositionAdapter,
                                                        create_generate: &CreateGenerateAdapter,
                                                        create_verifier: &CreateVerifierAdapter,
                                                        lookup_envelope_declaration:
                                                            &LookupEnvelopeDeclarationAdapter,
                                                        create_delivery_proof:
                                                            &CreateDeliveryProofAdapter,
                                                        create_key_agreement:
                                                            &CreateKeyAgreementAdapter,
                                                        admit_contexts: &AdmitContextsAdapter,
                                                        create_kem: &CreateKemAdapter,
                                                        create_chain: &CreateChainAdapter,
                                                        create_chain_forms:
                                                            &CreateChainFormsAdapter,
                                                        create_hash_to_scalar:
                                                            &CreateHashToScalarAdapter,
                                                        lookup_verifier_declaration:
                                                            &LookupVerifierDeclarationAdapter,
                                                        create_encoding: &CreateEncodingAdapter,
                                                        statements: &admitted_statements,
                                                        identities: &admitted_identities,
                                                        hash_to_scalar: *hash_to_scalar,
                                                        encoding: *encoding,
                                                        chain_forms: *forms,
                                                        chain: chain_selection.clone(),
                                                        kem: *kem,
                                                        key_agreement: *key_agreement,
                                                        delivery_proof: *delivery_proof,
                                                        generate: generate.clone(),
                                                        verifier: AdmittedVerifier {
                                                            concrete: VerifierConcrete::Mock(
                                                                MockIVerifierAdapterFailureMode::NoFailure,
                                                            ),
                                                            identifier: VerifierConcreteKind::Mock,
                                                        },
                                                        deployment_records: &deployment_records,
                                                        statement_version:
                                                            DELIVERY_STATEMENT_VERSION_ONE,
                                                        iterations: NonZeroU32::new(3)
                                                            .expect("three is nonzero"),
                                                    },
                                                );

                                                // Act
                                                let result = create_pairing(
                                                    &pairing_deps_for(consumer),
                                                    pairing_params_for(
                                                        *pairing_concrete,
                                                        *chain_member,
                                                    ),
                                                    CreatePairingPayload,
                                                );

                                                // Assert
                                                let Ok(CreatePairingSuccessReturn {
                                                    output:
                                                        Ok(DeliveryProofConsumerSuccessReturn {
                                                            files,
                                                            measurement,
                                                        }),
                                                }) = result
                                                else {
                                                    panic!(
                                                        "expected Ok holding Ok(DeliveryProofConsumerSuccessReturn)"
                                                    );
                                                };
                                                let mut paths = HashSet::new();
                                                for file in &files {
                                                    assert!(
                                                        paths.insert(file.path.clone()),
                                                        "no file path is named twice"
                                                    );
                                                }
                                                if *real_generate {
                                                    for tag in [
                                                        VectorKind::IdentityMapping,
                                                        VectorKind::Challenge,
                                                        VectorKind::MintProof,
                                                        VectorKind::TransferProof,
                                                    ] {
                                                        assert!(
                                                            files
                                                                .iter()
                                                                .any(|file| file.kind == Some(tag)),
                                                            "a real concrete emits the tagged file"
                                                        );
                                                    }
                                                    for file in &files {
                                                        assert!(
                                                            file.path.exists(),
                                                            "a real concrete's path exists"
                                                        );
                                                    }
                                                } else {
                                                    for file in &files {
                                                        let kind = file.kind.expect(
                                                            "mock emitted file carries a kind",
                                                        );
                                                        assert_eq!(
                                                            file.path,
                                                            std::path::PathBuf::from(kind.name())
                                                        );
                                                    }
                                                }
                                                assert_eq!(measurement.iterations.get(), 3);
                                                assert_eq!(measurement.costs.mint, expected_cost);
                                                assert_eq!(
                                                    measurement.costs.transfer,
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
    }

    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(PairingConsumerCaseParamsOverrides {
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::OperatingSystem),
                },
            )),
            ..Default::default()
        }),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner supplies the operating-system random source");
    // the_files_and_the_measurement_reach_the_caller_of_create_pairing_whole
}

/// Contract: own entry
///   `the_files_are_encoded_under_the_encoding_selection_the_consumer_holds`,
///   as an outside caller observes it — `pairing::create_pairing` over each
///   pairing named above, with a real generate concrete, and the files tagged
///   `Some(VectorKind::Challenge)` decoded through the decoder of the held
///   encoding selection → the lines of that file decode to `ChallengeVector`s
///   under the decoder of the held selection and are refused by the decoder
///   of the other encoding selection.
/// Arrange: each pairing the entry names, with a member of
///   `GENERATE_CONCRETES`, `DECLARED_CHAIN_MEMBERS` via
///   `build_chain_selection`, the mock KEM, key agreement, and delivery proof
///   selections, `verifier` the `AdmittedVerifier` form under `NoFailure`, and
///   `ENCODING_CONCRETES` (via `build_encoding_concrete`) against
///   `EncodingConcrete::Mock`, with decoders supplied by
///   `run_pairing_consumer_case`.
/// Act:     `pairing::create_pairing`, once per case.
/// Assert:  each line of the file tagged `Some(VectorKind::Challenge)`, its
///   hex after `0x` read back into bytes, decodes through `payload.decoder`
///   from `run_pairing_consumer_case` over `DecodeParams { description:
///   &description }` with `description` the `ChallengeVectorDescription`
///   built by its `try_new` unpacked irrefutably, to `ChallengeVector`s, and
///   the same bytes decoded through `payload.other_decoder` are refused.
/// Boundary: the public calls `PairingConsumer::try_new` and
///   `pairing::create_pairing` and the route the entry states.
/// Mocked:  the verifier family's mock concrete; the filesystem and the
///   operating system's generator and monotonic clock running real.
#[test]
fn the_files_are_encoded_under_the_encoding_selection_the_consumer_holds() {
    struct Case {
        encoding: EncodingConcrete,
    }

    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();

        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(Default::default());
            let deployment_records = deployment_records_for(VerifierConcreteKind::Mock);
            let declared_forms = admitted_chain_forms_of(CHAIN_FORMS_CONCRETES[0]);
            let mock_kem = admitted_kems_of(KemConcrete::Mock)[0];
            let mock_key_agreement = admitted_key_agreement_of(KeyAgreementConcrete::Mock(
                MockIKeyAgreementAdapterFailureMode::NoFailure,
            ));
            let admitted_identities = admitted_identities_of(mock_kem.scope, 2);

            for pairing_concrete in PAIRING_CONCRETES {
                for chain_member in DECLARED_CHAIN_MEMBERS {
                    let chain_selection =
                        build_chain_selection(*chain_member, ChainSelectionOverrides);
                    for generate_kind in GENERATE_CONCRETES {
                        let Ok(consumer) =
                            PairingConsumer::try_new(PairingConsumerConstructorParams {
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
                                create_hash_to_scalar: &CreateHashToScalarAdapter,
                                lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
                                create_encoding: &CreateEncodingAdapter,
                                statements: &admitted_statements,
                                identities: &admitted_identities,
                                hash_to_scalar: AdmittedHashToScalar {
                                    concrete: HashToScalarConcrete::Mock(
                                        MockIHashToScalarAdapterFailureMode::Succeeds,
                                    ),
                                },
                                encoding: AdmittedEncoding {
                                    concrete: self.encoding,
                                },
                                chain_forms: declared_forms,
                                chain: chain_selection.clone(),
                                kem: mock_kem,
                                key_agreement: mock_key_agreement,
                                delivery_proof: DeliveryProofConcrete::Mock(
                                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                                ),
                                generate: admitted_generate_of(*generate_kind),
                                verifier: AdmittedVerifier {
                                    concrete: VerifierConcrete::Mock(
                                        MockIVerifierAdapterFailureMode::NoFailure,
                                    ),
                                    identifier: VerifierConcreteKind::Mock,
                                },
                                deployment_records: &deployment_records,
                                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                                iterations: NonZeroU32::MIN,
                            });

                        // Act
                        let result = create_pairing(
                            &pairing_deps_for(consumer),
                            pairing_params_for(*pairing_concrete, *chain_member),
                            CreatePairingPayload,
                        );

                        // Assert
                        let success = result
                            .expect("the factory admits the concrete and runs the consumer")
                            .output
                            .expect("the consumer calls the factories and the chain beneath them");
                        let challenge = success
                            .files
                            .iter()
                            .find(|file| file.kind == Some(VectorKind::Challenge))
                            .expect("the emit returns the challenge file");
                        let text = std::fs::read_to_string(&challenge.path)
                            .expect("the emitted file reads");
                        let Ok(description) = ChallengeVectorDescription::try_new(
                            ChallengeVectorDescriptionConstructorParams,
                        );
                        let lines: Vec<Vec<u8>> = text
                            .lines()
                            .map(|line| {
                                let hex = line
                                    .strip_prefix("0x")
                                    .expect("a vector line carries the 0x prefix");
                                (0..hex.len())
                                    .step_by(2)
                                    .map(|index| {
                                        u8::from_str_radix(&hex[index..index + 2], 16)
                                            .expect("every written line is hex")
                                    })
                                    .collect()
                            })
                            .collect();
                        assert!(!lines.is_empty(), "the challenge file holds lines");
                        for bytes in &lines {
                            let _decoded: ChallengeVector = payload
                                .decoder
                                .decode(
                                    DecodeParams {
                                        description: &description,
                                    },
                                    bytes,
                                )
                                .expect("the held selection's decoder accepts the bytes")
                                .described;
                            assert!(
                                payload
                                    .other_decoder
                                    .decode(
                                        DecodeParams {
                                            description: &description,
                                        },
                                        bytes,
                                    )
                                    .is_err(),
                                "the other selection's decoder refuses the bytes"
                            );
                        }
                    }
                }
            }
        }
    }

    for concrete in ENCODING_CONCRETES {
        let encoding = build_encoding_concrete(*concrete, Default::default());
        run_pairing_consumer_case(
            &build_pairing_consumer_case_deps(Case { encoding }, Default::default()),
            build_pairing_consumer_case_params(PairingConsumerCaseParamsOverrides {
                random_source: Some(build_create_random_source_params(
                    CreateRandomSourceParamsOverrides {
                        kind: Some(RandomSourceKind::OperatingSystem),
                    },
                )),
                encoding: Some(CreateEncodingParams {
                    selection: encoding,
                }),
                other_encoding: Some(CreateEncodingParams {
                    selection: EncodingConcrete::Mock,
                }),
            }),
            build_pairing_consumer_case_payload(Default::default()),
        )
        .expect("the case runner supplies the decoders and random source");
    }
    // the_files_are_encoded_under_the_encoding_selection_the_consumer_holds
}

/// Contract: own entry
///   `the_deployment_record_is_read_beneath_the_verifier_members_contract_suite_and_the_curve`,
///   as an outside caller observes it — `pairing::create_pairing` reads the
///   deployment record beneath the verifier member's declared `contract_suite`
///   and the pairing's typed `PairingCurve`, returning `Ok` when present and
///   `MissingDeploymentRecord { curve }` matching `declaration.curve` under
///   counterfactual maps where the suite or curve is absent.
/// Arrange: `deployment_records` keyed by typed `ContractSuiteIdentifier` and
///   `PairingCurve` (`declaration.curve`) holding the record beneath the
///   verifier declaration's `contract_suite` and `declaration.curve`; then, as
///   counterfactuals, an empty outer map and a suite map holding only the other
///   real `PairingCurve` (`Bls12381` against `Bn254` and `Bn254` against
///   `Bls12381`), with the mock selections elsewhere and `verifier` the
///   `AdmittedVerifier` form under `RpcRefused` for each counterfactual.
/// Act:     `pairing::create_pairing`, once per case.
/// Assert:  the output under the declared suite holds `Ok`, and under each
///   counterfactual destructures `Ok(CreatePairingSuccessReturn { output:
///   Err(PairingConsumerErrorReturn::EncodingConsumer(EncodingConsumerErrorReturn::ChainFormsConsumer(ChainFormsConsumerErrorReturn::ChainConsumer(ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve }))))))) })`
///   and asserts `curve` equals the pairing's typed `PairingCurve`
///   (`declaration.curve`) by `assert_eq!`.
/// Boundary: the public calls `PairingConsumer::try_new` and
///   `pairing::create_pairing` and the route `run_pairing_consumer_case`,
///   `create_pairing`, `lookup_pairing_declaration`,
///   `admit_pairing_composition`, `consume_pairing`, `create_hash_to_scalar`,
///   `lookup_hash_to_scalar_declaration`, `consume_hash_to_scalar`,
///   `lookup_verifier_declaration`, `create_encoding`,
///   `lookup_encoding_declaration`, and the emission route beneath it.
/// Mocked:  the families' mock concretes the case selects.
#[test]
fn the_deployment_record_is_read_beneath_the_verifier_members_contract_suite_and_the_curve() {
    struct Case;

    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();

        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(Default::default());
            let mock_forms = admitted_chain_forms_of(ChainFormsConcrete::Mock);
            let mock_kem = admitted_kems_of(KemConcrete::Mock)[0];
            let mock_key_agreement = admitted_key_agreement_of(KeyAgreementConcrete::Mock(
                MockIKeyAgreementAdapterFailureMode::NoFailure,
            ));
            let admitted_identities = admitted_identities_of(mock_kem.scope, 2);
            let chain_member = DECLARED_CHAIN_MEMBERS[0];
            let chain_selection = build_chain_selection(chain_member, ChainSelectionOverrides);
            let pairing_cases: Vec<PairingConcrete> = PAIRING_CONCRETES
                .iter()
                .copied()
                .chain(core::iter::once(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )))
                .collect();
            let verifier_identifiers: Vec<VerifierConcreteKind> = VERIFIER_CONCRETES
                .iter()
                .copied()
                .chain(core::iter::once(VerifierConcreteKind::Mock))
                .collect();

            for verifier_identifier in &verifier_identifiers {
                let Ok(verifier_looked_up) = lookup_verifier_declaration(
                    &LookupVerifierDeclarationDeps,
                    LookupVerifierDeclarationParams {
                        identifier: *verifier_identifier,
                    },
                    LookupVerifierDeclarationPayload,
                );
                let suite = verifier_looked_up.declaration.contract_suite;
                for pairing_concrete in &pairing_cases {
                    let declaration = pairing_declaration_of(*pairing_concrete);
                    let other_curve = match declaration.curve {
                        PairingCurve::Bn254 => PairingCurve::Bls12381,
                        PairingCurve::Bls12381 => PairingCurve::Bn254,
                    };
                    let present_records: AdmittedDeploymentRecords = BTreeMap::from([(
                        suite,
                        BTreeMap::from([(
                            declaration.curve,
                            CanonicalFieldValue::FixedBytes20([0x22; 20]),
                        )]),
                    )]);
                    let empty_outer_records: AdmittedDeploymentRecords = BTreeMap::new();
                    let other_curve_records: AdmittedDeploymentRecords = BTreeMap::from([(
                        suite,
                        BTreeMap::from([(
                            other_curve,
                            CanonicalFieldValue::FixedBytes20([0x22; 20]),
                        )]),
                    )]);
                    let cases = [
                        (
                            &present_records,
                            MockIVerifierAdapterFailureMode::NoFailure,
                            true,
                        ),
                        (
                            &empty_outer_records,
                            MockIVerifierAdapterFailureMode::RpcRefused,
                            false,
                        ),
                        (
                            &other_curve_records,
                            MockIVerifierAdapterFailureMode::RpcRefused,
                            false,
                        ),
                    ];
                    for (records, failure_mode, expect_ok) in cases {
                        let Ok(consumer) =
                            PairingConsumer::try_new(PairingConsumerConstructorParams {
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
                                create_hash_to_scalar: &CreateHashToScalarAdapter,
                                lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
                                create_encoding: &CreateEncodingAdapter,
                                statements: &admitted_statements,
                                identities: &admitted_identities,
                                hash_to_scalar: AdmittedHashToScalar {
                                    concrete: HashToScalarConcrete::Mock(
                                        MockIHashToScalarAdapterFailureMode::Succeeds,
                                    ),
                                },
                                encoding: AdmittedEncoding {
                                    concrete: EncodingConcrete::Mock,
                                },
                                chain_forms: mock_forms,
                                chain: chain_selection.clone(),
                                kem: mock_kem,
                                key_agreement: mock_key_agreement,
                                delivery_proof: DeliveryProofConcrete::Mock(
                                    MockIDeliveryProofAdapterFailureMode::NoFailure,
                                ),
                                generate: mock_admitted_generate(),
                                verifier: AdmittedVerifier {
                                    concrete: VerifierConcrete::Mock(failure_mode),
                                    identifier: *verifier_identifier,
                                },
                                deployment_records: records,
                                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                                iterations: NonZeroU32::MIN,
                            });

                        // Act
                        let result = create_pairing(
                            &pairing_deps_for(consumer),
                            pairing_params_for(*pairing_concrete, chain_member),
                            CreatePairingPayload,
                        );

                        // Assert
                        if expect_ok {
                            assert!(matches!(
                                result,
                                Ok(CreatePairingSuccessReturn {
                                    output: Ok(DeliveryProofConsumerSuccessReturn { .. })
                                })
                            ));
                        } else {
                            let Ok(CreatePairingSuccessReturn {
                                output:
                                    Err(PairingConsumerErrorReturn::EncodingConsumer(
                                        EncodingConsumerErrorReturn::ChainFormsConsumer(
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
                                        ),
                                    )),
                            }) = result
                            else {
                                panic!(
                                    "expected MissingDeploymentRecord refusal for missing suite/curve record"
                                );
                            };
                            assert_eq!(curve, declaration.curve);
                        }
                    }
                }
            }
        }
    }

    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(PairingConsumerCaseParamsOverrides {
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::OperatingSystem),
                },
            )),
            ..Default::default()
        }),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner supplies the operating-system random source");
    // the_deployment_record_is_read_beneath_the_verifier_members_contract_suite_and_the_curve
}

/// Contract: carried entry
///   `the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold`
///   of `harness-crypto/run/encoding_consumer`, as an outside caller
///   observes it through this consumer — the statements and identities this
///   consumer holds reach the encoding consumer it constructs, and through
///   it the files, as records.
/// Arrange: for counts of one and three across `KEM_CONCRETES` and looked-up
///   scopes, an `AdmittedIdentities` whose `mapping` holds that many
///   identities of the scope's variant, `AdmittedStatements` with
///   `MintPurpose::Replacement` and `TransferPurpose::Grant`, and a real
///   generate concrete across `GENERATE_CONCRETES`, `DECLARED_CHAIN_MEMBERS`,
///   and `PAIRING_CONCRETES`, with `payload.random` and `payload.decoder`
///   supplied through `run_pairing_consumer_case`.
/// Act:     `pairing::create_pairing`, once per case.
/// Assert:  the `Some(VectorKind::IdentityMapping)` file holds that many
///   lines and the lines of `Some(VectorKind::Challenge)` decode through
///   `payload.decoder` with `DecodeParams` to `ChallengeVector`s with
///   `purpose` `4` as often as `3` (positive) and never `1` or `2`.
/// Boundary: the public calls `PairingConsumer::try_new` and
///   `pairing::create_pairing` and the route the entry states.
/// Mocked:  the verifier family's mock concrete.
#[test]
fn the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold()
 {
    struct Case {
        encoding: EncodingConcrete,
    }

    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();

        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                mint_purpose: Some(MintPurpose::Replacement),
                transfer_purpose: Some(TransferPurpose::Grant),
                ..Default::default()
            });
            let deployment_records = deployment_records_for(VerifierConcreteKind::Mock);
            let declared_forms = admitted_chain_forms_of(CHAIN_FORMS_CONCRETES[0]);
            let declared_key_agreement = admitted_key_agreement_of(KEY_AGREEMENT_CONCRETES[0]);
            let declared_delivery_proof =
                build_delivery_proof_concrete(DELIVERY_PROOF_CONCRETES[0], Default::default());
            let kem_cases: Vec<AdmittedKem> = KEM_CONCRETES
                .iter()
                .copied()
                .flat_map(admitted_kems_of)
                .collect();

            for kem in &kem_cases {
                for count in [1usize, 3usize] {
                    let admitted_identities = admitted_identities_of(kem.scope, count);
                    for chain_member in DECLARED_CHAIN_MEMBERS {
                        let chain_selection =
                            build_chain_selection(*chain_member, ChainSelectionOverrides);
                        for pairing_concrete in PAIRING_CONCRETES {
                            for kind in GENERATE_CONCRETES {
                                let Ok(consumer) =
                                    PairingConsumer::try_new(PairingConsumerConstructorParams {
                                        random: payload.random,
                                        mint_adapter: &MintAdapter,
                                        transfer_adapter: &TransferAdapter,
                                        measure: &MeasureAdapter,
                                        lookup_generate_declaration:
                                            &LookupGenerateDeclarationAdapter,
                                        admit_verifier_composition:
                                            &AdmitVerifierCompositionAdapter,
                                        admit_generate_composition:
                                            &AdmitGenerateCompositionAdapter,
                                        create_generate: &CreateGenerateAdapter,
                                        create_verifier: &CreateVerifierAdapter,
                                        lookup_envelope_declaration:
                                            &LookupEnvelopeDeclarationAdapter,
                                        create_delivery_proof: &CreateDeliveryProofAdapter,
                                        create_key_agreement: &CreateKeyAgreementAdapter,
                                        admit_contexts: &AdmitContextsAdapter,
                                        create_kem: &CreateKemAdapter,
                                        create_chain: &CreateChainAdapter,
                                        create_chain_forms: &CreateChainFormsAdapter,
                                        create_hash_to_scalar: &CreateHashToScalarAdapter,
                                        lookup_verifier_declaration:
                                            &LookupVerifierDeclarationAdapter,
                                        create_encoding: &CreateEncodingAdapter,
                                        statements: &admitted_statements,
                                        identities: &admitted_identities,
                                        hash_to_scalar: AdmittedHashToScalar {
                                            concrete: HashToScalarConcrete::Mock(
                                                MockIHashToScalarAdapterFailureMode::Succeeds,
                                            ),
                                        },
                                        encoding: AdmittedEncoding {
                                            concrete: self.encoding,
                                        },
                                        chain_forms: declared_forms,
                                        chain: chain_selection.clone(),
                                        kem: *kem,
                                        key_agreement: declared_key_agreement,
                                        delivery_proof: declared_delivery_proof,
                                        generate: admitted_generate_of(*kind),
                                        verifier: AdmittedVerifier {
                                            concrete: VerifierConcrete::Mock(
                                                MockIVerifierAdapterFailureMode::NoFailure,
                                            ),
                                            identifier: VerifierConcreteKind::Mock,
                                        },
                                        deployment_records: &deployment_records,
                                        statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                                        iterations: NonZeroU32::MIN,
                                    });

                                // Act
                                let result = create_pairing(
                                    &pairing_deps_for(consumer),
                                    pairing_params_for(*pairing_concrete, *chain_member),
                                    CreatePairingPayload,
                                );

                                // Assert
                                let success = result
                                    .expect("the factory admits the concrete and runs the consumer")
                                    .output
                                    .expect(
                                        "the consumer calls the factories and the chain beneath them",
                                    );
                                let mapping = success
                                    .files
                                    .iter()
                                    .find(|file| file.kind == Some(VectorKind::IdentityMapping))
                                    .expect("the emit returns the identity-mapping file");
                                let text = std::fs::read_to_string(&mapping.path)
                                    .expect("the emitted file reads");
                                assert_eq!(text.lines().count(), count);
                                let challenge = success
                                    .files
                                    .iter()
                                    .find(|file| file.kind == Some(VectorKind::Challenge))
                                    .expect("the emit returns the challenge file");
                                let text = std::fs::read_to_string(&challenge.path)
                                    .expect("the emitted file reads");
                                let Ok(description) = ChallengeVectorDescription::try_new(
                                    ChallengeVectorDescriptionConstructorParams,
                                );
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
                                        let decoded: ChallengeVector = payload
                                            .decoder
                                            .decode(
                                                DecodeParams {
                                                    description: &description,
                                                },
                                                &bytes,
                                            )
                                            .expect("each line decodes")
                                            .described;
                                        decoded.purpose
                                    })
                                    .collect();
                                let replacements =
                                    purposes.iter().filter(|purpose| **purpose == 4).count();
                                let grants =
                                    purposes.iter().filter(|purpose| **purpose == 3).count();
                                assert_eq!(replacements, grants);
                                assert!(replacements > 0);
                                assert!(
                                    purposes
                                        .iter()
                                        .all(|purpose| *purpose != 1 && *purpose != 2)
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let encoding = build_encoding_concrete(ENCODING_CONCRETES[0], Default::default());
    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case { encoding }, Default::default()),
        build_pairing_consumer_case_params(PairingConsumerCaseParamsOverrides {
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::OperatingSystem),
                },
            )),
            encoding: Some(CreateEncodingParams {
                selection: encoding,
            }),
            ..Default::default()
        }),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner supplies the decoder and random source");
    // the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
}

/// Contract: carried entry
///   `a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds`
///   of `harness-crypto/run/encoding_consumer`, as an outside caller
///   observes it through this consumer — `consume_pairing` passes the held
///   per-kind configuration to the encoding consumer it constructs, so the
///   file tagged `Some(VectorKind::Possession)` holds the configured count
///   of lines.
/// Arrange: the generate selection over `GENERATE_CONCRETES` via
///   `build_generate_concrete`, reversed `build_generate_kind_configurations`,
///   `VectorKind::Possession`'s count overridden via
///   `build_vector_kind_configuration`, `build_vector_kind_quantities`, and a
///   distinct `build_vector_count`, and `verifier` under `NoFailure`, over
///   `DECLARED_CHAIN_MEMBERS` and every member of `PAIRING_CONCRETES`, with
///   `payload.random` supplied through `run_pairing_consumer_case`.
/// Act:     `pairing::create_pairing`, once per case.
/// Assert:  the `Some(VectorKind::Possession)` file read by
///   `std::fs::read_to_string` has line count `usize::try_from(count.get())`.
/// Boundary: the public calls `PairingConsumer::try_new` and
///   `pairing::create_pairing` and the route the entry states.
/// Mocked:  the verifier family's mock concrete.
#[test]
fn a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds() {
    struct Case;

    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();

        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(Default::default());
            let deployment_records = deployment_records_for(VerifierConcreteKind::Mock);
            let declared_encoding = AdmittedEncoding {
                concrete: build_encoding_concrete(ENCODING_CONCRETES[0], Default::default()),
            };
            let declared_forms = admitted_chain_forms_of(CHAIN_FORMS_CONCRETES[0]);
            let declared_kem = admitted_kems_of(KEM_CONCRETES[0])[0];
            let declared_key_agreement = admitted_key_agreement_of(KEY_AGREEMENT_CONCRETES[0]);
            let declared_delivery_proof =
                build_delivery_proof_concrete(DELIVERY_PROOF_CONCRETES[0], Default::default());
            let admitted_identities = admitted_identities_of(declared_kem.scope, 2);

            for kind in GENERATE_CONCRETES {
                let mut kinds: Vec<VectorKindConfiguration> =
                    build_generate_kind_configurations(*kind, GenerateKindConfigurationsOverrides);
                kinds.reverse();
                let expected: u32 = kinds
                    .iter()
                    .filter_map(|configuration| {
                        configuration.quantities.count.map(|count| count.get())
                    })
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
                                        message_length: Some(
                                            configuration.quantities.message_length,
                                        ),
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
                for chain_member in DECLARED_CHAIN_MEMBERS {
                    let chain_selection =
                        build_chain_selection(*chain_member, ChainSelectionOverrides);
                    for pairing_concrete in PAIRING_CONCRETES {
                        let Ok(consumer) =
                            PairingConsumer::try_new(PairingConsumerConstructorParams {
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
                                create_hash_to_scalar: &CreateHashToScalarAdapter,
                                lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
                                create_encoding: &CreateEncodingAdapter,
                                statements: &admitted_statements,
                                identities: &admitted_identities,
                                hash_to_scalar: AdmittedHashToScalar {
                                    concrete: HashToScalarConcrete::Mock(
                                        MockIHashToScalarAdapterFailureMode::Succeeds,
                                    ),
                                },
                                encoding: declared_encoding,
                                chain_forms: declared_forms,
                                chain: chain_selection.clone(),
                                kem: declared_kem,
                                key_agreement: declared_key_agreement,
                                delivery_proof: declared_delivery_proof,
                                generate: generate.clone(),
                                verifier: AdmittedVerifier {
                                    concrete: VerifierConcrete::Mock(
                                        MockIVerifierAdapterFailureMode::NoFailure,
                                    ),
                                    identifier: VerifierConcreteKind::Mock,
                                },
                                deployment_records: &deployment_records,
                                statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                                iterations: NonZeroU32::MIN,
                            });

                        // Act
                        let result = create_pairing(
                            &pairing_deps_for(consumer),
                            pairing_params_for(*pairing_concrete, *chain_member),
                            CreatePairingPayload,
                        );

                        // Assert
                        let success = result
                            .expect("the factory admits the concrete and runs the consumer")
                            .output
                            .expect("the consumer calls the factories and the chain beneath them");
                        let file = success
                            .files
                            .iter()
                            .find(|file| file.kind == Some(VectorKind::Possession))
                            .expect("the emit returns the possession file");
                        let text =
                            std::fs::read_to_string(&file.path).expect("the emitted file reads");
                        assert_eq!(
                            text.lines().count(),
                            usize::try_from(count.get())
                                .expect("the configured count fits in usize")
                        );
                    }
                }
            }
        }
    }

    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(PairingConsumerCaseParamsOverrides {
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::OperatingSystem),
                },
            )),
            ..Default::default()
        }),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner supplies the operating-system random source");
    // a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
}

/// Contract: carried entry `a_hash_to_scalar_refusal_reaches_the_caller_whole`
///   of `harness-crypto/run/encoding_consumer`, as an outside caller observes
///   it through this consumer — the hash-to-scalar adapter the downstream
///   mint step uses is the adapter this consumer obtained through
///   `create_hash_to_scalar` under the held selection, so the refusal
///   reaches the caller of `pairing::create_pairing` inside
///   `PairingConsumerErrorReturn::EncodingConsumer`, unconverted.
/// Arrange: `AdmittedHashToScalar { concrete: HashToScalarConcrete::Mock(
///   MockIHashToScalarAdapterFailureMode::SamplingRefused) }` against
///   `HASH_TO_SCALAR_CONCRETES` counterfactuals over `KEM_CONCRETES` with
///   looked-up scopes, `DECLARED_CHAIN_MEMBERS`, `PAIRING_CONCRETES`, and the
///   mock generate selection, with `payload.random` supplied through
///   `run_pairing_consumer_case`.
/// Act:     `pairing::create_pairing`, once per case.
/// Assert:  under `SamplingRefused`, destructures
///   `Ok(CreatePairingSuccessReturn { output: Err(PairingConsumerErrorReturn::EncodingConsumer(EncodingConsumerErrorReturn::ChainFormsConsumer(ChainFormsConsumerErrorReturn::ChainConsumer(ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::HashToScalar(error)))))))))))) })`
///   (entitlement) or `MintErrorReturn::KemSetup(SetupErrorReturn::HashToScalar(error))`
///   (asset) and compares `error` by `assert_eq!` against
///   `HashToScalarErrorReturn::Sampling(SampleUniformScalarErrorReturn::WrongLength { expected: 64, actual: 0 })`;
///   under `HASH_TO_SCALAR_CONCRETES`, the output holds `Ok`.
/// Boundary: the public calls `PairingConsumer::try_new` and
///   `pairing::create_pairing` and the route the entry states.
/// Mocked:  the hash-to-scalar mock concrete.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    struct Case;

    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();

        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(Default::default());
            let deployment_records = deployment_records_for(VerifierConcreteKind::Mock);
            let mock_forms = admitted_chain_forms_of(ChainFormsConcrete::Mock);
            let mock_key_agreement = admitted_key_agreement_of(KeyAgreementConcrete::Mock(
                MockIKeyAgreementAdapterFailureMode::NoFailure,
            ));
            let kem_cases: Vec<AdmittedKem> = KEM_CONCRETES
                .iter()
                .copied()
                .flat_map(admitted_kems_of)
                .collect();
            let hash_to_scalar_cases: Vec<(AdmittedHashToScalar, bool)> = core::iter::once((
                AdmittedHashToScalar {
                    concrete: HashToScalarConcrete::Mock(
                        MockIHashToScalarAdapterFailureMode::SamplingRefused,
                    ),
                },
                true,
            ))
            .chain(HASH_TO_SCALAR_CONCRETES.iter().map(|concrete| {
                (
                    AdmittedHashToScalar {
                        concrete: build_hash_to_scalar_concrete(*concrete, Default::default()),
                    },
                    false,
                )
            }))
            .collect();

            for (hash_to_scalar, is_refused) in &hash_to_scalar_cases {
                for chain_member in DECLARED_CHAIN_MEMBERS {
                    let chain_selection =
                        build_chain_selection(*chain_member, ChainSelectionOverrides);
                    for pairing_concrete in PAIRING_CONCRETES {
                        for kem in &kem_cases {
                            let admitted_identities = admitted_identities_of(kem.scope, 2);
                            let Ok(consumer) =
                                PairingConsumer::try_new(PairingConsumerConstructorParams {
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
                                    create_hash_to_scalar: &CreateHashToScalarAdapter,
                                    lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
                                    create_encoding: &CreateEncodingAdapter,
                                    statements: &admitted_statements,
                                    identities: &admitted_identities,
                                    hash_to_scalar: *hash_to_scalar,
                                    encoding: AdmittedEncoding {
                                        concrete: EncodingConcrete::Mock,
                                    },
                                    chain_forms: mock_forms,
                                    chain: chain_selection.clone(),
                                    kem: *kem,
                                    key_agreement: mock_key_agreement,
                                    delivery_proof: DeliveryProofConcrete::Mock(
                                        MockIDeliveryProofAdapterFailureMode::NoFailure,
                                    ),
                                    generate: mock_admitted_generate(),
                                    verifier: AdmittedVerifier {
                                        concrete: VerifierConcrete::Mock(
                                            MockIVerifierAdapterFailureMode::NoFailure,
                                        ),
                                        identifier: VerifierConcreteKind::Mock,
                                    },
                                    deployment_records: &deployment_records,
                                    statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                                    iterations: NonZeroU32::MIN,
                                });

                            // Act
                            let result = create_pairing(
                                &pairing_deps_for(consumer),
                                pairing_params_for(*pairing_concrete, *chain_member),
                                CreatePairingPayload,
                            );

                            // Assert
                            if !is_refused {
                                assert!(matches!(
                                    result,
                                    Ok(CreatePairingSuccessReturn {
                                        output: Ok(DeliveryProofConsumerSuccessReturn { .. })
                                    })
                                ));
                                continue;
                            }
                            let expected_error = HashToScalarErrorReturn::Sampling(
                                SampleUniformScalarErrorReturn::WrongLength {
                                    expected: 64,
                                    actual: 0,
                                },
                            );
                            match kem.scope {
                                IdentityScope::Entitlement => {
                                    let Ok(CreatePairingSuccessReturn {
                                        output:
                                            Err(PairingConsumerErrorReturn::EncodingConsumer(
                                                EncodingConsumerErrorReturn::ChainFormsConsumer(
                                                    ChainFormsConsumerErrorReturn::ChainConsumer(
                                                        ChainConsumerErrorReturn::KemConsumer(
                                                            KemConsumerErrorReturn::KeyAgreementConsumer(
                                                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                                    DeliveryProofConsumerErrorReturn::Measure(
                                                                        MeasureErrorReturn::Mint(
                                                                            MintErrorReturn::KemDerivation(
                                                                                DeriveIdentityErrorReturn::HashToScalar(error),
                                                                            ),
                                                                        ),
                                                                    ),
                                                                ),
                                                            ),
                                                        ),
                                                    ),
                                                ),
                                            )),
                                    }) = result
                                    else {
                                        panic!("expected KemDerivation HashToScalar refusal");
                                    };
                                    assert_eq!(error, expected_error);
                                }
                                IdentityScope::Asset => {
                                    let Ok(CreatePairingSuccessReturn {
                                        output:
                                            Err(PairingConsumerErrorReturn::EncodingConsumer(
                                                EncodingConsumerErrorReturn::ChainFormsConsumer(
                                                    ChainFormsConsumerErrorReturn::ChainConsumer(
                                                        ChainConsumerErrorReturn::KemConsumer(
                                                            KemConsumerErrorReturn::KeyAgreementConsumer(
                                                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                                    DeliveryProofConsumerErrorReturn::Measure(
                                                                        MeasureErrorReturn::Mint(
                                                                            MintErrorReturn::KemSetup(
                                                                                SetupErrorReturn::HashToScalar(error),
                                                                            ),
                                                                        ),
                                                                    ),
                                                                ),
                                                            ),
                                                        ),
                                                    ),
                                                ),
                                            )),
                                    }) = result
                                    else {
                                        panic!("expected KemSetup HashToScalar refusal");
                                    };
                                    assert_eq!(error, expected_error);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(PairingConsumerCaseParamsOverrides {
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::OperatingSystem),
                },
            )),
            ..Default::default()
        }),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner supplies the operating-system random source");
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract: carried entry `a_nonce_draw_refusal_reaches_the_caller_whole` of
///   `harness-crypto/run/encoding_consumer`, as an outside caller observes it
///   through this consumer — the nonce draw's refusal reaches the caller of
///   `pairing::create_pairing` inside
///   `PairingConsumerErrorReturn::EncodingConsumer`, unconverted.
/// Arrange: `DeliveryProofConcrete::Mock(
///   MockIDeliveryProofAdapterFailureMode::NonceDrawRefused)` against
///   `DELIVERY_PROOF_CONCRETES` counterfactuals over `KEM_CONCRETES` with
///   looked-up scopes, `DECLARED_CHAIN_MEMBERS`, `PAIRING_CONCRETES`, and the
///   mock generate selection, with `payload.random` supplied through
///   `run_pairing_consumer_case`.
/// Act:     `pairing::create_pairing`, once per case.
/// Assert:  under `NonceDrawRefused`, destructures
///   `Ok(CreatePairingSuccessReturn { output: Err(PairingConsumerErrorReturn::EncodingConsumer(EncodingConsumerErrorReturn::ChainFormsConsumer(ChainFormsConsumerErrorReturn::ChainConsumer(ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(error))))))))))) })`
///   and asserts `error == ProveMintErrorReturn::Mock(
///   MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)` by
///   `assert_eq!`; under `DELIVERY_PROOF_CONCRETES`, the output holds `Ok`.
/// Boundary: the public calls `PairingConsumer::try_new` and
///   `pairing::create_pairing` and the route the entry states.
/// Mocked:  the delivery-proof mock concrete.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    struct Case;

    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();

        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(Default::default());
            let deployment_records = deployment_records_for(VerifierConcreteKind::Mock);
            let mock_forms = admitted_chain_forms_of(ChainFormsConcrete::Mock);
            let mock_key_agreement = admitted_key_agreement_of(KeyAgreementConcrete::Mock(
                MockIKeyAgreementAdapterFailureMode::NoFailure,
            ));
            let kem_cases: Vec<AdmittedKem> = KEM_CONCRETES
                .iter()
                .copied()
                .flat_map(admitted_kems_of)
                .collect();
            let delivery_proof_cases: Vec<(DeliveryProofConcrete, bool)> = core::iter::once((
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NonceDrawRefused),
                true,
            ))
            .chain(DELIVERY_PROOF_CONCRETES.iter().map(|concrete| {
                (
                    build_delivery_proof_concrete(*concrete, Default::default()),
                    false,
                )
            }))
            .collect();

            for (delivery_proof, is_refused) in &delivery_proof_cases {
                for chain_member in DECLARED_CHAIN_MEMBERS {
                    let chain_selection =
                        build_chain_selection(*chain_member, ChainSelectionOverrides);
                    for pairing_concrete in PAIRING_CONCRETES {
                        for kem in &kem_cases {
                            let admitted_identities = admitted_identities_of(kem.scope, 2);
                            let Ok(consumer) =
                                PairingConsumer::try_new(PairingConsumerConstructorParams {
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
                                    create_hash_to_scalar: &CreateHashToScalarAdapter,
                                    lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
                                    create_encoding: &CreateEncodingAdapter,
                                    statements: &admitted_statements,
                                    identities: &admitted_identities,
                                    hash_to_scalar: AdmittedHashToScalar {
                                        concrete: HashToScalarConcrete::Mock(
                                            MockIHashToScalarAdapterFailureMode::Succeeds,
                                        ),
                                    },
                                    encoding: AdmittedEncoding {
                                        concrete: EncodingConcrete::Mock,
                                    },
                                    chain_forms: mock_forms,
                                    chain: chain_selection.clone(),
                                    kem: *kem,
                                    key_agreement: mock_key_agreement,
                                    delivery_proof: *delivery_proof,
                                    generate: mock_admitted_generate(),
                                    verifier: AdmittedVerifier {
                                        concrete: VerifierConcrete::Mock(
                                            MockIVerifierAdapterFailureMode::NoFailure,
                                        ),
                                        identifier: VerifierConcreteKind::Mock,
                                    },
                                    deployment_records: &deployment_records,
                                    statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                                    iterations: NonZeroU32::MIN,
                                });

                            // Act
                            let result = create_pairing(
                                &pairing_deps_for(consumer),
                                pairing_params_for(*pairing_concrete, *chain_member),
                                CreatePairingPayload,
                            );

                            // Assert
                            if !is_refused {
                                assert!(matches!(
                                    result,
                                    Ok(CreatePairingSuccessReturn {
                                        output: Ok(DeliveryProofConsumerSuccessReturn { .. })
                                    })
                                ));
                                continue;
                            }
                            let Ok(CreatePairingSuccessReturn {
                                output:
                                    Err(PairingConsumerErrorReturn::EncodingConsumer(
                                        EncodingConsumerErrorReturn::ChainFormsConsumer(
                                            ChainFormsConsumerErrorReturn::ChainConsumer(
                                                ChainConsumerErrorReturn::KemConsumer(
                                                    KemConsumerErrorReturn::KeyAgreementConsumer(
                                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                            DeliveryProofConsumerErrorReturn::Measure(
                                                                MeasureErrorReturn::Mint(
                                                                    MintErrorReturn::DeliveryProof(error),
                                                                ),
                                                            ),
                                                        ),
                                                    ),
                                                ),
                                            ),
                                        ),
                                    )),
                            }) = result
                            else {
                                panic!("expected DeliveryProof NonceDrawRefused refusal");
                            };
                            assert_eq!(
                                error,
                                ProveMintErrorReturn::Mock(
                                    MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused,
                                )
                            );
                        }
                    }
                }
            }
        }
    }

    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(PairingConsumerCaseParamsOverrides {
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::OperatingSystem),
                },
            )),
            ..Default::default()
        }),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner supplies the operating-system random source");
    // a_nonce_draw_refusal_reaches_the_caller_whole
}

/// Contract: carried entry
///   `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission`
///   of `harness-crypto/run/encoding_consumer`, as an outside caller observes
///   it through this consumer — when `deployment_records` carries no record
///   beneath the verifier member's `contract_suite` and the pairing's typed
///   `PairingCurve`, `pairing::create_pairing` emits files first and then
///   returns `MissingDeploymentRecord { curve }` naming the pairing's curve.
/// Arrange: `deployment_records` with an empty outer map and a suite map
///   holding only the other real `PairingCurve`, generate over
///   `GENERATE_CONCRETES` and mock `AdmittedGenerate`, and `verifier`
///   `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::RpcRefused), identifier:
///   VerifierConcreteKind::Mock }`, over `DECLARED_CHAIN_MEMBERS` and every
///   member of `PAIRING_CONCRETES`, with `payload.random` supplied through
///   `run_pairing_consumer_case`.
/// Act:     `pairing::create_pairing`, once per case.
/// Assert:  destructures `Ok(CreatePairingSuccessReturn { output:
///   Err(PairingConsumerErrorReturn::EncodingConsumer(EncodingConsumerErrorReturn::ChainFormsConsumer(ChainFormsConsumerErrorReturn::ChainConsumer(ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve }))))))) })`
///   with `curve == declaration.curve` (`PairingCurve`) by `assert_eq!`, and
///   each file a real generate concrete emitted exists on disk.
/// Boundary: the public calls `PairingConsumer::try_new` and
///   `pairing::create_pairing` and the route the entry states.
/// Mocked:  the generate and verifier mock concretes under their failure modes.
#[test]
fn a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission() {
    struct Case;

    impl IPairingConsumerCaseConsumer for Case {
        type Output = ();

        fn consume_pairing_consumer_case<
            R: IRandomSourceAdapter,
            D1: IDecoderAdapter,
            D2: IDecoderAdapter,
        >(
            &self,
            _params: ConsumePairingConsumerCaseParams,
            payload: ConsumePairingConsumerCasePayload<'_, R, D1, D2>,
        ) -> Self::Output {
            // Arrange
            let admitted_statements = build_admitted_statements(Default::default());
            let Ok(verifier_looked_up) = lookup_verifier_declaration(
                &LookupVerifierDeclarationDeps,
                LookupVerifierDeclarationParams {
                    identifier: VerifierConcreteKind::Mock,
                },
                LookupVerifierDeclarationPayload,
            );
            let suite = verifier_looked_up.declaration.contract_suite;
            let declared_encoding = AdmittedEncoding {
                concrete: build_encoding_concrete(ENCODING_CONCRETES[0], Default::default()),
            };
            let declared_forms = admitted_chain_forms_of(CHAIN_FORMS_CONCRETES[0]);
            let mock_forms = admitted_chain_forms_of(ChainFormsConcrete::Mock);
            let declared_kem = admitted_kems_of(KEM_CONCRETES[0])[0];
            let declared_key_agreement = admitted_key_agreement_of(KEY_AGREEMENT_CONCRETES[0]);
            let declared_delivery_proof =
                build_delivery_proof_concrete(DELIVERY_PROOF_CONCRETES[0], Default::default());
            let admitted_identities = admitted_identities_of(declared_kem.scope, 2);
            let generate_cases: Vec<(
                AdmittedGenerate,
                AdmittedEncoding,
                AdmittedChainForms,
                bool,
            )> = GENERATE_CONCRETES
                .iter()
                .map(|kind| {
                    (
                        admitted_generate_of(*kind),
                        declared_encoding,
                        declared_forms,
                        true,
                    )
                })
                .chain(core::iter::once((
                    mock_admitted_generate(),
                    AdmittedEncoding {
                        concrete: EncodingConcrete::Mock,
                    },
                    mock_forms,
                    false,
                )))
                .collect();

            for (generate, encoding, forms, real_generate) in &generate_cases {
                for chain_member in DECLARED_CHAIN_MEMBERS {
                    let chain_selection =
                        build_chain_selection(*chain_member, ChainSelectionOverrides);
                    for pairing_concrete in PAIRING_CONCRETES {
                        let declaration = pairing_declaration_of(*pairing_concrete);
                        let other_curve = match declaration.curve {
                            PairingCurve::Bn254 => PairingCurve::Bls12381,
                            PairingCurve::Bls12381 => PairingCurve::Bn254,
                        };
                        let present_records: AdmittedDeploymentRecords = BTreeMap::from([(
                            suite,
                            BTreeMap::from([(
                                declaration.curve,
                                CanonicalFieldValue::FixedBytes20([0x22; 20]),
                            )]),
                        )]);
                        let emitted_paths: Vec<std::path::PathBuf> = if *real_generate {
                            let Ok(probe_consumer) =
                                PairingConsumer::try_new(PairingConsumerConstructorParams {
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
                                    create_hash_to_scalar: &CreateHashToScalarAdapter,
                                    lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
                                    create_encoding: &CreateEncodingAdapter,
                                    statements: &admitted_statements,
                                    identities: &admitted_identities,
                                    hash_to_scalar: AdmittedHashToScalar {
                                        concrete: HashToScalarConcrete::Mock(
                                            MockIHashToScalarAdapterFailureMode::Succeeds,
                                        ),
                                    },
                                    encoding: *encoding,
                                    chain_forms: *forms,
                                    chain: chain_selection.clone(),
                                    kem: declared_kem,
                                    key_agreement: declared_key_agreement,
                                    delivery_proof: declared_delivery_proof,
                                    generate: generate.clone(),
                                    verifier: AdmittedVerifier {
                                        concrete: VerifierConcrete::Mock(
                                            MockIVerifierAdapterFailureMode::NoFailure,
                                        ),
                                        identifier: VerifierConcreteKind::Mock,
                                    },
                                    deployment_records: &present_records,
                                    statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                                    iterations: NonZeroU32::MIN,
                                });
                            create_pairing(
                                &pairing_deps_for(probe_consumer),
                                pairing_params_for(*pairing_concrete, *chain_member),
                                CreatePairingPayload,
                            )
                            .expect("the probe factory admits the concrete")
                            .output
                            .expect("the probe emits and measures")
                            .files
                            .into_iter()
                            .map(|file| file.path)
                            .collect()
                        } else {
                            Vec::new()
                        };
                        let empty_outer_records: AdmittedDeploymentRecords = BTreeMap::new();
                        let other_curve_records: AdmittedDeploymentRecords = BTreeMap::from([(
                            suite,
                            BTreeMap::from([(
                                other_curve,
                                CanonicalFieldValue::FixedBytes20([0x22; 20]),
                            )]),
                        )]);
                        for records in [&empty_outer_records, &other_curve_records] {
                            for path in &emitted_paths {
                                if path.exists() {
                                    std::fs::remove_file(path).expect(
                                        "prior emitted file is removable before the refusal run",
                                    );
                                }
                                assert!(!path.exists());
                            }
                            let Ok(consumer) =
                                PairingConsumer::try_new(PairingConsumerConstructorParams {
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
                                    create_hash_to_scalar: &CreateHashToScalarAdapter,
                                    lookup_verifier_declaration: &LookupVerifierDeclarationAdapter,
                                    create_encoding: &CreateEncodingAdapter,
                                    statements: &admitted_statements,
                                    identities: &admitted_identities,
                                    hash_to_scalar: AdmittedHashToScalar {
                                        concrete: HashToScalarConcrete::Mock(
                                            MockIHashToScalarAdapterFailureMode::Succeeds,
                                        ),
                                    },
                                    encoding: *encoding,
                                    chain_forms: *forms,
                                    chain: chain_selection.clone(),
                                    kem: declared_kem,
                                    key_agreement: declared_key_agreement,
                                    delivery_proof: declared_delivery_proof,
                                    generate: generate.clone(),
                                    verifier: AdmittedVerifier {
                                        concrete: VerifierConcrete::Mock(
                                            MockIVerifierAdapterFailureMode::RpcRefused,
                                        ),
                                        identifier: VerifierConcreteKind::Mock,
                                    },
                                    deployment_records: records,
                                    statement_version: DELIVERY_STATEMENT_VERSION_ONE,
                                    iterations: NonZeroU32::MIN,
                                });

                            // Act
                            let result = create_pairing(
                                &pairing_deps_for(consumer),
                                pairing_params_for(*pairing_concrete, *chain_member),
                                CreatePairingPayload,
                            );

                            // Assert
                            let Ok(CreatePairingSuccessReturn {
                                output:
                                    Err(PairingConsumerErrorReturn::EncodingConsumer(
                                        EncodingConsumerErrorReturn::ChainFormsConsumer(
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
                                        ),
                                    )),
                            }) = result
                            else {
                                panic!(
                                    "expected MissingDeploymentRecord refusal after emission"
                                );
                            };
                            assert_eq!(curve, declaration.curve);
                            for path in &emitted_paths {
                                assert!(
                                    path.exists(),
                                    "each file a real generate concrete emitted exists on disk"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    run_pairing_consumer_case(
        &build_pairing_consumer_case_deps(Case, Default::default()),
        build_pairing_consumer_case_params(PairingConsumerCaseParamsOverrides {
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::OperatingSystem),
                },
            )),
            ..Default::default()
        }),
        build_pairing_consumer_case_payload(Default::default()),
    )
    .expect("the case runner supplies the operating-system random source");
    // a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
}

// Public surface enumeration — every entry of the spec's public surface and
// the block that proves it:
//   the_files_and_the_measurement_reach_the_caller_of_create_pairing_whole
//     → the_files_and_the_measurement_reach_the_caller_of_create_pairing_whole
//   the_files_are_encoded_under_the_encoding_selection_the_consumer_holds
//     → the_files_are_encoded_under_the_encoding_selection_the_consumer_holds
//   the_deployment_record_is_read_beneath_the_verifier_members_contract_suite_and_the_curve
//     → the_deployment_record_is_read_beneath_the_verifier_members_contract_suite_and_the_curve
//   the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
//     → the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
//   a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
//     → a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
//   a_hash_to_scalar_refusal_reaches_the_caller_whole
//     → a_hash_to_scalar_refusal_reaches_the_caller_whole
//   a_nonce_draw_refusal_reaches_the_caller_whole
//     → a_nonce_draw_refusal_reaches_the_caller_whole
//   a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
//     → a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
