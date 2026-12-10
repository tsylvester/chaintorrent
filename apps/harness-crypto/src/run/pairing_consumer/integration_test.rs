#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashSet};

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, CreateChainAdapter,
    DECLARED_CHAIN_MEMBERS, LookupChainDeclarationDeps, LookupChainDeclarationParams,
    LookupChainDeclarationPayload, build_chain_selection, lookup_chain_declaration,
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
    MockIHashToScalarAdapterFailureMode, build_hash_to_scalar_concrete,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemAdapter, IdentityScope, KEM_CONCRETES, KemConcrete, LookupKemDeclarationDeps,
    LookupKemDeclarationParams, LookupKemDeclarationPayload, build_kem_concrete,
    lookup_kem_declaration,
};
use pairing::{
    ADMIT_PAIRING_COMPOSITION_DEPS, CreatePairingDeps, CreatePairingParams,
    CreatePairingParamsOverrides, CreatePairingPayload, CreatePairingSuccessReturn,
    IPairingConsumer, LookupPairingDeclarationDeps, LookupPairingDeclarationParams,
    LookupPairingDeclarationPayload, MockIPairingAdapterFailureMode, PAIRING_CONCRETES,
    PairingConcrete, PairingCurve, PairingDeclaration, admit_pairing_composition,
    build_create_pairing_deps, build_create_pairing_params, create_pairing,
    lookup_pairing_declaration,
};
use proof::{
    CreateDeliveryProofAdapter, DELIVERY_PROOF_CONCRETES, DeliveryProofConcrete,
    MockIDeliveryProofAdapterFailureMode, build_delivery_proof_concrete,
};
use random::{CreateRandomSourceParamsOverrides, IRandomSourceAdapter, RandomSourceKind};

use super::interface::{
    ConsumePairingConsumerCaseParams, ConsumePairingConsumerCasePayload,
    IPairingConsumerCaseConsumer, PairingConsumerErrorReturn,
};
use super::mock::{
    PairingConsumerCaseParamsOverrides, PairingConsumerConstructorParamsOverrides,
    build_pairing_consumer, build_pairing_consumer_case_deps, build_pairing_consumer_case_params,
    build_pairing_consumer_case_payload, run_pairing_consumer_case,
};
use crate::config::provides::{
    AdmittedChainForms, AdmittedDeploymentRecords, AdmittedEncoding, AdmittedGenerate,
    AdmittedHashToScalar, AdmittedIdentities, AdmittedIdentitiesOverrides, AdmittedIdentity,
    AdmittedKem, AdmittedKeyAgreement, AdmittedVerifier, build_admitted_identities,
    build_admitted_statements,
};
use crate::delivery::provides::{MintAdapter, TransferAdapter};
use crate::generate::provides::{
    AdmitGenerateCompositionAdapter, ChallengeVectorDescription,
    ChallengeVectorDescriptionConstructorParams, CreateGenerateAdapter, GENERATE_CONCRETES,
    GenerateConcrete, GenerateConcreteOverrides, GenerateKindConfigurationsOverrides,
    LookupGenerateDeclarationAdapter, VectorKind, build_generate_concrete,
    build_generate_kind_configurations,
};
use crate::measure::provides::MeasureAdapter;
use crate::run::provides::{AdmitContextsAdapter, DeliveryProofConsumerSuccessReturn};
use crate::verifier::provides::{
    AdmitVerifierCompositionAdapter, CreateVerifierAdapter, LookupVerifierDeclarationAdapter,
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, MockIVerifierAdapterFailureMode, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, lookup_verifier_declaration,
};

fn admitted_identities_of(scope: IdentityScope) -> AdmittedIdentities {
    let (proof, mapping) = match scope {
        IdentityScope::Entitlement => (
            AdmittedIdentity::Entitlement {
                canonical: b"example-package@1.0.0".to_vec(),
            },
            vec![
                AdmittedIdentity::Entitlement {
                    canonical: b"example-package@1.0.0".to_vec(),
                },
                AdmittedIdentity::Entitlement {
                    canonical: b"example-package@2.0.0".to_vec(),
                },
            ],
        ),
        IdentityScope::Asset => (
            AdmittedIdentity::Asset {
                root: build_root(Default::default()),
            },
            vec![
                AdmittedIdentity::Asset {
                    root: build_root(Default::default()),
                },
                AdmittedIdentity::Asset {
                    root: build_root(RootConstructorParamsOverrides {
                        bytes: Some([0x11; 32]),
                    }),
                },
            ],
        ),
    };
    build_admitted_identities(AdmittedIdentitiesOverrides {
        proof: Some(proof),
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
///   the absorbed `harness-crypto/run/encoding_consumer` entries
///   `the_files_and_the_measurement_reach_the_caller_of_create_encoding_whole`
///   and `the_encoder_the_factory_hands_the_consumer_is_the_encoder_the_files_are_encoded_with`,
///   the absorbed `hash-to-scalar/factory` entry
///   `every_concrete_is_handed_to_the_consumer_under_its_own_declaration`,
///   the absorbed `encoding/factory` entries `every concrete is handed to the
///   consumer under its own declaration` and `every concrete decodes what it
///   encodes`, and the absorbed `pairing/factory` entry
///   `the_consumer_receives_the_concrete_the_params_name` — `create_pairing`
///   over each member of `PAIRING_CONCRETES` and the mock selection → `Ok`
///   whose output is `Ok(DeliveryProofConsumerSuccessReturn)` whose `files`
///   name no path twice, whose mock paths follow `VectorKind::name()`, whose
///   real concrete's include the four tagged files existing on disk, and whose
///   `measurement.iterations` equals the held count and both costs equal the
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
/// Act:     `create_pairing`, once per case.
/// Assert:  the output is `Ok` holding `Ok(DeliveryProofConsumerSuccessReturn)`,
///   its `files` name no path twice (mock paths via `VectorKind::name()`, a
///   real concrete's including `Some(VectorKind::IdentityMapping)`,
///   `Some(VectorKind::Challenge)`, `Some(VectorKind::MintProof)`, and
///   `Some(VectorKind::TransferProof)` existing on disk), its
///   `measurement.iterations` equals the held count, and both costs equal
///   independently built `VerifyCost` values (`execution_gas` in `gas` `1`
///   and `l1_data_fee` in `wei` `2`) rather than
///   `build_verify_cost(Default::default())`.
/// Boundary: `run_pairing_consumer_case`, `create_pairing`,
///   `lookup_pairing_declaration`, `admit_pairing_composition`, pairing
///   `try_new`, `consume_pairing`, `create_hash_to_scalar`,
///   `lookup_hash_to_scalar_declaration`, `consume_hash_to_scalar`,
///   `lookup_verifier_declaration`, `create_encoding`,
///   `lookup_encoding_declaration`, `consume_encoding`,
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
/// Mocked:  the verifier family's mock concrete, the filesystem and the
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
                description: chain::FeeDescription {
                    entries: vec![
                        chain::FeeEntry {
                            name: "execution_gas",
                            unit: "gas",
                            quantity: chain::FeeQuantity { value: 1 },
                        },
                        chain::FeeEntry {
                            name: "l1_data_fee",
                            unit: "wei",
                            quantity: chain::FeeQuantity { value: 2 },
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
            let generate_cases: Vec<(Option<AdmittedGenerate>, bool)> = GENERATE_CONCRETES
                .iter()
                .map(|kind| (Some(admitted_generate_of(*kind)), true))
                .chain(core::iter::once((None, false)))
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
                                                    admitted_identities_of(kem.scope);
                                                let consumer = build_pairing_consumer(
                                                    payload.random,
                                                    &MintAdapter,
                                                    &TransferAdapter,
                                                    &MeasureAdapter,
                                                    &LookupGenerateDeclarationAdapter,
                                                    &AdmitVerifierCompositionAdapter,
                                                    &AdmitGenerateCompositionAdapter,
                                                    &CreateGenerateAdapter,
                                                    &CreateVerifierAdapter,
                                                    &LookupEnvelopeDeclarationAdapter,
                                                    &CreateDeliveryProofAdapter,
                                                    &CreateKeyAgreementAdapter,
                                                    &AdmitContextsAdapter,
                                                    &CreateKemAdapter,
                                                    &CreateChainAdapter,
                                                    &CreateChainFormsAdapter,
                                                    &CreateHashToScalarAdapter,
                                                    &LookupVerifierDeclarationAdapter,
                                                    &CreateEncodingAdapter,
                                                    &admitted_statements,
                                                    &admitted_identities,
                                                    &deployment_records,
                                                    PairingConsumerConstructorParamsOverrides {
                                                        hash_to_scalar: Some(*hash_to_scalar),
                                                        encoding: Some(*encoding),
                                                        chain_forms: Some(*forms),
                                                        chain: Some(chain_selection.clone()),
                                                        kem: Some(*kem),
                                                        key_agreement: Some(*key_agreement),
                                                        delivery_proof: Some(*delivery_proof),
                                                        generate: generate.clone(),
                                                        verifier: Some(AdmittedVerifier {
                                                            concrete: VerifierConcrete::Mock(
                                                                MockIVerifierAdapterFailureMode::NoFailure,
                                                            ),
                                                            identifier: VerifierConcreteKind::Mock,
                                                        }),
                                                        iterations: NonZeroU32::new(3),
                                                        ..Default::default()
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
            random_source: Some(random::build_create_random_source_params(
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
///   the absorbed `harness-crypto/run/encoding_consumer` entry
///   `the_encoder_the_factory_hands_the_consumer_is_the_encoder_the_files_are_encoded_with`,
///   and the absorbed `encoding/factory` entries `every concrete is handed to
///   the consumer under its own declaration` and `every concrete decodes what
///   it encodes` — `create_pairing` over each pairing named above, with a real
///   generate concrete, and the files tagged `Some(VectorKind::Challenge)`
///   decoded through the decoder of the held encoding selection → the lines of
///   that file decode to `ChallengeVector`s under the decoder of the held
///   selection and are refused by the decoder of the other encoding selection.
/// Arrange: each pairing the entry names, with a member of
///   `GENERATE_CONCRETES`, `DECLARED_CHAIN_MEMBERS` via
///   `build_chain_selection`, the mock KEM, key agreement, and delivery proof
///   selections, `verifier` the `AdmittedVerifier` form under `NoFailure`, and
///   `ENCODING_CONCRETES` (via `build_encoding_concrete`) against
///   `EncodingConcrete::Mock`, with decoders supplied by
///   `run_pairing_consumer_case`.
/// Act:     `create_pairing`, once per pairing and per encoding selection.
/// Assert:  each line of the file tagged `Some(VectorKind::Challenge)`, its
///   hex after `0x` read back into bytes, decodes through `payload.decoder`
///   from `run_pairing_consumer_case` over `DecodeParams { description:
///   &description }` with `description` the `ChallengeVectorDescription`
///   built by its `try_new` unpacked irrefutably, to `ChallengeVector`s, and
///   the same bytes decoded through `payload.other_decoder` are refused.
/// Boundary and Mocked: as the first block states.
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
            let admitted_identities = admitted_identities_of(mock_kem.scope);

            for pairing_concrete in PAIRING_CONCRETES {
                for chain_member in DECLARED_CHAIN_MEMBERS {
                    let chain_selection =
                        build_chain_selection(*chain_member, ChainSelectionOverrides);
                    for generate_kind in GENERATE_CONCRETES {
                        let consumer = build_pairing_consumer(
                            payload.random,
                            &MintAdapter,
                            &TransferAdapter,
                            &MeasureAdapter,
                            &LookupGenerateDeclarationAdapter,
                            &AdmitVerifierCompositionAdapter,
                            &AdmitGenerateCompositionAdapter,
                            &CreateGenerateAdapter,
                            &CreateVerifierAdapter,
                            &LookupEnvelopeDeclarationAdapter,
                            &CreateDeliveryProofAdapter,
                            &CreateKeyAgreementAdapter,
                            &AdmitContextsAdapter,
                            &CreateKemAdapter,
                            &CreateChainAdapter,
                            &CreateChainFormsAdapter,
                            &CreateHashToScalarAdapter,
                            &LookupVerifierDeclarationAdapter,
                            &CreateEncodingAdapter,
                            &admitted_statements,
                            &admitted_identities,
                            &deployment_records,
                            PairingConsumerConstructorParamsOverrides {
                                encoding: Some(AdmittedEncoding {
                                    concrete: self.encoding,
                                }),
                                chain_forms: Some(declared_forms),
                                chain: Some(chain_selection.clone()),
                                generate: Some(admitted_generate_of(*generate_kind)),
                                verifier: Some(AdmittedVerifier {
                                    concrete: VerifierConcrete::Mock(
                                        MockIVerifierAdapterFailureMode::NoFailure,
                                    ),
                                    identifier: VerifierConcreteKind::Mock,
                                }),
                                ..Default::default()
                            },
                        );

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
                            let _decoded: crate::generate::provides::ChallengeVector = payload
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
                random_source: Some(random::build_create_random_source_params(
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
///   and the absorbed `harness-crypto/verifier/lookup_verifier_declaration`
///   entries `every_declared_member_returns_the_declaration_it_owns` and
///   `the_mock_member_returns_the_declaration_it_owns` — `create_pairing`
///   reads the deployment record beneath the verifier member's declared
///   `contract_suite` and the pairing's typed `PairingCurve`, returning `Ok`
///   when present and `MissingDeploymentRecord { curve }` matching
///   `declaration.curve` under counterfactual maps where the suite or curve
///   is absent.
/// Arrange: `deployment_records` keyed by typed `ContractSuiteIdentifier` and
///   `PairingCurve` (`declaration.curve`) holding the record beneath the
///   verifier declaration's `contract_suite` and `declaration.curve`; then, as
///   counterfactuals, an empty outer map and a suite map holding only the other
///   real `PairingCurve` (`Bls12381` against `Bn254` and `Bn254` against
///   `Bls12381`), with the mock selections elsewhere and `verifier` the
///   `AdmittedVerifier` form under `RpcRefused` for each counterfactual.
/// Act:     `create_pairing`, once per case and per member of
///   `PAIRING_CONCRETES` and the mock selection.
/// Assert:  the output under the declared suite holds `Ok`, and under each
///   counterfactual destructures `Ok(CreatePairingSuccessReturn { output:
///   Err(PairingConsumerErrorReturn::EncodingConsumer(EncodingConsumerErrorReturn::ChainFormsConsumer(ChainFormsConsumerErrorReturn::ChainConsumer(ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve }))))))) })`
///   and asserts `curve` equals the pairing's typed `PairingCurve`
///   (`declaration.curve`) by `assert_eq!`.
/// Boundary: `run_pairing_consumer_case`, `create_pairing`,
///   `lookup_pairing_declaration`, `admit_pairing_composition`,
///   `consume_pairing`, `create_hash_to_scalar`,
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
            let mock_kem = admitted_kems_of(KemConcrete::Mock)[0];
            let admitted_identities = admitted_identities_of(mock_kem.scope);
            let chain_member = DECLARED_CHAIN_MEMBERS[0];
            let pairing_cases: Vec<PairingConcrete> = PAIRING_CONCRETES
                .iter()
                .copied()
                .chain(core::iter::once(PairingConcrete::Mock(
                    MockIPairingAdapterFailureMode::Succeeds,
                )))
                .collect();
            let verifier_identifiers: Vec<VerifierConcreteKind> =
                crate::verifier::provides::VERIFIER_CONCRETES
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
                        let consumer = build_pairing_consumer(
                            payload.random,
                            &MintAdapter,
                            &TransferAdapter,
                            &MeasureAdapter,
                            &LookupGenerateDeclarationAdapter,
                            &AdmitVerifierCompositionAdapter,
                            &AdmitGenerateCompositionAdapter,
                            &CreateGenerateAdapter,
                            &CreateVerifierAdapter,
                            &LookupEnvelopeDeclarationAdapter,
                            &CreateDeliveryProofAdapter,
                            &CreateKeyAgreementAdapter,
                            &AdmitContextsAdapter,
                            &CreateKemAdapter,
                            &CreateChainAdapter,
                            &CreateChainFormsAdapter,
                            &CreateHashToScalarAdapter,
                            &LookupVerifierDeclarationAdapter,
                            &CreateEncodingAdapter,
                            &admitted_statements,
                            &admitted_identities,
                            records,
                            PairingConsumerConstructorParamsOverrides {
                                verifier: Some(AdmittedVerifier {
                                    concrete: VerifierConcrete::Mock(failure_mode),
                                    identifier: *verifier_identifier,
                                }),
                                ..Default::default()
                            },
                        );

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
                                        crate::run::provides::EncodingConsumerErrorReturn::ChainFormsConsumer(
                                            crate::run::provides::ChainFormsConsumerErrorReturn::ChainConsumer(
                                                crate::run::provides::ChainConsumerErrorReturn::KemConsumer(
                                                    crate::run::provides::KemConsumerErrorReturn::KeyAgreementConsumer(
                                                        crate::run::provides::KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                            crate::run::provides::DeliveryProofConsumerErrorReturn::MissingDeploymentRecord {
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
            random_source: Some(random::build_create_random_source_params(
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
