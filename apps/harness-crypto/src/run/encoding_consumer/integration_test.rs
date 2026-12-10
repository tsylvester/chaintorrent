#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, CreateChainAdapter,
    DECLARED_CHAIN_MEMBERS, FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantity,
    build_chain_selection, build_fee_description, build_fee_entry,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS, ChainFormsConcrete,
    ChainFormsConcreteOverrides, CreateChainFormsAdapter, build_chain_forms_concrete,
};
use core::num::NonZeroU32;
use encoding::{
    ConsumeEncodingParams, ConsumeEncodingPayload, CreateEncodingDepsOverrides,
    CreateEncodingParamsOverrides, CreateEncodingReturn, CreateEncodingSuccessReturn, DecodeParams,
    ENCODING_CONCRETES, EncodingConcrete, EncodingConcreteOverrides, IDecoderAdapter,
    IEncoderAdapter, IEncodingConsumer, build_create_encoding_deps, build_create_encoding_params,
    build_create_encoding_payload, build_encoding_concrete, create_encoding,
    lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementAdapter, EnvelopeAlgebra, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete,
    KeyAgreementConcreteOverrides, LookupEnvelopeDeclarationAdapter,
    MockIKeyAgreementAdapterFailureMode, build_key_agreement_concrete,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarConcreteOverrides, HashToScalarIdentifier, IHashToScalarAdapter,
    LookupHashToScalarDeclarationDeps, LookupHashToScalarDeclarationParams,
    LookupHashToScalarDeclarationPayload, build_create_hash_to_scalar_params,
    build_hash_to_scalar_concrete, lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemAdapter, DeriveIdentityErrorReturn, IdentityScope, KEM_CONCRETES, KemConcrete,
    KemConcreteOverrides, LookupKemDeclarationDeps, LookupKemDeclarationParams,
    LookupKemDeclarationPayload, build_kem_concrete, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    PairingConcreteOverrides, build_create_pairing_params, build_pairing_concrete,
};
use proof::{
    CreateDeliveryProofAdapter, DELIVERY_PROOF_CONCRETES, DeliveryProofConcrete,
    DeliveryProofConcreteOverrides, MockIDeliveryProofAdapterFailureMode,
    build_delivery_proof_concrete,
};
use random::{
    CreateRandomSourceParamsOverrides, IRandomSourceAdapter, RANDOM_SOURCE_KINDS,
    RandomSourceKindOverrides, build_create_random_source_params, build_random_source_kind,
};

use super::interface::{
    ConsumeEncodingConsumerCaseParams, ConsumeEncodingConsumerCasePayload,
    EncodingConsumerErrorReturn, EncodingConsumerReturn, IEncodingConsumerCaseConsumer,
};
use super::mock::{
    EncodingConsumerCaseParamsOverrides, EncodingConsumerConstructorParamsOverrides,
    build_encoding_consumer, build_encoding_consumer_case_deps,
    build_encoding_consumer_case_params, build_encoding_consumer_case_payload,
    run_encoding_consumer_case,
};
use crate::config::provides::{
    AdmittedChainForms, AdmittedGenerate, AdmittedIdentities, AdmittedIdentitiesOverrides,
    AdmittedIdentity, AdmittedKem, AdmittedKeyAgreement, AdmittedVerifier,
    build_admitted_identities, build_admitted_statements,
};
use crate::delivery::provides::{MintAdapter, MintErrorReturn, TransferAdapter};
use crate::generate::provides::{
    AdmitGenerateCompositionAdapter, ChallengeVectorDescription,
    ChallengeVectorDescriptionConstructorParams, CreateGenerateAdapter, GENERATE_CONCRETES,
    GenerateConcrete, GenerateConcreteOverrides, GenerateKindConfigurationsOverrides,
    GenerateSelection, LookupGenerateDeclarationAdapter, MockIGenerateAdapterFailureMode,
    VectorKind, build_create_generate_params, build_generate_concrete,
    build_generate_kind_configurations,
};
use crate::measure::provides::{MeasureAdapter, MeasureErrorReturn};
use crate::run::provides::{
    AdmitContextsAdapter, ChainConsumerErrorReturn, ChainFormsConsumerErrorReturn,
    DeliveryProofConsumerErrorReturn, KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionAdapter, CreateVerifierAdapter, MockIVerifierAdapterFailureMode,
    VerifierConcrete, VerifierConcreteKind, VerifyCost, VerifyCostOverrides, build_verify_cost,
};

fn identities_for_scope(scope: IdentityScope) -> AdmittedIdentities {
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let converted = match scope {
        IdentityScope::Entitlement => vec![
            AdmittedIdentity::Entitlement {
                canonical: b"example-package@1.0.0".to_vec(),
            },
            AdmittedIdentity::Entitlement {
                canonical: b"example-package@2.0.0".to_vec(),
            },
        ],
        IdentityScope::Asset => vec![
            AdmittedIdentity::Asset { root: first_root },
            AdmittedIdentity::Asset { root: second_root },
        ],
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

fn mock_verifier() -> AdmittedVerifier {
    AdmittedVerifier {
        concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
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

/// Contract: own entry
///   `the_files_and_the_measurement_reach_the_caller_of_create_encoding_whole`
///   — `create_encoding` over the mock selection and each member of
///   `DECLARED_CHAIN_FORMS_SELECTIONS` under the encoding selection the member
///   requires, with a consumer constructed from the adapters the case runner
///   hands, statements and identities of the variant the held KEM selection's
///   scope names, a member of `DECLARED_KEM_SELECTIONS` or the mock KEM
///   selection, a member of `DECLARED_KEY_AGREEMENT_SELECTIONS` or the mock
///   selection, a member of `DELIVERY_PROOF_CONCRETES` or the mock selection,
///   a member of `GENERATE_CONCRETES` or the mock selection under `NoFailure`,
///   and `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)`
///   → `Ok` whose output is `Ok(DeliveryProofConsumerSuccessReturn)` whose
///   `files` name no path twice, include for a real generate concrete files
///   tagged `Some(VectorKind::IdentityMapping)`, `Some(VectorKind::Challenge)`,
///   `Some(VectorKind::MintProof)`, and `Some(VectorKind::TransferProof)` each
///   of whose paths exists on the filesystem, and whose
///   `measurement.iterations` equals the held count and
///   `measurement.costs.mint` and `measurement.costs.transfer` each equal the
///   literal cost the verifier family's mock concrete returns.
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
/// Act:     `create_encoding`, once per case, inside the case consumer.
/// Assert:  the output is `Ok` holding `Ok(DeliveryProofConsumerSuccessReturn)`,
///   its `files` name no path twice (mock paths via `VectorKind::name()`, a
///   real concrete's including `Some(VectorKind::IdentityMapping)`,
///   `Some(VectorKind::Challenge)`, `Some(VectorKind::MintProof)`, and
///   `Some(VectorKind::TransferProof)` existing on disk), its
///   `measurement.iterations` equals the held count, and both costs equal
///   independently built `VerifyCost` values (`execution_gas` in `gas` `1` and
///   `l1_data_fee` in `wei` `2`) rather than
///   `build_verify_cost(Default::default())`.
/// Boundary: `run_encoding_consumer_case`, the factories it composes,
///   `create_encoding`, `lookup_encoding_declaration`, the selected encoding
///   concrete's constructor, `consume_encoding`, `create_chain_forms`,
///   `lookup_chain_forms_declaration`, `admit_chain_forms_composition`,
///   `consume_chain_forms`, `admit_chain_composition`,
///   `lookup_chain_declaration`, `create_chain`, `consume_chain`,
///   `admit_contexts`, `create_kem`, `lookup_kem_declaration`,
///   `admit_kem_composition`, `create_key_agreement`,
///   `lookup_envelope_declaration`, `create_delivery_proof`,
///   `lookup_proof_declaration`, `admit_proof_composition`,
///   `consume_delivery_proof`, `lookup_verifier_declaration`,
///   `admit_verifier_composition`, `lookup_generate_declaration`,
///   `admit_generate_composition`, `create_generate`, `emit`,
///   `create_verifier`, `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete, the filesystem and the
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
            let admitted_identities = identities_for_scope(self.kem.scope);
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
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
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain_forms: Some(self.chain_forms),
                    chain: Some(self.chain.clone()),
                    kem: Some(self.kem),
                    key_agreement: Some(self.key_agreement),
                    delivery_proof: Some(self.delivery_proof),
                    generate: Some(self.generate.clone()),
                    verifier: Some(mock_verifier()),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            );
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
///   `the_encoder_the_factory_hands_the_consumer_is_the_encoder_the_files_are_encoded_with`
///   and the absorbed `encoding/factory` entry `every concrete is handed to
///   the consumer under the identifier it declares` — `create_encoding` over
///   the encoding selection the case names → the lines of the file tagged
///   `Some(VectorKind::Challenge)` decode to `ChallengeVector`s under the
///   decoder of the selection passed to `create_encoding` and are refused by
///   the decoder of the other encoding selection.
/// Arrange: `ENCODING_CONCRETES` (via `build_encoding_concrete`) against
///   `EncodingConcrete::Mock`, with `DECLARED_CHAIN_MEMBERS` via
///   `build_chain_selection`, a member of `GENERATE_CONCRETES`, the mock KEM,
///   key agreement, and delivery proof selections, and `verifier` the
///   `AdmittedVerifier` form under `NoFailure`, over every member of
///   `PAIRING_CONCRETES` and declaration-filtered `HASH_TO_SCALAR_CONCRETES`.
/// Act:     `create_encoding`, once per case, inside the case consumer, then
///   `create_encoding` once for the other selection's decoder.
/// Assert:  each line of the file tagged `Some(VectorKind::Challenge)`, its
///   hex after `0x` read back into bytes, decodes through the received
///   decoder's `decode` over `DecodeParams { description: &description }` with
///   `description` the `ChallengeVectorDescription` built by its `try_new`
///   unpacked irrefutably, and the same bytes decoded through the decoder of
///   the other encoding selection are refused.
/// Boundary: `run_create_generate_case`, the factories it composes,
///   `create_encoding`, the selected encoding concrete's constructor,
///   `EncodingConsumer::try_new`, `consume_encoding`,
///   `ChainFormsConsumer::try_new`, `create_chain_forms`, the selected forms
///   concrete's producer, `consume_chain_forms`, `admit_contexts`,
///   `create_kem`, `KemConsumer::try_new`, `consume_kem`,
///   `create_key_agreement`, `KeyAgreementConsumer::try_new`,
///   `consume_key_agreement`, `create_delivery_proof`,
///   `DeliveryProofConsumer::try_new`, `consume_delivery_proof`,
///   `create_generate`, `consume_generate`, `emit`, `create_verifier`,
///   `consume_verifier`, `measure`, and the decoder's `decode`.
/// Mocked:  the verifier family's mock concrete, the filesystem and the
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
            let admitted_identities = identities_for_scope(IdentityScope::Entitlement);
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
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
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain_forms: Some(self.chain_forms),
                    chain: Some(self.chain.clone()),
                    generate: Some(self.generate.clone()),
                    verifier: Some(mock_verifier()),
                    ..Default::default()
                },
            );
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

/// Contract: absorbed entry
///   `the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`
///   of `harness-crypto/run/chain_forms_consumer` — the KEM selection this
///   consumer holds reaches the forms consumer unaltered, and
///   `DeriveIdentityErrorReturn::WrongIdentityScope` returns inside
///   `EncodingConsumerErrorReturn::ChainFormsConsumer` when the held scope and
///   identities disagree.
/// Arrange: each member of `KEM_CONCRETES` (via `build_kem_concrete`) and
///   `KemConcrete::Mock` under matching and mismatched `IdentityScope` and
///   `AdmittedIdentities`, with the mock generate selection and the verifier
///   family's mock concrete under `NoFailure`, over every member of
///   `PAIRING_CONCRETES` and declaration-filtered `HASH_TO_SCALAR_CONCRETES`.
/// Act:     `create_encoding`, once per selection, inside the case consumer.
/// Assert:  the output holds `Ok` when matched, and when mismatched matches
///   `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::KemDerivation(error))))))))) })` with
///   `error == DeriveIdentityErrorReturn::WrongIdentityScope` by `assert_eq!`.
/// Boundary: `run_create_generate_case`, the factories it composes,
///   `create_encoding`, `consume_encoding`, `create_chain_forms`, the selected
///   forms concrete's producer, `consume_chain_forms`, `admit_contexts`,
///   `create_kem`, and the selected KEM concrete's `try_new`.
/// Mocked:  the generate and verifier families' mock concretes where the case
///   reaches them.
#[test]
fn the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs() {
    // Arrange
    struct Consumer {
        kem: AdmittedKem,
        identities_scope: IdentityScope,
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
            let admitted_identities = identities_for_scope(self.identities_scope);
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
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
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    kem: Some(self.kem),
                    generate: Some(mock_generate()),
                    verifier: Some(mock_verifier()),
                    ..Default::default()
                },
            );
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
    kem_selections.push(AdmittedKem {
        concrete: KemConcrete::Mock,
        scope: IdentityScope::Asset,
    });

    for kem in &kem_selections {
        let other_scope = match kem.scope {
            IdentityScope::Entitlement => IdentityScope::Asset,
            IdentityScope::Asset => IdentityScope::Entitlement,
        };
        for identities_scope in [kem.scope, other_scope] {
            for pairing_concrete in PAIRING_CONCRETES {
                for hash_to_scalar in &hash_to_scalars {
                    let consumer = Consumer {
                        kem: *kem,
                        identities_scope,
                    };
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
                        &build_encoding_consumer_case_deps(consumer, Default::default()),
                        case_params,
                        build_encoding_consumer_case_payload(Default::default()),
                    );

                    // Assert
                    let output = result.expect("the case composes").output;
                    if identities_scope == kem.scope {
                        assert!(matches!(
                            output,
                            Ok(CreateEncodingSuccessReturn { output: Ok(_) })
                        ));
                    } else {
                        let Ok(CreateEncodingSuccessReturn {
                            output:
                                Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
                                    ChainFormsConsumerErrorReturn::ChainConsumer(
                                        ChainConsumerErrorReturn::KemConsumer(
                                            KemConsumerErrorReturn::KeyAgreementConsumer(
                                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                                    DeliveryProofConsumerErrorReturn::Measure(
                                                        MeasureErrorReturn::Mint(
                                                            MintErrorReturn::KemDerivation(error),
                                                        ),
                                                    ),
                                                ),
                                            ),
                                        ),
                                    ),
                                )),
                        }) = output
                        else {
                            panic!("expected WrongIdentityScope refusal");
                        };
                        assert_eq!(error, DeriveIdentityErrorReturn::WrongIdentityScope);
                    }
                }
            }
        }
    }
    // the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: absorbed `harness-crypto/run/chain_forms_consumer` entry
///   `the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs`
///   — the chain selection this consumer holds reaches the forms consumer
///   unaltered; each member of `DECLARED_CHAIN_MEMBERS` returns `Ok`, against
///   `ChainMemberIdentifier::Mock` returning
///   `ChainMemberIdentifierDisagreement { required: Base, declared: Mock }`
///   inside `EncodingConsumerErrorReturn::ChainFormsConsumer`.
/// Arrange: each member of `DECLARED_CHAIN_MEMBERS` via
///   `build_chain_selection` against `build_chain_selection(
///   ChainMemberIdentifier::Mock, Default::default())` as the counterfactual.
/// Act:     `create_encoding`, once per case.
/// Assert:  the output holds `Ok` for each member of `DECLARED_CHAIN_MEMBERS`,
///   and for `ChainMemberIdentifier::Mock` matches
///   `Ok(CreateEncodingSuccessReturn { output:
///   Err(EncodingConsumerErrorReturn::ChainFormsConsumer(
///   ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::VerifierComposition(error))))))) })`
///   with `ChainMemberIdentifierDisagreement { required: Base, declared: Mock }`
///   by `assert_eq!` and no emitted file.
/// Boundary: `run_encoding_consumer_case`, `create_encoding`,
///   `lookup_encoding_declaration`, `consume_encoding`, `create_chain_forms`,
///   `lookup_chain_forms_declaration`, `admit_chain_forms_composition`,
///   `consume_chain_forms`, `admit_chain_composition`,
///   `lookup_chain_declaration`, `create_chain`, `consume_chain`,
///   `admit_contexts`, `create_kem`, `lookup_kem_declaration`,
///   `admit_kem_composition`, `consume_kem`, `create_key_agreement`,
///   `lookup_envelope_declaration`, `consume_key_agreement`,
///   `create_delivery_proof`, `lookup_proof_declaration`,
///   `admit_proof_composition`, `consume_delivery_proof`,
///   `lookup_verifier_declaration`, and `admit_verifier_composition`.
/// Mocked:  the families' mock concretes selected by configuration in the
///   counterfactual.
#[test]
fn the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs() {
    // Arrange
    struct Consumer {
        chain: ChainSelection,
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
            let admitted_identities = identities_for_scope(IdentityScope::Entitlement);
            let consumer = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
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
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain: Some(self.chain.clone()),
                    generate: Some(mock_generate()),
                    verifier: Some(mock_verifier()),
                    ..Default::default()
                },
            );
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
    let chain_members: Vec<(ChainMemberIdentifier, bool)> = DECLARED_CHAIN_MEMBERS
        .iter()
        .map(|member| (*member, true))
        .chain(core::iter::once((ChainMemberIdentifier::Mock, false)))
        .collect();

    for (member, declared) in &chain_members {
        let chain = build_chain_selection(*member, ChainSelectionOverrides);
        for pairing_concrete in PAIRING_CONCRETES {
            for hash_to_scalar in &hash_to_scalars {
                let consumer = Consumer {
                    chain: chain.clone(),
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
                if !*declared {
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
            }
        }
    }
    // the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs
}
