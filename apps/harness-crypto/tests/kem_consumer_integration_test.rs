#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The public integration test of `KemConsumer`, as an outside caller
//! observes it through the crate's public surface.
//!
//! Enumeration: `the_files_and_the_measurement_reach_the_caller_of_create_kem_whole`,
//! `a_hash_to_scalar_refusal_reaches_the_caller_whole`,
//! `a_nonce_draw_refusal_reaches_the_caller_whole`, and
//! `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission`,
//! each proven by the block of the same name.

use core::num::NonZeroU32;
use std::path::PathBuf;

use chain::{
    ChainMemberIdentifier, ChainSelectionOverrides, CreateChainParams, DECLARED_CHAIN_MEMBERS,
    FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantity, IChainAdapter,
    IEntitlementStateAdapter, build_chain_selection, build_fee_description, build_fee_entry,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsIdentifier,
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use encoding::{
    CanonicalFieldValue, CreateEncodingParams, ENCODING_CONCRETES, EncodingConcrete,
    EncodingIdentifier, IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload, lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementAdapter, EnvelopeAlgebra, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete,
    LookupEnvelopeDeclarationAdapter, MockIKeyAgreementAdapterFailureMode,
    build_key_agreement_concrete,
};
use hash_to_scalar::{
    CreateHashToScalarParams, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarErrorReturn, HashToScalarIdentifier, IHashToScalarAdapter,
    LookupHashToScalarDeclarationDeps, LookupHashToScalarDeclarationParams,
    LookupHashToScalarDeclarationPayload, MockIHashToScalarAdapterFailureMode,
    lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemDepsOverrides, CreateKemParams, CreateKemReturn, CreateKemSuccessReturn,
    DeriveIdentityErrorReturn, IdentityScope, KEM_CONCRETES, LookupKemDeclarationDeps,
    LookupKemDeclarationParams, LookupKemDeclarationPayload, SetupErrorReturn,
    admit_kem_composition, build_create_kem_deps, build_create_kem_params,
    build_create_kem_payload, build_kem_concrete, create_kem, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference,
    LookupPairingDeclarationDeps, LookupPairingDeclarationParams, LookupPairingDeclarationPayload,
    PAIRING_CONCRETES, PairingConcrete, SampleUniformScalarErrorReturn,
    build_create_pairing_params, lookup_pairing_declaration,
};
use proof::{
    CreateDeliveryProofAdapter, DELIVERY_PROOF_CONCRETES, DELIVERY_PURPOSE_MINT,
    DELIVERY_PURPOSE_TRANSFER, DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, MintPurpose,
    MockIDeliveryProofAdapterFailureMode, MockIDeliveryProofAdapterProveMintErrorReturn,
    ProveMintErrorReturn, TransferPurpose, build_delivery_context,
};
use random::{
    CreateRandomSourceParams, IRandomSourceAdapter, RANDOM_SOURCE_KINDS, RandomSourceKind,
};

use harness_crypto::{
    AdmitGenerateCompositionAdapter, AdmitVerifierCompositionAdapter, AdmittedGenerate,
    AdmittedIdentities, AdmittedIdentitiesOverrides, AdmittedIdentity, AdmittedKeyAgreement,
    AdmittedVerifier, ConsumeKemConsumerCaseParams, ConsumeKemConsumerCasePayload,
    CreateGenerateAdapter, CreateVerifierAdapter, DeliveryProofConsumerErrorReturn,
    GenerateConcrete, IKemConsumerCaseConsumer, KemConsumer, KemConsumerCaseParamsOverrides,
    KemConsumerChainFormsCaseParams, KemConsumerConstructorParams, KemConsumerErrorReturn,
    KemConsumerReturn, KeyAgreementConsumerErrorReturn, LookupGenerateDeclarationAdapter,
    MeasureAdapter, MeasureErrorReturn, MintAdapter, MintErrorReturn,
    MockIVerifierAdapterFailureMode, TransferAdapter, VectorKind, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, build_admitted_identities, build_create_generate_params,
    build_kem_consumer_case_deps, build_kem_consumer_case_params, build_kem_consumer_case_payload,
    run_kem_consumer_case,
};

/// The member combination of one case of the crossing: the corrected real
/// declared sets, filtered by declaration where the surface states a filter.
struct CaseMembers {
    pairing: PairingConcrete,
    hash_to_scalar: HashToScalarConcrete,
    encoding: EncodingConcrete,
    chain_forms: ChainFormsConcrete,
    chain_forms_identifier: ChainFormsIdentifier,
    chain_member: ChainMemberIdentifier,
    random_source: RandomSourceKind,
}

fn case_members() -> Vec<CaseMembers> {
    let hash_to_scalars: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            let Ok(looked_up) = lookup_hash_to_scalar_declaration(
                &LookupHashToScalarDeclarationDeps,
                LookupHashToScalarDeclarationParams {
                    concrete: *concrete,
                },
                LookupHashToScalarDeclarationPayload,
            );
            looked_up.declaration.identifier == HashToScalarIdentifier::Keccak256V1
        })
        .collect();
    let encodings: Vec<EncodingConcrete> = ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|concrete| {
            let Ok(looked_up) = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: *concrete,
                },
                LookupEncodingDeclarationPayload,
            );
            looked_up.declaration.identifier == EncodingIdentifier::EthereumAbiV1
        })
        .collect();
    let chain_forms: Vec<(ChainFormsConcrete, ChainFormsIdentifier)> = CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .filter_map(|concrete| {
            let Ok(looked_up) = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams { concrete },
                LookupChainFormsDeclarationPayload,
            );
            (looked_up.declaration.identifier == ChainFormsIdentifier::EvmV1)
                .then_some((concrete, looked_up.declaration.identifier))
        })
        .collect();
    let mut members = Vec::new();
    for pairing in PAIRING_CONCRETES {
        for hash_to_scalar in &hash_to_scalars {
            for encoding in &encodings {
                for (chain_forms_concrete, chain_forms_identifier) in &chain_forms {
                    for chain_member in DECLARED_CHAIN_MEMBERS {
                        for random_source in RANDOM_SOURCE_KINDS {
                            members.push(CaseMembers {
                                pairing: *pairing,
                                hash_to_scalar: *hash_to_scalar,
                                encoding: *encoding,
                                chain_forms: *chain_forms_concrete,
                                chain_forms_identifier: *chain_forms_identifier,
                                chain_member: *chain_member,
                                random_source: *random_source,
                            });
                        }
                    }
                }
            }
        }
    }
    members
}

fn case_params(
    members: &CaseMembers,
    hash_to_scalar: HashToScalarConcrete,
) -> harness_crypto::KemConsumerCaseParams {
    build_kem_consumer_case_params(KemConsumerCaseParamsOverrides {
        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(members.pairing),
            ..Default::default()
        })),
        hash_to_scalar: Some(CreateHashToScalarParams {
            concrete: hash_to_scalar,
        }),
        encoding: Some(CreateEncodingParams {
            selection: members.encoding,
        }),
        chain_forms: Some(KemConsumerChainFormsCaseParams {
            concrete: members.chain_forms,
            identifier: members.chain_forms_identifier,
        }),
        chain: Some(CreateChainParams {
            selection: build_chain_selection(members.chain_member, ChainSelectionOverrides),
        }),
        random_source: Some(CreateRandomSourceParams {
            kind: members.random_source,
        }),
    })
}

fn run_one_case<C: IKemConsumerCaseConsumer>(
    consumer: C,
    members: &CaseMembers,
    hash_to_scalar: HashToScalarConcrete,
) -> harness_crypto::KemConsumerCaseReturn<C::Output> {
    run_kem_consumer_case(
        &build_kem_consumer_case_deps(consumer, Default::default()),
        case_params(members, hash_to_scalar),
        build_kem_consumer_case_payload(Default::default()),
    )
}

/// The admitted identities of the variant the selected scope names.
fn identities_of(scope: IdentityScope) -> AdmittedIdentities {
    match scope {
        IdentityScope::Entitlement => build_admitted_identities(Default::default()),
        IdentityScope::Asset => build_admitted_identities(AdmittedIdentitiesOverrides {
            proof: Some(AdmittedIdentity::Asset {
                root: build_root(Default::default()),
            }),
            mapping: Some(vec![AdmittedIdentity::Asset {
                root: build_root(RootConstructorParamsOverrides {
                    bytes: Some([0x11; 32]),
                }),
            }]),
        }),
    }
}

/// The shared method body every block's local case consumer realizes:
/// `KemConsumer` constructed through `KemConsumer::try_new` over the typed
/// contexts, the admitted identities of the selected scope's variant, the
/// received adapters, chain, source, and `payload`'s resolved declarations
/// with the selected `kem_concrete`, and the block's single `create_kem`
/// call passing public `admit_kem_composition` and `lookup_kem_declaration`
/// in `CreateKemDepsOverrides`.
fn create_kem_once<P, C, H, E, R>(
    payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
    kem: CreateKemParams,
    key_agreement: AdmittedKeyAgreement,
    delivery_proof: DeliveryProofConcrete,
    generate: AdmittedGenerate,
    verifier: AdmittedVerifier,
    deployment_record: Option<CanonicalFieldValue>,
) -> CreateKemReturn<KemConsumerReturn>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
{
    type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
    let ConsumeKemConsumerCasePayload {
        pairing,
        chain,
        hash_to_scalar,
        encoder,
        random,
        pairing_declaration,
        chain_declaration,
        encoding_declaration,
        chain_forms_declaration,
        ..
    } = payload;
    let admitted_identities = identities_of(kem.scope);
    let Ok(consumer) = KemConsumer::try_new(KemConsumerConstructorParams {
        pairing,
        chain,
        hash_to_scalar,
        encoder,
        random,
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
        pairing_declaration,
        chain_declaration,
        encoding_declaration,
        chain_forms_declaration,
        kem_concrete: kem.concrete,
        mint: build_delivery_context::<Forms<C>, MintPurpose>(
            DELIVERY_PURPOSE_MINT,
            Default::default(),
        ),
        transfer: build_delivery_context::<Forms<C>, TransferPurpose>(
            DELIVERY_PURPOSE_TRANSFER,
            Default::default(),
        ),
        identities: &admitted_identities,
        key_agreement,
        delivery_proof,
        generate,
        verifier,
        deployment_record,
        statement_version: DELIVERY_STATEMENT_VERSION_ONE,
        iterations: NonZeroU32::new(3).expect("three is nonzero"),
    });
    create_kem(
        &build_create_kem_deps(
            pairing,
            hash_to_scalar,
            consumer,
            CreateKemDepsOverrides {
                admit_kem_composition: Some(admit_kem_composition),
                lookup_kem_declaration: Some(lookup_kem_declaration),
            },
        ),
        kem,
        build_create_kem_payload(Default::default()),
    )
}

fn mock_generate_selection() -> AdmittedGenerate {
    let params = build_create_generate_params(Default::default());
    AdmittedGenerate {
        concrete: params.concrete,
        identifier: GenerateConcrete::Mock,
        kinds: params.kinds,
    }
}

fn mock_verifier_selection() -> AdmittedVerifier {
    AdmittedVerifier {
        concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
        identifier: VerifierConcreteKind::Mock,
    }
}

fn mock_key_agreement_selection() -> AdmittedKeyAgreement {
    AdmittedKeyAgreement {
        concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
        algebra: EnvelopeAlgebra::PairingElGamal,
    }
}

fn expected_verify_cost() -> VerifyCost {
    VerifyCost {
        description: build_fee_description(FeeDescriptionOverrides {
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
        }),
    }
}

/// The KEM selections of each member of `KEM_CONCRETES` with each scope its
/// declaration provides, built by `build_kem_concrete`.
fn declared_kem_selections() -> Vec<CreateKemParams> {
    let mut selections = Vec::new();
    for member in KEM_CONCRETES {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams { concrete: *member },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            selections.push(CreateKemParams {
                concrete: build_kem_concrete(*member, Default::default()),
                scope: *scope,
            });
        }
    }
    selections
}

/// The mock KEM selection followed by each declared selection.
fn kem_selections() -> Vec<CreateKemParams> {
    let mut selections = vec![build_create_kem_params(Default::default())];
    selections.extend(declared_kem_selections());
    selections
}

/// Each key agreement selection: the declared members built by
/// `build_key_agreement_concrete` and the mock concrete under `NoFailure`.
fn key_agreement_selections() -> Vec<AdmittedKeyAgreement> {
    KEY_AGREEMENT_CONCRETES
        .iter()
        .map(|member| AdmittedKeyAgreement {
            concrete: build_key_agreement_concrete(*member, Default::default()),
            algebra: EnvelopeAlgebra::PairingElGamal,
        })
        .chain(core::iter::once(mock_key_agreement_selection()))
        .collect()
}

/// Each delivery proof selection: the declared members and the mock concrete
/// under `NoFailure`.
fn delivery_proof_selections() -> Vec<DeliveryProofConcrete> {
    DELIVERY_PROOF_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NoFailure,
        )))
        .collect()
}

/// Contract: own entry
///   `the_files_and_the_measurement_reach_the_caller_of_create_kem_whole`,
///   as an outside caller observes it — `create_kem` over a `KemConsumer`
///   constructed through the public surface → `Ok` whose output is
///   `Ok(DeliveryProofConsumerSuccessReturn)` holding the files and the
///   measurement whole.
/// Arrange: as the private block states — the mock generate selection, each
///   member of `DELIVERY_PROOF_CONCRETES` and the mock delivery proof
///   selection, each key agreement selection, and the mock KEM selection
///   with each member of `KEM_CONCRETES` and its looked-up scopes, with
///   `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::NoFailure), identifier:
///   VerifierConcreteKind::Mock }`, over the crossing of the real declared
///   sets.
/// Act:     `create_kem` through the crate root, once per case, inside the
///   case consumer.
/// Assert:  as the private block states — the output is `Ok` holding
///   `Ok(DeliveryProofConsumerSuccessReturn)`, its `files` carry the mock
///   generate concrete's kinds in declared order with `VectorKind::name()`
///   file paths and no path repeated, `measurement.iterations` equals the
///   held count, and the two costs equal independently built `VerifyCost`
///   values (`execution_gas` in `gas` `1` and `l1_data_fee` in `wei` `2`).
/// Boundary: the public calls `KemConsumer::try_new` and `create_kem`
///   through the crate root and the route the entry states.
/// Mocked:  the generate and verifier families' mock concretes, the operating
///   system's generator and monotonic clock running real.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_kem_whole() {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
        key_agreement: AdmittedKeyAgreement,
        proof: DeliveryProofConcrete,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                self.key_agreement,
                self.proof,
                mock_generate_selection(),
                mock_verifier_selection(),
                Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
            )
        }
    }

    let expected_cost = expected_verify_cost();

    for members in case_members() {
        for kem in kem_selections() {
            for key_agreement in key_agreement_selections() {
                for proof in delivery_proof_selections() {
                    // Act
                    let result = run_one_case(
                        CaseConsumer {
                            kem,
                            key_agreement,
                            proof,
                        },
                        &members,
                        members.hash_to_scalar,
                    );

                    // Assert
                    let success = result
                        .expect("the case composes")
                        .output
                        .expect("the factory admits the concrete")
                        .output
                        .expect("the consumer emits and measures");
                    let expected_kinds = [
                        VectorKind::G1Addition,
                        VectorKind::G1MultiScalarMultiplication,
                        VectorKind::HashToScalar,
                        VectorKind::DecodeRejection,
                        VectorKind::IdentityMapping,
                    ];
                    assert_eq!(success.files.len(), expected_kinds.len());
                    let mut paths = std::collections::HashSet::new();
                    for (file, kind) in success.files.iter().zip(expected_kinds.iter()) {
                        assert_eq!(file.kind, Some(*kind));
                        assert_eq!(file.path, PathBuf::from(kind.name()));
                        assert!(paths.insert(file.path.clone()), "no path repeated");
                    }
                    assert_eq!(success.measurement.iterations.get(), 3);
                    assert_eq!(success.measurement.costs.mint, expected_cost);
                    assert_eq!(success.measurement.costs.transfer, expected_cost);
                }
            }
        }
    }
    // the_files_and_the_measurement_reach_the_caller_of_create_kem_whole
}

/// Contract: carried entry `a_hash_to_scalar_refusal_reaches_the_caller_whole`,
///   as an outside caller observes it through this consumer — the
///   hash-to-scalar refusal reaches the caller of `create_kem` whole inside
///   the measurement's mint error.
/// Arrange: the hash-to-scalar mock concrete under
///   `MockIHashToScalarAdapterFailureMode::SamplingRefused` over `KEM_CONCRETES`
///   with looked-up scopes and the mock `AdmittedGenerate` selection, against
///   `HASH_TO_SCALAR_CONCRETES` as counterfactual.
/// Act:     `create_kem`, once per case, inside the case consumer.
/// Assert:  the output matches `Ok(CreateKemSuccessReturn { output:
///   Err(KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::KemDerivation(error)))))) })` under the entitlement
///   scope and `MintErrorReturn::KemSetup(error)` under the asset scope, the
///   inner errors carrying `HashToScalarErrorReturn::Sampling(
///   SampleUniformScalarErrorReturn::WrongLength { expected, actual: 0 })`,
///   and `Ok` on counterfactual.
/// Boundary: the public call `create_kem` and the disposition's route.
/// Mocked:  the hash-to-scaler mock concrete, selected by configuration.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                mock_key_agreement_selection(),
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
                mock_generate_selection(),
                mock_verifier_selection(),
                Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
            )
        }
    }

    for members in case_members() {
        for kem in declared_kem_selections() {
            // Act
            let refusing = run_one_case(
                CaseConsumer { kem },
                &members,
                HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::SamplingRefused),
            );

            // Assert
            let Ok(harness_crypto::KemConsumerCaseSuccessReturn {
                output:
                    Ok(CreateKemSuccessReturn {
                        output:
                            Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                    DeliveryProofConsumerErrorReturn::Measure(
                                        MeasureErrorReturn::Mint(mint_error),
                                    ),
                                ),
                            )),
                    }),
            }) = refusing
            else {
                panic!("the sampling refusal reaches the caller whole");
            };
            let error = match (kem.scope, mint_error) {
                (
                    IdentityScope::Entitlement,
                    MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::HashToScalar(error)),
                )
                | (
                    IdentityScope::Asset,
                    MintErrorReturn::KemSetup(SetupErrorReturn::HashToScalar(error)),
                ) => error,
                _ => panic!("the refusal names the scope's derivation step"),
            };
            let HashToScalarErrorReturn::Sampling(SampleUniformScalarErrorReturn::WrongLength {
                actual,
                ..
            }) = error
            else {
                panic!("the sampling refusal is the wrong-length refusal");
            };
            assert_eq!(actual, 0);

            for concrete in HASH_TO_SCALAR_CONCRETES {
                // Act
                let counterfactual = run_one_case(CaseConsumer { kem }, &members, *concrete);

                // Assert
                counterfactual
                    .expect("the case composes")
                    .output
                    .expect("the factory admits the concrete")
                    .output
                    .expect("the counterfactual holds `Ok`");
            }
        }
    }
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract: carried entry `a_nonce_draw_refusal_reaches_the_caller_whole` of
///   `harness-crypto/run/delivery_proof_consumer`, as an outside caller
///   observes it through this consumer — the delivery proof adapter's nonce
///   draw refusal reaches the caller of `create_kem` whole.
/// Arrange: the delivery proof mock concrete under
///   `MockIDeliveryProofAdapterFailureMode::NonceDrawRefused` over `KEM_CONCRETES`
///   with looked-up scopes and the mock `AdmittedGenerate` selection, against
///   `DELIVERY_PROOF_CONCRETES` as counterfactual.
/// Act:     `create_kem`, once per case, inside the case consumer.
/// Assert:  the output matches `Ok(CreateKemSuccessReturn { output:
///   Err(KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::DeliveryProof(error)))))) })`, comparing `error` to
///   `ProveMintErrorReturn::Mock(MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)`
///   by `assert_eq!`, and `Ok` on counterfactual.
/// Boundary: the public call `create_kem` and the disposition's route.
/// Mocked:  the delivery proof mock concrete, selected by configuration.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
        proof: DeliveryProofConcrete,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                mock_key_agreement_selection(),
                self.proof,
                mock_generate_selection(),
                mock_verifier_selection(),
                Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
            )
        }
    }

    for members in case_members() {
        for kem in declared_kem_selections() {
            // Act
            let refusing = run_one_case(
                CaseConsumer {
                    kem,
                    proof: DeliveryProofConcrete::Mock(
                        MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                    ),
                },
                &members,
                members.hash_to_scalar,
            );

            // Assert
            let Ok(harness_crypto::KemConsumerCaseSuccessReturn {
                output:
                    Ok(CreateKemSuccessReturn {
                        output:
                            Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                    DeliveryProofConsumerErrorReturn::Measure(
                                        MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(
                                            error,
                                        )),
                                    ),
                                ),
                            )),
                    }),
            }) = refusing
            else {
                panic!("the nonce draw refusal reaches the caller whole");
            };
            assert_eq!(
                error,
                ProveMintErrorReturn::Mock(
                    MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused
                )
            );

            for concrete in DELIVERY_PROOF_CONCRETES {
                // Act
                let counterfactual = run_one_case(
                    CaseConsumer {
                        kem,
                        proof: *concrete,
                    },
                    &members,
                    members.hash_to_scalar,
                );

                // Assert
                counterfactual
                    .expect("the case composes")
                    .output
                    .expect("the factory admits the concrete")
                    .output
                    .expect("the counterfactual holds `Ok`");
            }
        }
    }
    // a_nonce_draw_refusal_reaches_the_caller_whole
}

/// Contract: carried entry
///   `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission`
///   of `harness-crypto/run/key_agreement_consumer`, as an outside caller
///   observes it through this consumer — the refusal carrying the typed
///   `PairingCurve` reaches the caller of `create_kem` whole after the
///   emission.
/// Arrange: `deployment_record` `None`, the mock `AdmittedGenerate` selection
///   under `NoFailure`, and `AdmittedVerifier { concrete:
///   VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }`, the mode proving the verifier
///   is never reached.
/// Act:     `create_kem`, once per case, inside the case consumer.
/// Assert:  the output matches `Ok(CreateKemSuccessReturn { output:
///   Err(KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve }))) })`
///   with `curve` equal to the payload's pairing declaration's curve by
///   `assert_eq!`.
/// Boundary: the public call `create_kem` and the disposition's route.
/// Mocked:  the generate and verifier families' mock concretes under their
///   failure modes.
#[test]
fn a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission() {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                mock_key_agreement_selection(),
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
                mock_generate_selection(),
                AdmittedVerifier {
                    concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
                    identifier: VerifierConcreteKind::Mock,
                },
                None,
            )
        }
    }

    for members in case_members() {
        // Act
        let result = run_one_case(
            CaseConsumer {
                kem: build_create_kem_params(Default::default()),
            },
            &members,
            members.hash_to_scalar,
        );

        // Assert
        let Ok(harness_crypto::KemConsumerCaseSuccessReturn {
            output:
                Ok(CreateKemSuccessReturn {
                    output:
                        Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                            KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve },
                            ),
                        )),
                }),
        }) = result
        else {
            panic!("the output is the refusal naming the curve");
        };
        let Ok(pairing_lookup) = lookup_pairing_declaration(
            &LookupPairingDeclarationDeps,
            LookupPairingDeclarationParams {
                concrete: members.pairing,
            },
            LookupPairingDeclarationPayload,
        );
        assert_eq!(curve, pairing_lookup.declaration.curve);
    }
    // a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
}
