#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The public integration test of `DeliveryProofConsumer`, as an outside
//! caller observes it through the crate's public surface.
//!
//! Enumeration: `the_files_and_the_measurement_reach_the_caller_of_create_delivery_proof_whole`,
//! `a_hash_to_scalar_refusal_reaches_the_caller_whole`, and
//! `a_nonce_draw_refusal_reaches_the_caller_whole`, each proven by the block
//! of the same name.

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
    CreateKeyAgreementParams, IKeyAgreementAdapter, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete,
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
    CreateKemParams, DeriveIdentityErrorReturn, ICredentialKemAdapter, IdentityScope,
    KEM_CONCRETES, KemConcrete, LookupKemDeclarationDeps, LookupKemDeclarationParams,
    LookupKemDeclarationPayload, SetupErrorReturn, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    PairingConcrete, SampleUniformScalarErrorReturn, build_create_pairing_params,
};
use proof::{
    ADMIT_PROOF_COMPOSITION_DEPS, CreateDeliveryProofDeps, CreateDeliveryProofParams,
    CreateDeliveryProofPayload, CreateDeliveryProofReturn, CreateDeliveryProofSuccessReturn,
    DELIVERY_PROOF_CONCRETES, DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER,
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, MintPurpose,
    MockIDeliveryProofAdapterFailureMode, MockIDeliveryProofAdapterProveMintErrorReturn,
    ProveMintErrorReturn, TransferPurpose, admit_proof_composition, build_delivery_context,
    create_delivery_proof, lookup_proof_declaration,
};
use random::{
    CreateRandomSourceParams, IRandomSourceAdapter, RANDOM_SOURCE_KINDS, RandomSourceKind,
};

use harness_crypto::{
    AdmitGenerateCompositionAdapter, AdmitVerifierCompositionAdapter, AdmittedGenerate,
    AdmittedVerifier, ConsumeDeliveryProofConsumerCaseParams,
    ConsumeDeliveryProofConsumerCasePayload, CreateGenerateAdapter, CreateVerifierAdapter,
    DeliveryProofConsumer, DeliveryProofConsumerCaseParamsOverrides,
    DeliveryProofConsumerChainFormsCaseParams, DeliveryProofConsumerConstructorParams,
    DeliveryProofConsumerErrorReturn, DeliveryProofConsumerReturn, GenerateConcrete,
    IDeliveryProofConsumerCaseConsumer, LookupGenerateDeclarationAdapter, MeasureAdapter,
    MeasureErrorReturn, MintAdapter, MintErrorReturn, MockIVerifierAdapterFailureMode,
    TransferAdapter, VectorKind, VerifierConcrete, VerifierConcreteKind, VerifyCost,
    build_create_generate_params, build_delivery_proof_consumer_case_deps,
    build_delivery_proof_consumer_case_params, build_delivery_proof_consumer_case_payload,
    run_delivery_proof_consumer_case,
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
    kem: KemConcrete,
    scope: IdentityScope,
    key_agreement: KeyAgreementConcrete,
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
                        for kem in KEM_CONCRETES {
                            let Ok(kem_lookup) = lookup_kem_declaration(
                                &LookupKemDeclarationDeps,
                                LookupKemDeclarationParams { concrete: *kem },
                                LookupKemDeclarationPayload,
                            );
                            for scope in kem_lookup.declaration.identity_scopes {
                                for key_agreement in KEY_AGREEMENT_CONCRETES {
                                    for random_source in RANDOM_SOURCE_KINDS {
                                        members.push(CaseMembers {
                                            pairing: *pairing,
                                            hash_to_scalar: *hash_to_scalar,
                                            encoding: *encoding,
                                            chain_forms: *chain_forms_concrete,
                                            chain_forms_identifier: *chain_forms_identifier,
                                            chain_member: *chain_member,
                                            kem: *kem,
                                            scope: *scope,
                                            key_agreement: *key_agreement,
                                            random_source: *random_source,
                                        });
                                    }
                                }
                            }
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
) -> harness_crypto::DeliveryProofConsumerCaseParams {
    build_delivery_proof_consumer_case_params(DeliveryProofConsumerCaseParamsOverrides {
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
        chain_forms: Some(DeliveryProofConsumerChainFormsCaseParams {
            concrete: members.chain_forms,
            identifier: members.chain_forms_identifier,
        }),
        chain: Some(CreateChainParams {
            selection: build_chain_selection(members.chain_member, ChainSelectionOverrides),
        }),
        kem: Some(CreateKemParams {
            concrete: members.kem,
            scope: members.scope,
        }),
        key_agreement: Some(CreateKeyAgreementParams {
            concrete: members.key_agreement,
        }),
        random_source: Some(CreateRandomSourceParams {
            kind: members.random_source,
        }),
    })
}

fn run_one_case<C: IDeliveryProofConsumerCaseConsumer>(
    consumer: C,
    members: &CaseMembers,
    hash_to_scalar: HashToScalarConcrete,
) -> harness_crypto::DeliveryProofConsumerCaseReturn<C::Output> {
    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];
    run_delivery_proof_consumer_case(
        &build_delivery_proof_consumer_case_deps(consumer, Default::default()),
        case_params(members, hash_to_scalar),
        build_delivery_proof_consumer_case_payload(&canonicals, &roots, Default::default()),
    )
}

/// The shared method body every block's local case consumer realizes:
/// `DeliveryProofConsumer` constructed through `DeliveryProofConsumer::try_new`
/// passing the payload's resolved declarations, concrete identifiers,
/// adapters, chain, typed contexts, and identities, and the block's single
/// `create_delivery_proof` call passing the public lookup and composition
/// handles and the payload's envelope and pairing declarations.
fn create_proof_once<P, C, H, E, R, K, A>(
    payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, H, E, R, K, A>,
    proof_member: DeliveryProofConcrete,
    generate: AdmittedGenerate,
    verifier: AdmittedVerifier,
) -> CreateDeliveryProofReturn<DeliveryProofConsumerReturn>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
{
    type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
    let Ok(consumer) = DeliveryProofConsumer::try_new(DeliveryProofConsumerConstructorParams {
        pairing: payload.pairing,
        chain: payload.chain,
        hash_to_scalar: payload.hash_to_scalar,
        encoder: payload.encoder,
        random: payload.random,
        kem: payload.kem,
        key_agreement: payload.key_agreement,
        mint_adapter: &MintAdapter,
        transfer_adapter: &TransferAdapter,
        measure: &MeasureAdapter,
        lookup_generate_declaration: &LookupGenerateDeclarationAdapter,
        admit_verifier_composition: &AdmitVerifierCompositionAdapter,
        admit_generate_composition: &AdmitGenerateCompositionAdapter,
        create_generate: &CreateGenerateAdapter,
        create_verifier: &CreateVerifierAdapter,
        pairing_declaration: payload.pairing_declaration,
        chain_declaration: payload.chain_declaration,
        encoding_declaration: payload.encoding_declaration,
        chain_forms_declaration: payload.chain_forms_declaration,
        kem_concrete: payload.kem_concrete,
        key_agreement_concrete: payload.key_agreement_concrete,
        mint: build_delivery_context::<Forms<C>, MintPurpose>(
            DELIVERY_PURPOSE_MINT,
            Default::default(),
        ),
        transfer: build_delivery_context::<Forms<C>, TransferPurpose>(
            DELIVERY_PURPOSE_TRANSFER,
            Default::default(),
        ),
        identities: payload.identities.clone(),
        proof_identity: payload.identities[0],
        generate,
        verifier,
        deployment_record: Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
        statement_version: DELIVERY_STATEMENT_VERSION_ONE,
        iterations: NonZeroU32::new(3).expect("three is nonzero"),
    });
    create_delivery_proof(
        &CreateDeliveryProofDeps {
            pairing: payload.pairing,
            hash_to_scalar: payload.hash_to_scalar,
            encoder: payload.encoder,
            random: payload.random,
            consumer,
            lookup_proof_declaration,
            admit_proof_composition,
            admit_proof_composition_deps: ADMIT_PROOF_COMPOSITION_DEPS,
        },
        CreateDeliveryProofParams {
            concrete: proof_member,
            statement_version: DELIVERY_STATEMENT_VERSION_ONE,
        },
        CreateDeliveryProofPayload {
            envelope_declaration: payload.envelope_declaration,
            pairing_declaration: payload.pairing_declaration,
        },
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

/// Contract: own entry
///   `the_files_and_the_measurement_reach_the_caller_of_create_delivery_proof_whole`,
///   as an outside caller observes it — `create_delivery_proof` over a
///   `DeliveryProofConsumer` constructed through the public surface → `Ok`
///   whose output is `Ok(DeliveryProofConsumerSuccessReturn)` holding the
///   files and the measurement whole.
/// Arrange: as the private block states — the mock generate selection under
///   `NoFailure` and the mock verifier selection under `NoFailure`,
///   `iterations` of three, over the crossing of the real declared sets.
/// Act:     `create_delivery_proof` through the crate root, once per case,
///   inside the case consumer.
/// Assert:  the output is `Ok` holding `Ok(DeliveryProofConsumerSuccessReturn)`,
///   its `files` carry the mock generate concrete's kinds in declared order
///   with `VectorKind::name()` file paths and no path repeated,
///   `measurement.iterations` equals the held count, and the two costs equal
///   independently built `VerifyCost` values (`execution_gas` in `gas` `1` and
///   `l1_data_fee` in `wei` `2`).
/// Boundary: the public calls `DeliveryProofConsumer::try_new` and
///   `create_delivery_proof` through the crate root and the route the entry
///   states.
/// Mocked:  the generate and verifier families' mock concretes, the operating
///   system's generator and monotonic clock running real.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_delivery_proof_whole() {
    // Arrange
    struct CaseConsumer {
        proof: DeliveryProofConcrete,
    }

    impl IDeliveryProofConsumerCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofConsumerReturn>;

        fn consume_delivery_proof_consumer_case<P, C, H, E, R, K, A>(
            &self,
            _params: ConsumeDeliveryProofConsumerCaseParams,
            payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, H, E, R, K, A>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        {
            create_proof_once(
                payload,
                self.proof,
                mock_generate_selection(),
                mock_verifier_selection(),
            )
        }
    }

    let expected_cost = expected_verify_cost();

    for members in case_members() {
        for proof_member in DELIVERY_PROOF_CONCRETES
            .iter()
            .copied()
            .chain(core::iter::once(DeliveryProofConcrete::Mock(
                MockIDeliveryProofAdapterFailureMode::NoFailure,
            )))
        {
            // Act
            let result = run_one_case(
                CaseConsumer {
                    proof: proof_member,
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
    // the_files_and_the_measurement_reach_the_caller_of_create_delivery_proof_whole
}

/// Contract: carried entry `a_hash_to_scalar_refusal_reaches_the_caller_whole`
///   of `harness-crypto/run/verifier_consumer`, as an outside caller observes
///   it through this consumer — the hash-to-scalar refusal reaches the caller
///   of `create_delivery_proof` whole inside the measurement's mint error.
/// Arrange: the hash-to-scalar mock concrete under
///   `MockIHashToScalarAdapterFailureMode::SamplingRefused` over `KEM_CONCRETES`
///   with each scope `lookup_kem_declaration` provides and the mock generate
///   selection, against filtered `HASH_TO_SCALAR_CONCRETES` as counterfactual.
/// Act:     `create_delivery_proof`, once per case, inside the case consumer.
/// Assert:  the output matches `Ok(CreateDeliveryProofSuccessReturn { output:
///   Err(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::HashToScalar(error))))) })`
///   under the entitlement scope and
///   `MintErrorReturn::KemSetup(SetupErrorReturn::HashToScalar(error))` under
///   the asset scope, comparing `error` to
///   `HashToScalarErrorReturn::Sampling(SampleUniformScalarErrorReturn::WrongLength { expected, actual: 0 })`
///   by `assert_eq!`, and `Ok` on counterfactual.
/// Boundary: the public call `create_delivery_proof` and the carried route.
/// Mocked:  the hash-to-scalar mock concrete.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    // Arrange
    struct CaseConsumer;

    impl IDeliveryProofConsumerCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofConsumerReturn>;

        fn consume_delivery_proof_consumer_case<P, C, H, E, R, K, A>(
            &self,
            _params: ConsumeDeliveryProofConsumerCaseParams,
            payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, H, E, R, K, A>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        {
            create_proof_once(
                payload,
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
                mock_generate_selection(),
                mock_verifier_selection(),
            )
        }
    }

    for members in case_members() {
        // Act
        let refusing = run_one_case(
            CaseConsumer,
            &members,
            HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::SamplingRefused),
        );

        // Assert
        let Ok(harness_crypto::DeliveryProofConsumerCaseSuccessReturn {
            output:
                Ok(CreateDeliveryProofSuccessReturn {
                    output:
                        Err(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
                            mint_error,
                        ))),
                }),
        }) = refusing
        else {
            panic!("the sampling refusal reaches the caller whole");
        };
        let error = match (members.scope, mint_error) {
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
            let counterfactual = run_one_case(CaseConsumer, &members, *concrete);

            // Assert
            counterfactual
                .expect("the case composes")
                .output
                .expect("the factory admits the concrete")
                .output
                .expect("the counterfactual holds `Ok`");
        }
    }
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract: carried entry `a_nonce_draw_refusal_reaches_the_caller_whole` of
///   `harness-crypto/run/verifier_consumer`, as an outside caller observes it
///   through this consumer — the delivery proof adapter's nonce draw refusal
///   reaches the caller of `create_delivery_proof` whole.
/// Arrange: the delivery proof mock concrete under
///   `MockIDeliveryProofAdapterFailureMode::NonceDrawRefused` over `KEM_CONCRETES`
///   with looked-up scopes and the mock generate selection, against
///   `DELIVERY_PROOF_CONCRETES` as counterfactual.
/// Act:     `create_delivery_proof`, once per case, inside the case consumer.
/// Assert:  the output matches `Ok(CreateDeliveryProofSuccessReturn { output:
///   Err(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::DeliveryProof(error)))) })`, comparing `error` to
///   `ProveMintErrorReturn::Mock(MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)`
///   by `assert_eq!`, and `Ok` on counterfactual.
/// Boundary: the public call `create_delivery_proof` and the carried route.
/// Mocked:  the delivery proof mock concrete, selected by configuration.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    // Arrange
    struct CaseConsumer {
        proof: DeliveryProofConcrete,
    }

    impl IDeliveryProofConsumerCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofConsumerReturn>;

        fn consume_delivery_proof_consumer_case<P, C, H, E, R, K, A>(
            &self,
            _params: ConsumeDeliveryProofConsumerCaseParams,
            payload: ConsumeDeliveryProofConsumerCasePayload<'_, P, C, H, E, R, K, A>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        {
            create_proof_once(
                payload,
                self.proof,
                mock_generate_selection(),
                mock_verifier_selection(),
            )
        }
    }

    for members in case_members() {
        // Act
        let refusing = run_one_case(
            CaseConsumer {
                proof: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                ),
            },
            &members,
            members.hash_to_scalar,
        );

        // Assert
        let Ok(harness_crypto::DeliveryProofConsumerCaseSuccessReturn {
            output:
                Ok(CreateDeliveryProofSuccessReturn {
                    output:
                        Err(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
                            MintErrorReturn::DeliveryProof(error),
                        ))),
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
                CaseConsumer { proof: *concrete },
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
    // a_nonce_draw_refusal_reaches_the_caller_whole
}
