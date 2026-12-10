#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The public integration test of `KeyAgreementConsumer`, as an outside
//! caller observes it through the crate's public surface.
//!
//! Enumeration: `the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole`,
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
    CreateKeyAgreementParamsOverrides, CreateKeyAgreementReturn, KEY_AGREEMENT_CONCRETES,
    KeyAgreementConcrete, LookupEnvelopeDeclarationAdapter, build_create_key_agreement_deps,
    build_create_key_agreement_params, build_create_key_agreement_payload,
    build_key_agreement_concrete, create_key_agreement,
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
    AdmittedVerifier, ConsumeKeyAgreementConsumerCaseParams,
    ConsumeKeyAgreementConsumerCasePayload, CreateGenerateAdapter, CreateVerifierAdapter,
    DeliveryProofConsumerErrorReturn, GenerateConcrete, IKeyAgreementConsumerCaseConsumer,
    KeyAgreementConsumer, KeyAgreementConsumerCaseParamsOverrides,
    KeyAgreementConsumerChainFormsCaseParams, KeyAgreementConsumerConstructorParams,
    KeyAgreementConsumerErrorReturn, KeyAgreementConsumerReturn, LookupGenerateDeclarationAdapter,
    MeasureAdapter, MeasureErrorReturn, MintAdapter, MintErrorReturn,
    MockIVerifierAdapterFailureMode, TransferAdapter, VectorKind, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, build_create_generate_params,
    build_key_agreement_consumer_case_deps, build_key_agreement_consumer_case_params,
    build_key_agreement_consumer_case_payload, run_key_agreement_consumer_case,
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
) -> harness_crypto::KeyAgreementConsumerCaseParams {
    build_key_agreement_consumer_case_params(KeyAgreementConsumerCaseParamsOverrides {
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
        chain_forms: Some(KeyAgreementConsumerChainFormsCaseParams {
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
        random_source: Some(CreateRandomSourceParams {
            kind: members.random_source,
        }),
    })
}

fn run_one_case<C: IKeyAgreementConsumerCaseConsumer>(
    consumer: C,
    members: &CaseMembers,
    hash_to_scalar: HashToScalarConcrete,
) -> harness_crypto::KeyAgreementConsumerCaseReturn<C::Output> {
    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];
    run_key_agreement_consumer_case(
        &build_key_agreement_consumer_case_deps(consumer, Default::default()),
        case_params(members, hash_to_scalar),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    )
}

/// The shared method body every block's local case consumer realizes:
/// `KeyAgreementConsumer` constructed through `KeyAgreementConsumer::try_new`
/// passing the payload's resolved declarations, `kem_concrete`, adapters,
/// chain, typed contexts, and identities with the selected
/// `key_agreement_concrete`, and the block's single `create_key_agreement`
/// call with `CreateKeyAgreementParams` built via
/// `build_key_agreement_concrete`.
fn create_key_agreement_once<P, C, H, E, R, K>(
    payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
    key_agreement: KeyAgreementConcrete,
    delivery_proof: DeliveryProofConcrete,
    generate: AdmittedGenerate,
    verifier: AdmittedVerifier,
    deployment_record: Option<CanonicalFieldValue>,
) -> CreateKeyAgreementReturn<KeyAgreementConsumerReturn>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
{
    type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
    let Ok(consumer) = KeyAgreementConsumer::try_new(KeyAgreementConsumerConstructorParams {
        pairing: payload.pairing,
        chain: payload.chain,
        hash_to_scalar: payload.hash_to_scalar,
        encoder: payload.encoder,
        random: payload.random,
        kem: payload.kem,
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
        pairing_declaration: payload.pairing_declaration,
        chain_declaration: payload.chain_declaration,
        encoding_declaration: payload.encoding_declaration,
        chain_forms_declaration: payload.chain_forms_declaration,
        kem_concrete: payload.kem_concrete,
        key_agreement_concrete: key_agreement,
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
        delivery_proof,
        generate,
        verifier,
        deployment_record,
        statement_version: DELIVERY_STATEMENT_VERSION_ONE,
        iterations: NonZeroU32::new(3).expect("three is nonzero"),
    });
    create_key_agreement(
        &build_create_key_agreement_deps(
            payload.pairing,
            payload.hash_to_scalar,
            payload.encoder,
            payload.random,
            consumer,
            Default::default(),
        ),
        build_create_key_agreement_params(CreateKeyAgreementParamsOverrides {
            concrete: Some(build_key_agreement_concrete(
                key_agreement,
                Default::default(),
            )),
        }),
        build_create_key_agreement_payload(Default::default()),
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
///   `the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole`,
///   as an outside caller observes it — `create_key_agreement` over a
///   `KeyAgreementConsumer` constructed through the public surface → `Ok`
///   whose output is `Ok(DeliveryProofConsumerSuccessReturn)` holding the
///   files and the measurement whole.
/// Arrange: as the private block states — the mock generate selection under
///   `NoFailure` and the mock verifier selection under `NoFailure`,
///   `iterations` of three, each member of `DELIVERY_PROOF_CONCRETES` and the
///   mock delivery proof selection, and each key agreement selection, over
///   the crossing of the real declared sets.
/// Act:     `create_key_agreement` through the crate root, once per case,
///   inside the case consumer.
/// Assert:  as the private block states — the output is `Ok` holding
///   `Ok(DeliveryProofConsumerSuccessReturn)`, its `files` carry the mock
///   generate concrete's kinds in declared order with `VectorKind::name()`
///   file paths and no path repeated, `measurement.iterations` equals the
///   held count, and the two costs equal independently built `VerifyCost`
///   values (`execution_gas` in `gas` `1` and `l1_data_fee` in `wei` `2`).
/// Boundary: the public calls `KeyAgreementConsumer::try_new` and
///   `create_key_agreement` through the crate root and the route the entry
///   states.
/// Mocked:  the generate and verifier families' mock concretes, the operating
///   system's generator and monotonic clock running real.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole() {
    // Arrange
    struct CaseConsumer {
        key_agreement: KeyAgreementConcrete,
        proof: DeliveryProofConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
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
                    key_agreement: members.key_agreement,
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
    // the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole
}

/// Contract: carried entry `a_hash_to_scalar_refusal_reaches_the_caller_whole`,
///   as an outside caller observes it through this consumer — the
///   hash-to-scalar refusal reaches the caller of `create_key_agreement`
///   whole inside the measurement's mint error.
/// Arrange: the hash-to-scalar mock concrete under
///   `MockIHashToScalarAdapterFailureMode::SamplingRefused` over `KEM_CONCRETES`
///   with each scope `lookup_kem_declaration` provides and the mock
///   `AdmittedGenerate` selection, against `HASH_TO_SCALAR_CONCRETES` as
///   counterfactual.
/// Act:     `create_key_agreement`, once per case, inside the case consumer.
/// Assert:  the output matches `Ok(CreateKeyAgreementSuccessReturn { output:
///   Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::HashToScalar(error)))))) })`
///   under the entitlement scope and `MintErrorReturn::KemSetup(
///   SetupErrorReturn::HashToScalar(error))` under the asset scope, the inner
///   errors carrying `HashToScalarErrorReturn::Sampling(
///   SampleUniformScalarErrorReturn::WrongLength { expected, actual: 0 })`,
///   and `Ok` on counterfactual.
/// Boundary: the public call `create_key_agreement` and the carried route.
/// Mocked:  the hash-to-scalar mock concrete.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    // Arrange
    struct CaseConsumer {
        key_agreement: KeyAgreementConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
                mock_generate_selection(),
                mock_verifier_selection(),
                Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
            )
        }
    }

    for members in case_members() {
        // Act
        let refusing = run_one_case(
            CaseConsumer {
                key_agreement: members.key_agreement,
            },
            &members,
            HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::SamplingRefused),
        );

        // Assert
        let Ok(harness_crypto::KeyAgreementConsumerCaseSuccessReturn {
            output:
                Ok(envelope::CreateKeyAgreementSuccessReturn {
                    output:
                        Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                            DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
                                mint_error,
                            )),
                        )),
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
            let counterfactual = run_one_case(
                CaseConsumer {
                    key_agreement: members.key_agreement,
                },
                &members,
                *concrete,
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
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract: carried entry `a_nonce_draw_refusal_reaches_the_caller_whole` of
///   `harness-crypto/run/delivery_proof_consumer`, as an outside caller
///   observes it through this consumer — the delivery proof adapter's nonce
///   draw refusal reaches the caller of `create_key_agreement` whole.
/// Arrange: the delivery proof mock concrete under
///   `MockIDeliveryProofAdapterFailureMode::NonceDrawRefused` over `KEM_CONCRETES`
///   with looked-up scopes and the mock `AdmittedGenerate` selection, against
///   `DELIVERY_PROOF_CONCRETES` as counterfactual.
/// Act:     `create_key_agreement`, once per case, inside the case consumer.
/// Assert:  the output matches `Ok(CreateKeyAgreementSuccessReturn { output:
///   Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
///   MintErrorReturn::DeliveryProof(error))))) })`, comparing `error` to
///   `ProveMintErrorReturn::Mock(MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)`
///   by `assert_eq!`, and `Ok` on counterfactual.
/// Boundary: the public call `create_key_agreement` and the disposition's
///   route.
/// Mocked:  the delivery proof mock concrete, selected by configuration.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    // Arrange
    struct CaseConsumer {
        key_agreement: KeyAgreementConcrete,
        proof: DeliveryProofConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                self.proof,
                mock_generate_selection(),
                mock_verifier_selection(),
                Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
            )
        }
    }

    for members in case_members() {
        // Act
        let refusing = run_one_case(
            CaseConsumer {
                key_agreement: members.key_agreement,
                proof: DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                ),
            },
            &members,
            members.hash_to_scalar,
        );

        // Assert
        let Ok(harness_crypto::KeyAgreementConsumerCaseSuccessReturn {
            output:
                Ok(envelope::CreateKeyAgreementSuccessReturn {
                    output:
                        Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                            DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
                                MintErrorReturn::DeliveryProof(error),
                            )),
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
                    key_agreement: members.key_agreement,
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
    // a_nonce_draw_refusal_reaches_the_caller_whole
}

/// Contract: carried entry
///   `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission`
///   of `harness-crypto/run/delivery_proof_consumer`, as an outside caller
///   observes it through this consumer — the refusal carrying the typed
///   `PairingCurve` reaches the caller of `create_key_agreement` whole.
/// Arrange: `deployment_record` `None`, the mock `AdmittedGenerate` selection
///   under `NoFailure`, and `AdmittedVerifier { concrete:
///   VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }`, the mode proving the verifier
///   is never reached.
/// Act:     `create_key_agreement`, once per case, inside the case consumer.
/// Assert:  the output matches `Ok(CreateKeyAgreementSuccessReturn { output:
///   Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve })) })`
///   with `curve` equal to the payload's pairing declaration's curve by
///   `assert_eq!`.
/// Boundary: the public call `create_key_agreement` with this consumer and
///   the route the disposition states.
/// Mocked:  the generate and verifier families' mock concretes under their
///   failure modes.
#[test]
fn a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission() {
    // Arrange
    struct CaseConsumer {
        key_agreement: KeyAgreementConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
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
                key_agreement: members.key_agreement,
            },
            &members,
            members.hash_to_scalar,
        );

        // Assert
        let Ok(harness_crypto::KeyAgreementConsumerCaseSuccessReturn {
            output:
                Ok(envelope::CreateKeyAgreementSuccessReturn {
                    output:
                        Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                            DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve },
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
