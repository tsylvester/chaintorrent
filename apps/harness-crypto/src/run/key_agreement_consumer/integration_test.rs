#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration surface of `KeyAgreementConsumer` over the case runner.
//!
//! Own entries, each proven by the block of the same name:
//!   `the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole`,
//!   `an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file`,
//!   `a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member`,
//!   `the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive`,
//!   `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports`,
//!   `the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`,
//!   `a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached`,
//!   `a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded`,
//!   `a_refused_draw_reaches_the_caller_of_create_key_agreement_whole`.
//!
//! Absorbed entries, each proven by the blocks named after it:
//!   `delivery_proof_consumer` entry
//!   `the_files_and_the_measurement_reach_the_caller_of_create_delivery_proof_whole`,
//!   `proof/factory` entry
//!   `an_adapter_handed_to_the_consumer_declares_the_required_algebra_form_and_version`,
//!   and the `envelope/lookup_envelope_declaration` entries
//!     (`the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole`);
//!   `delivery_proof_consumer` entries
//!   `an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file`,
//!   `a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member`,
//!   `the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive`,
//!   and `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports`
//!     (the blocks of the same names);
//!   `delivery_proof_consumer` entry `a_refused_write_returns_before_the_verifier_is_reached`
//!     (`a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached`);
//!   `a_refused_chain_read_returns_after_the_generate_step_succeeded`
//!     (`a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded`);
//!   `a_refused_draw_reaches_the_caller_of_create_delivery_proof_whole_after_the_generate_step_succeeds`
//!     (`a_refused_draw_reaches_the_caller_of_create_key_agreement_whole`).

use core::num::NonZeroU32;
use std::path::{Path, PathBuf};

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, CreateChainParams,
    DECLARED_CHAIN_MEMBERS, FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantity, IChainAdapter,
    IEntitlementStateAdapter, MockIChainAdapterFailureMode, build_chain_selection,
    build_fee_description, build_fee_entry,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsIdentifier,
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use encoding::{
    CreateEncodingParams, ENCODING_CONCRETES, EncodingConcrete, EncodingDeclaration,
    EncodingIdentifier, IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload, lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementParamsOverrides, CreateKeyAgreementReturn, KEY_AGREEMENT_CONCRETES,
    KeyAgreementConcrete, build_create_key_agreement_deps, build_create_key_agreement_params,
    build_create_key_agreement_payload, build_key_agreement_concrete, create_key_agreement,
};
use hash_to_scalar::{
    CreateHashToScalarParams, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarIdentifier, LookupHashToScalarDeclarationDeps, LookupHashToScalarDeclarationParams,
    LookupHashToScalarDeclarationPayload, lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemParams, ICredentialKemAdapter, IdentityScope, KEM_CONCRETES, KemConcrete,
    LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    PairingConcrete, build_create_pairing_params,
};
use proof::{
    DELIVERY_PROOF_CONCRETES, DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER,
    DeliveryProofConcrete, DeliveryRelation, MintPurpose, MockIDeliveryProofAdapterFailureMode,
    MockIDeliveryProofAdapterProveMintErrorReturn, ProveMintErrorReturn, TransferPurpose,
    build_delivery_context,
};
use random::{
    CreateRandomSourceParams, FillBytesErrorReturn, MockIRandomSourceAdapterFailureMode,
    RANDOM_SOURCE_KINDS, RandomSourceKind,
};

use super::interface::{
    ConsumeKeyAgreementConsumerCaseParams, ConsumeKeyAgreementConsumerCasePayload,
    IKeyAgreementConsumerCaseConsumer, KeyAgreementConsumerCaseSuccessReturn,
    KeyAgreementConsumerChainFormsCaseParams, KeyAgreementConsumerErrorReturn,
    KeyAgreementConsumerReturn,
};
use super::mock::{
    KeyAgreementConsumerCaseParamsOverrides, KeyAgreementConsumerConstructorParamsOverrides,
    build_key_agreement_consumer, build_key_agreement_consumer_case_deps,
    build_key_agreement_consumer_case_params, build_key_agreement_consumer_case_payload,
    run_key_agreement_consumer_case,
};
use crate::config::provides::{AdmittedGenerate, AdmittedVerifier};
use crate::delivery::provides::MintErrorReturn;
use crate::generate::provides::{
    CreateGenerateErrorReturn, EmitErrorReturn, GENERATE_CONCRETES, GenerateConcrete,
    GenerateConcreteOverrides, GenerateSelection, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode, VectorKind, build_create_generate_params,
    build_generate_concrete,
};
use crate::measure::provides::MeasureErrorReturn;
use crate::run::provides::DeliveryProofConsumerErrorReturn;
use crate::verifier::provides::{
    AdmitVerifierCompositionErrorReturn, ChainMemberIdentifierDisagreement,
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VERIFIER_CONCRETES, VerifierConcrete, VerifierConcreteKind, VerifierConcreteOverrides,
    VerifyCost, VerifyOnChainErrorReturn, build_verifier_concrete,
};

/// The member combination of one case of the private surface's crossing.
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
    delivery_proof: DeliveryProofConcrete,
    random_source: RandomSourceKind,
}

/// The crossing the private surface names: every member of each family's
/// declared set, filtered by declaration where the surface states a filter,
/// the kem concretes once per scope their declarations provide, and the
/// delivery proof concretes with the family's mock selection appended.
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
    let delivery_proofs: Vec<DeliveryProofConcrete> = DELIVERY_PROOF_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NoFailure,
        )))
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
                                    for delivery_proof in &delivery_proofs {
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
                                                delivery_proof: *delivery_proof,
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
    }
    members
}

/// The case params of one member combination, the chain selection the caller
/// arranges and the random source the member combination carries.
fn case_params(
    members: &CaseMembers,
    selection: ChainSelection,
    random_source: RandomSourceKind,
) -> super::interface::KeyAgreementConsumerCaseParams {
    build_key_agreement_consumer_case_params(KeyAgreementConsumerCaseParamsOverrides {
        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(members.pairing),
            ..Default::default()
        })),
        hash_to_scalar: Some(CreateHashToScalarParams {
            concrete: members.hash_to_scalar,
        }),
        encoding: Some(CreateEncodingParams {
            selection: members.encoding,
        }),
        chain_forms: Some(KeyAgreementConsumerChainFormsCaseParams {
            concrete: members.chain_forms,
            identifier: members.chain_forms_identifier,
        }),
        chain: Some(CreateChainParams { selection }),
        kem: Some(CreateKemParams {
            concrete: members.kem,
            scope: members.scope,
        }),
        random_source: Some(CreateRandomSourceParams {
            kind: random_source,
        }),
    })
}

/// The canonicals and roots every case runs over.
fn case_payload_bits() -> ([&'static [u8]; 2], hashing::Root, hashing::Root) {
    (
        [
            b"example-package@1.0.0".as_slice(),
            b"example-package@2.0.0".as_slice(),
        ],
        build_root(Default::default()),
        build_root(RootConstructorParamsOverrides {
            bytes: Some([0x11; 32]),
        }),
    )
}

/// Runs one case of one block: the case consumer the block declares, the
/// member combination, the chain selection, and the random source arranged.
fn run_one_case<C: IKeyAgreementConsumerCaseConsumer>(
    consumer: C,
    members: &CaseMembers,
    selection: ChainSelection,
    random_source: RandomSourceKind,
) -> super::interface::KeyAgreementConsumerCaseReturn<C::Output> {
    let (canonicals, first_root, second_root) = case_payload_bits();
    let roots = [&first_root, &second_root];
    run_key_agreement_consumer_case(
        &build_key_agreement_consumer_case_deps(consumer, Default::default()),
        case_params(members, selection, random_source),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    )
}

fn copy_encoding_declaration(declaration: &EncodingDeclaration) -> EncodingDeclaration {
    EncodingDeclaration {
        concrete: declaration.concrete,
        identifier: declaration.identifier,
        adapter_version: declaration.adapter_version,
        interface_version: declaration.interface_version,
        type_name: declaration.type_name,
    }
}

/// The shared body every block's local case consumer realizes: the typed
/// contexts built by `build_delivery_context` over
/// `<C as IEntitlementStateAdapter>::Forms`, the consumer constructed by
/// `build_key_agreement_consumer` passing `payload`'s adapters, chain,
/// identities, resolved declarations, and `kem_concrete` with the selected
/// `key_agreement_concrete`, the block's single `create_key_agreement` call
/// with `concrete` overridden via `build_key_agreement_concrete`, and the
/// result returned whole.
fn create_key_agreement_once<P, C, E, K>(
    payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
    key_agreement: KeyAgreementConcrete,
    overrides: KeyAgreementConsumerConstructorParamsOverrides,
) -> CreateKeyAgreementReturn<KeyAgreementConsumerReturn>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    E: IEncoderAdapter + IDecoderAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
{
    type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
    let consumer = build_key_agreement_consumer(
        payload.pairing,
        payload.chain,
        payload.hash_to_scalar,
        payload.encoder,
        payload.random,
        payload.kem,
        build_delivery_context::<Forms<C>, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default()),
        build_delivery_context::<Forms<C>, TransferPurpose>(
            DELIVERY_PURPOSE_TRANSFER,
            Default::default(),
        ),
        payload.identities.clone(),
        payload.identities[0],
        KeyAgreementConsumerConstructorParamsOverrides {
            pairing_declaration: Some(payload.pairing_declaration),
            chain_declaration: Some(payload.chain_declaration),
            encoding_declaration: Some(copy_encoding_declaration(&payload.encoding_declaration)),
            chain_forms_declaration: Some(payload.chain_forms_declaration),
            kem_concrete: Some(payload.kem_concrete),
            key_agreement_concrete: Some(key_agreement),
            delivery_proof: overrides.delivery_proof,
            generate: overrides.generate,
            verifier: overrides.verifier,
            deployment_record: overrides.deployment_record,
            statement_version: overrides.statement_version,
            iterations: overrides.iterations,
        },
    );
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

fn mock_generate(
    mode: MockIGenerateAdapterFailureMode,
    kinds: Vec<crate::generate::provides::VectorKindConfiguration>,
) -> AdmittedGenerate {
    AdmittedGenerate {
        concrete: GenerateSelection::Mock(mode),
        identifier: GenerateConcrete::Mock,
        kinds,
    }
}

fn mock_verifier(mode: MockIVerifierAdapterFailureMode) -> AdmittedVerifier {
    AdmittedVerifier {
        concrete: VerifierConcrete::Mock(mode),
        identifier: VerifierConcreteKind::Mock,
    }
}

fn default_mock_generate() -> AdmittedGenerate {
    let params = build_create_generate_params(Default::default());
    AdmittedGenerate {
        concrete: params.concrete,
        identifier: GenerateConcrete::Mock,
        kinds: params.kinds,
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

fn assert_no_mock_emitted_file_exists() {
    for kind in [
        VectorKind::G1Addition,
        VectorKind::G1MultiScalarMultiplication,
        VectorKind::HashToScalar,
        VectorKind::DecodeRejection,
        VectorKind::IdentityMapping,
    ] {
        assert!(
            !Path::new(kind.name()).exists(),
            "no emitted file exists on the filesystem"
        );
    }
}

fn expected_incompatible() -> AdmitVerifierCompositionErrorReturn {
    AdmitVerifierCompositionErrorReturn::Incompatible {
        chain_forms: None,
        chain_member: Some(ChainMemberIdentifierDisagreement {
            required: ChainMemberIdentifier::Base,
            declared: ChainMemberIdentifier::Mock,
        }),
        encoding: None,
        verifier_form: None,
        contract_suite: None,
    }
}

/// Contract: own entry
///   `the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole` —
///   `create_key_agreement` and a consumer over the mock selections → `Ok`
///   whose output is `Ok` holding the files and the measurement whole.
/// Arrange: the mock `AdmittedGenerate` selection, each member of
///   `DELIVERY_PROOF_CONCRETES` and the mock delivery proof selection, and each
///   key agreement selection, with `AdmittedVerifier { concrete:
///   VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
///   identifier: VerifierConcreteKind::Mock }`; `iterations` of `3`.
/// Act:     `create_key_agreement`, once per case, inside the case consumer.
/// Assert:  the output is `Ok` holding `Ok(DeliveryProofConsumerSuccessReturn)`,
///   its `files` name no path twice with paths verified via `VectorKind::name()`
///   matching the mock generate concrete's records, and the measurement's
///   iterations equal the held count and its two costs equal independently
///   built `VerifyCost` values (`execution_gas` in `gas` `1` and `l1_data_fee`
///   in `wei` `2`).
/// Boundary: `run_key_agreement_consumer_case`, the factories and family
///   declaration lookups it composes, `create_key_agreement`, the selected
///   concrete's `try_new`, `KeyAgreementConsumer::try_new`,
///   `consume_key_agreement`, `lookup_envelope_declaration`,
///   `create_delivery_proof`, `lookup_proof_declaration`,
///   `admit_proof_composition`, `DeliveryProofConsumer::try_new`,
///   `consume_delivery_proof`, `admit_verifier_composition`,
///   `lookup_verifier_declaration`, `lookup_generate_declaration`,
///   `admit_generate_composition`, `create_generate`, `consume_generate`,
///   `emit`, `create_verifier`, `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete, the operating system's
///   generator and monotonic clock running real.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole() {
    // Arrange
    struct CaseConsumer {
        key_agreement: KeyAgreementConcrete,
        proof: DeliveryProofConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    delivery_proof: Some(self.proof),
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    let expected_cost = expected_verify_cost();

    for members in case_members() {
        // Act
        let result = run_one_case(
            CaseConsumer {
                key_agreement: members.key_agreement,
                proof: members.delivery_proof,
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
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
    // the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole
}

/// Contract: own entry
///   `an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file` —
///   a chain selection declaring another member than the verifier requires →
///   the composition refusal is the output whole and no file is written.
/// Arrange: `ChainSelection::Mock { failure_mode:
///   MockIChainAdapterFailureMode::NoFailure }` for
///   each member of `VERIFIER_CONCRETES` selected by `AdmittedVerifier {
///   concrete: build_verifier_concrete(member, Default::default()), identifier: member }`
///   and `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)`
///   with the mock `AdmittedGenerate` selection, against
///   `build_chain_selection(ChainMemberIdentifier::Base, Default::default())`
///   as the admitted counterfactual.
/// Act:     `create_key_agreement`, once per case, inside the case consumer.
/// Assert:  the output under `ChainSelection::Mock` matches
///   `Ok(CreateKeyAgreementSuccessReturn { output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::VerifierComposition(error))) })`
///   where `error` equals the complete `ChainMemberIdentifierDisagreement {
///   required: Base, declared: Mock }` by `assert_eq!` with no emitted file on
///   the filesystem, and the counterfactual under `Base` holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file() {
    // Arrange
    struct CaseConsumer {
        verifier: AdmittedVerifier,
        key_agreement: KeyAgreementConcrete,
        proof: DeliveryProofConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    delivery_proof: Some(self.proof),
                    generate: Some(default_mock_generate()),
                    verifier: Some(self.verifier.clone()),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    let verifier_selections: Vec<AdmittedVerifier> = VERIFIER_CONCRETES
        .iter()
        .map(|member| AdmittedVerifier {
            concrete: build_verifier_concrete(*member, VerifierConcreteOverrides),
            identifier: *member,
        })
        .chain(core::iter::once(mock_verifier(
            MockIVerifierAdapterFailureMode::NoFailure,
        )))
        .collect();
    let expected_error = expected_incompatible();

    for members in case_members() {
        for verifier in &verifier_selections {
            // Act
            let refusing = run_one_case(
                CaseConsumer {
                    verifier: verifier.clone(),
                    key_agreement: members.key_agreement,
                    proof: members.delivery_proof,
                },
                &members,
                ChainSelection::Mock {
                    failure_mode: MockIChainAdapterFailureMode::NoFailure,
                },
                members.random_source,
            );

            // Assert
            let Ok(KeyAgreementConsumerCaseSuccessReturn {
                output:
                    Ok(envelope::CreateKeyAgreementSuccessReturn {
                        output:
                            Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::VerifierComposition(error),
                            )),
                    }),
            }) = refusing
            else {
                panic!("the output under `ChainSelection::Mock` is the composition refusal");
            };
            assert_eq!(error, expected_error);
            assert_no_mock_emitted_file_exists();

            // Act
            let admitted = run_one_case(
                CaseConsumer {
                    verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
                    key_agreement: members.key_agreement,
                    proof: members.delivery_proof,
                },
                &members,
                build_chain_selection(ChainMemberIdentifier::Base, ChainSelectionOverrides),
                members.random_source,
            );

            // Assert
            let success = admitted
                .expect("the case composes")
                .output
                .expect("the factory admits the concrete")
                .output
                .expect("the counterfactual under `Base` holds `Ok`");
            assert_eq!(success.measurement.iterations.get(), 3);
        }
    }
    // an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file
}

/// Contract: own entry
///   `a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member` —
///   empty kinds → the refusal `create_generate` returns is the output whole.
/// Arrange: each member of `GENERATE_CONCRETES` selected by `AdmittedGenerate {
///   concrete: build_generate_concrete(member, Default::default()), identifier: member,
///   kinds: Vec::new() }` with the mock verifier under `NoFailure`, against the
///   mock `AdmittedGenerate` with full kinds as the counterfactual.
/// Act:     `create_key_agreement`, once per case, inside the case consumer.
/// Assert:  the output under each declared member with empty kinds matches
///   `Ok(CreateKeyAgreementSuccessReturn { output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Generate(error))) })`
///   where `error` equals `CreateGenerateErrorReturn::MissingKind { kind:
///   VectorKind::G1Addition }` by `assert_eq!` with no emitted file on the
///   filesystem, and the mock counterfactual holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member() {
    // Arrange
    struct CaseConsumer {
        generate: AdmittedGenerate,
        key_agreement: KeyAgreementConcrete,
        proof: DeliveryProofConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    delivery_proof: Some(self.proof),
                    generate: Some(self.generate.clone()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    for members in case_members() {
        for member in GENERATE_CONCRETES {
            let generate = AdmittedGenerate {
                concrete: build_generate_concrete(*member, GenerateConcreteOverrides),
                identifier: *member,
                kinds: Vec::new(),
            };

            // Act
            let result = run_one_case(
                CaseConsumer {
                    generate,
                    key_agreement: members.key_agreement,
                    proof: members.delivery_proof,
                },
                &members,
                build_chain_selection(members.chain_member, ChainSelectionOverrides),
                members.random_source,
            );

            // Assert
            let Ok(KeyAgreementConsumerCaseSuccessReturn {
                output:
                    Ok(envelope::CreateKeyAgreementSuccessReturn {
                        output:
                            Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::Generate(error),
                            )),
                    }),
            }) = result
            else {
                panic!("the output under empty kinds is the generate factory refusal");
            };
            assert_eq!(
                error,
                CreateGenerateErrorReturn::MissingKind {
                    kind: VectorKind::G1Addition,
                }
            );
            assert_no_mock_emitted_file_exists();
        }

        // Act
        let counterfactual = run_one_case(
            CaseConsumer {
                generate: default_mock_generate(),
                key_agreement: members.key_agreement,
                proof: members.delivery_proof,
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        counterfactual
            .expect("the case composes")
            .output
            .expect("the factory admits the concrete")
            .output
            .expect("the mock counterfactual holds `Ok`");
    }
    // a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member
}

/// Contract: own entry
///   `the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive` —
///   the chain the consumer was constructed with is the chain the composition
///   admission and the verifier factory receive.
/// Arrange: each member of `DECLARED_CHAIN_MEMBERS` via `build_chain_selection`
///   against `ChainSelection::Mock { failure_mode:
///   MockIChainAdapterFailureMode::NoFailure }`,
///   the mock generate and verifier selections otherwise, the consumer
///   constructed by `build_key_agreement_consumer` over the received chain.
/// Act:     `create_key_agreement`, once per case, inside the case consumer.
/// Assert:  the output under `ChainMemberIdentifier::Base` holds `Ok` (the
///   chain's declaration reaching `admit_verifier_composition` and the chain
///   borrow reaching `CreateVerifierDeps.chain`) and the output under
///   `ChainSelection::Mock` matches the composition refusal carrying the
///   chain-member disagreement by `assert_eq!`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive()
 {
    // Arrange
    struct CaseConsumer {
        key_agreement: KeyAgreementConcrete,
        proof: DeliveryProofConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    delivery_proof: Some(self.proof),
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    let expected_error = expected_incompatible();

    for members in case_members() {
        for member in DECLARED_CHAIN_MEMBERS {
            // Act
            let admitted = run_one_case(
                CaseConsumer {
                    key_agreement: members.key_agreement,
                    proof: members.delivery_proof,
                },
                &members,
                build_chain_selection(*member, ChainSelectionOverrides),
                members.random_source,
            );

            // Assert
            admitted
                .expect("the case composes")
                .output
                .expect("the factory admits the concrete")
                .output
                .expect("the output under `ChainMemberIdentifier::Base` holds `Ok`");
        }

        // Act
        let refusing = run_one_case(
            CaseConsumer {
                key_agreement: members.key_agreement,
                proof: members.delivery_proof,
            },
            &members,
            ChainSelection::Mock {
                failure_mode: MockIChainAdapterFailureMode::NoFailure,
            },
            members.random_source,
        );

        // Assert
        let Ok(KeyAgreementConsumerCaseSuccessReturn {
            output:
                Ok(envelope::CreateKeyAgreementSuccessReturn {
                    output:
                        Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                            DeliveryProofConsumerErrorReturn::VerifierComposition(error),
                        )),
                }),
        }) = refusing
        else {
            panic!("the output under `ChainSelection::Mock` is the composition refusal");
        };
        assert_eq!(error, expected_error);
    }
    // the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive
}

/// Contract: own entry
///   `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports` —
///   the iteration count the consumer is constructed with is the count the
///   measurement reports.
/// Arrange: for each count of three and one, the mock `AdmittedGenerate`
///   selection and `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::NoFailure), identifier: VerifierConcreteKind::Mock }`.
/// Act:     `create_key_agreement`, once per case, inside the case consumer.
/// Assert:  `measurement.iterations.get()` equals the count.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports() {
    // Arrange
    struct CaseConsumer {
        iterations: NonZeroU32,
        key_agreement: KeyAgreementConcrete,
        proof: DeliveryProofConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    delivery_proof: Some(self.proof),
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: Some(self.iterations),
                    ..Default::default()
                },
            )
        }
    }

    for members in case_members() {
        for count in [3_u32, 1_u32] {
            let iterations = NonZeroU32::new(count).expect("the count is positive");

            // Act
            let result = run_one_case(
                CaseConsumer {
                    iterations,
                    key_agreement: members.key_agreement,
                    proof: members.delivery_proof,
                },
                &members,
                build_chain_selection(members.chain_member, ChainSelectionOverrides),
                members.random_source,
            );

            // Assert
            let success = result
                .expect("the case composes")
                .output
                .expect("the factory admits the concrete")
                .output
                .expect("the consumer emits and measures");
            assert_eq!(success.measurement.iterations.get(), count);
        }
    }
    // the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports
}

/// Contract: own entry
///   `the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs` —
///   the delivery proof selection the consumer holds is the concrete
///   `create_delivery_proof` constructs.
/// Arrange: `DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NonceDrawRefused)`,
///   then `NoFailure` as the counterfactual, with the mock `AdmittedGenerate`
///   selection and the `AdmittedVerifier` holding the verifier family's mock
///   concrete under `NoFailure`.
/// Act:     `create_key_agreement`, once per mode, inside the case consumer.
/// Assert:  the output under the refusing mode matches
///   `Ok(CreateKeyAgreementSuccessReturn { output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(error))))) })`
///   with `error` equal to `ProveMintErrorReturn::Mock(
///   MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)` by
///   `assert_eq!` and `NoFailure` holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  the delivery proof, generate, and verifier families' mock
///   concretes.
#[test]
fn the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs() {
    // Arrange
    struct CaseConsumer {
        mode: MockIDeliveryProofAdapterFailureMode,
        key_agreement: KeyAgreementConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    delivery_proof: Some(DeliveryProofConcrete::Mock(self.mode)),
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    for members in case_members() {
        // Act
        let refusing = run_one_case(
            CaseConsumer {
                mode: MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                key_agreement: members.key_agreement,
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        let Ok(KeyAgreementConsumerCaseSuccessReturn {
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
            panic!("the refusing mode returns the nonce-draw refusal whole");
        };
        assert_eq!(
            error,
            ProveMintErrorReturn::Mock(
                MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused
            )
        );

        // Act
        let counterfactual = run_one_case(
            CaseConsumer {
                mode: MockIDeliveryProofAdapterFailureMode::NoFailure,
                key_agreement: members.key_agreement,
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        counterfactual
            .expect("the case composes")
            .output
            .expect("the factory admits the concrete")
            .output
            .expect("the output under `NoFailure` holds `Ok`");
    }
    // the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: own entry
///   `a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached` —
///   emission refused → the refusal `emit` returns is the output whole, and
///   the verifier is not reached.
/// Arrange: `AdmittedGenerate { concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::WriteRefused), identifier: GenerateConcrete::Mock, kinds }`,
///   `kinds` the `kinds` of `build_create_generate_params(Default::default())`,
///   with `AdmittedVerifier { concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused), identifier: VerifierConcreteKind::Mock }`,
///   then the generate mock under `NoFailure` as the counterfactual.
/// Act:     `create_key_agreement`, once per mode, inside the case consumer.
/// Assert:  the output under the refusing mode matches
///   `Ok(CreateKeyAgreementSuccessReturn { output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::GenerateConsumer(EmitErrorReturn::Mock(MockIGenerateAdapterEmitErrorReturn::WriteRefused)))) })`
///   and the output under `NoFailure` matches
///   `Ok(CreateKeyAgreementSuccessReturn { output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier { relation: DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) }))) })`.
/// Boundary: as the first block states.
/// Mocked:  the generate and verifier families' mock concretes under their
///   failure modes.
#[test]
fn a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached() {
    // Arrange
    struct CaseConsumer {
        mode: MockIGenerateAdapterFailureMode,
        key_agreement: KeyAgreementConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            let kinds = build_create_generate_params(Default::default()).kinds;
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    generate: Some(mock_generate(self.mode, kinds)),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::RpcRefused)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    for members in case_members() {
        // Act
        let refusing = run_one_case(
            CaseConsumer {
                mode: MockIGenerateAdapterFailureMode::WriteRefused,
                key_agreement: members.key_agreement,
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        let Ok(KeyAgreementConsumerCaseSuccessReturn {
            output:
                Ok(envelope::CreateKeyAgreementSuccessReturn {
                    output:
                        Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                            DeliveryProofConsumerErrorReturn::GenerateConsumer(
                                EmitErrorReturn::Mock(
                                    MockIGenerateAdapterEmitErrorReturn::WriteRefused,
                                ),
                            ),
                        )),
                }),
        }) = refusing
        else {
            panic!("the refusing mode returns the emission refusal whole");
        };

        // Act
        let counterfactual = run_one_case(
            CaseConsumer {
                mode: MockIGenerateAdapterFailureMode::NoFailure,
                key_agreement: members.key_agreement,
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        let Ok(KeyAgreementConsumerCaseSuccessReturn {
            output:
                Ok(envelope::CreateKeyAgreementSuccessReturn {
                    output:
                        Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                            DeliveryProofConsumerErrorReturn::Measure(
                                MeasureErrorReturn::Verifier {
                                    relation: DeliveryRelation::Mint,
                                    error: VerifyOnChainErrorReturn::Mock(
                                        MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused,
                                    ),
                                },
                            ),
                        )),
                }),
        }) = counterfactual
        else {
            panic!("the counterfactual returns the verifier's refusal");
        };
    }
    // a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached
}

/// Contract: own entry
///   `a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded` —
///   measurement refused → the refusal `measure` returns is the output whole.
/// Arrange: the mock `AdmittedGenerate` selection under `NoFailure` with
///   `AdmittedVerifier { concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused), identifier: VerifierConcreteKind::Mock }`,
///   then `NoFailure` as the counterfactual.
/// Act:     `create_key_agreement`, once per mode, inside the case consumer.
/// Assert:  the output under the refusing mode matches
///   `Ok(CreateKeyAgreementSuccessReturn { output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier { relation: DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) }))) })`
///   and the output under `NoFailure` holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  the verifier family's mock concrete under its failure mode.
#[test]
fn a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded() {
    // Arrange
    struct CaseConsumer {
        mode: MockIVerifierAdapterFailureMode,
        key_agreement: KeyAgreementConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(self.mode)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    for members in case_members() {
        // Act
        let refusing = run_one_case(
            CaseConsumer {
                mode: MockIVerifierAdapterFailureMode::RpcRefused,
                key_agreement: members.key_agreement,
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        let Ok(KeyAgreementConsumerCaseSuccessReturn {
            output:
                Ok(envelope::CreateKeyAgreementSuccessReturn {
                    output:
                        Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                            DeliveryProofConsumerErrorReturn::Measure(
                                MeasureErrorReturn::Verifier {
                                    relation: DeliveryRelation::Mint,
                                    error: VerifyOnChainErrorReturn::Mock(
                                        MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused,
                                    ),
                                },
                            ),
                        )),
                }),
        }) = refusing
        else {
            panic!("the refusing mode returns the measurement refusal whole");
        };

        // Act
        let counterfactual = run_one_case(
            CaseConsumer {
                mode: MockIVerifierAdapterFailureMode::NoFailure,
                key_agreement: members.key_agreement,
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        counterfactual
            .expect("the case composes")
            .output
            .expect("the factory admits the concrete")
            .output
            .expect("the output under `NoFailure` holds `Ok`");
    }
    // a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded
}

/// Contract: own entry
///   `a_refused_draw_reaches_the_caller_of_create_key_agreement_whole` — the
///   random source's refusal is the output whole after the generate step
///   succeeds.
/// Arrange: the source obtained through `IRandomSourceConsumer` from
///   `create_random_source` for `RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused)`
///   through the case params with the mock `AdmittedGenerate` selection, then
///   each member of `RANDOM_SOURCE_KINDS` as the successful counterfactual.
/// Act:     `create_key_agreement`, once per source, inside the case consumer.
/// Assert:  the output under the refusing source matches
///   `Ok(CreateKeyAgreementSuccessReturn { output: Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(FillBytesErrorReturn::MockIRandomSourceAdapter))))) })`
///   and the output under each member of `RANDOM_SOURCE_KINDS` holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  the randomness family's mock concrete, selected by configuration.
#[test]
fn a_refused_draw_reaches_the_caller_of_create_key_agreement_whole() {
    // Arrange
    struct CaseConsumer {
        key_agreement: KeyAgreementConcrete,
    }

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, E, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, E, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            create_key_agreement_once(
                payload,
                self.key_agreement,
                KeyAgreementConsumerConstructorParamsOverrides {
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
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
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused),
        );

        // Assert
        let Ok(KeyAgreementConsumerCaseSuccessReturn {
            output:
                Ok(envelope::CreateKeyAgreementSuccessReturn {
                    output:
                        Err(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                            DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(
                                MintErrorReturn::RandomSource(
                                    FillBytesErrorReturn::MockIRandomSourceAdapter,
                                ),
                            )),
                        )),
                }),
        }) = refusing
        else {
            panic!("the refusing source returns the draw refusal whole");
        };

        for kind in RANDOM_SOURCE_KINDS {
            // Act
            let counterfactual = run_one_case(
                CaseConsumer {
                    key_agreement: members.key_agreement,
                },
                &members,
                build_chain_selection(members.chain_member, ChainSelectionOverrides),
                *kind,
            );

            // Assert
            counterfactual
                .expect("the case composes")
                .output
                .expect("the factory admits the concrete")
                .output
                .expect("the output under each member of `RANDOM_SOURCE_KINDS` holds `Ok`");
        }
    }
    // a_refused_draw_reaches_the_caller_of_create_key_agreement_whole
}
