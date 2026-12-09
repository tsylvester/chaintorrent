#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration surface of `KemConsumer` over the case runner.
//!
//! Own entries, each proven by the block of the same name:
//!   `the_files_and_the_measurement_reach_the_caller_of_create_kem_whole`,
//!   `an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file`,
//!   `a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member`,
//!   `the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive`,
//!   `the_key_agreement_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`,
//!   `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports`,
//!   `the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`,
//!   `a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached`,
//!   `a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded`,
//!   `a_refused_draw_reaches_the_caller_of_create_kem_whole`.
//!
//! Absorbed entries, each proven by the blocks named after it:
//!   `key_agreement_consumer` entry
//!   `the_files_and_the_measurement_reach_the_caller_of_create_key_agreement_whole`
//!   and `kem/factory` entry
//!   `every_concrete_is_constructed_under_the_scope_it_declares`
//!     (`the_files_and_the_measurement_reach_the_caller_of_create_kem_whole`);
//!   `key_agreement_consumer` entries
//!   `an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file`,
//!   `a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member`,
//!   `the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive`,
//!   and `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports`
//!     (the blocks of the same names);
//!   `key_agreement_consumer` entries
//!   `the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`,
//!   `a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached`,
//!   and `a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded`
//!     (the blocks of the same names);
//!   `a_refused_draw_reaches_the_caller_of_create_key_agreement_whole`
//!     (`a_refused_draw_reaches_the_caller_of_create_kem_whole`).

use core::num::NonZeroU32;
use std::collections::HashSet;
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
    EnvelopeAlgebra, GenerateKeysErrorReturn, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete,
    MockIKeyAgreementAdapterFailureMode, MockIKeyAgreementAdapterGenerateKeysErrorReturn,
    build_key_agreement_concrete,
};
use hash_to_scalar::{
    CreateHashToScalarParams, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarIdentifier, LookupHashToScalarDeclarationDeps, LookupHashToScalarDeclarationParams,
    LookupHashToScalarDeclarationPayload, lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemDepsOverrides, CreateKemParams, CreateKemReturn, CreateKemSuccessReturn,
    IdentityScope, KEM_CONCRETES, LookupKemDeclarationDeps, LookupKemDeclarationParams,
    LookupKemDeclarationPayload, admit_kem_composition, build_create_kem_deps,
    build_create_kem_params, build_create_kem_payload, build_kem_concrete, create_kem,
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
    ConsumeKemConsumerCaseParams, ConsumeKemConsumerCasePayload, IKemConsumerCaseConsumer,
    KemConsumerCaseParams, KemConsumerCaseReturn, KemConsumerCaseSuccessReturn,
    KemConsumerChainFormsCaseParams, KemConsumerErrorReturn, KemConsumerReturn,
};
use super::mock::{
    KemConsumerCaseParamsOverrides, KemConsumerConstructorParamsOverrides, build_kem_consumer,
    build_kem_consumer_case_deps, build_kem_consumer_case_params, build_kem_consumer_case_payload,
    run_kem_consumer_case,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedIdentitiesOverrides, AdmittedIdentity,
    AdmittedKeyAgreement, AdmittedVerifier, build_admitted_identities,
};
use crate::delivery::provides::MintErrorReturn;
use crate::generate::provides::{
    CreateGenerateErrorReturn, EmitErrorReturn, GENERATE_CONCRETES, GenerateConcrete,
    GenerateConcreteOverrides, GenerateSelection, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode, VectorKind, build_create_generate_params,
    build_generate_concrete,
};
use crate::measure::provides::MeasureErrorReturn;
use crate::run::provides::{DeliveryProofConsumerErrorReturn, KeyAgreementConsumerErrorReturn};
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
    random_source: RandomSourceKind,
}

/// The crossing the case runner composes: every member of each family's
/// declared set, filtered by declaration where the surface states a filter.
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

/// The case params of one member combination, the chain selection the caller
/// arranges and the random source the caller arranges.
fn case_params(
    members: &CaseMembers,
    selection: ChainSelection,
    random_source: RandomSourceKind,
) -> KemConsumerCaseParams {
    build_kem_consumer_case_params(KemConsumerCaseParamsOverrides {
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
        chain_forms: Some(KemConsumerChainFormsCaseParams {
            concrete: members.chain_forms,
            identifier: members.chain_forms_identifier,
        }),
        chain: Some(CreateChainParams { selection }),
        random_source: Some(CreateRandomSourceParams {
            kind: random_source,
        }),
    })
}

/// Runs one case of one block: the case consumer the block declares, the
/// member combination, the chain selection, and the random source arranged.
fn run_one_case<C: IKemConsumerCaseConsumer>(
    consumer: C,
    members: &CaseMembers,
    selection: ChainSelection,
    random_source: RandomSourceKind,
) -> KemConsumerCaseReturn<C::Output> {
    run_kem_consumer_case(
        &build_kem_consumer_case_deps(consumer, Default::default()),
        case_params(members, selection, random_source),
        build_kem_consumer_case_payload(Default::default()),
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

/// The shared body every block's local case consumer realizes: the typed
/// contexts built by `build_delivery_context` over
/// `<C as IEntitlementStateAdapter>::Forms`, the admitted identities built by
/// `build_admitted_identities` with the variant the selected `scope` names,
/// the consumer constructed by `build_kem_consumer` passing `payload`'s
/// adapters, chain, source, contexts, resolved declarations, and the selected
/// `kem_concrete`, the block's single `create_kem` call with real
/// `admit_kem_composition` and `lookup_kem_declaration` in
/// `CreateKemDepsOverrides`, and the result returned whole.
fn create_kem_once<P, C, E>(
    payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
    kem: CreateKemParams,
    overrides: KemConsumerConstructorParamsOverrides,
) -> CreateKemReturn<KemConsumerReturn>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    E: IEncoderAdapter + IDecoderAdapter,
{
    type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
    let admitted_identities = identities_of(kem.scope);
    let consumer = build_kem_consumer(
        payload.pairing,
        payload.chain,
        payload.hash_to_scalar,
        payload.encoder,
        payload.random,
        build_delivery_context::<Forms<C>, MintPurpose>(DELIVERY_PURPOSE_MINT, Default::default()),
        build_delivery_context::<Forms<C>, TransferPurpose>(
            DELIVERY_PURPOSE_TRANSFER,
            Default::default(),
        ),
        &admitted_identities,
        KemConsumerConstructorParamsOverrides {
            pairing_declaration: Some(payload.pairing_declaration),
            chain_declaration: Some(payload.chain_declaration),
            encoding_declaration: Some(copy_encoding_declaration(&payload.encoding_declaration)),
            chain_forms_declaration: Some(payload.chain_forms_declaration),
            kem_concrete: Some(kem.concrete),
            key_agreement: overrides.key_agreement,
            delivery_proof: overrides.delivery_proof,
            generate: overrides.generate,
            verifier: overrides.verifier,
            deployment_record: overrides.deployment_record,
            statement_version: overrides.statement_version,
            iterations: overrides.iterations,
        },
    );
    create_kem(
        &build_create_kem_deps(
            payload.pairing,
            payload.hash_to_scalar,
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
        .chain(core::iter::once(AdmittedKeyAgreement {
            concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
            algebra: EnvelopeAlgebra::PairingElGamal,
        }))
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
///   `the_files_and_the_measurement_reach_the_caller_of_create_kem_whole` —
///   `create_kem` over the mock selection and each member of `KEM_CONCRETES`
///   with its looked-up scopes, with a consumer constructed from the adapters,
///   chain, resolved declarations, and typed contexts the case runner hands,
///   identities of the selected scope's variant, the mock key agreement
///   concrete or each member of `KEY_AGREEMENT_CONCRETES`, a member of
///   `DELIVERY_PROOF_CONCRETES` or the mock delivery proof selection, the mock
///   `AdmittedGenerate` under `NoFailure`, and `AdmittedVerifier { concrete:
///   VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
///   identifier: VerifierConcreteKind::Mock }` → `Ok` holding
///   `Ok(DeliveryProofConsumerSuccessReturn)`.
/// Arrange: the mock generate selection, each member of
///   `DELIVERY_PROOF_CONCRETES` and the mock delivery proof selection, each
///   key agreement selection, and the mock KEM selection with each member of
///   `KEM_CONCRETES` and its looked-up scopes, with the mock verifier under
///   `NoFailure`; `iterations` of `3`.
/// Act:     `create_kem`, once per case, inside the case consumer.
/// Assert:  the output is `Ok` holding `Ok(DeliveryProofConsumerSuccessReturn)`,
///   its `files` name no path twice with paths verified via `VectorKind::name()`
///   matching the mock generate concrete's records, and the measurement's
///   iterations equal the held count and its two costs equal independently
///   built `VerifyCost` values (`execution_gas` in `gas` `1` and `l1_data_fee`
///   in `wei` `2`).
/// Boundary: `run_kem_consumer_case`, the factories and family declaration
///   lookups it composes, `create_kem`, `lookup_kem_declaration`,
///   `admit_kem_composition`, the selected concrete's `try_new`,
///   `KemConsumer::try_new`, `consume_kem`, `create_key_agreement`,
///   `KeyAgreementConsumer::try_new`, `consume_key_agreement`,
///   `lookup_envelope_declaration`, `create_delivery_proof`,
///   `lookup_proof_declaration`, `admit_proof_composition`,
///   `DeliveryProofConsumer::try_new`, `consume_delivery_proof`,
///   `admit_verifier_composition`, `lookup_verifier_declaration`,
///   `lookup_generate_declaration`, `admit_generate_composition`,
///   `create_generate`, `consume_generate`, `emit`, `create_verifier`,
///   `consume_verifier`, and `measure`.
/// Mocked:  the verifier family's mock concrete, the operating system's
///   generator and monotonic clock running real.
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

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                KemConsumerConstructorParamsOverrides {
                    key_agreement: Some(self.key_agreement),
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
                    let mut paths = HashSet::new();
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

/// Contract: own entry
///   `an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file` —
///   a chain selection declaring another member than the verifier requires →
///   the composition refusal reaches the caller of `create_kem` inside
///   `KemConsumerErrorReturn::KeyAgreementConsumer`, before any factory call,
///   with no file written.
/// Arrange: `ChainSelection::Mock { failure_mode:
///   MockIChainAdapterFailureMode::NoFailure }` for
///   each member of `VERIFIER_CONCRETES` selected by `AdmittedVerifier {
///   concrete: build_verifier_concrete(member, Default::default()), identifier: member }`
///   and `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)`
///   with the mock `AdmittedGenerate` selection, against
///   `build_chain_selection(ChainMemberIdentifier::Base, Default::default())`
///   as the admitted counterfactual.
/// Act:     `create_kem`, once per case, inside the case consumer.
/// Assert:  the output matches
///   `Ok(CreateKemSuccessReturn { output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::VerifierComposition(error)))) })`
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
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                build_create_kem_params(Default::default()),
                KemConsumerConstructorParamsOverrides {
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
                },
                &members,
                ChainSelection::Mock {
                    failure_mode: MockIChainAdapterFailureMode::NoFailure,
                },
                members.random_source,
            );

            // Assert
            let Ok(KemConsumerCaseSuccessReturn {
                output:
                    Ok(CreateKemSuccessReturn {
                        output:
                            Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                    DeliveryProofConsumerErrorReturn::VerifierComposition(error),
                                ),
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
                },
                &members,
                build_chain_selection(ChainMemberIdentifier::Base, ChainSelectionOverrides),
                members.random_source,
            );

            // Assert
            admitted
                .expect("the case composes")
                .output
                .expect("the factory admits the concrete")
                .output
                .expect("the counterfactual under `Base` holds `Ok`");
        }
    }
    // an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file
}

/// Contract: own entry
///   `a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member` —
///   empty kinds → the refusal `create_generate` returns reaches the caller of
///   `create_kem` inside `KemConsumerErrorReturn::KeyAgreementConsumer`, with
///   no file written.
/// Arrange: each member of `GENERATE_CONCRETES` selected by `AdmittedGenerate {
///   concrete: build_generate_concrete(member, Default::default()), identifier: member,
///   kinds: Vec::new() }` with the mock verifier under `NoFailure`, against the
///   mock `AdmittedGenerate` with full kinds as the counterfactual.
/// Act:     `create_kem`, once per case, inside the case consumer.
/// Assert:  the output under each declared member with empty kinds matches
///   `Ok(CreateKemSuccessReturn { output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Generate(error)))) })`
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
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                build_create_kem_params(Default::default()),
                KemConsumerConstructorParamsOverrides {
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
                CaseConsumer { generate },
                &members,
                build_chain_selection(members.chain_member, ChainSelectionOverrides),
                members.random_source,
            );

            // Assert
            let Ok(KemConsumerCaseSuccessReturn {
                output:
                    Ok(CreateKemSuccessReturn {
                        output:
                            Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                    DeliveryProofConsumerErrorReturn::Generate(error),
                                ),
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
///   MockIChainAdapterFailureMode::NoFailure }`
///   over `PAIRING_CONCRETES` and `KEM_CONCRETES` with looked-up scopes, the
///   mock generate and verifier selections otherwise, the consumer constructed
///   by `build_kem_consumer` over the received chain.
/// Act:     `create_kem`, once per case, inside the case consumer.
/// Assert:  the output under `ChainMemberIdentifier::Base` holds `Ok` (the
///   chain's declaration reaching `admit_verifier_composition` and the chain
///   borrow reaching `CreateVerifierDeps.chain` through the consumers it
///   constructs) and the output under `ChainSelection::Mock` matches
///   `Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::VerifierComposition(error))))`
///   with the complete `ChainMemberIdentifierDisagreement { required: Base,
///   declared: Mock }` by `assert_eq!`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive()
 {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                KemConsumerConstructorParamsOverrides {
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
        for kem in declared_kem_selections() {
            for member in DECLARED_CHAIN_MEMBERS {
                // Act
                let admitted = run_one_case(
                    CaseConsumer { kem },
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
                CaseConsumer { kem },
                &members,
                ChainSelection::Mock {
                    failure_mode: MockIChainAdapterFailureMode::NoFailure,
                },
                members.random_source,
            );

            // Assert
            let Ok(KemConsumerCaseSuccessReturn {
                output:
                    Ok(CreateKemSuccessReturn {
                        output:
                            Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                    DeliveryProofConsumerErrorReturn::VerifierComposition(error),
                                ),
                            )),
                    }),
            }) = refusing
            else {
                panic!("the output under `ChainSelection::Mock` is the composition refusal");
            };
            assert_eq!(error, expected_error);
        }
    }
    // the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive
}

/// Contract: own entry
///   `the_key_agreement_selection_the_consumer_carries_is_the_concrete_the_factory_constructs` —
///   the key agreement selection the consumer holds is the concrete
///   `create_key_agreement` constructs.
/// Arrange: `AdmittedKeyAgreement` holding
///   `KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NonceDrawRefused)`
///   against `NoFailure` and each member of `KEY_AGREEMENT_CONCRETES` (via
///   `build_key_agreement_concrete`), with the mock `AdmittedGenerate` and
///   `AdmittedVerifier` under `NoFailure`.
/// Act:     `create_kem`, once per selection, inside the case consumer.
/// Assert:  `Ok` holding `Ok` under `NoFailure` and declared members and
///   `Ok(CreateKemSuccessReturn { output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(MintErrorReturn::KeyAgreementKeys(error)))))) })`
///   with `error` equal to `GenerateKeysErrorReturn::Mock(
///   MockIKeyAgreementAdapterGenerateKeysErrorReturn::NonceDrawRefused)` by
///   `assert_eq!` under `NonceDrawRefused`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_key_agreement_selection_the_consumer_carries_is_the_concrete_the_factory_constructs() {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
        key_agreement: AdmittedKeyAgreement,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                KemConsumerConstructorParamsOverrides {
                    key_agreement: Some(self.key_agreement),
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    let mut selections: Vec<AdmittedKeyAgreement> = KEY_AGREEMENT_CONCRETES
        .iter()
        .map(|member| AdmittedKeyAgreement {
            concrete: build_key_agreement_concrete(*member, Default::default()),
            algebra: EnvelopeAlgebra::PairingElGamal,
        })
        .collect();
    selections.push(AdmittedKeyAgreement {
        concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
        algebra: EnvelopeAlgebra::PairingElGamal,
    });
    selections.push(AdmittedKeyAgreement {
        concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NonceDrawRefused),
        algebra: EnvelopeAlgebra::PairingElGamal,
    });

    for members in case_members() {
        for kem in declared_kem_selections() {
            for key_agreement in &selections {
                // Act
                let result = run_one_case(
                    CaseConsumer {
                        kem,
                        key_agreement: *key_agreement,
                    },
                    &members,
                    build_chain_selection(members.chain_member, ChainSelectionOverrides),
                    members.random_source,
                );

                // Assert
                if key_agreement.concrete
                    == KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NonceDrawRefused,
                    )
                {
                    let Ok(KemConsumerCaseSuccessReturn {
                        output:
                            Ok(CreateKemSuccessReturn {
                                output:
                                    Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                            DeliveryProofConsumerErrorReturn::Measure(
                                                MeasureErrorReturn::Mint(
                                                    MintErrorReturn::KeyAgreementKeys(error),
                                                ),
                                            ),
                                        ),
                                    )),
                            }),
                    }) = result
                    else {
                        panic!("the refusing selection returns the nonce-draw refusal whole");
                    };
                    assert_eq!(
                        error,
                        GenerateKeysErrorReturn::Mock(
                            MockIKeyAgreementAdapterGenerateKeysErrorReturn::NonceDrawRefused
                        )
                    );
                } else {
                    result
                        .expect("the case composes")
                        .output
                        .expect("the factory admits the concrete")
                        .output
                        .expect("`Ok` holds under `NoFailure` and declared members");
                }
            }
        }
    }
    // the_key_agreement_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: own entry
///   `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports` —
///   the iteration count the consumer is constructed with is the count the
///   measurement reports.
/// Arrange: for each count of three and one, the mock `AdmittedGenerate`
///   selection and `AdmittedVerifier { concrete: VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::NoFailure), identifier: VerifierConcreteKind::Mock }`.
/// Act:     `create_kem`, once per case, inside the case consumer.
/// Assert:  `measurement.iterations.get()` equals the count.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports() {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
        iterations: NonZeroU32,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                KemConsumerConstructorParamsOverrides {
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: Some(self.iterations),
                    ..Default::default()
                },
            )
        }
    }

    for members in case_members() {
        for kem in declared_kem_selections() {
            for count in [3_u32, 1_u32] {
                let iterations = NonZeroU32::new(count).expect("the count is positive");

                // Act
                let result = run_one_case(
                    CaseConsumer { kem, iterations },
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
/// Act:     `create_kem`, once per mode, inside the case consumer.
/// Assert:  the output under the refusing mode matches
///   `Ok(CreateKemSuccessReturn { output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(error)))))) })`
///   with `error` equal to `ProveMintErrorReturn::Mock(
///   MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)` by
///   `assert_eq!` and `NoFailure` holds `Ok`.
/// Boundary: as the blocks above state.
/// Mocked:  the delivery proof, generate, and verifier families' mock
///   concretes.
#[test]
fn the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs() {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
        mode: MockIDeliveryProofAdapterFailureMode,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                KemConsumerConstructorParamsOverrides {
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
        for kem in declared_kem_selections() {
            // Act
            let refusing = run_one_case(
                CaseConsumer {
                    kem,
                    mode: MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                },
                &members,
                build_chain_selection(members.chain_member, ChainSelectionOverrides),
                members.random_source,
            );

            // Assert
            let Ok(KemConsumerCaseSuccessReturn {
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
                    kem,
                    mode: MockIDeliveryProofAdapterFailureMode::NoFailure,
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
    }
    // the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: own entry
///   `a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached` —
///   emission refused → the refusal `emit` returns reaches the caller of
///   `create_kem` whole inside the key agreement consumer's variant inside
///   this consumer's, and the verifier is not reached.
/// Arrange: `AdmittedGenerate { concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::WriteRefused), identifier: GenerateConcrete::Mock, kinds }`,
///   `kinds` the `kinds` of `build_create_generate_params(Default::default())`,
///   with `AdmittedVerifier { concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused), identifier: VerifierConcreteKind::Mock }`,
///   then the generate mock under `NoFailure` as the counterfactual.
/// Act:     `create_kem`, once per mode, inside the case consumer.
/// Assert:  the output under the refusing mode matches
///   `Ok(CreateKemSuccessReturn { output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::GenerateConsumer(EmitErrorReturn::Mock(MockIGenerateAdapterEmitErrorReturn::WriteRefused))))) })`
///   and the output under `NoFailure` matches
///   `Ok(CreateKemSuccessReturn { output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier { relation: DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) })))) })`.
/// Boundary: as the blocks above state.
/// Mocked:  the generate and verifier families' mock concretes under their
///   failure modes.
#[test]
fn a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached() {
    // Arrange
    struct CaseConsumer {
        mode: MockIGenerateAdapterFailureMode,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            let kinds = build_create_generate_params(Default::default()).kinds;
            create_kem_once(
                payload,
                build_create_kem_params(Default::default()),
                KemConsumerConstructorParamsOverrides {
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
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        let Ok(KemConsumerCaseSuccessReturn {
            output:
                Ok(CreateKemSuccessReturn {
                    output:
                        Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                            KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::GenerateConsumer(
                                    EmitErrorReturn::Mock(
                                        MockIGenerateAdapterEmitErrorReturn::WriteRefused,
                                    ),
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
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        let Ok(KemConsumerCaseSuccessReturn {
            output:
                Ok(CreateKemSuccessReturn {
                    output:
                        Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                            KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::Measure(
                                    MeasureErrorReturn::Verifier {
                                        relation: DeliveryRelation::Mint,
                                        error: VerifyOnChainErrorReturn::Mock(
                                            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused,
                                        ),
                                    },
                                ),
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
///   measurement refused → the refusal `measure` returns reaches the caller of
///   `create_kem` whole, carried unchanged with the relation it submitted.
/// Arrange: the mock `AdmittedGenerate` selection under `NoFailure` with
///   `AdmittedVerifier { concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused), identifier: VerifierConcreteKind::Mock }`,
///   then `NoFailure` as the counterfactual.
/// Act:     `create_kem`, once per mode, inside the case consumer.
/// Assert:  the output under the refusing mode matches
///   `Ok(CreateKemSuccessReturn { output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Verifier { relation: DeliveryRelation::Mint, error: VerifyOnChainErrorReturn::Mock(MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) })))) })`
///   and the output under `NoFailure` holds `Ok`.
/// Boundary: as the blocks above state.
/// Mocked:  the verifier family's mock concrete under its failure mode.
#[test]
fn a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded() {
    // Arrange
    struct CaseConsumer {
        mode: MockIVerifierAdapterFailureMode,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                build_create_kem_params(Default::default()),
                KemConsumerConstructorParamsOverrides {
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
            },
            &members,
            build_chain_selection(members.chain_member, ChainSelectionOverrides),
            members.random_source,
        );

        // Assert
        let Ok(KemConsumerCaseSuccessReturn {
            output:
                Ok(CreateKemSuccessReturn {
                    output:
                        Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                            KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                DeliveryProofConsumerErrorReturn::Measure(
                                    MeasureErrorReturn::Verifier {
                                        relation: DeliveryRelation::Mint,
                                        error: VerifyOnChainErrorReturn::Mock(
                                            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused,
                                        ),
                                    },
                                ),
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
///   `a_refused_draw_reaches_the_caller_of_create_kem_whole` — the random
///   source's refusal reaches the caller of `create_kem` whole inside the mint
///   delivery's own variant, after the generate step succeeds.
/// Arrange: the source obtained through `IRandomSourceConsumer` from
///   `create_random_source` for `RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused)`
///   through the case params with the mock `AdmittedGenerate` selection, then
///   each member of `RANDOM_SOURCE_KINDS` as the successful counterfactual.
/// Act:     `create_kem`, once per source, inside the case consumer.
/// Assert:  the output under the refusing source matches
///   `Ok(CreateKemSuccessReturn { output: Err(KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(FillBytesErrorReturn::MockIRandomSourceAdapter)))))) })`
///   and the output under each member of `RANDOM_SOURCE_KINDS` holds `Ok`.
/// Boundary: as the blocks above state.
/// Mocked:  the randomness family's mock concrete, selected by configuration.
#[test]
fn a_refused_draw_reaches_the_caller_of_create_kem_whole() {
    // Arrange
    struct CaseConsumer {
        kem: CreateKemParams,
    }

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, E>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            create_kem_once(
                payload,
                self.kem,
                KemConsumerConstructorParamsOverrides {
                    generate: Some(default_mock_generate()),
                    verifier: Some(mock_verifier(MockIVerifierAdapterFailureMode::NoFailure)),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            )
        }
    }

    for members in case_members() {
        for kem in declared_kem_selections() {
            // Act
            let refusing = run_one_case(
                CaseConsumer { kem },
                &members,
                build_chain_selection(members.chain_member, ChainSelectionOverrides),
                RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused),
            );

            // Assert
            let Ok(KemConsumerCaseSuccessReturn {
                output:
                    Ok(CreateKemSuccessReturn {
                        output:
                            Err(KemConsumerErrorReturn::KeyAgreementConsumer(
                                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                    DeliveryProofConsumerErrorReturn::Measure(
                                        MeasureErrorReturn::Mint(MintErrorReturn::RandomSource(
                                            FillBytesErrorReturn::MockIRandomSourceAdapter,
                                        )),
                                    ),
                                ),
                            )),
                    }),
            }) = refusing
            else {
                panic!("the refusing source returns the draw refusal whole");
            };

            for kind in RANDOM_SOURCE_KINDS {
                // Act
                let counterfactual = run_one_case(
                    CaseConsumer { kem },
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
    }
    // a_refused_draw_reaches_the_caller_of_create_kem_whole
}
