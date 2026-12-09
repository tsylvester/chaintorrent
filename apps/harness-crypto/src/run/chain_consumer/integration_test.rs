#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration surface of `ChainConsumer` over the case runner.
//!
//! Own entries, each proven by the block of the same name:
//!   `the_files_and_the_measurement_reach_the_caller_of_create_chain_whole`,
//!   `a_refused_mint_context_returns_its_field_and_no_file_is_written`,
//!   `a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted`,
//!   `the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`.
//!
//! Absorbed `kem_consumer` entries, part 1:
//!   `the_files_and_the_measurement_reach_the_caller_of_create_kem_whole` is proven by
//!   `the_files_and_the_measurement_reach_the_caller_of_create_chain_whole`;
//!   `an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file`,
//!   `a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member`,
//!   `the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive`,
//!   and `the_key_agreement_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`
//!   are each proven by the block of the same name.
//!
//! Absorbed `kem_consumer` entries, part 2:
//!   `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports`,
//!   `the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`,
//!   `a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached`,
//!   and `a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded`
//!   are each proven by the block of the same name;
//!   `a_refused_draw_reaches_the_caller_of_create_kem_whole` is proven by
//!   `a_refused_draw_reaches_the_caller_of_create_chain_whole`.
//!
//! Absorbed `admit_contexts` and `kem/factory` entries:
//!   `every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value`
//!   and `every_concrete_is_constructed_under_the_scope_it_declares` are proven by
//!   `the_files_and_the_measurement_reach_the_caller_of_create_chain_whole`;
//!   `a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete`
//!   is proven by `a_refused_mint_context_returns_its_field_and_no_file_is_written` and
//!   `a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted`.
//!
//! Absorbed `chain/factory` entries:
//!   `every_declared_member_is_constructed_under_the_declaration_it_owns`,
//!   `every_chain_member_declaration_is_read_without_constructing_the_member`,
//!   `a_value_the_selection_admission_returned_reaches_the_chain_the_factory_constructs`,
//!   `a_base_selection_carries_settings_admitted_from_its_own_document`,
//!   `the_declared_settings_are_admitted_through_the_real_constructors`,
//!   `chain_forms_entitlement_survives_its_field_round_trip`, and
//!   `chain_forms_chain_identifier_survives_its_field_round_trip` are proven by
//!   `the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive`
//!   and `the_files_and_the_measurement_reach_the_caller_of_create_chain_whole`.

use core::num::NonZeroU32;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, CreateChainDeps,
    CreateChainParams, CreateChainPayload, CreateChainReturn, DECLARED_CHAIN_MEMBERS,
    FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantity, IChainForms,
    MockIChainAdapterFailureMode, admit_chain_composition, build_chain_selection,
    build_fee_description, build_fee_entry, create_chain, lookup_chain_declaration,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsIdentifier,
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, CreateEncodingParams, ENCODING_CONCRETES,
    EncodingConcrete, EncodingDeclaration, EncodingIdentifier, FromFieldErrorReturn,
    IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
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
    DeriveIdentityErrorReturn, IdentityScope, KEM_CONCRETES, KemConcrete, LookupKemDeclarationDeps,
    LookupKemDeclarationParams, LookupKemDeclarationPayload, build_kem_concrete,
    lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference,
    LookupPairingDeclarationDeps, LookupPairingDeclarationParams, LookupPairingDeclarationPayload,
    PAIRING_CONCRETES, PairingConcrete, PairingCurve, build_create_pairing_params,
    lookup_pairing_declaration,
};
use proof::{
    DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete,
    DeliveryRelation, DeliveryStatementVersionIdentifier, MockIDeliveryProofAdapterFailureMode,
    MockIDeliveryProofAdapterProveMintErrorReturn, ProveMintErrorReturn,
    build_create_delivery_proof_params,
};
use random::{
    CreateRandomSourceParams, FillBytesErrorReturn, MockIRandomSourceAdapterFailureMode,
    RANDOM_SOURCE_KINDS, RandomSourceKind,
};

use super::interface::{
    ChainConsumerCaseParams, ChainConsumerCaseReturn, ChainConsumerChainFormsCaseParams,
    ChainConsumerErrorReturn, ChainConsumerReturn, ConsumeChainConsumerCaseParams,
    ConsumeChainConsumerCasePayload, IChainConsumerCaseConsumer,
};
use super::mock::{
    ChainConsumerCaseParamsOverrides, build_chain_consumer, build_chain_consumer_case_deps,
    build_chain_consumer_case_params, build_chain_consumer_case_payload, run_chain_consumer_case,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedIdentitiesOverrides, AdmittedIdentity,
    AdmittedKem, AdmittedKeyAgreement, AdmittedStatements, AdmittedStatementsOverrides,
    AdmittedVerifier, CanonicalDeliveryContextOverrides, build_admitted_identities,
    build_admitted_statements, build_canonical_delivery_context,
};
use crate::delivery::provides::MintErrorReturn;
use crate::generate::provides::{
    CreateGenerateErrorReturn, EmitErrorReturn, GENERATE_CONCRETES, GenerateConcrete,
    GenerateConcreteOverrides, GenerateSelection, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode, VectorKind, build_create_generate_params,
    build_generate_concrete,
};
use crate::measure::provides::MeasureErrorReturn;
use crate::run::provides::{
    AdmitContextsErrorReturn, DeliveryContextField, DeliveryProofConsumerErrorReturn,
    DeliveryProofConsumerSuccessReturn, KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionErrorReturn, ChainMemberIdentifierDisagreement,
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VERIFIER_CONCRETES, VerifierConcrete, VerifierConcreteKind, VerifierConcreteOverrides,
    VerifyCost, VerifyOnChainErrorReturn, build_verifier_concrete,
};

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

fn case_params(members: &CaseMembers, random_source: RandomSourceKind) -> ChainConsumerCaseParams {
    build_chain_consumer_case_params(ChainConsumerCaseParamsOverrides {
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
        chain_forms: Some(ChainConsumerChainFormsCaseParams {
            concrete: members.chain_forms,
            identifier: members.chain_forms_identifier,
        }),
        random_source: Some(CreateRandomSourceParams {
            kind: random_source,
        }),
    })
}

#[derive(Clone)]
struct CaseArrangement {
    selection: ChainSelection,
    statements: AdmittedStatements,
    identities: AdmittedIdentities,
    kem: AdmittedKem,
    key_agreement: AdmittedKeyAgreement,
    delivery_proof: DeliveryProofConcrete,
    generate: AdmittedGenerate,
    verifier: AdmittedVerifier,
    deployment_record: Option<CanonicalFieldValue>,
    statement_version: DeliveryStatementVersionIdentifier,
    iterations: NonZeroU32,
}

struct CaseConsumer {
    arrangement: CaseArrangement,
}

type CaseResult = ChainConsumerCaseReturn<CreateChainReturn<ChainConsumerReturn>>;

fn copy_encoding_declaration(declaration: &EncodingDeclaration) -> EncodingDeclaration {
    EncodingDeclaration {
        concrete: declaration.concrete,
        identifier: declaration.identifier,
        adapter_version: declaration.adapter_version,
        interface_version: declaration.interface_version,
        type_name: declaration.type_name,
    }
}

fn create_chain_once<P, E, F>(
    payload: ConsumeChainConsumerCasePayload<'_, P, E, F>,
    arrangement: &CaseArrangement,
) -> CreateChainReturn<ChainConsumerReturn>
where
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
{
    let statements = arrangement.statements.clone();
    let identities = arrangement.identities.clone();
    let consumer = build_chain_consumer(
        payload.pairing,
        payload.hash_to_scalar,
        payload.encoder,
        payload.random,
        &statements,
        &identities,
        super::mock::ChainConsumerConstructorParamsOverrides {
            pairing_declaration: Some(payload.pairing_declaration),
            encoding_declaration: Some(copy_encoding_declaration(&payload.encoding_declaration)),
            chain_forms_declaration: Some(payload.chain_forms_declaration),
            kem: Some(arrangement.kem),
            key_agreement: Some(arrangement.key_agreement),
            delivery_proof: Some(arrangement.delivery_proof),
            generate: Some(arrangement.generate.clone()),
            verifier: Some(arrangement.verifier.clone()),
            deployment_record: Some(arrangement.deployment_record.clone()),
            statement_version: Some(arrangement.statement_version),
            iterations: Some(arrangement.iterations),
        },
    );
    create_chain::<F, _>(
        &CreateChainDeps {
            admit_chain_composition,
            lookup_chain_declaration,
            consumer,
        },
        CreateChainParams {
            selection: arrangement.selection.clone(),
        },
        CreateChainPayload {
            forms: &payload.chain_forms_declaration,
        },
    )
}

impl IChainConsumerCaseConsumer for CaseConsumer {
    type Output = CreateChainReturn<ChainConsumerReturn>;

    fn consume_chain_consumer_case<P, E, F>(
        &self,
        _params: ConsumeChainConsumerCaseParams,
        payload: ConsumeChainConsumerCasePayload<'_, P, E, F>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        E: IEncoderAdapter + IDecoderAdapter,
        F: IChainForms,
    {
        create_chain_once(payload, &self.arrangement)
    }
}

fn run_one_case(
    arrangement: &CaseArrangement,
    members: &CaseMembers,
    random_source: RandomSourceKind,
) -> CaseResult {
    run_chain_consumer_case(
        &build_chain_consumer_case_deps(
            CaseConsumer {
                arrangement: arrangement.clone(),
            },
            Default::default(),
        ),
        case_params(members, random_source),
        build_chain_consumer_case_payload(Default::default()),
    )
}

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

fn mock_generate(mode: MockIGenerateAdapterFailureMode) -> AdmittedGenerate {
    let params = build_create_generate_params(Default::default());
    AdmittedGenerate {
        concrete: GenerateSelection::Mock(mode),
        identifier: GenerateConcrete::Mock,
        kinds: params.kinds,
    }
}

fn default_mock_generate() -> AdmittedGenerate {
    mock_generate(MockIGenerateAdapterFailureMode::NoFailure)
}

fn mock_verifier(mode: MockIVerifierAdapterFailureMode) -> AdmittedVerifier {
    AdmittedVerifier {
        concrete: VerifierConcrete::Mock(mode),
        identifier: VerifierConcreteKind::Mock,
    }
}

fn default_arrangement(selection: ChainSelection) -> CaseArrangement {
    CaseArrangement {
        selection,
        statements: build_admitted_statements(Default::default()),
        identities: build_admitted_identities(Default::default()),
        kem: AdmittedKem {
            concrete: KemConcrete::Mock,
            scope: IdentityScope::Entitlement,
        },
        key_agreement: AdmittedKeyAgreement {
            concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
            algebra: EnvelopeAlgebra::PairingElGamal,
        },
        delivery_proof: build_create_delivery_proof_params(Default::default()).concrete,
        generate: default_mock_generate(),
        verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
        deployment_record: Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
        statement_version: DELIVERY_STATEMENT_VERSION_ONE,
        iterations: NonZeroU32::new(3).expect("three is positive"),
    }
}

fn declared_kem_selections() -> Vec<AdmittedKem> {
    let mut selections = Vec::new();
    for member in KEM_CONCRETES {
        let Ok(looked_up) = lookup_kem_declaration(
            &LookupKemDeclarationDeps,
            LookupKemDeclarationParams { concrete: *member },
            LookupKemDeclarationPayload,
        );
        for scope in looked_up.declaration.identity_scopes {
            selections.push(AdmittedKem {
                concrete: build_kem_concrete(*member, Default::default()),
                scope: *scope,
            });
        }
    }
    selections
}

fn kem_selections() -> Vec<AdmittedKem> {
    let mut selections = vec![AdmittedKem {
        concrete: KemConcrete::Mock,
        scope: IdentityScope::Entitlement,
    }];
    selections.extend(declared_kem_selections());
    selections
}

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

fn delivery_proof_selections() -> Vec<DeliveryProofConcrete> {
    DELIVERY_PROOF_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NoFailure,
        )))
        .collect()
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

fn expect_success(result: CaseResult) -> DeliveryProofConsumerSuccessReturn {
    result
        .expect("the case composes")
        .output
        .expect("the chain factory admits the selection")
        .output
        .expect("the chain consumer succeeds")
}

fn expect_chain_error(result: CaseResult) -> ChainConsumerErrorReturn {
    match result
        .expect("the case composes")
        .output
        .expect("the chain factory admits the selection")
        .output
    {
        Err(error) => error,
        Ok(_) => panic!("the chain consumer returns the arranged refusal"),
    }
}

fn expect_kem_error(result: CaseResult) -> KemConsumerErrorReturn {
    match expect_chain_error(result) {
        ChainConsumerErrorReturn::KemConsumer(error) => error,
        _ => panic!("the refusal passes through the KEM consumer"),
    }
}

fn expect_delivery_error(result: CaseResult) -> DeliveryProofConsumerErrorReturn {
    match expect_kem_error(result) {
        KemConsumerErrorReturn::KeyAgreementConsumer(
            KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(error),
        ) => error,
        _ => panic!("the refusal passes through the delivery-proof consumer"),
    }
}

fn expect_measure_error(result: CaseResult) -> MeasureErrorReturn {
    match expect_delivery_error(result) {
        DeliveryProofConsumerErrorReturn::Measure(error) => error,
        _ => panic!("the refusal passes through measurement"),
    }
}

fn expect_mint_error(result: CaseResult) -> MintErrorReturn {
    match expect_measure_error(result) {
        MeasureErrorReturn::Mint(error) => error,
        _ => panic!("the refusal passes through the mint measurement"),
    }
}

/// Contract: own entry `the_files_and_the_measurement_reach_the_caller_of_create_chain_whole` —
///   `create_chain` over the declared chain members returns the callee's files and measurement
///   whole; absorbed entries named in the module documentation are proven by this same composition.
/// Arrange: every filtered member combination, every KEM selection with matching identities,
///   every key-agreement and delivery-proof selection, mock generate and verifier under `NoFailure`,
///   and three iterations.
/// Act:     `create_chain`, once per case, through `run_chain_consumer_case`.
/// Assert:  success files are the independent `VectorKind::name()` paths with no path repeated,
///   the iteration count is three, and both costs equal the independent `VerifyCost` fixture.
/// Boundary: `run_chain_consumer_case`, its real factories, real `admit_chain_composition` and
///   `lookup_chain_declaration`, `create_chain`, `consume_chain`, `admit_contexts`, `create_kem`,
///   and the consumers and factories of the spec's private surface through `mint` and `transfer`.
/// Mocked:  the outer-edge family mock concretes the surface names; the operating system's generator
///   and monotonic clock run real.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_chain_whole() {
    // Arrange
    let expected_cost = expected_verify_cost();
    for members in case_members() {
        for kem in kem_selections() {
            for key_agreement in key_agreement_selections() {
                for proof in delivery_proof_selections() {
                    let selection =
                        build_chain_selection(members.chain_member, ChainSelectionOverrides);
                    let mut arrangement = default_arrangement(selection);
                    arrangement.kem = kem;
                    arrangement.identities = identities_of(kem.scope);
                    arrangement.key_agreement = key_agreement;
                    arrangement.delivery_proof = proof;

                    // Act
                    let result = run_one_case(&arrangement, &members, members.random_source);

                    // Assert
                    let success = expect_success(result);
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
    // the_files_and_the_measurement_reach_the_caller_of_create_chain_whole
}

/// Contract: own entry `a_refused_mint_context_returns_its_field_and_no_file_is_written` —
///   a refused mint context returns its field before the transfer admission, KEM construction,
///   or any file write.
/// Arrange: the mint source entitlement wrong for `Unsigned256`, then the buyer wrong for
///   `FixedBytes20`, over the member crossing.
/// Act:     `create_chain`, once per case, through `run_chain_consumer_case`.
/// Assert:  the whole `AdmitContextsErrorReturn` equals the independent literal-kind refusal,
///   in the mint variant, and no mock emitted file exists.
/// Boundary: as the first block states through `admit_contexts`; nothing after the mint admission runs.
/// Mocked:  as the first block states.
#[test]
fn a_refused_mint_context_returns_its_field_and_no_file_is_written() {
    // Arrange
    for members in case_members() {
        for buyer_case in [false, true] {
            let mint = build_canonical_delivery_context(CanonicalDeliveryContextOverrides {
                source_entitlement: (!buyer_case).then_some(CanonicalFieldValue::Unsigned64(1)),
                buyer: buyer_case.then_some(CanonicalFieldValue::Unsigned64(1)),
                ..Default::default()
            });
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection);
            arrangement.statements = build_admitted_statements(AdmittedStatementsOverrides {
                mint: Some(mint),
                ..Default::default()
            });

            // Act
            let result = run_one_case(&arrangement, &members, members.random_source);

            // Assert
            let error = match expect_chain_error(result) {
                ChainConsumerErrorReturn::MintContext(error) => error,
                _ => panic!("the refusal is the mint context's"),
            };
            let (field, expected) = if buyer_case {
                (
                    DeliveryContextField::Buyer,
                    CanonicalFieldKind::FixedBytes20,
                )
            } else {
                (
                    DeliveryContextField::SourceEntitlement,
                    CanonicalFieldKind::Unsigned256,
                )
            };
            assert_eq!(
                error,
                AdmitContextsErrorReturn::Field {
                    field,
                    error: FromFieldErrorReturn::WrongKind { expected },
                }
            );
            assert_no_mock_emitted_file_exists();
        }
    }
    // a_refused_mint_context_returns_its_field_and_no_file_is_written
}

/// Contract: own entry `a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted` —
///   a refused transfer context returns its field after the mint context was admitted.
/// Arrange: a valid mint context and a transfer old interval wrong for `Unsigned64`, over the member crossing.
/// Act:     `create_chain`, once per case, through `run_chain_consumer_case`.
/// Assert:  the whole `AdmitContextsErrorReturn` equals the literal-kind refusal in the transfer variant,
///   and no mock emitted file exists.
/// Boundary: as the first block states through both context admissions; no KEM construction or write runs.
/// Mocked:  as the first block states.
#[test]
fn a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted() {
    // Arrange
    for members in case_members() {
        let transfer = build_canonical_delivery_context(CanonicalDeliveryContextOverrides {
            old_interval: Some(CanonicalFieldValue::Unsigned256([0x43; 32])),
            ..Default::default()
        });
        let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
        let mut arrangement = default_arrangement(selection);
        arrangement.statements = build_admitted_statements(AdmittedStatementsOverrides {
            transfer: Some(transfer),
            ..Default::default()
        });

        // Act
        let result = run_one_case(&arrangement, &members, members.random_source);

        // Assert
        let error = match expect_chain_error(result) {
            ChainConsumerErrorReturn::TransferContext(error) => error,
            _ => panic!("the refusal is the transfer context's"),
        };
        assert_eq!(
            error,
            AdmitContextsErrorReturn::Field {
                field: DeliveryContextField::OldInterval,
                error: FromFieldErrorReturn::WrongKind {
                    expected: CanonicalFieldKind::Unsigned64
                },
            }
        );
        assert_no_mock_emitted_file_exists();
    }
    // a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted
}

/// Contract: own entry `the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs` —
///   the KEM selection and scope the consumer holds are the concrete and scope `create_kem` receives.
/// Arrange: each declared KEM member under each looked-up scope with matching identities, and the mock
///   concrete under matching and mismatched identity scopes.
/// Act:     `create_chain`, once per case, through `run_chain_consumer_case`.
/// Assert:  matching identities hold `Ok`; the asset scope with entitlement identities returns the
///   whole nested `WrongIdentityScope` refusal by `assert_eq!`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs() {
    // Arrange
    for members in case_members() {
        for kem in declared_kem_selections() {
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection);
            arrangement.kem = kem;
            arrangement.identities = identities_of(kem.scope);

            // Act
            let result = run_one_case(&arrangement, &members, members.random_source);

            // Assert
            expect_success(result);
        }
        for scope in [IdentityScope::Entitlement, IdentityScope::Asset] {
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection);
            arrangement.kem = AdmittedKem {
                concrete: KemConcrete::Mock,
                scope,
            };
            arrangement.identities = identities_of(scope);

            // Act
            let result = run_one_case(&arrangement, &members, members.random_source);

            // Assert
            expect_success(result);
        }
        let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
        let mut arrangement = default_arrangement(selection);
        arrangement.kem = AdmittedKem {
            concrete: KemConcrete::Mock,
            scope: IdentityScope::Asset,
        };
        arrangement.identities = build_admitted_identities(Default::default());

        // Act
        let result = run_one_case(&arrangement, &members, members.random_source);

        // Assert
        let error = expect_mint_error(result);
        assert_eq!(
            error,
            MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::WrongIdentityScope)
        );
    }
    // the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: absorbed entry `an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file` —
///   the verifier composition refusal reaches the caller of `create_chain` inside `KemConsumer` with no file written.
/// Arrange: each verifier concrete and the mock verifier against the mock chain selection, with the Base selection
///   as the admitted counterfactual.
/// Act:     `create_chain`, once per case, through `run_chain_consumer_case`.
/// Assert:  the composition error equals the whole `ChainMemberIdentifierDisagreement` and the counterfactual holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file() {
    // Arrange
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
            let mut arrangement = default_arrangement(ChainSelection::Mock {
                failure_mode: MockIChainAdapterFailureMode::NoFailure,
            });
            arrangement.verifier = verifier.clone();

            // Act
            let refusing = run_one_case(&arrangement, &members, members.random_source);

            // Assert
            match expect_delivery_error(refusing) {
                DeliveryProofConsumerErrorReturn::VerifierComposition(error) => {
                    assert_eq!(error, expected_error)
                }
                _ => panic!("the mock chain selection returns the composition refusal"),
            }
            assert_no_mock_emitted_file_exists();

            // Act
            let mut admitted_arrangement = default_arrangement(build_chain_selection(
                ChainMemberIdentifier::Base,
                ChainSelectionOverrides,
            ));
            admitted_arrangement.verifier =
                mock_verifier(MockIVerifierAdapterFailureMode::NoFailure);
            let admitted = run_one_case(&admitted_arrangement, &members, members.random_source);

            // Assert
            expect_success(admitted);
        }
    }
    // an_incompatible_verifier_selection_returns_the_composition_refusal_and_writes_no_file
}

/// Contract: absorbed entry `a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member` —
///   the generate factory's missing-kind refusal reaches the caller of `create_chain` with no file written.
/// Arrange: every declared generate concrete with empty kinds, against the full mock generate counterfactual.
/// Act:     `create_chain`, once per case, through `run_chain_consumer_case`.
/// Assert:  the whole `CreateGenerateErrorReturn::MissingKind` equals the independent error and the counterfactual holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member() {
    // Arrange
    for members in case_members() {
        for member in GENERATE_CONCRETES {
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection.clone());
            arrangement.generate = AdmittedGenerate {
                concrete: build_generate_concrete(*member, GenerateConcreteOverrides),
                identifier: *member,
                kinds: Vec::new(),
            };

            // Act
            let result = run_one_case(&arrangement, &members, members.random_source);

            // Assert
            match expect_delivery_error(result) {
                DeliveryProofConsumerErrorReturn::Generate(error) => assert_eq!(
                    error,
                    CreateGenerateErrorReturn::MissingKind {
                        kind: VectorKind::G1Addition
                    }
                ),
                _ => panic!("empty kinds return the generate factory refusal"),
            }
            assert_no_mock_emitted_file_exists();

            // Act
            let counterfactual = run_one_case(
                &default_arrangement(selection),
                &members,
                members.random_source,
            );

            // Assert
            expect_success(counterfactual);
        }
    }
    // a_missing_kind_refuses_at_the_generate_factory_after_composition_admits_every_declared_member
}

/// Contract: absorbed entry `the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive` —
///   the chain declaration and borrow the consumer receives reach the verifier composition and factory.
/// Arrange: every declared chain member through `build_chain_selection`, with the mock chain selection as the refusal case.
/// Act:     `create_chain`, once per case, through `run_chain_consumer_case`.
/// Assert:  declared members hold `Ok`, and the mock selection returns the whole member disagreement.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive()
 {
    // Arrange
    let expected_error = expected_incompatible();
    for members in case_members() {
        for kem in declared_kem_selections() {
            for member in DECLARED_CHAIN_MEMBERS {
                let mut arrangement =
                    default_arrangement(build_chain_selection(*member, ChainSelectionOverrides));
                arrangement.kem = kem;
                arrangement.identities = identities_of(kem.scope);

                // Act
                let admitted = run_one_case(&arrangement, &members, members.random_source);

                // Assert
                expect_success(admitted);
            }
            let mut arrangement = default_arrangement(ChainSelection::Mock {
                failure_mode: MockIChainAdapterFailureMode::NoFailure,
            });
            arrangement.kem = kem;
            arrangement.identities = identities_of(kem.scope);

            // Act
            let refusing = run_one_case(&arrangement, &members, members.random_source);

            // Assert
            match expect_delivery_error(refusing) {
                DeliveryProofConsumerErrorReturn::VerifierComposition(error) => {
                    assert_eq!(error, expected_error)
                }
                _ => panic!("the mock chain selection returns the composition refusal"),
            }
        }
    }
    // the_chain_the_consumer_carries_is_the_chain_the_composition_admission_and_the_verifier_factory_receive
}

/// Contract: absorbed entry `the_key_agreement_selection_the_consumer_carries_is_the_concrete_the_factory_constructs` —
///   the key-agreement selection the consumer holds is the concrete the key-agreement factory constructs.
/// Arrange: every declared member, the mock under `NoFailure`, and the mock under `NonceDrawRefused`.
/// Act:     `create_chain`, once per selection, through `run_chain_consumer_case`.
/// Assert:  `NoFailure` and declared members hold `Ok`; the refusing mock returns the whole nonce-draw error.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_key_agreement_selection_the_consumer_carries_is_the_concrete_the_factory_constructs() {
    // Arrange
    let mut selections = key_agreement_selections();
    selections.push(AdmittedKeyAgreement {
        concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NonceDrawRefused),
        algebra: EnvelopeAlgebra::PairingElGamal,
    });
    for members in case_members() {
        for kem in declared_kem_selections() {
            for key_agreement in &selections {
                let selection =
                    build_chain_selection(members.chain_member, ChainSelectionOverrides);
                let mut arrangement = default_arrangement(selection);
                arrangement.kem = kem;
                arrangement.identities = identities_of(kem.scope);
                arrangement.key_agreement = *key_agreement;

                // Act
                let result = run_one_case(&arrangement, &members, members.random_source);

                // Assert
                if key_agreement.concrete
                    == KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NonceDrawRefused,
                    )
                {
                    let error = expect_mint_error(result);
                    assert_eq!(
                        error,
                        MintErrorReturn::KeyAgreementKeys(GenerateKeysErrorReturn::Mock(
                            MockIKeyAgreementAdapterGenerateKeysErrorReturn::NonceDrawRefused
                        ))
                    );
                } else {
                    expect_success(result);
                }
            }
        }
    }
    // the_key_agreement_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: absorbed entry `the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports` —
///   the iteration count the consumer holds is the count the measurement reports.
/// Arrange: counts three and one over the member crossing.
/// Act:     `create_chain`, once per count, through `run_chain_consumer_case`.
/// Assert:  `measurement.iterations.get()` equals the arranged count.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports() {
    // Arrange
    for members in case_members() {
        for kem in declared_kem_selections() {
            for count in [3_u32, 1_u32] {
                let selection =
                    build_chain_selection(members.chain_member, ChainSelectionOverrides);
                let mut arrangement = default_arrangement(selection);
                arrangement.kem = kem;
                arrangement.identities = identities_of(kem.scope);
                arrangement.iterations = NonZeroU32::new(count).expect("the count is positive");

                // Act
                let result = run_one_case(&arrangement, &members, members.random_source);

                // Assert
                assert_eq!(expect_success(result).measurement.iterations.get(), count);
            }
        }
    }
    // the_iteration_count_the_consumer_carries_is_the_count_the_measurement_reports
}

/// Contract: absorbed entry `the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs` —
///   the delivery-proof selection the consumer holds is the concrete the delivery-proof factory constructs.
/// Arrange: the mock delivery proof under `NonceDrawRefused`, with `NoFailure` as counterfactual.
/// Act:     `create_chain`, once per mode, through `run_chain_consumer_case`.
/// Assert:  the refusing mode returns the whole nonce-draw error and `NoFailure` holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  the delivery-proof, generate, and verifier mock concretes.
#[test]
fn the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs() {
    // Arrange
    for members in case_members() {
        for kem in declared_kem_selections() {
            for mode in [
                MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                MockIDeliveryProofAdapterFailureMode::NoFailure,
            ] {
                let selection =
                    build_chain_selection(members.chain_member, ChainSelectionOverrides);
                let mut arrangement = default_arrangement(selection);
                arrangement.kem = kem;
                arrangement.identities = identities_of(kem.scope);
                arrangement.delivery_proof = DeliveryProofConcrete::Mock(mode);

                // Act
                let result = run_one_case(&arrangement, &members, members.random_source);

                // Assert
                if mode == MockIDeliveryProofAdapterFailureMode::NonceDrawRefused {
                    let error = expect_mint_error(result);
                    assert_eq!(
                        error,
                        MintErrorReturn::DeliveryProof(ProveMintErrorReturn::Mock(
                            MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused
                        ))
                    );
                } else {
                    expect_success(result);
                }
            }
        }
    }
    // the_delivery_proof_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: absorbed entry `a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached` —
///   an emission refusal returns before the verifier is reached.
/// Arrange: mock generate under `WriteRefused` with mock verifier under `RpcRefused`; `NoFailure` is the counterfactual.
/// Act:     `create_chain`, once per mode, through `run_chain_consumer_case`.
/// Assert:  the write refusal equals the whole mock emit error, and the counterfactual reaches the verifier's refusal.
/// Boundary: as the first block states.
/// Mocked:  the generate and verifier mock concretes under their failure modes.
#[test]
fn a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached() {
    // Arrange
    for members in case_members() {
        for mode in [
            MockIGenerateAdapterFailureMode::WriteRefused,
            MockIGenerateAdapterFailureMode::NoFailure,
        ] {
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection);
            arrangement.generate = mock_generate(mode);
            arrangement.verifier = mock_verifier(MockIVerifierAdapterFailureMode::RpcRefused);

            // Act
            let result = run_one_case(&arrangement, &members, members.random_source);

            // Assert
            if mode == MockIGenerateAdapterFailureMode::WriteRefused {
                match expect_delivery_error(result) {
                    DeliveryProofConsumerErrorReturn::GenerateConsumer(EmitErrorReturn::Mock(
                        inner,
                    )) => {
                        assert_eq!(inner, MockIGenerateAdapterEmitErrorReturn::WriteRefused);
                    }
                    _ => panic!("the write refusal returns before the verifier"),
                }
            } else {
                match expect_measure_error(result) {
                    MeasureErrorReturn::Verifier {
                        relation,
                        error: VerifyOnChainErrorReturn::Mock(inner),
                    } => {
                        assert_eq!(relation, DeliveryRelation::Mint);
                        assert_eq!(
                            inner,
                            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                        );
                    }
                    _ => panic!("the counterfactual reaches the verifier refusal"),
                }
            }
        }
    }
    // a_refused_write_returns_through_the_consumer_before_the_verifier_is_reached
}

/// Contract: absorbed entry `a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded` —
///   a measurement refusal returns after the generate step succeeded.
/// Arrange: mock verifier under `RpcRefused`, then `NoFailure` as the counterfactual.
/// Act:     `create_chain`, once per mode, through `run_chain_consumer_case`.
/// Assert:  the verifier error is whole with its mint relation, and `NoFailure` holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  the verifier mock concrete under its failure mode.
#[test]
fn a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded() {
    // Arrange
    for members in case_members() {
        for mode in [
            MockIVerifierAdapterFailureMode::RpcRefused,
            MockIVerifierAdapterFailureMode::NoFailure,
        ] {
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection);
            arrangement.verifier = mock_verifier(mode);

            // Act
            let result = run_one_case(&arrangement, &members, members.random_source);

            // Assert
            if mode == MockIVerifierAdapterFailureMode::RpcRefused {
                match expect_measure_error(result) {
                    MeasureErrorReturn::Verifier {
                        relation,
                        error: VerifyOnChainErrorReturn::Mock(inner),
                    } => {
                        assert_eq!(relation, DeliveryRelation::Mint);
                        assert_eq!(
                            inner,
                            MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                        );
                    }
                    _ => panic!("the measurement refusal reaches the caller"),
                }
            } else {
                expect_success(result);
            }
        }
    }
    // a_refused_chain_read_returns_through_the_consumer_after_the_generate_step_succeeded
}

/// Contract: absorbed entry `a_refused_draw_reaches_the_caller_of_create_chain_whole` —
///   the random source's draw refusal reaches the caller of `create_chain` whole.
/// Arrange: `RandomSourceKind::Mock(FillBytesRefused)`, then every member of `RANDOM_SOURCE_KINDS` as counterfactual.
/// Act:     `create_chain`, once per source, through `run_chain_consumer_case`.
/// Assert:  the refusal equals the whole random-source error, and every declared source kind holds `Ok`.
/// Boundary: as the first block states.
/// Mocked:  the randomness family's mock concrete selected by configuration.
#[test]
fn a_refused_draw_reaches_the_caller_of_create_chain_whole() {
    // Arrange
    for members in case_members() {
        for kem in declared_kem_selections() {
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection);
            arrangement.kem = kem;
            arrangement.identities = identities_of(kem.scope);

            // Act
            let refusing = run_one_case(
                &arrangement,
                &members,
                RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused),
            );

            // Assert
            let error = expect_mint_error(refusing);
            assert_eq!(
                error,
                MintErrorReturn::RandomSource(FillBytesErrorReturn::MockIRandomSourceAdapter)
            );
            for kind in RANDOM_SOURCE_KINDS {
                // Act
                let counterfactual = run_one_case(&arrangement, &members, *kind);

                // Assert
                expect_success(counterfactual);
            }
        }
    }
    // a_refused_draw_reaches_the_caller_of_create_chain_whole
}

/// Contract: carried callee entry
///   `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission` —
///   a missing deployment record returns the refusal naming the typed curve after emission.
/// Arrange: no deployment record over each filtered member combination.
/// Act:     `create_chain`, once per case, through `run_chain_consumer_case`.
/// Assert:  the nested refusal is `MissingDeploymentRecord` and its `curve` equals the typed
///   `PairingCurve` the real pairing declaration lookup returns for the case's concrete.
/// Boundary: as the first block states through `emit`.
/// Mocked:  as the first block states.
#[test]
fn a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission() {
    // Arrange
    for members in case_members() {
        let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
        let mut arrangement = default_arrangement(selection);
        arrangement.deployment_record = None;
        let Ok(looked_up) = lookup_pairing_declaration(
            &LookupPairingDeclarationDeps,
            LookupPairingDeclarationParams {
                concrete: members.pairing,
            },
            LookupPairingDeclarationPayload,
        );
        let expected_curve: PairingCurve = looked_up.declaration.curve;

        // Act
        let result = run_one_case(&arrangement, &members, members.random_source);

        // Assert
        match expect_delivery_error(result) {
            DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve } => {
                assert_eq!(curve, expected_curve)
            }
            _ => panic!("the missing deployment record refusal reaches the caller"),
        }
    }
    // a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
}
