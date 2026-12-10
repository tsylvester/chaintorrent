#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The public integration test of `ChainConsumer`, as an outside caller observes it
//! through the crate's public surface and official mocks.
//!
//! Enumeration: `the_files_and_the_measurement_reach_the_caller_of_create_chain_whole`,
//! `a_refused_mint_context_returns_its_field_and_no_file_is_written`,
//! `a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted`,
//! `the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`,
//! `a_hash_to_scalar_refusal_reaches_the_caller_whole`,
//! `a_nonce_draw_refusal_reaches_the_caller_whole`, and
//! `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission`,
//! each proven by the block of the same name.

use core::num::NonZeroU32;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, CreateChainDeps,
    CreateChainParams, CreateChainPayload, CreateChainReturn, DECLARED_CHAIN_MEMBERS,
    FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantity, IChainForms, admit_chain_composition,
    build_chain_selection, build_fee_description, build_fee_entry, create_chain,
    lookup_chain_declaration,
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
    CreateKemAdapter, DeriveIdentityErrorReturn, IdentityScope, KEM_CONCRETES, KemConcrete,
    LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    SetupErrorReturn, build_kem_concrete, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference,
    LookupPairingDeclarationDeps, LookupPairingDeclarationParams, LookupPairingDeclarationPayload,
    PAIRING_CONCRETES, PairingConcrete, PairingCurve, SampleUniformScalarErrorReturn,
    build_create_pairing_params, lookup_pairing_declaration,
};
use proof::{
    CreateDeliveryProofAdapter, DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_ONE,
    DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    MockIDeliveryProofAdapterFailureMode, MockIDeliveryProofAdapterProveMintErrorReturn,
    ProveMintErrorReturn, build_create_delivery_proof_params,
};
use random::{
    CreateRandomSourceParams, IRandomSourceAdapter, RANDOM_SOURCE_KINDS, RandomSourceKind,
};

use harness_crypto::{
    AdmitContextsAdapter, AdmitContextsErrorReturn, AdmitGenerateCompositionAdapter,
    AdmitVerifierCompositionAdapter, AdmittedGenerate, AdmittedIdentities,
    AdmittedIdentitiesOverrides, AdmittedIdentity, AdmittedKem, AdmittedKeyAgreement,
    AdmittedStatements, AdmittedStatementsOverrides, AdmittedVerifier,
    CanonicalDeliveryContextOverrides, ChainConsumerCaseParams, ChainConsumerCaseParamsOverrides,
    ChainConsumerCaseReturn, ChainConsumerChainFormsCaseParams,
    ChainConsumerConstructorParamsOverrides, ChainConsumerErrorReturn, ChainConsumerReturn,
    ConsumeChainConsumerCaseParams, ConsumeChainConsumerCasePayload, CreateGenerateAdapter,
    CreateVerifierAdapter, DeliveryContextField, DeliveryProofConsumerErrorReturn,
    DeliveryProofConsumerSuccessReturn, GenerateConcrete, GenerateSelection,
    IChainConsumerCaseConsumer, KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
    LookupGenerateDeclarationAdapter, MeasureAdapter, MeasureErrorReturn, MintAdapter,
    MintErrorReturn, MockIGenerateAdapterFailureMode, MockIVerifierAdapterFailureMode,
    TransferAdapter, VectorKind, VerifierConcrete, VerifierConcreteKind, VerifyCost,
    build_admitted_identities, build_admitted_statements, build_canonical_delivery_context,
    build_chain_consumer, build_chain_consumer_case_deps, build_chain_consumer_case_params,
    build_chain_consumer_case_payload, build_create_generate_params, run_chain_consumer_case,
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

fn case_params(
    members: &CaseMembers,
    hash_to_scalar: HashToScalarConcrete,
) -> ChainConsumerCaseParams {
    build_chain_consumer_case_params(ChainConsumerCaseParamsOverrides {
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
        chain_forms: Some(ChainConsumerChainFormsCaseParams {
            concrete: members.chain_forms,
            identifier: members.chain_forms_identifier,
        }),
        random_source: Some(CreateRandomSourceParams {
            kind: members.random_source,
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

fn create_chain_once<P, H, E, R, F>(
    payload: ConsumeChainConsumerCasePayload<'_, P, H, E, R, F>,
    arrangement: &CaseArrangement,
) -> CreateChainReturn<ChainConsumerReturn>
where
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    F: IChainForms,
{
    let statements = arrangement.statements.clone();
    let identities = arrangement.identities.clone();
    let consumer = build_chain_consumer(
        payload.pairing,
        payload.hash_to_scalar,
        payload.encoder,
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
        &statements,
        &identities,
        ChainConsumerConstructorParamsOverrides {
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

    fn consume_chain_consumer_case<P, H, E, R, F>(
        &self,
        _params: ConsumeChainConsumerCaseParams,
        payload: ConsumeChainConsumerCasePayload<'_, P, H, E, R, F>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter + IDecoderAdapter,
        R: IRandomSourceAdapter,
        F: IChainForms,
    {
        create_chain_once(payload, &self.arrangement)
    }
}

fn run_one_case(
    arrangement: &CaseArrangement,
    members: &CaseMembers,
    hash_to_scalar: HashToScalarConcrete,
) -> CaseResult {
    run_chain_consumer_case(
        &build_chain_consumer_case_deps(
            CaseConsumer {
                arrangement: arrangement.clone(),
            },
            Default::default(),
        ),
        case_params(members, hash_to_scalar),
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

fn mock_key_agreement_selection() -> AdmittedKeyAgreement {
    AdmittedKeyAgreement {
        concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
        algebra: EnvelopeAlgebra::PairingElGamal,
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
        key_agreement: mock_key_agreement_selection(),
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
        .chain(core::iter::once(mock_key_agreement_selection()))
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

/// Contract: public entry `the_files_and_the_measurement_reach_the_caller_of_create_chain_whole` —
///   `create_chain` returns the callee's files and measurement whole to an outside caller.
/// Arrange: every filtered member combination, every KEM selection with matching identities,
///   every key-agreement and delivery-proof selection, mock generate and verifier under `NoFailure`,
///   and three iterations.
/// Act:     `create_chain`, once per case, through the public `run_chain_consumer_case`.
/// Assert:  success files are the independent `VectorKind::name()` paths with no path repeated,
///   the iteration count is three, and both costs equal the independent `VerifyCost` fixture.
/// Boundary: the public `run_chain_consumer_case`, real public `admit_chain_composition` and
///   `lookup_chain_declaration`, `create_chain`, `consume_chain`, `admit_contexts`, `create_kem`,
///   and the public route through `mint` and `transfer`.
/// Mocked:  the outer-edge family mock concretes selected by configuration; the operating system's
///   generator and monotonic clock run real.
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
                    let result = run_one_case(&arrangement, &members, members.hash_to_scalar);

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

/// Contract: public entry `a_refused_mint_context_returns_its_field_and_no_file_is_written` —
///   a refused mint context returns its field before the transfer admission, KEM construction,
///   or any file write.
/// Arrange: the mint source entitlement wrong for `Unsigned256`, then the buyer wrong for
///   `FixedBytes20`, over the member crossing.
/// Act:     `create_chain`, once per case, through the public `run_chain_consumer_case`.
/// Assert:  the whole `AdmitContextsErrorReturn` equals the independent literal-kind refusal,
///   in the mint variant, and no mock emitted file exists.
/// Boundary: the public `create_chain` route through `admit_contexts`; nothing after the mint
///   admission runs.
/// Mocked:  the outer-edge family mock concretes selected by configuration.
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
            let result = run_one_case(&arrangement, &members, members.hash_to_scalar);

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

/// Contract: public entry
///   `a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted` —
///   a refused transfer context returns its field after the mint context was admitted.
/// Arrange: a valid mint context and a transfer old interval wrong for `Unsigned64`, over the
///   member crossing.
/// Act:     `create_chain`, once per case, through the public `run_chain_consumer_case`.
/// Assert:  the whole `AdmitContextsErrorReturn` equals the literal-kind refusal in the transfer
///   variant, and no mock emitted file exists.
/// Boundary: the public `create_chain` route through both context admissions; no KEM construction
///   or write runs.
/// Mocked:  the outer-edge family mock concretes selected by configuration.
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
        let result = run_one_case(&arrangement, &members, members.hash_to_scalar);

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

/// Contract: public entry `the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs` —
///   the KEM selection and scope the consumer holds are the concrete and scope `create_kem` receives.
/// Arrange: each declared KEM member under each looked-up scope with matching identities, and the mock
///   concrete under matching and mismatched identity scopes.
/// Act:     `create_chain`, once per case, through the public `run_chain_consumer_case`.
/// Assert:  matching identities hold `Ok`; the asset scope with entitlement identities returns the
///   whole nested `WrongIdentityScope` refusal by `assert_eq!`.
/// Boundary: the public `create_chain` route through `create_kem` and the KEM consumer.
/// Mocked:  the outer-edge family mock concretes selected by configuration.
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
            let result = run_one_case(&arrangement, &members, members.hash_to_scalar);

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
            let result = run_one_case(&arrangement, &members, members.hash_to_scalar);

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
        let result = run_one_case(&arrangement, &members, members.hash_to_scalar);

        // Assert
        let error = expect_mint_error(result);
        assert_eq!(
            error,
            MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::WrongIdentityScope)
        );
    }
    // the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: public carried entry `a_hash_to_scalar_refusal_reaches_the_caller_whole` —
///   the hash-to-scalar sampling refusal reaches the caller of `create_chain` whole.
/// Arrange: the hash-to-scalar mock concrete under `SamplingRefused` over each declared KEM member
///   and looked-up scope, against `HASH_TO_SCALAR_CONCRETES` as counterfactual.
/// Act:     `create_chain`, once per case, through the public `run_chain_consumer_case`.
/// Assert:  the mint error is the derivation refusal under the entitlement scope and the setup
///   refusal under the asset scope, and the inner hash error equals the whole wrong-length error;
///   every declared hash concrete holds `Ok`.
/// Boundary: the public `create_chain` route through the KEM measurement's mint step.
/// Mocked:  the hash-to-scalar mock concrete selected by configuration.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    // Arrange
    for members in case_members() {
        for kem in declared_kem_selections() {
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection);
            arrangement.kem = kem;
            arrangement.identities = identities_of(kem.scope);
            arrangement.delivery_proof =
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure);

            // Act
            let refusing = run_one_case(
                &arrangement,
                &members,
                HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::SamplingRefused),
            );

            // Assert
            let mint_error = expect_mint_error(refusing);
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
            assert_eq!(
                error,
                HashToScalarErrorReturn::Sampling(SampleUniformScalarErrorReturn::WrongLength {
                    expected: 64,
                    actual: 0,
                })
            );

            for concrete in HASH_TO_SCALAR_CONCRETES {
                // Act
                let counterfactual = run_one_case(&arrangement, &members, *concrete);

                // Assert
                expect_success(counterfactual);
            }
        }
    }
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract: public carried entry `a_nonce_draw_refusal_reaches_the_caller_whole` —
///   the delivery proof adapter's nonce draw refusal reaches the caller of `create_chain` whole.
/// Arrange: the delivery proof mock concrete under `NonceDrawRefused` over each declared KEM member
///   and looked-up scope, against `DELIVERY_PROOF_CONCRETES` as counterfactual.
/// Act:     `create_chain`, once per case, through the public `run_chain_consumer_case`.
/// Assert:  the mint error carries `ProveMintErrorReturn::Mock(NonceDrawRefused)` whole by
///   `assert_eq!`, and every declared delivery-proof concrete holds `Ok`.
/// Boundary: the public `create_chain` route through the delivery-proof consumer and mint step.
/// Mocked:  the delivery proof mock concrete selected by configuration.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    // Arrange
    for members in case_members() {
        for kem in declared_kem_selections() {
            let selection = build_chain_selection(members.chain_member, ChainSelectionOverrides);
            let mut arrangement = default_arrangement(selection);
            arrangement.kem = kem;
            arrangement.identities = identities_of(kem.scope);
            arrangement.delivery_proof =
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NonceDrawRefused);

            // Act
            let refusing = run_one_case(&arrangement, &members, members.hash_to_scalar);

            // Assert
            let error = match expect_mint_error(refusing) {
                MintErrorReturn::DeliveryProof(error) => error,
                _ => panic!("the nonce draw refusal passes through the mint measurement"),
            };
            assert_eq!(
                error,
                ProveMintErrorReturn::Mock(
                    MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused
                )
            );

            for concrete in DELIVERY_PROOF_CONCRETES {
                let mut counterfactual_arrangement = arrangement.clone();
                counterfactual_arrangement.delivery_proof = *concrete;

                // Act
                let counterfactual = run_one_case(
                    &counterfactual_arrangement,
                    &members,
                    members.hash_to_scalar,
                );

                // Assert
                expect_success(counterfactual);
            }
        }
    }
    // a_nonce_draw_refusal_reaches_the_caller_whole
}

/// Contract: public carried entry
///   `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission` —
///   a missing deployment record returns the refusal naming the typed curve after emission.
/// Arrange: no deployment record over each filtered member combination.
/// Act:     `create_chain`, once per case, through the public `run_chain_consumer_case`.
/// Assert:  the whole nested refusal equals `MissingDeploymentRecord` with `curve` the typed
///   `PairingCurve` the real pairing declaration lookup returns for the case's concrete.
/// Boundary: the public `create_chain` route through `emit`.
/// Mocked:  the outer-edge family mock concretes selected by configuration.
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
        let result = run_one_case(&arrangement, &members, members.hash_to_scalar);

        // Assert
        match expect_delivery_error(result) {
            DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve } => {
                assert_eq!(curve, expected_curve);
            }
            other => panic!("expected missing deployment record refusal, got {other:?}"),
        }
    }
    // a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
}
