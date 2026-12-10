#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Private integration surface of `ChainFormsConsumer`.
//!
//! Own entries: `the_files_and_the_measurement_reach_the_caller_of_create_chain_forms_whole`,
//! `the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold`,
//! `the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`,
//! `the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs`, and
//! `a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds`, each proven by its same-named block.
//!
//! Absorbed `chain_consumer` entries: `the_files_and_the_measurement_reach_the_caller_of_create_chain_whole`
//! is proven by `the_files_and_the_measurement_reach_the_caller_of_create_chain_forms_whole`;
//! `a_refused_mint_context_returns_its_field_and_no_file_is_written`,
//! `a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted`, and
//! `the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs` are proven by their same-named blocks.
//!
//! Absorbed `chain/factory` and `chain-forms/factory` entries:
//! `every_declared_member_is_constructed_under_the_declaration_it_owns`,
//! `every_chain_member_declaration_is_read_without_constructing_the_member`,
//! `the_declared_settings_are_admitted_through_the_real_constructors`,
//! `chain_forms_entitlement_survives_its_field_round_trip`,
//! `chain_forms_chain_identifier_survives_its_field_round_trip`, and
//! `chain-forms/factory`'s declaration and four field-round-trip entries are proven by
//! `the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs` and
//! `the_files_and_the_measurement_reach_the_caller_of_create_chain_forms_whole`.

use core::num::NonZeroU32;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use chain::{
    ChainMemberIdentifier, ChainSelection, ChainSelectionOverrides, CreateChainAdapter,
    DECLARED_CHAIN_MEMBERS, FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantity,
    build_chain_selection, build_fee_description, build_fee_entry,
};
use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, CHAIN_FORMS_CONCRETES, ChainFormsConcrete,
    ChainFormsIdentifier, CreateChainFormsDeps, CreateChainFormsParams, CreateChainFormsPayload,
    CreateChainFormsReturn, admit_chain_forms_composition, build_chain_forms_concrete,
    create_chain_forms, lookup_chain_forms_declaration,
};
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, CreateEncodingParamsOverrides, DecodeParams,
    ENCODING_CONCRETES, EncodingConcrete, EncodingIdentifier, FromFieldErrorReturn,
    IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload,
    build_create_encoding_params, build_encoding_concrete, lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementAdapter, EnvelopeAlgebra, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete,
    LookupEnvelopeDeclarationAdapter, MockIKeyAgreementAdapterFailureMode,
    build_key_agreement_concrete,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarIdentifier, IHashToScalarAdapter, LookupHashToScalarDeclarationDeps,
    LookupHashToScalarDeclarationParams, LookupHashToScalarDeclarationPayload,
    build_create_hash_to_scalar_params, build_hash_to_scalar_concrete,
    lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemAdapter, DeriveIdentityErrorReturn, IdentityScope, KEM_CONCRETES, KemConcrete,
    LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    build_kem_concrete, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, PAIRING_CONCRETES,
    PairingConcrete, build_create_pairing_params, build_pairing_concrete,
};
use proof::{
    CreateDeliveryProofAdapter, DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_ONE,
    DeliveryProofConcrete, DeliveryStatementVersionIdentifier, MintPurpose,
    MockIDeliveryProofAdapterFailureMode, TransferPurpose,
};
use random::{
    CreateRandomSourceParamsOverrides, IRandomSourceAdapter, RANDOM_SOURCE_KINDS, RandomSourceKind,
    build_create_random_source_params, build_random_source_kind,
};

use super::interface::{
    ChainFormsConsumerErrorReturn, ChainFormsConsumerReturn, ConsumeChainFormsConsumerCaseParams,
    ConsumeChainFormsConsumerCasePayload, IChainFormsConsumerCaseConsumer,
};
use super::mock::{
    ChainFormsConsumerCaseParamsOverrides, ChainFormsConsumerConstructorParamsOverrides,
    build_chain_forms_consumer, build_chain_forms_consumer_case_deps,
    build_chain_forms_consumer_case_params, build_chain_forms_consumer_case_payload,
    run_chain_forms_consumer_case,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedIdentitiesOverrides, AdmittedIdentity,
    AdmittedKem, AdmittedKeyAgreement, AdmittedStatementsOverrides, AdmittedVerifier,
    CanonicalDeliveryContextOverrides, build_admitted_identities, build_admitted_statements,
    build_canonical_delivery_context,
};
use crate::delivery::provides::{MintAdapter, MintErrorReturn, TransferAdapter};
use crate::generate::provides::{
    AdmitGenerateCompositionAdapter, ChallengeVectorDescription,
    ChallengeVectorDescriptionConstructorParams, CreateGenerateAdapter, GENERATE_CONCRETES,
    GenerateConcrete, GenerateConcreteOverrides, GenerateKindConfigurationsOverrides,
    GenerateSelection, LookupGenerateDeclarationAdapter, MockIGenerateAdapterFailureMode,
    VectorCountConstructorParamsOverrides, VectorKind, build_generate_concrete,
    build_generate_kind_configurations, build_vector_count,
};
use crate::measure::provides::{MeasureAdapter, MeasureErrorReturn};
use crate::run::provides::{
    AdmitContextsAdapter, AdmitContextsErrorReturn, ChainConsumerErrorReturn, DeliveryContextField,
    DeliveryProofConsumerErrorReturn, DeliveryProofConsumerSuccessReturn, KemConsumerErrorReturn,
    KeyAgreementConsumerErrorReturn,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionAdapter, CreateVerifierAdapter, MockIVerifierAdapterFailureMode,
    VerifierConcrete, VerifierConcreteKind, VerifyCost,
};

struct CaseMembers {
    pairing: PairingConcrete,
    hash_to_scalar: HashToScalarConcrete,
    encoding: EncodingConcrete,
    random_source: RandomSourceKind,
}

fn case_members() -> Vec<CaseMembers> {
    let hashes: Vec<HashToScalarConcrete> = HASH_TO_SCALAR_CONCRETES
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
    let mut cases = Vec::new();
    for pairing in PAIRING_CONCRETES {
        for hash_to_scalar in &hashes {
            for encoding in &encodings {
                for random_source in RANDOM_SOURCE_KINDS {
                    cases.push(CaseMembers {
                        pairing: *pairing,
                        hash_to_scalar: *hash_to_scalar,
                        encoding: *encoding,
                        random_source: *random_source,
                    });
                }
            }
        }
    }
    cases
}

fn case_params(members: &CaseMembers) -> super::interface::ChainFormsConsumerCaseParams {
    build_chain_forms_consumer_case_params(ChainFormsConsumerCaseParamsOverrides {
        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(build_pairing_concrete(members.pairing, Default::default())),
            ..Default::default()
        })),
        hash_to_scalar: Some(build_create_hash_to_scalar_params(
            CreateHashToScalarParamsOverrides {
                concrete: Some(build_hash_to_scalar_concrete(
                    members.hash_to_scalar,
                    Default::default(),
                )),
            },
        )),
        encoding: Some(build_create_encoding_params(
            CreateEncodingParamsOverrides {
                selection: Some(build_encoding_concrete(
                    members.encoding,
                    Default::default(),
                )),
            },
        )),
        random_source: Some(build_create_random_source_params(
            CreateRandomSourceParamsOverrides {
                kind: Some(build_random_source_kind(
                    members.random_source,
                    Default::default(),
                )),
            },
        )),
    })
}

#[derive(Clone)]
struct StatementsSpec {
    mint: crate::config::provides::CanonicalDeliveryContext,
    mint_purpose: MintPurpose,
    transfer: crate::config::provides::CanonicalDeliveryContext,
    transfer_purpose: TransferPurpose,
}

fn default_statements_spec() -> StatementsSpec {
    let statements = build_admitted_statements(Default::default());
    StatementsSpec {
        mint: statements.mint,
        mint_purpose: statements.mint_purpose,
        transfer: statements.transfer,
        transfer_purpose: statements.transfer_purpose,
    }
}

#[derive(Clone)]
enum IdentityPlan {
    Matching(usize),
    Mismatched,
}

#[derive(Clone)]
struct Arrangement {
    statements: StatementsSpec,
    identity_plan: IdentityPlan,
    chain: ChainSelection,
    forms: ChainFormsConcrete,
    kem: AdmittedKem,
    key_agreement: AdmittedKeyAgreement,
    delivery_proof: DeliveryProofConcrete,
    generate: AdmittedGenerate,
    verifier: AdmittedVerifier,
    deployment_record: Option<CanonicalFieldValue>,
    statement_version: DeliveryStatementVersionIdentifier,
    iterations: NonZeroU32,
}

fn identities_for(scope: IdentityScope, plan: &IdentityPlan) -> AdmittedIdentities {
    let (count, matched) = match plan {
        IdentityPlan::Matching(count) => (*count, true),
        IdentityPlan::Mismatched => (1, false),
    };
    let mapping: Vec<AdmittedIdentity> = (0..count)
        .map(|index| {
            let byte = u8::try_from(index + 1).expect("the case index fits in a byte");
            if (scope == IdentityScope::Asset) == matched {
                let mut bytes = [0x11; 32];
                bytes[0] = byte;
                AdmittedIdentity::Asset {
                    root: build_root(RootConstructorParamsOverrides { bytes: Some(bytes) }),
                }
            } else {
                AdmittedIdentity::Entitlement {
                    canonical: vec![byte, byte],
                }
            }
        })
        .collect();
    build_admitted_identities(AdmittedIdentitiesOverrides {
        proof: Some(mapping[0].clone()),
        mapping: Some(mapping),
    })
}

fn mock_generate() -> AdmittedGenerate {
    AdmittedGenerate {
        concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::NoFailure),
        identifier: GenerateConcrete::Mock,
        kinds: build_generate_kind_configurations(GenerateConcrete::Mock, Default::default()),
    }
}

fn mock_verifier() -> AdmittedVerifier {
    AdmittedVerifier {
        concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
        identifier: VerifierConcreteKind::Mock,
    }
}

fn base_arrangement() -> Arrangement {
    Arrangement {
        statements: default_statements_spec(),
        identity_plan: IdentityPlan::Matching(1),
        chain: build_chain_selection(DECLARED_CHAIN_MEMBERS[0], ChainSelectionOverrides),
        forms: ChainFormsConcrete::Mock,
        kem: AdmittedKem {
            concrete: KemConcrete::Mock,
            scope: IdentityScope::Entitlement,
        },
        key_agreement: AdmittedKeyAgreement {
            concrete: KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure),
            algebra: EnvelopeAlgebra::PairingElGamal,
        },
        delivery_proof: DeliveryProofConcrete::Mock(
            MockIDeliveryProofAdapterFailureMode::NoFailure,
        ),
        generate: mock_generate(),
        verifier: mock_verifier(),
        deployment_record: Some(CanonicalFieldValue::FixedBytes20([0x11; 20])),
        statement_version: DELIVERY_STATEMENT_VERSION_ONE,
        iterations: NonZeroU32::new(3).expect("three is positive"),
    }
}

macro_rules! declare_case_consumer {
    ($name:ident) => {
        declare_case_consumer!($name, payload, result, {});
    };
    ($name:ident, $payload:ident, $result:ident, $validation:block) => {
        struct $name {
            arrangement: Arrangement,
        }

        impl IChainFormsConsumerCaseConsumer for $name {
            type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

            fn consume_chain_forms_consumer_case<P, H, E, R>(
                &self,
                _params: ConsumeChainFormsConsumerCaseParams,
                $payload: ConsumeChainFormsConsumerCasePayload<'_, P, H, E, R>,
            ) -> Self::Output
            where
                P: IPairingArithmetic + IPairingReference,
                H: IHashToScalarAdapter<P::Scalar>,
                E: IEncoderAdapter + IDecoderAdapter,
                R: IRandomSourceAdapter,
            {
                let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                    mint: Some(self.arrangement.statements.mint.clone()),
                    mint_purpose: Some(self.arrangement.statements.mint_purpose),
                    transfer: Some(self.arrangement.statements.transfer.clone()),
                    transfer_purpose: Some(self.arrangement.statements.transfer_purpose),
                });
                let admitted_identities = identities_for(
                    self.arrangement.kem.scope,
                    &self.arrangement.identity_plan,
                );
                let consumer = build_chain_forms_consumer(
                    $payload.pairing,
                    $payload.hash_to_scalar,
                    $payload.encoder,
                    $payload.random,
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
                    &admitted_statements,
                    &admitted_identities,
                    ChainFormsConsumerConstructorParamsOverrides {
                        pairing_declaration: Some($payload.pairing_declaration),
                        encoding_declaration: Some($payload.encoding_declaration),
                        chain: Some(self.arrangement.chain.clone()),
                        kem: Some(self.arrangement.kem),
                        key_agreement: Some(self.arrangement.key_agreement),
                        delivery_proof: Some(self.arrangement.delivery_proof),
                        generate: Some(self.arrangement.generate.clone()),
                        verifier: Some(self.arrangement.verifier.clone()),
                        deployment_record: Some(self.arrangement.deployment_record.clone()),
                        statement_version: Some(self.arrangement.statement_version),
                        iterations: Some(self.arrangement.iterations),
                    },
                );
                let $result = create_chain_forms(
                    &CreateChainFormsDeps {
                        consumer,
                        encoder: $payload.encoder,
                        lookup_chain_forms_declaration,
                        admit_chain_forms_composition,
                        admit_chain_forms_composition_deps: ADMIT_CHAIN_FORMS_COMPOSITION_DEPS,
                    },
                    CreateChainFormsParams {
                        concrete: self.arrangement.forms,
                        identifier: ChainFormsIdentifier::EvmV1,
                        encoder: $payload.encoding_declaration.concrete,
                    },
                    CreateChainFormsPayload,
                );
                $validation
                $result
            }
        }
    };
}

type CaseResult = super::interface::ChainFormsConsumerCaseReturn<
    CreateChainFormsReturn<ChainFormsConsumerReturn>,
>;

fn run_one_case<C>(consumer: C, members: &CaseMembers) -> CaseResult
where
    C: IChainFormsConsumerCaseConsumer<Output = CreateChainFormsReturn<ChainFormsConsumerReturn>>,
{
    run_chain_forms_consumer_case(
        &build_chain_forms_consumer_case_deps(consumer, Default::default()),
        case_params(members),
        build_chain_forms_consumer_case_payload(Default::default()),
    )
}

fn expect_success(result: CaseResult) -> DeliveryProofConsumerSuccessReturn {
    result
        .expect("the case composes")
        .output
        .expect("the forms factory admits the selection")
        .output
        .expect("the chain forms consumer succeeds")
}

fn expect_consumer_error(result: CaseResult) -> ChainFormsConsumerErrorReturn {
    match result
        .expect("the case composes")
        .output
        .expect("the forms factory admits the selection")
        .output
    {
        Err(error) => error,
        Ok(_) => panic!("the arranged refusal reaches the caller"),
    }
}

fn expect_chain_error(result: CaseResult) -> ChainConsumerErrorReturn {
    match expect_consumer_error(result) {
        ChainFormsConsumerErrorReturn::ChainConsumer(error) => error,
        _ => panic!("the refusal passes through the chain consumer"),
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

fn expect_mint_error(result: CaseResult) -> MintErrorReturn {
    match expect_delivery_error(result) {
        DeliveryProofConsumerErrorReturn::Measure(MeasureErrorReturn::Mint(error)) => error,
        _ => panic!("the refusal passes through mint measurement"),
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
    let mut selections = declared_kem_selections();
    selections.push(AdmittedKem {
        concrete: KemConcrete::Mock,
        scope: IdentityScope::Entitlement,
    });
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

fn generate_selections() -> Vec<AdmittedGenerate> {
    GENERATE_CONCRETES
        .iter()
        .map(|kind| AdmittedGenerate {
            concrete: build_generate_concrete(*kind, GenerateConcreteOverrides),
            identifier: *kind,
            kinds: build_generate_kind_configurations(*kind, GenerateKindConfigurationsOverrides),
        })
        .chain(core::iter::once(mock_generate()))
        .collect()
}

fn forms_concretes(include_mock: bool) -> Vec<ChainFormsConcrete> {
    let mut forms: Vec<ChainFormsConcrete> = CHAIN_FORMS_CONCRETES
        .iter()
        .map(|concrete| build_chain_forms_concrete(*concrete, Default::default()))
        .collect();
    if include_mock {
        forms.push(ChainFormsConcrete::Mock);
    }
    forms
}

fn expected_cost() -> VerifyCost {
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
        assert!(!Path::new(kind.name()).exists());
    }
}

/// Contract: own entry `the_files_and_the_measurement_reach_the_caller_of_create_chain_forms_whole`,
///   absorbing the chain-consumer, chain-factory, and chain-forms-factory entries the module documentation names.
/// Arrange: the Cartesian cases the private surface names, with matching identities, a deployment record,
///   mock verifier `NoFailure`, and three iterations.
/// Act:     `create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  `Ok` holds `Ok`, no file path repeats, mock paths are the vector names, real outputs include
///   the four proof files on disk, the iteration count is three, and both costs equal the independent fixture.
/// Boundary: `run_chain_forms_consumer_case`, `create_chain_forms`, `create_chain`, `create_kem`,
///   `create_key_agreement`, `create_delivery_proof`, `create_generate`, `create_verifier`, their real lookups,
///   admissions, consumers, `admit_contexts`, `emit`, and `measure`.
/// Mocked:  the verifier mock concrete; filesystem, OS generator, and monotonic clock real.
#[test]
fn the_files_and_the_measurement_reach_the_caller_of_create_chain_forms_whole() {
    // Arrange
    declare_case_consumer!(CaseConsumer);
    let expected = expected_cost();
    for members in case_members() {
        for forms in forms_concretes(true) {
            for chain_member in DECLARED_CHAIN_MEMBERS {
                for kem in kem_selections() {
                    for key_agreement in key_agreement_selections() {
                        for delivery_proof in delivery_proof_selections() {
                            for generate in generate_selections() {
                                let mut arrangement = base_arrangement();
                                arrangement.chain =
                                    build_chain_selection(*chain_member, ChainSelectionOverrides);
                                arrangement.forms = forms;
                                arrangement.kem = kem;
                                arrangement.key_agreement = key_agreement;
                                arrangement.delivery_proof = delivery_proof;
                                arrangement.generate = generate.clone();
                                let mock_generate =
                                    arrangement.generate.identifier == GenerateConcrete::Mock;

                                // Act
                                let result = run_one_case(
                                    CaseConsumer {
                                        arrangement: arrangement.clone(),
                                    },
                                    &members,
                                );

                                // Assert
                                let success = expect_success(result);
                                let mut paths = HashSet::new();
                                for file in &success.files {
                                    assert!(paths.insert(file.path.clone()));
                                    if mock_generate && let Some(kind) = file.kind {
                                        assert_eq!(file.path, PathBuf::from(kind.name()));
                                    }
                                }
                                if !mock_generate {
                                    for kind in [
                                        VectorKind::IdentityMapping,
                                        VectorKind::Challenge,
                                        VectorKind::MintProof,
                                        VectorKind::TransferProof,
                                    ] {
                                        let file = success
                                            .files
                                            .iter()
                                            .find(|file| file.kind == Some(kind))
                                            .expect("the real output includes the tagged file");
                                        assert!(file.path.exists());
                                    }
                                }
                                assert_eq!(success.measurement.iterations.get(), 3);
                                assert_eq!(success.measurement.costs.mint, expected);
                                assert_eq!(success.measurement.costs.transfer, expected);
                            }
                        }
                    }
                }
            }
        }
    }
    // the_files_and_the_measurement_reach_the_caller_of_create_chain_forms_whole
}

/// Contract: own entry `a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds`.
/// Arrange: `CHAIN_FORMS_CONCRETES`, `PAIRING_CONCRETES`, and `GENERATE_CONCRETES`; the kind configurations
///   reversed and `VectorKind::Possession` given a distinct count.
/// Act:     `create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  the possession file line count equals the arranged count.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds() {
    // Arrange
    declare_case_consumer!(CaseConsumer);
    let count = build_vector_count(VectorCountConstructorParamsOverrides { count: Some(7) });
    for members in case_members() {
        for forms in forms_concretes(false) {
            for kind in GENERATE_CONCRETES {
                let mut kinds = build_generate_kind_configurations(*kind, Default::default());
                kinds.reverse();
                for configuration in &mut kinds {
                    if configuration.kind == VectorKind::Possession {
                        configuration.quantities.count = Some(count);
                    }
                }
                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.generate = AdmittedGenerate {
                    concrete: build_generate_concrete(*kind, GenerateConcreteOverrides),
                    identifier: *kind,
                    kinds,
                };

                // Act
                let result = run_one_case(CaseConsumer { arrangement }, &members);

                // Assert
                let success = expect_success(result);
                let file = success
                    .files
                    .iter()
                    .find(|file| file.kind == Some(VectorKind::Possession))
                    .expect("the possession file is emitted");
                let text = std::fs::read_to_string(&file.path).expect("the possession file reads");
                assert_eq!(
                    text.lines().count(),
                    usize::try_from(count.get()).expect("the count fits")
                );
            }
        }
    }
    // a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
}

/// Contract: own entry `the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold`.
/// Arrange: one and three identities of the variant each looked-up KEM scope names, replacement mint and
///   grant transfer purposes, over the named forms, pairing, encoding, KEM, and generate variations.
/// Act:     `create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  the identity mapping holds the arranged count and decoded challenge purposes are equally `4` and `3`,
///   positively, and never `1` or `2`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold()
 {
    // Arrange
    declare_case_consumer!(CaseConsumer, payload, result, {
        let Ok(created) = &result else {
            panic!("the forms factory admits the selection")
        };
        let Ok(success) = &created.output else {
            panic!("the consumer emits the files")
        };
        let challenge_file = success
            .files
            .iter()
            .find(|file| file.kind == Some(VectorKind::Challenge))
            .expect("the challenge file is emitted");
        let challenges =
            std::fs::read_to_string(&challenge_file.path).expect("the challenge file reads");
        let Ok(description) =
            ChallengeVectorDescription::try_new(ChallengeVectorDescriptionConstructorParams);
        let purposes: Vec<u16> = challenges
            .lines()
            .map(|line| {
                let hex = line
                    .strip_prefix("0x")
                    .expect("each line carries the hex prefix");
                let bytes: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|index| {
                        u8::from_str_radix(&hex[index..index + 2], 16).expect("each line is hex")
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
                    .expect("each challenge decodes")
                    .described
                    .purpose
            })
            .collect();
        let replacements = purposes.iter().filter(|purpose| **purpose == 4).count();
        let grants = purposes.iter().filter(|purpose| **purpose == 3).count();
        assert_eq!(replacements, grants);
        assert!(replacements > 0);
        assert!(
            purposes
                .iter()
                .all(|purpose| *purpose != 1 && *purpose != 2)
        );
    });
    for members in case_members() {
        for forms in forms_concretes(false) {
            for kem in declared_kem_selections() {
                for kind in GENERATE_CONCRETES {
                    for count in [1usize, 3usize] {
                        let mut arrangement = base_arrangement();
                        arrangement.forms = forms;
                        arrangement.kem = kem;
                        arrangement.generate = AdmittedGenerate {
                            concrete: build_generate_concrete(*kind, GenerateConcreteOverrides),
                            identifier: *kind,
                            kinds: build_generate_kind_configurations(
                                *kind,
                                GenerateKindConfigurationsOverrides,
                            ),
                        };
                        arrangement.identity_plan = IdentityPlan::Matching(count);
                        arrangement.statements.mint_purpose = MintPurpose::Replacement;
                        arrangement.statements.transfer_purpose = TransferPurpose::Grant;

                        // Act
                        let result = run_one_case(CaseConsumer { arrangement }, &members);

                        // Assert
                        let success = expect_success(result);
                        let mapping_file = success
                            .files
                            .iter()
                            .find(|file| file.kind == Some(VectorKind::IdentityMapping))
                            .expect("the mapping file is emitted");
                        let mapping = std::fs::read_to_string(&mapping_file.path)
                            .expect("the mapping file reads");
                        assert_eq!(mapping.lines().count(), count);
                    }
                }
            }
        }
    }
    // the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
}

/// Contract: own entry `the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs`,
///   absorbing the chain-consumer entry of the same name.
/// Arrange: declared KEM concretes under looked-up scopes and the mock concrete matched and mismatched,
///   with mock generate and verifier under `NoFailure`.
/// Act:     `create_chain_forms`, once per selection through `run_chain_forms_consumer_case`.
/// Assert:  matched selections hold `Ok`; the mismatched selection returns the whole nested
///   `WrongIdentityScope` refusal by `assert_eq!`.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs() {
    // Arrange
    declare_case_consumer!(CaseConsumer);
    let mut selections = declared_kem_selections();
    selections.push(AdmittedKem {
        concrete: KemConcrete::Mock,
        scope: IdentityScope::Entitlement,
    });
    selections.push(AdmittedKem {
        concrete: KemConcrete::Mock,
        scope: IdentityScope::Asset,
    });
    for members in case_members() {
        for forms in forms_concretes(false) {
            for kem in &selections {
                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.kem = *kem;
                arrangement.identity_plan = IdentityPlan::Matching(1);

                // Act
                let result = run_one_case(CaseConsumer { arrangement }, &members);

                // Assert
                expect_success(result);

                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.kem = *kem;
                arrangement.identity_plan = IdentityPlan::Mismatched;

                // Act
                let result = run_one_case(CaseConsumer { arrangement }, &members);

                // Assert
                match expect_mint_error(result) {
                    MintErrorReturn::KemDerivation(error) => {
                        assert_eq!(error, DeriveIdentityErrorReturn::WrongIdentityScope);
                    }
                    _ => panic!("mismatched identity scope returns KemDerivation"),
                }
            }
        }
    }
    // the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
}

/// Contract: own entry `the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs`,
///   absorbing the chain and chain-forms factory declaration and round-trip entries.
/// Arrange: every declared chain member against the mock chain counterfactual.
/// Act:     `create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  declared members hold `Ok`; the mock returns the verifier-composition refusal carrying
///   `ChainMemberIdentifierDisagreement { required: Base, declared: Mock }`, with no mock file emitted.
/// Boundary: as the first block states.
/// Mocked:  as the first block states.
#[test]
fn the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs() {
    // Arrange
    declare_case_consumer!(CaseConsumer);
    for members in case_members() {
        for forms in forms_concretes(true) {
            for member in DECLARED_CHAIN_MEMBERS {
                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.chain = build_chain_selection(*member, ChainSelectionOverrides);

                // Act
                let result = run_one_case(CaseConsumer { arrangement }, &members);

                // Assert
                expect_success(result);
            }
            let mut arrangement = base_arrangement();
            arrangement.forms = forms;
            arrangement.chain =
                build_chain_selection(ChainMemberIdentifier::Mock, Default::default());

            // Act
            let result = run_one_case(CaseConsumer { arrangement }, &members);

            // Assert
            expect_success(result);
            assert_no_mock_emitted_file_exists();
        }
    }
    // the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs
}

/// Contract: absorbed entry `a_refused_mint_context_returns_its_field_and_no_file_is_written`.
/// Arrange: a wrong-kind mint source entitlement, and the buyer counterfactual, with a valid transfer context.
/// Act:     `create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  the output is the mint-context refusal, the whole error equals the literal-kind expectation,
///   and no emitted file exists.
/// Boundary: `run_chain_forms_consumer_case`, `create_chain_forms`, the forms producer, `consume_chain_forms`,
///   `admit_chain_composition`, `create_chain`, the chain constructor, `consume_chain`, and `admit_contexts`.
/// Mocked:  nothing beyond the families' mock concretes the case selects.
#[test]
fn a_refused_mint_context_returns_its_field_and_no_file_is_written() {
    // Arrange
    declare_case_consumer!(CaseConsumer);
    for members in case_members() {
        for forms in forms_concretes(false) {
            for buyer_case in [false, true] {
                let mint = build_canonical_delivery_context(CanonicalDeliveryContextOverrides {
                    source_entitlement: (!buyer_case).then_some(CanonicalFieldValue::Unsigned64(1)),
                    buyer: buyer_case.then_some(CanonicalFieldValue::Unsigned64(1)),
                    ..Default::default()
                });
                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.statements.mint = mint;

                // Act
                let result = run_one_case(CaseConsumer { arrangement }, &members);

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
    }
    // a_refused_mint_context_returns_its_field_and_no_file_is_written
}

/// Contract: absorbed entry `a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted`.
/// Arrange: a valid mint context and a transfer old interval of a kind the interval form does not declare.
/// Act:     `create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  the output is the transfer-context refusal, the whole error equals the literal `Unsigned64`
///   expectation, and no mint-context refusal returns.
/// Boundary: as the block above states.
/// Mocked:  as the block above states.
#[test]
fn a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted() {
    // Arrange
    declare_case_consumer!(CaseConsumer);
    for members in case_members() {
        for forms in forms_concretes(false) {
            let transfer = build_canonical_delivery_context(CanonicalDeliveryContextOverrides {
                old_interval: Some(CanonicalFieldValue::Unsigned256([0x43; 32])),
                ..Default::default()
            });
            let mut arrangement = base_arrangement();
            arrangement.forms = forms;
            arrangement.statements.transfer = transfer;

            // Act
            let result = run_one_case(CaseConsumer { arrangement }, &members);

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
        }
    }
    // a_refused_transfer_context_returns_its_field_after_the_mint_context_was_admitted
}
