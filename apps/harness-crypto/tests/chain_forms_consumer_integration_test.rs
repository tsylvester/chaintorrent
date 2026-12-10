#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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
    CreateChainFormsReturn, CreateChainFormsSuccessReturn, admit_chain_forms_composition,
    build_chain_forms_concrete, create_chain_forms, lookup_chain_forms_declaration,
};
use encoding::{
    CanonicalFieldValue, CreateEncodingParamsOverrides, DecodeParams, ENCODING_CONCRETES,
    EncodingConcrete, EncodingIdentifier, IDecoderAdapter, IEncoderAdapter,
    LookupEncodingDeclarationDeps, LookupEncodingDeclarationParams,
    LookupEncodingDeclarationPayload, build_create_encoding_params, build_encoding_concrete,
    lookup_encoding_declaration,
};
use envelope::{
    CreateKeyAgreementAdapter, EnvelopeAlgebra, KEY_AGREEMENT_CONCRETES, KeyAgreementConcrete,
    LookupEnvelopeDeclarationAdapter, MockIKeyAgreementAdapterFailureMode,
    build_key_agreement_concrete,
};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, HashToScalarConcrete,
    HashToScalarErrorReturn, HashToScalarIdentifier, IHashToScalarAdapter,
    LookupHashToScalarDeclarationDeps, LookupHashToScalarDeclarationParams,
    LookupHashToScalarDeclarationPayload, MockIHashToScalarAdapterFailureMode,
    build_create_hash_to_scalar_params, build_hash_to_scalar_concrete,
    lookup_hash_to_scalar_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    CreateKemAdapter, DeriveIdentityErrorReturn, IdentityScope, KEM_CONCRETES, KemConcrete,
    LookupKemDeclarationDeps, LookupKemDeclarationParams, LookupKemDeclarationPayload,
    SetupErrorReturn, build_kem_concrete, lookup_kem_declaration,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingArithmetic, IPairingReference, ISampleUniformScalar,
    PAIRING_CONCRETES, PairingConcrete, PairingCurve, SampleUniformScalarErrorReturn,
    build_create_pairing_params, build_pairing_concrete,
};
use proof::{
    CreateDeliveryProofAdapter, DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_ONE,
    DeliveryProofConcrete, DeliveryStatementVersionIdentifier, MintPurpose,
    MockIDeliveryProofAdapterFailureMode, MockIDeliveryProofAdapterProveMintErrorReturn,
    ProveMintErrorReturn, TransferPurpose, build_delivery_proof_concrete,
};
use random::{
    CreateRandomSourceParamsOverrides, IRandomSourceAdapter, RANDOM_SOURCE_KINDS, RandomSourceKind,
    build_create_random_source_params, build_random_source_kind,
};

use harness_crypto::{
    AdmitContextsAdapter, AdmitGenerateCompositionAdapter, AdmitVerifierCompositionAdapter,
    AdmittedGenerate, AdmittedIdentities, AdmittedIdentitiesOverrides, AdmittedIdentity,
    AdmittedKem, AdmittedKeyAgreement, AdmittedStatementsOverrides, AdmittedVerifier,
    ChainConsumerErrorReturn, ChainFormsConsumer, ChainFormsConsumerCaseParams,
    ChainFormsConsumerCaseParamsOverrides, ChainFormsConsumerCaseReturn,
    ChainFormsConsumerConstructorParams, ChainFormsConsumerErrorReturn, ChainFormsConsumerReturn,
    ChallengeVectorDescription, ChallengeVectorDescriptionConstructorParams,
    ConsumeChainFormsConsumerCaseParams, ConsumeChainFormsConsumerCasePayload,
    CreateGenerateAdapter, CreateVerifierAdapter, DeliveryProofConsumerErrorReturn,
    DeliveryProofConsumerSuccessReturn, GENERATE_CONCRETES, GenerateConcrete,
    GenerateConcreteOverrides, GenerateKindConfigurationsOverrides, GenerateSelection,
    IChainFormsConsumerCaseConsumer, KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
    LookupGenerateDeclarationAdapter, MeasureAdapter, MeasureErrorReturn, MintAdapter,
    MintErrorReturn, MockIGenerateAdapterFailureMode, MockIVerifierAdapterFailureMode,
    TransferAdapter, VectorCountConstructorParamsOverrides, VectorKind,
    VectorKindConfigurationOverrides, VectorKindQuantitiesOverrides, VerifierConcrete,
    VerifierConcreteKind, VerifyCost, build_admitted_identities, build_admitted_statements,
    build_chain_forms_consumer_case_deps, build_chain_forms_consumer_case_params,
    build_chain_forms_consumer_case_payload, build_generate_concrete,
    build_generate_kind_configurations, build_vector_count, build_vector_kind_configuration,
    build_vector_kind_quantities, run_chain_forms_consumer_case,
};

#[derive(Clone, Copy)]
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

fn case_params(
    members: &CaseMembers,
    hash_to_scalar_override: Option<HashToScalarConcrete>,
) -> ChainFormsConsumerCaseParams {
    let hash_to_scalar = match hash_to_scalar_override {
        Some(concrete) => concrete,
        None => build_hash_to_scalar_concrete(members.hash_to_scalar, Default::default()),
    };
    build_chain_forms_consumer_case_params(ChainFormsConsumerCaseParamsOverrides {
        pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
            concrete: Some(build_pairing_concrete(members.pairing, Default::default())),
            ..Default::default()
        })),
        hash_to_scalar: Some(build_create_hash_to_scalar_params(
            CreateHashToScalarParamsOverrides {
                concrete: Some(hash_to_scalar),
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
    mint_purpose: MintPurpose,
    transfer_purpose: TransferPurpose,
}

fn default_statements_spec() -> StatementsSpec {
    let statements = build_admitted_statements(Default::default());
    StatementsSpec {
        mint_purpose: statements.mint_purpose,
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
        kinds: build_generate_kind_configurations(
            GenerateConcrete::Mock,
            GenerateKindConfigurationsOverrides,
        ),
    }
}

fn mock_verifier(mode: MockIVerifierAdapterFailureMode) -> AdmittedVerifier {
    AdmittedVerifier {
        concrete: VerifierConcrete::Mock(mode),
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
        verifier: mock_verifier(MockIVerifierAdapterFailureMode::NoFailure),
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
                    mint_purpose: Some(self.arrangement.statements.mint_purpose),
                    transfer_purpose: Some(self.arrangement.statements.transfer_purpose),
                    ..Default::default()
                });
                let admitted_identities = identities_for(
                    self.arrangement.kem.scope,
                    &self.arrangement.identity_plan,
                );
                let Ok(consumer) =
                    ChainFormsConsumer::try_new(ChainFormsConsumerConstructorParams {
                        pairing: $payload.pairing,
                        hash_to_scalar: $payload.hash_to_scalar,
                        encoder: $payload.encoder,
                        random: $payload.random,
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
                        admit_contexts: &AdmitContextsAdapter,
                        create_kem: &CreateKemAdapter,
                        create_chain: &CreateChainAdapter,
                        pairing_declaration: $payload.pairing_declaration,
                        encoding_declaration: $payload.encoding_declaration,
                        statements: &admitted_statements,
                        identities: &admitted_identities,
                        chain: self.arrangement.chain.clone(),
                        kem: self.arrangement.kem,
                        key_agreement: self.arrangement.key_agreement,
                        delivery_proof: self.arrangement.delivery_proof,
                        generate: self.arrangement.generate.clone(),
                        verifier: self.arrangement.verifier.clone(),
                        deployment_record: self.arrangement.deployment_record.clone(),
                        statement_version: self.arrangement.statement_version,
                        iterations: self.arrangement.iterations,
                    });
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

type CaseResult = ChainFormsConsumerCaseReturn<CreateChainFormsReturn<ChainFormsConsumerReturn>>;

fn run_one_case<C>(
    consumer: C,
    members: &CaseMembers,
    hash_to_scalar_override: Option<HashToScalarConcrete>,
) -> CaseResult
where
    C: IChainFormsConsumerCaseConsumer<Output = CreateChainFormsReturn<ChainFormsConsumerReturn>>,
{
    run_chain_forms_consumer_case(
        &build_chain_forms_consumer_case_deps(consumer, Default::default()),
        case_params(members, hash_to_scalar_override),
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

fn expect_delivery_error(result: CaseResult) -> DeliveryProofConsumerErrorReturn {
    match result
        .expect("the case composes")
        .output
        .expect("the forms factory admits the selection")
        .output
    {
        Err(ChainFormsConsumerErrorReturn::ChainConsumer(
            ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(
                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(error),
            )),
        )) => error,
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
        .map(|member| build_delivery_proof_concrete(*member, Default::default()))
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
///   as an outside caller observes it through `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`.
/// Arrange: `GENERATE_CONCRETES` and mock `AdmittedGenerate`, `DELIVERY_PROOF_CONCRETES` and mock,
///   `KEY_AGREEMENT_CONCRETES` and mock, `KEM_CONCRETES` (with looked-up scopes) and mock,
///   `CHAIN_FORMS_CONCRETES` and `ChainFormsConcrete::Mock`, `DECLARED_CHAIN_MEMBERS` (via `build_chain_selection`),
///   `AdmittedVerifier` under `NoFailure`, a deployment record, and three iterations.
/// Act:     `chain_forms::create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  `Ok` holds `Ok(DeliveryProofConsumerSuccessReturn)`, `files` names no path twice (mock paths via
///   `VectorKind::name()`, real concrete including `IdentityMapping`, `Challenge`, `MintProof`, and `TransferProof`
///   existing on disk), `measurement.iterations` equals the held count, and both costs equal independently built
///   `VerifyCost` values (`execution_gas` in `gas` `1`, `l1_data_fee` in `wei` `2`).
/// Boundary: the public calls `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`, over the route
///   `run_chain_forms_consumer_case`, `create_chain_forms`, `create_chain`, `create_kem`, `create_key_agreement`,
///   `create_delivery_proof`, `create_generate`, `create_verifier`, their real declaration lookups and composition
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
                                    None,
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

/// Contract: own entry
///   `the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold`,
///   as an outside caller observes it through `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`.
/// Arrange: counts of one and three, an `AdmittedIdentities` whose `mapping` holds that many identities of the
///   variant matching each looked-up scope across `KEM_CONCRETES`, and `AdmittedStatements` with
///   `MintPurpose::Replacement` and `TransferPurpose::Grant`, over `CHAIN_FORMS_CONCRETES` and `GENERATE_CONCRETES`.
/// Act:     `chain_forms::create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  the `Some(VectorKind::IdentityMapping)` file holds that many lines and each line of
///   `Some(VectorKind::Challenge)` decodes to a `ChallengeVector` whose `purpose` is `4` as often as `3` (positive)
///   and never `1` or `2`.
/// Boundary: the public calls `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`, over the route
///   the first block states.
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
                        let result = run_one_case(CaseConsumer { arrangement }, &members, None);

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
///   as an outside caller observes it through `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`.
/// Arrange: `KEM_CONCRETES` (via `build_kem_concrete`) and `KemConcrete::Mock` under matching and mismatched
///   `IdentityScope` and `AdmittedIdentities` with the mock `AdmittedGenerate` and `AdmittedVerifier` under `NoFailure`.
/// Act:     `chain_forms::create_chain_forms`, once per selection through `run_chain_forms_consumer_case`.
/// Assert:  `Ok` when matched and `MintErrorReturn::KemDerivation(error)` with
///   `error == DeriveIdentityErrorReturn::WrongIdentityScope` by `assert_eq!` when mismatched.
/// Boundary: the public calls `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`, over the route
///   the first block states.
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
                let result = run_one_case(CaseConsumer { arrangement }, &members, None);

                // Assert
                expect_success(result);

                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.kem = *kem;
                arrangement.identity_plan = IdentityPlan::Mismatched;

                // Act
                let result = run_one_case(CaseConsumer { arrangement }, &members, None);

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
///   as an outside caller observes it through `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`.
/// Arrange: each member of `DECLARED_CHAIN_MEMBERS` via `build_chain_selection` against
///   `build_chain_selection(ChainMemberIdentifier::Mock, Default::default())` as the counterfactual.
/// Act:     `chain_forms::create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  `Ok` for each declared member and `DeliveryProofConsumerErrorReturn::VerifierComposition` carrying
///   `ChainMemberIdentifierDisagreement { required: Base, declared: Mock }` by `assert_eq!` with no emitted file
///   under `Mock`.
/// Boundary: the public calls `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`, over the route
///   the first block states.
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
                let result = run_one_case(CaseConsumer { arrangement }, &members, None);

                // Assert
                expect_success(result);
            }
            let mut arrangement = base_arrangement();
            arrangement.forms = forms;
            arrangement.chain =
                build_chain_selection(ChainMemberIdentifier::Mock, Default::default());

            // Act
            let result = run_one_case(CaseConsumer { arrangement }, &members, None);

            // Assert
            expect_success(result);
            assert_no_mock_emitted_file_exists();
        }
    }
    // the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs
}

/// Contract: own entry `a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds`,
///   as an outside caller observes it through `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`.
/// Arrange: `AdmittedGenerate` with reversed `build_generate_kind_configurations`, `VectorKind::Possession`'s
///   count overridden via `build_vector_kind_configuration`, `build_vector_kind_quantities`, and a distinct
///   `build_vector_count`, and `AdmittedVerifier` under `NoFailure`, over `CHAIN_FORMS_CONCRETES`,
///   `PAIRING_CONCRETES`, and `GENERATE_CONCRETES`.
/// Act:     `chain_forms::create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  `Ok` holds `Ok` and the `Some(VectorKind::Possession)` file read by `std::fs::read_to_string`
///   has line count `usize::try_from(count.get())`.
/// Boundary: the public call `chain_forms::create_chain_forms` with this consumer and the entry's route —
///   `run_chain_forms_consumer_case`, `create_chain_forms`, `create_chain`, `create_kem`, `create_key_agreement`,
///   `create_delivery_proof`, `create_generate`, `create_verifier`, their real declaration lookups and composition
///   admissions, consumers, `admit_contexts`, `emit`, and `measure`.
/// Mocked:  the verifier family's mock concrete.
#[test]
fn a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds() {
    // Arrange
    declare_case_consumer!(CaseConsumer);
    for members in case_members() {
        for forms in forms_concretes(false) {
            for kind in GENERATE_CONCRETES {
                let mut kinds =
                    build_generate_kind_configurations(*kind, GenerateKindConfigurationsOverrides);
                kinds.reverse();
                let expected: u32 = kinds
                    .iter()
                    .filter_map(|configuration| {
                        configuration.quantities.count.map(|count| count.get())
                    })
                    .max()
                    .unwrap_or(0)
                    .max(2)
                    + 1;
                let count = build_vector_count(VectorCountConstructorParamsOverrides {
                    count: Some(expected),
                });
                for configuration in kinds.iter_mut() {
                    if configuration.kind == VectorKind::Possession {
                        *configuration =
                            build_vector_kind_configuration(VectorKindConfigurationOverrides {
                                kind: Some(VectorKind::Possession),
                                quantities: Some(build_vector_kind_quantities(
                                    VectorKindQuantitiesOverrides {
                                        count: Some(Some(count)),
                                        terms: Some(configuration.quantities.terms),
                                        message_length: Some(
                                            configuration.quantities.message_length,
                                        ),
                                    },
                                )),
                            });
                    }
                }
                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.generate = AdmittedGenerate {
                    concrete: build_generate_concrete(*kind, GenerateConcreteOverrides),
                    identifier: *kind,
                    kinds,
                };
                arrangement.verifier = mock_verifier(MockIVerifierAdapterFailureMode::NoFailure);

                // Act
                let result = run_one_case(CaseConsumer { arrangement }, &members, None);

                // Assert
                let success = expect_success(result);
                let file = success
                    .files
                    .iter()
                    .find(|file| file.kind == Some(VectorKind::Possession))
                    .expect("the emit returns the possession file");
                let text = std::fs::read_to_string(&file.path).expect("the emitted file reads");
                assert_eq!(
                    text.lines().count(),
                    usize::try_from(count.get()).expect("the configured count fits in usize")
                );
            }
        }
    }
    // a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
}

/// Contract: carried entry `a_hash_to_scalar_refusal_reaches_the_caller_whole` of
///   `harness-crypto/run/chain_consumer`, as an outside caller observes it through
///   `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`.
/// Arrange: `MockIHashToScalarAdapterFailureMode::SamplingRefused` against `HASH_TO_SCALAR_CONCRETES`
///   counterfactuals over `KEM_CONCRETES` with looked-up scopes and `GenerateSelection::Mock(NoFailure)`
///   with `GenerateConcrete::Mock`.
/// Act:     `chain_forms::create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  `Ok(CreateChainFormsSuccessReturn { output: Err(ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(
///   MeasureErrorReturn::Mint(MintErrorReturn::KemDerivation(DeriveIdentityErrorReturn::HashToScalar(error)))))))))) })`
///   (entitlement) or `MintErrorReturn::KemSetup(SetupErrorReturn::HashToScalar(error))` (asset) with
///   `error == HashToScalarErrorReturn::Sampling(SampleUniformScalarErrorReturn::WrongLength { expected, actual: 0 })`
///   by `assert_eq!`, and `Ok` under `HASH_TO_SCALAR_CONCRETES`.
/// Boundary: `chain_forms::create_chain_forms` and the route through `run_chain_forms_consumer_case`,
///   `create_chain_forms`, `create_chain`, `create_kem`, `create_key_agreement`, `create_delivery_proof`,
///   `create_generate`, `create_verifier`, `emit`, `measure`, and `mint`.
/// Mocked:  the hash-to-scalar mock concrete.
#[test]
fn a_hash_to_scalar_refusal_reaches_the_caller_whole() {
    // Arrange
    struct CaseConsumer {
        arrangement: Arrangement,
        expect_refusal: bool,
    }

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                mint_purpose: Some(self.arrangement.statements.mint_purpose),
                transfer_purpose: Some(self.arrangement.statements.transfer_purpose),
                ..Default::default()
            });
            let admitted_identities =
                identities_for(self.arrangement.kem.scope, &self.arrangement.identity_plan);
            let Ok(consumer) = ChainFormsConsumer::try_new(ChainFormsConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                encoder: payload.encoder,
                random: payload.random,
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
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                pairing_declaration: payload.pairing_declaration,
                encoding_declaration: payload.encoding_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain: self.arrangement.chain.clone(),
                kem: self.arrangement.kem,
                key_agreement: self.arrangement.key_agreement,
                delivery_proof: self.arrangement.delivery_proof,
                generate: self.arrangement.generate.clone(),
                verifier: self.arrangement.verifier.clone(),
                deployment_record: self.arrangement.deployment_record.clone(),
                statement_version: self.arrangement.statement_version,
                iterations: self.arrangement.iterations,
            });
            let result = create_chain_forms(
                &CreateChainFormsDeps {
                    consumer,
                    encoder: payload.encoder,
                    lookup_chain_forms_declaration,
                    admit_chain_forms_composition,
                    admit_chain_forms_composition_deps: ADMIT_CHAIN_FORMS_COMPOSITION_DEPS,
                },
                CreateChainFormsParams {
                    concrete: self.arrangement.forms,
                    identifier: ChainFormsIdentifier::EvmV1,
                    encoder: payload.encoding_declaration.concrete,
                },
                CreateChainFormsPayload,
            );
            if self.expect_refusal {
                let expected = <P::Scalar as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH;
                let expected_error = HashToScalarErrorReturn::Sampling(
                    SampleUniformScalarErrorReturn::WrongLength {
                        expected,
                        actual: 0,
                    },
                );
                match &result {
                    Ok(CreateChainFormsSuccessReturn {
                        output:
                            Err(ChainFormsConsumerErrorReturn::ChainConsumer(
                                ChainConsumerErrorReturn::KemConsumer(
                                    KemConsumerErrorReturn::KeyAgreementConsumer(
                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                            DeliveryProofConsumerErrorReturn::Measure(
                                                MeasureErrorReturn::Mint(mint_error),
                                            ),
                                        ),
                                    ),
                                ),
                            )),
                    }) => match (self.arrangement.kem.scope, mint_error) {
                        (
                            IdentityScope::Entitlement,
                            MintErrorReturn::KemDerivation(
                                DeriveIdentityErrorReturn::HashToScalar(error),
                            ),
                        )
                        | (
                            IdentityScope::Asset,
                            MintErrorReturn::KemSetup(SetupErrorReturn::HashToScalar(error)),
                        ) => assert_eq!(*error, expected_error),
                        _ => panic!("the refusal matches the arranged identity scope"),
                    },
                    _ => panic!("the hash-to-scalar refusal reaches the caller whole"),
                }
            }
            result
        }
    }

    for members in case_members() {
        for forms in forms_concretes(true) {
            for kem in declared_kem_selections() {
                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.kem = kem;
                arrangement.generate = mock_generate();

                // Act
                let refusing = run_one_case(
                    CaseConsumer {
                        arrangement: arrangement.clone(),
                        expect_refusal: true,
                    },
                    &members,
                    Some(HashToScalarConcrete::Mock(
                        MockIHashToScalarAdapterFailureMode::SamplingRefused,
                    )),
                );

                // Assert
                assert!(matches!(
                    refusing.expect("the case composes").output,
                    Ok(CreateChainFormsSuccessReturn {
                        output: Err(ChainFormsConsumerErrorReturn::ChainConsumer(
                            ChainConsumerErrorReturn::KemConsumer(
                                KemConsumerErrorReturn::KeyAgreementConsumer(
                                    KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                        DeliveryProofConsumerErrorReturn::Measure(
                                            MeasureErrorReturn::Mint(_)
                                        )
                                    )
                                )
                            )
                        ))
                    })
                ));

                // Act
                let counterfactual = run_one_case(
                    CaseConsumer {
                        arrangement,
                        expect_refusal: false,
                    },
                    &members,
                    None,
                );

                // Assert
                expect_success(counterfactual);
            }
        }
    }
    // a_hash_to_scalar_refusal_reaches_the_caller_whole
}

/// Contract: carried entry `a_nonce_draw_refusal_reaches_the_caller_whole` of
///   `harness-crypto/run/chain_consumer`, as an outside caller observes it through
///   `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`.
/// Arrange: `DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NonceDrawRefused)`
///   against `DELIVERY_PROOF_CONCRETES` counterfactuals over `KEM_CONCRETES` with looked-up scopes
///   and `GenerateSelection::Mock(NoFailure)` with `GenerateConcrete::Mock`.
/// Act:     `chain_forms::create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  `Ok(CreateChainFormsSuccessReturn { output: Err(ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::Measure(
///   MeasureErrorReturn::Mint(MintErrorReturn::DeliveryProof(error))))))))) })` with
///   `error == ProveMintErrorReturn::Mock(MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused)`
///   by `assert_eq!`, and `Ok` under `DELIVERY_PROOF_CONCRETES`.
/// Boundary: `chain_forms::create_chain_forms` and the route through `run_chain_forms_consumer_case`,
///   `create_chain_forms`, `create_chain`, `create_kem`, `create_key_agreement`, `create_delivery_proof`,
///   `create_generate`, `create_verifier`, `emit`, `measure`, and `mint`.
/// Mocked:  the delivery-proof mock concrete.
#[test]
fn a_nonce_draw_refusal_reaches_the_caller_whole() {
    // Arrange
    declare_case_consumer!(CaseConsumer);
    for members in case_members() {
        for forms in forms_concretes(true) {
            for kem in declared_kem_selections() {
                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.kem = kem;
                arrangement.generate = mock_generate();
                arrangement.delivery_proof = DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NonceDrawRefused,
                );

                // Act
                let refusing = run_one_case(
                    CaseConsumer {
                        arrangement: arrangement.clone(),
                    },
                    &members,
                    None,
                );

                // Assert
                match expect_mint_error(refusing) {
                    MintErrorReturn::DeliveryProof(error) => assert_eq!(
                        error,
                        ProveMintErrorReturn::Mock(
                            MockIDeliveryProofAdapterProveMintErrorReturn::NonceDrawRefused
                        )
                    ),
                    _ => panic!("the nonce draw refusal returns MintErrorReturn::DeliveryProof"),
                }

                for declared_proof in DELIVERY_PROOF_CONCRETES {
                    let mut counterfactual_arrangement = arrangement.clone();
                    counterfactual_arrangement.delivery_proof =
                        build_delivery_proof_concrete(*declared_proof, Default::default());

                    // Act
                    let counterfactual = run_one_case(
                        CaseConsumer {
                            arrangement: counterfactual_arrangement,
                        },
                        &members,
                        None,
                    );

                    // Assert
                    expect_success(counterfactual);
                }
            }
        }
    }
    // a_nonce_draw_refusal_reaches_the_caller_whole
}

/// Contract: carried entry
///   `a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission` of
///   `harness-crypto/run/chain_consumer`, as an outside caller observes it through
///   `ChainFormsConsumer::try_new` and `chain_forms::create_chain_forms`.
/// Arrange: `deployment_record` `None`, `GENERATE_CONCRETES` and mock `AdmittedGenerate`
///   (`GenerateSelection::Mock(NoFailure)` with `GenerateConcrete::Mock`), and
///   `AdmittedVerifier { concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused), identifier: VerifierConcreteKind::Mock }`.
/// Act:     `chain_forms::create_chain_forms`, once per case through `run_chain_forms_consumer_case`.
/// Assert:  `Ok(CreateChainFormsSuccessReturn { output: Err(ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(
///   KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve }))))) })` with
///   `curve == payload.pairing_declaration.curve` (`PairingCurve`) by `assert_eq!`, and each file a real
///   generate concrete emitted exists on disk.
/// Boundary: `chain_forms::create_chain_forms` and the route through `run_chain_forms_consumer_case`,
///   `create_chain_forms`, `create_chain`, `create_kem`, `create_key_agreement`, `create_delivery_proof`,
///   `create_generate`, and `emit`.
/// Mocked:  the generate and verifier mock concretes under their failure modes.
#[test]
fn a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission() {
    // Arrange
    struct CaseConsumer {
        arrangement: Arrangement,
        expect_missing: bool,
    }

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, H, E, R>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
        {
            let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                mint_purpose: Some(self.arrangement.statements.mint_purpose),
                transfer_purpose: Some(self.arrangement.statements.transfer_purpose),
                ..Default::default()
            });
            let admitted_identities =
                identities_for(self.arrangement.kem.scope, &self.arrangement.identity_plan);
            let Ok(consumer) = ChainFormsConsumer::try_new(ChainFormsConsumerConstructorParams {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                encoder: payload.encoder,
                random: payload.random,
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
                admit_contexts: &AdmitContextsAdapter,
                create_kem: &CreateKemAdapter,
                create_chain: &CreateChainAdapter,
                pairing_declaration: payload.pairing_declaration,
                encoding_declaration: payload.encoding_declaration,
                statements: &admitted_statements,
                identities: &admitted_identities,
                chain: self.arrangement.chain.clone(),
                kem: self.arrangement.kem,
                key_agreement: self.arrangement.key_agreement,
                delivery_proof: self.arrangement.delivery_proof,
                generate: self.arrangement.generate.clone(),
                verifier: self.arrangement.verifier.clone(),
                deployment_record: self.arrangement.deployment_record.clone(),
                statement_version: self.arrangement.statement_version,
                iterations: self.arrangement.iterations,
            });
            let result = create_chain_forms(
                &CreateChainFormsDeps {
                    consumer,
                    encoder: payload.encoder,
                    lookup_chain_forms_declaration,
                    admit_chain_forms_composition,
                    admit_chain_forms_composition_deps: ADMIT_CHAIN_FORMS_COMPOSITION_DEPS,
                },
                CreateChainFormsParams {
                    concrete: self.arrangement.forms,
                    identifier: ChainFormsIdentifier::EvmV1,
                    encoder: payload.encoding_declaration.concrete,
                },
                CreateChainFormsPayload,
            );
            if self.expect_missing {
                let expected_curve: PairingCurve = payload.pairing_declaration.curve;
                match &result {
                    Ok(CreateChainFormsSuccessReturn {
                        output:
                            Err(ChainFormsConsumerErrorReturn::ChainConsumer(
                                ChainConsumerErrorReturn::KemConsumer(
                                    KemConsumerErrorReturn::KeyAgreementConsumer(
                                        KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                                            DeliveryProofConsumerErrorReturn::MissingDeploymentRecord {
                                                curve,
                                            },
                                        ),
                                    ),
                                ),
                            )),
                    }) => assert_eq!(*curve, expected_curve),
                    _ => panic!("the missing deployment record refusal reaches the caller"),
                }
            }
            result
        }
    }

    for members in case_members() {
        for forms in forms_concretes(true) {
            for generate in generate_selections() {
                let is_mock_generate = generate.identifier == GenerateConcrete::Mock;
                let emitted_paths: Vec<PathBuf> = if is_mock_generate {
                    Vec::new()
                } else {
                    let mut probe = base_arrangement();
                    probe.forms = forms;
                    probe.generate = generate.clone();
                    let probe_success = expect_success(run_one_case(
                        CaseConsumer {
                            arrangement: probe,
                            expect_missing: false,
                        },
                        &members,
                        None,
                    ));
                    let paths: Vec<PathBuf> = probe_success
                        .files
                        .into_iter()
                        .map(|file| file.path)
                        .collect();
                    for path in &paths {
                        std::fs::remove_file(path)
                            .expect("the probe emitted file is removable before the refusal run");
                        assert!(!path.exists());
                    }
                    paths
                };

                let mut arrangement = base_arrangement();
                arrangement.forms = forms;
                arrangement.generate = generate;
                arrangement.deployment_record = None;
                arrangement.verifier = mock_verifier(MockIVerifierAdapterFailureMode::RpcRefused);

                // Act
                let result = run_one_case(
                    CaseConsumer {
                        arrangement,
                        expect_missing: true,
                    },
                    &members,
                    None,
                );

                // Assert
                assert!(matches!(
                    expect_delivery_error(result),
                    DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { .. }
                ));
                for path in &emitted_paths {
                    assert!(
                        path.exists(),
                        "each file a real generate concrete emitted exists on disk"
                    );
                }
            }
        }
    }
    // a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
}

// Public surface enumeration — every entry of the spec's public surface and
// the block that proves it:
//   the_files_and_the_measurement_reach_the_caller_of_create_chain_forms_whole
//     → the_files_and_the_measurement_reach_the_caller_of_create_chain_forms_whole
//   the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
//     → the_contexts_and_the_identities_the_consumer_carries_reach_the_delivery_proof_consumer_as_the_records_the_files_hold
//   the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
//     → the_kem_selection_the_consumer_carries_is_the_concrete_the_factory_constructs
//   the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs
//     → the_chain_selection_the_consumer_carries_is_the_member_the_factory_constructs
//   a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
//     → a_kinds_configured_count_reaches_the_concrete_as_the_records_its_file_holds
//   a_hash_to_scalar_refusal_reaches_the_caller_whole (carried)
//     → a_hash_to_scalar_refusal_reaches_the_caller_whole
//   a_nonce_draw_refusal_reaches_the_caller_whole (carried)
//     → a_nonce_draw_refusal_reaches_the_caller_whole
//   a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission (carried)
//     → a_cell_with_no_deployment_record_returns_the_refusal_naming_the_curve_after_the_emission
