#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::sync::atomic::{AtomicUsize, Ordering};

use chain::{
    ChainMemberIdentifier, ChainValueIdentifier, CreateChainParamsOverrides,
    DECLARED_CHAIN_MEMBERS, IChainAdapter, IEntitlementStateAdapter, LookupChainDeclarationDeps,
    LookupChainDeclarationParams, LookupChainDeclarationPayload, build_chain_selection,
    build_create_chain_params, lookup_chain_declaration,
};
use chain_forms::{CHAIN_FORMS_CONCRETES, ChainFormsIdentifier};
use encoding::{
    CreateEncodingParamsOverrides, ENCODING_CONCRETES, EncodingIdentifier,
    build_create_encoding_params,
};
use envelope::{KeyAgreementDeclarationOverrides, build_key_agreement_declaration};
use hash_to_scalar::{
    CreateHashToScalarParamsOverrides, HASH_TO_SCALAR_CONCRETES, build_create_hash_to_scalar_params,
};
use pairing::{
    CreatePairingParamsOverrides, IPairingAdapter, IPairingArithmetic, IPairingReference,
    LookupPairingDeclarationDeps, LookupPairingDeclarationParams, LookupPairingDeclarationPayload,
    PAIRING_CONCRETES, PairingConcrete, VerifierGroupArithmetic, build_create_pairing_params,
    lookup_pairing_declaration,
};
use proof::{
    AlgebraicStatement, CreateDeliveryProofParamsOverrides, DELIVERY_PROOF_CONCRETES,
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryRelation, DeliveryStatementVersionIdentifier,
    IDeliveryProofAdapter, ProveMintParams, ProveTransferParams, build_algebraic_mint_statement,
    build_algebraic_transfer_statement, build_create_delivery_proof_params,
    build_prove_mint_payload, build_prove_transfer_payload, build_verify_payload,
};
use random::{
    CreateRandomSourceParamsOverrides, RANDOM_SOURCE_KINDS, build_create_random_source_params,
};

use super::super::admit_verifier_composition::provides::{
    AdmitVerifierCompositionDepsOverrides, AdmitVerifierCompositionErrorReturn,
    VerifierFormDisagreementOverrides, admit_verifier_composition,
    build_admit_verifier_composition_deps, build_verifier_form_disagreement,
};
use super::super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationFn, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, LookupVerifierDeclarationReturn,
    LookupVerifierDeclarationSuccessReturn, lookup_verifier_declaration,
};
use super::create_verifier;
use super::interface::{
    ConsumeCreateVerifierCaseParams, ConsumeCreateVerifierCasePayload, ConsumeVerifierParams,
    ConsumeVerifierPayload, CreateVerifierCaseReturn, CreateVerifierErrorReturn,
    CreateVerifierReturn, ICreateVerifierCaseConsumer, IVerifierAdapter, IVerifierConsumer,
    MockIVerifierAdapterFailureMode, MockIVerifierAdapterVerifyOnChainErrorReturn,
    VERIFIER_CONCRETES, VerifierConcrete, VerifierConcreteKind, VerifierDeclaration,
    VerifyOnChainErrorReturn, VerifyOnChainReturn,
};
use super::mock::{
    CreateVerifierCaseParamsOverrides, CreateVerifierChainFormsCaseParamsOverrides,
    CreateVerifierDepsOverrides, CreateVerifierParamsOverrides, MockIVerifierConsumer,
    VerifierConcreteOverrides, VerifierDeclarationOverrides, build_create_verifier_case_deps,
    build_create_verifier_case_params, build_create_verifier_case_payload,
    build_create_verifier_chain_forms_case_params, build_create_verifier_deps,
    build_create_verifier_params, build_create_verifier_payload, build_verifier_concrete,
    build_verifier_declaration, build_verify_on_chain_params, run_create_verifier_case,
};
use crate::generate::provides::{
    ContractSuiteIdentifier, GENERATE_CONCRETES, GenerateConcrete, GenerateDeclaration,
    LookupGenerateDeclarationDeps, LookupGenerateDeclarationParams,
    LookupGenerateDeclarationPayload, lookup_generate_declaration,
};
/// Contract: own entry
///   `every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read`,
///   absorbing the `harness-crypto/verifier/evm` entry
///   `a_real_proof_of_the_other_relation_is_refused_before_any_chain_read`,
///   restated in this node's terms: `verify_on_chain` on the adapter
///   `create_verifier` hands the consumer for a member of
///   `VERIFIER_CONCRETES`, selected by `build_verifier_concrete(member,
///   VerifierConcreteOverrides::default())`, and for the mock selection
///   under `NoFailure`, over a real mint statement with the real proof
///   `prove_transfer` returned, and over a real transfer statement with the
///   real proof `prove_mint` returned → `Err(VerifyOnChainErrorReturn::
///   RelationMismatch { statement, proof })` with the relations the case
///   names. The refusal is the family's flavor, decided from the payload by
///   every concrete the factory constructs before any chain read, so the
///   chain adapter's endpoint is never connected to.
/// Arrange: every member of `PAIRING_CONCRETES` crossed with each member of
///   `HASH_TO_SCALAR_CONCRETES`, `ENCODING_CONCRETES`,
///   `CHAIN_FORMS_CONCRETES`, `DELIVERY_PROOF_CONCRETES`,
///   `GENERATE_CONCRETES` and `GenerateConcrete::Mock`, each member of
///   `RANDOM_SOURCE_KINDS`, and `VERIFIER_CONCRETES` and the mock selection,
///   the chain selection `build_chain_selection` returns for the
///   `chain_member` the selected verifier member's declaration requires,
///   read through `lookup_verifier_declaration`; the real statements
///   `build_algebraic_mint_statement` and
///   `build_algebraic_transfer_statement` build over the received pairing
///   and forms, the real proofs `prove_mint` and `prove_transfer` return
///   over the witnesses `build_prove_mint_payload` and
///   `build_prove_transfer_payload` hold.
/// Act:     `create_verifier` per selection and order with the real
///   `admit_verifier_composition` and `lookup_verifier_declaration` as the
///   handles; `verify_on_chain` once in the consumer `create_verifier`
///   runs, holding only the case's statement and proof.
/// Assert:  every relayed `CreateVerifierReturn` is `Ok` whose `output` is
///   `Err(VerifyOnChainErrorReturn::RelationMismatch { statement, proof })`
///   with `statement` and `proof` `Mint`/`Transfer` where the case ran the
///   mint statement, and `Transfer`/`Mint` where it ran the transfer
///   statement; every other factory result `is_ok()` in place.
/// Boundary: `create_pairing`, the concrete's `try_new`, `create_encoding`,
///   `create_chain_forms`, `create_hash_to_scalar`, `create_random_source`,
///   `create_chain`, the real `admit_chain_composition`,
///   `create_delivery_proof`, `prove_mint`, `prove_transfer`,
///   `create_verifier`, the real `admit_verifier_composition` and
///   `lookup_verifier_declaration`, `lookup_generate_declaration`, the
///   selected concrete's `try_new`, and `verify_on_chain`, each real.
/// Mocked:  nothing; the chain's provider unreached, the refusal decided
///   from the payload before any read; the mock selection under `NoFailure`
///   runs the family's mock concrete, which stands for no real concrete.
#[test]
fn every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read() {
    struct CaseSelections {
        pairing: PairingConcrete,
        hash_to_scalar: hash_to_scalar::HashToScalarConcrete,
        encoding: encoding::EncodingConcrete,
        chain_forms: chain_forms::ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        delivery_proof: proof::DeliveryProofConcrete,
        random_source: random::RandomSourceKind,
        generate: GenerateConcrete,
    }

    fn required_chain_member(kind: VerifierConcreteKind) -> ChainMemberIdentifier {
        let Ok(looked_up) = lookup_verifier_declaration(
            &LookupVerifierDeclarationDeps,
            LookupVerifierDeclarationParams { identifier: kind },
            LookupVerifierDeclarationPayload,
        );
        let required = looked_up.declaration.chain_value_identifier;
        *DECLARED_CHAIN_MEMBERS
            .iter()
            .find(|&&member| {
                let Ok(chain_looked_up) = lookup_chain_declaration(
                    &LookupChainDeclarationDeps,
                    LookupChainDeclarationParams { identifier: member },
                    LookupChainDeclarationPayload,
                );
                chain_looked_up.declaration.value_identifier == required
            })
            .expect("a declared chain member provides the verifier's required chain value")
    }

    fn generate_declaration(kind: GenerateConcrete) -> GenerateDeclaration {
        let Ok(looked_up) = lookup_generate_declaration(
            &LookupGenerateDeclarationDeps,
            LookupGenerateDeclarationParams { identifier: kind },
            LookupGenerateDeclarationPayload,
        );
        looked_up.declaration
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = generate_declaration(selections.generate);
        run_create_verifier_case(
            &build_create_verifier_case_deps(consumer, Default::default()),
            build_create_verifier_case_params(CreateVerifierCaseParamsOverrides {
                pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                    concrete: Some(selections.pairing),
                    ..Default::default()
                })),
                hash_to_scalar: Some(build_create_hash_to_scalar_params(
                    CreateHashToScalarParamsOverrides {
                        concrete: Some(selections.hash_to_scalar),
                    },
                )),
                encoding: Some(build_create_encoding_params(
                    CreateEncodingParamsOverrides {
                        selection: Some(selections.encoding),
                    },
                )),
                chain_forms: Some(build_create_verifier_chain_forms_case_params(
                    CreateVerifierChainFormsCaseParamsOverrides {
                        concrete: Some(selections.chain_forms),
                        identifier: Some(ChainFormsIdentifier::EvmV1),
                    },
                )),
                chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                    selection: Some(build_chain_selection(
                        selections.chain_member,
                        Default::default(),
                    )),
                })),
                delivery_proof: Some(build_create_delivery_proof_params(
                    CreateDeliveryProofParamsOverrides {
                        concrete: Some(selections.delivery_proof),
                        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    },
                )),
                random_source: Some(build_create_random_source_params(
                    CreateRandomSourceParamsOverrides {
                        kind: Some(selections.random_source),
                    },
                )),
            }),
            build_create_verifier_case_payload(&envelope, &generate, Default::default()),
        )
    }

    struct VerifyConsumer<'a, D: IDeliveryProofAdapter> {
        statement: AlgebraicStatement<
            'a,
            D::Forms,
            <D::Pairing as IPairingAdapter>::G1,
            <D::Pairing as IPairingAdapter>::G2,
        >,
        proof: &'a D::Proof,
    }

    impl<'a, D: IDeliveryProofAdapter> IVerifierConsumer<D> for VerifyConsumer<'a, D> {
        type Output = VerifyOnChainReturn;

        fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
            &self,
            _params: ConsumeVerifierParams,
            payload: ConsumeVerifierPayload<V>,
        ) -> Self::Output {
            // Act
            payload.adapter.verify_on_chain(
                build_verify_on_chain_params(Default::default()),
                build_verify_payload(
                    match self.statement {
                        AlgebraicStatement::Mint(statement) => AlgebraicStatement::Mint(statement),
                        AlgebraicStatement::Transfer(statement) => {
                            AlgebraicStatement::Transfer(statement)
                        }
                    },
                    self.proof,
                    Default::default(),
                ),
            )
        }
    }

    struct CaseConsumer<'a> {
        concrete: &'a VerifierConcrete,
    }

    impl ICreateVerifierCaseConsumer for CaseConsumer<'_> {
        type Output = Vec<(DeliveryRelation, CreateVerifierReturn<VerifyOnChainReturn>)>;

        fn consume_create_verifier_case<P, C, D>(
            &self,
            _params: ConsumeCreateVerifierCaseParams,
            payload: ConsumeCreateVerifierCasePayload<'_, P, C, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        {
            // Arrange
            let mint =
                build_algebraic_mint_statement::<P, D::Forms>(payload.pairing, Default::default());
            let transfer = build_algebraic_transfer_statement::<P, D::Forms>(
                payload.pairing,
                Default::default(),
            );
            let mint_proof = payload.delivery_proof.prove_mint(
                ProveMintParams,
                build_prove_mint_payload(payload.pairing, &mint, Default::default()),
            );
            let Ok(mint_proof) = mint_proof else {
                panic!("the real adapter proves the mint statement it is handed")
            };
            let transfer_proof = payload.delivery_proof.prove_transfer(
                ProveTransferParams,
                build_prove_transfer_payload(payload.pairing, &transfer, Default::default()),
            );
            let Ok(transfer_proof) = transfer_proof else {
                panic!("the real adapter proves the transfer statement it is handed")
            };
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });

            // Act
            [
                (
                    DeliveryRelation::Mint,
                    AlgebraicStatement::Mint(&mint),
                    &transfer_proof.proof,
                ),
                (
                    DeliveryRelation::Transfer,
                    AlgebraicStatement::Transfer(&transfer),
                    &mint_proof.proof,
                ),
            ]
            .into_iter()
            .map(|(relation, statement, proof)| {
                (
                    relation,
                    create_verifier(
                        &build_create_verifier_deps(
                            payload.pairing,
                            payload.chain,
                            payload.delivery_proof,
                            payload.chain_forms_declaration,
                            payload.chain_declaration,
                            payload.pairing_declaration,
                            payload.encoder,
                            payload.generate,
                            VerifyConsumer { statement, proof },
                            CreateVerifierDepsOverrides {
                                admit_verifier_composition: Some(admit_verifier_composition),
                                admit_verifier_composition_deps: Some(&admit_deps),
                                lookup_verifier_declaration: Some(lookup_verifier_declaration),
                            },
                        ),
                        build_create_verifier_params(CreateVerifierParamsOverrides {
                            concrete: Some(self.concrete.clone()),
                            ..Default::default()
                        }),
                        build_create_verifier_payload(Default::default()),
                    ),
                )
            })
            .collect()
        }
    }

    let mut results = Vec::new();
    for (kind, concrete) in VERIFIER_CONCRETES
        .iter()
        .map(|kind| {
            (
                *kind,
                build_verifier_concrete(*kind, VerifierConcreteOverrides),
            )
        })
        .chain([(
            VerifierConcreteKind::Mock,
            VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
        )])
    {
        let chain_member = required_chain_member(kind);
        for generate in GENERATE_CONCRETES
            .iter()
            .chain(core::iter::once(&GenerateConcrete::Mock))
        {
            for pairing in PAIRING_CONCRETES {
                for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
                    for encoding in ENCODING_CONCRETES {
                        for chain_forms in CHAIN_FORMS_CONCRETES {
                            for delivery_proof in DELIVERY_PROOF_CONCRETES {
                                for random_source in RANDOM_SOURCE_KINDS {
                                    // Act
                                    let created = run_case(
                                        CaseConsumer {
                                            concrete: &concrete,
                                        },
                                        &CaseSelections {
                                            pairing: *pairing,
                                            hash_to_scalar: *hash_to_scalar,
                                            encoding: *encoding,
                                            chain_forms: *chain_forms,
                                            chain_member,
                                            delivery_proof: *delivery_proof,
                                            random_source: *random_source,
                                            generate: *generate,
                                        },
                                    );
                                    let Ok(success) = created else {
                                        panic!("the case runner admits each case's selections")
                                    };
                                    results.extend(success.output);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Assert
    for (relation, created) in results {
        let Ok(success) = created else {
            panic!("create_verifier admits the case's selection and version")
        };
        let result = success.output;
        match relation {
            DeliveryRelation::Mint => assert!(matches!(
                result,
                Err(VerifyOnChainErrorReturn::RelationMismatch {
                    statement: DeliveryRelation::Mint,
                    proof: DeliveryRelation::Transfer,
                })
            )),
            DeliveryRelation::Transfer => assert!(matches!(
                result,
                Err(VerifyOnChainErrorReturn::RelationMismatch {
                    statement: DeliveryRelation::Transfer,
                    proof: DeliveryRelation::Mint,
                })
            )),
        }
    }
    // every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read
}

/// Contract: own entry `a_refused_read_returns_the_mock_concretes_own_error`:
///   `verify_on_chain` on the adapter `create_verifier` hands the consumer
///   for `VerifierConcrete::Mock` carrying
///   `MockIVerifierAdapterFailureMode::RpcRefused`, over a real mint
///   statement and the real proof `prove_mint` returned →
///   `Err(VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused))`. The mode
///   is an error arm no input reaches, selected only through configuration.
/// Arrange: every case of the other families and no case of
///   `VERIFIER_CONCRETES` — every member of `PAIRING_CONCRETES` crossed
///   with each member of `HASH_TO_SCALAR_CONCRETES`, `ENCODING_CONCRETES`,
///   `CHAIN_FORMS_CONCRETES`, `DELIVERY_PROOF_CONCRETES`,
///   `GENERATE_CONCRETES` and `GenerateConcrete::Mock`, and each member of
///   `RANDOM_SOURCE_KINDS`; the verifier's selection the mock concrete
///   under `RpcRefused`; the chain the selection `build_chain_selection`
///   returns for the `chain_member` the mock member's declaration
///   requires; the real mint statement and the real proof `prove_mint`
///   returns.
/// Act:     `create_verifier` per case with the real
///   `admit_verifier_composition` and `lookup_verifier_declaration` as the
///   handles; `verify_on_chain` once in the consumer `create_verifier`
///   runs.
/// Assert:  every relayed `CreateVerifierReturn` is `Ok` whose `output` is
///   `Err(VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused))`; every
///   other factory result `is_ok()` in place.
/// Boundary: `create_verifier`, the real `admit_verifier_composition` and
///   `lookup_verifier_declaration`, the mock concrete's `try_new`, and
///   `verify_on_chain`.
/// Mocked:  the verifier family's concrete under its `RpcRefused` mode; the
///   declared set is never selected, so no endpoint is configured and no
///   chain is reached.
#[test]
fn a_refused_read_returns_the_mock_concretes_own_error() {
    struct CaseSelections {
        pairing: PairingConcrete,
        hash_to_scalar: hash_to_scalar::HashToScalarConcrete,
        encoding: encoding::EncodingConcrete,
        chain_forms: chain_forms::ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        delivery_proof: proof::DeliveryProofConcrete,
        random_source: random::RandomSourceKind,
        generate: GenerateConcrete,
    }

    fn generate_declaration(kind: GenerateConcrete) -> GenerateDeclaration {
        let Ok(looked_up) = lookup_generate_declaration(
            &LookupGenerateDeclarationDeps,
            LookupGenerateDeclarationParams { identifier: kind },
            LookupGenerateDeclarationPayload,
        );
        looked_up.declaration
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = generate_declaration(selections.generate);
        run_create_verifier_case(
            &build_create_verifier_case_deps(consumer, Default::default()),
            build_create_verifier_case_params(CreateVerifierCaseParamsOverrides {
                pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                    concrete: Some(selections.pairing),
                    ..Default::default()
                })),
                hash_to_scalar: Some(build_create_hash_to_scalar_params(
                    CreateHashToScalarParamsOverrides {
                        concrete: Some(selections.hash_to_scalar),
                    },
                )),
                encoding: Some(build_create_encoding_params(
                    CreateEncodingParamsOverrides {
                        selection: Some(selections.encoding),
                    },
                )),
                chain_forms: Some(build_create_verifier_chain_forms_case_params(
                    CreateVerifierChainFormsCaseParamsOverrides {
                        concrete: Some(selections.chain_forms),
                        identifier: Some(ChainFormsIdentifier::EvmV1),
                    },
                )),
                chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                    selection: Some(build_chain_selection(
                        selections.chain_member,
                        Default::default(),
                    )),
                })),
                delivery_proof: Some(build_create_delivery_proof_params(
                    CreateDeliveryProofParamsOverrides {
                        concrete: Some(selections.delivery_proof),
                        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    },
                )),
                random_source: Some(build_create_random_source_params(
                    CreateRandomSourceParamsOverrides {
                        kind: Some(selections.random_source),
                    },
                )),
            }),
            build_create_verifier_case_payload(&envelope, &generate, Default::default()),
        )
    }

    struct VerifyConsumer<'a, D: IDeliveryProofAdapter> {
        statement: AlgebraicStatement<
            'a,
            D::Forms,
            <D::Pairing as IPairingAdapter>::G1,
            <D::Pairing as IPairingAdapter>::G2,
        >,
        proof: &'a D::Proof,
    }

    impl<'a, D: IDeliveryProofAdapter> IVerifierConsumer<D> for VerifyConsumer<'a, D> {
        type Output = VerifyOnChainReturn;

        fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
            &self,
            _params: ConsumeVerifierParams,
            payload: ConsumeVerifierPayload<V>,
        ) -> Self::Output {
            // Act
            payload.adapter.verify_on_chain(
                build_verify_on_chain_params(Default::default()),
                build_verify_payload(
                    match self.statement {
                        AlgebraicStatement::Mint(statement) => AlgebraicStatement::Mint(statement),
                        AlgebraicStatement::Transfer(statement) => {
                            AlgebraicStatement::Transfer(statement)
                        }
                    },
                    self.proof,
                    Default::default(),
                ),
            )
        }
    }

    struct CaseConsumer<'a> {
        concrete: &'a VerifierConcrete,
    }

    impl ICreateVerifierCaseConsumer for CaseConsumer<'_> {
        type Output = CreateVerifierReturn<VerifyOnChainReturn>;

        fn consume_create_verifier_case<P, C, D>(
            &self,
            _params: ConsumeCreateVerifierCaseParams,
            payload: ConsumeCreateVerifierCasePayload<'_, P, C, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        {
            // Arrange
            let mint =
                build_algebraic_mint_statement::<P, D::Forms>(payload.pairing, Default::default());
            let mint_proof = payload.delivery_proof.prove_mint(
                ProveMintParams,
                build_prove_mint_payload(payload.pairing, &mint, Default::default()),
            );
            let Ok(mint_proof) = mint_proof else {
                panic!("the real adapter proves the mint statement it is handed")
            };
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });

            // Act
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    payload.chain_forms_declaration,
                    payload.chain_declaration,
                    payload.pairing_declaration,
                    payload.encoder,
                    payload.generate,
                    VerifyConsumer {
                        statement: AlgebraicStatement::Mint(&mint),
                        proof: &mint_proof.proof,
                    },
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.concrete.clone()),
                    ..Default::default()
                }),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let concrete = VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused);
    let required_chain_value = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams {
            identifier: VerifierConcreteKind::Mock,
        },
        LookupVerifierDeclarationPayload,
    )
    .expect("the mock verifier declaration is declared")
    .declaration
    .chain_value_identifier;
    let chain_member = *DECLARED_CHAIN_MEMBERS
        .iter()
        .find(|&&member| {
            lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams { identifier: member },
                LookupChainDeclarationPayload,
            )
            .expect("the declared chain member is declared")
            .declaration
            .value_identifier
                == required_chain_value
        })
        .expect("a declared chain member provides the verifier's required chain value");
    let mut results = Vec::new();
    for generate in GENERATE_CONCRETES
        .iter()
        .chain(core::iter::once(&GenerateConcrete::Mock))
    {
        for pairing in PAIRING_CONCRETES {
            for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
                for encoding in ENCODING_CONCRETES {
                    for chain_forms in CHAIN_FORMS_CONCRETES {
                        for delivery_proof in DELIVERY_PROOF_CONCRETES {
                            for random_source in RANDOM_SOURCE_KINDS {
                                // Act
                                let created = run_case(
                                    CaseConsumer {
                                        concrete: &concrete,
                                    },
                                    &CaseSelections {
                                        pairing: *pairing,
                                        hash_to_scalar: *hash_to_scalar,
                                        encoding: *encoding,
                                        chain_forms: *chain_forms,
                                        chain_member,
                                        delivery_proof: *delivery_proof,
                                        random_source: *random_source,
                                        generate: *generate,
                                    },
                                );
                                let Ok(success) = created else {
                                    panic!("the case runner admits each case's selections")
                                };
                                results.push(success.output);
                            }
                        }
                    }
                }
            }
        }
    }

    // Assert
    for created in results {
        let Ok(success) = created else {
            panic!("create_verifier admits the case's selection and version")
        };
        assert!(matches!(
            success.output,
            Err(VerifyOnChainErrorReturn::Mock(
                MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused,
            ))
        ));
    }
    // a_refused_read_returns_the_mock_concretes_own_error
}

/// Contract: own entry
///   `create_verifier_refuses_a_chain_member_declaring_another_member_identifier`:
///   `create_verifier` over the chain family's mock member, whose
///   declaration's `identifier` is `ChainMemberIdentifier::Mock`, beside a
///   selected member whose declaration requires `ChainMemberIdentifier::Base`
///   → `Err(CreateVerifierErrorReturn::Composition(
///   AdmitVerifierCompositionErrorReturn::Incompatible { chain_member:
///   Some(ChainMemberIdentifierDisagreement { required:
///   ChainMemberIdentifier::Base, declared: ChainMemberIdentifier::Mock }),
///   chain_forms: None, encoding: None, verifier_form: None,
///   contract_suite: None }))`, the whole error independently built and
///   compared by `assert_eq!`, with the direct lookup never reached,
///   nothing constructed, and the consumer never called. The refusal is
///   decided by the family's composition admission from the chain member's
///   own declaration and the selected member's own requirement before
///   anything is constructed.
/// Arrange: every real member of `VERIFIER_CONCRETES` and the `Mock`
///   selection, each over the chain selection `build_chain_selection`
///   returns for `ChainMemberIdentifier::Mock`, crossed with every member
///   of `PAIRING_CONCRETES`, `HASH_TO_SCALAR_CONCRETES`,
///   `ENCODING_CONCRETES`, `CHAIN_FORMS_CONCRETES`,
///   `DELIVERY_PROOF_CONCRETES`, `GENERATE_CONCRETES` and
///   `GenerateConcrete::Mock`, and each member of `RANDOM_SOURCE_KINDS`.
/// Act:     `create_verifier` per case with the real
///   `admit_verifier_composition` and `lookup_verifier_declaration` as the
///   handles.
/// Assert:  every relayed `CreateVerifierReturn` is `Err(
///   CreateVerifierErrorReturn::Composition(error))` and `error` equals the
///   independently built `AdmitVerifierCompositionErrorReturn::Incompatible`
///   whole by `assert_eq!`; every other factory result `is_ok()` in place.
/// Boundary: `create_chain`, `create_verifier`, the real
///   `admit_verifier_composition` and `lookup_verifier_declaration`.
/// Mocked:  the chain family's mock member and the verifier family's mock
///   selection; no verifier concrete is constructed.
#[test]
fn create_verifier_refuses_a_chain_member_declaring_another_member_identifier() {
    struct CaseSelections {
        pairing: PairingConcrete,
        hash_to_scalar: hash_to_scalar::HashToScalarConcrete,
        encoding: encoding::EncodingConcrete,
        chain_forms: chain_forms::ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        delivery_proof: proof::DeliveryProofConcrete,
        random_source: random::RandomSourceKind,
        generate: GenerateConcrete,
    }

    fn generate_declaration(kind: GenerateConcrete) -> GenerateDeclaration {
        let Ok(looked_up) = lookup_generate_declaration(
            &LookupGenerateDeclarationDeps,
            LookupGenerateDeclarationParams { identifier: kind },
            LookupGenerateDeclarationPayload,
        );
        looked_up.declaration
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = generate_declaration(selections.generate);
        run_create_verifier_case(
            &build_create_verifier_case_deps(consumer, Default::default()),
            build_create_verifier_case_params(CreateVerifierCaseParamsOverrides {
                pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                    concrete: Some(selections.pairing),
                    ..Default::default()
                })),
                hash_to_scalar: Some(build_create_hash_to_scalar_params(
                    CreateHashToScalarParamsOverrides {
                        concrete: Some(selections.hash_to_scalar),
                    },
                )),
                encoding: Some(build_create_encoding_params(
                    CreateEncodingParamsOverrides {
                        selection: Some(selections.encoding),
                    },
                )),
                chain_forms: Some(build_create_verifier_chain_forms_case_params(
                    CreateVerifierChainFormsCaseParamsOverrides {
                        concrete: Some(selections.chain_forms),
                        identifier: Some(ChainFormsIdentifier::EvmV1),
                    },
                )),
                chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                    selection: Some(build_chain_selection(
                        selections.chain_member,
                        Default::default(),
                    )),
                })),
                delivery_proof: Some(build_create_delivery_proof_params(
                    CreateDeliveryProofParamsOverrides {
                        concrete: Some(selections.delivery_proof),
                        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    },
                )),
                random_source: Some(build_create_random_source_params(
                    CreateRandomSourceParamsOverrides {
                        kind: Some(selections.random_source),
                    },
                )),
            }),
            build_create_verifier_case_payload(&envelope, &generate, Default::default()),
        )
    }

    struct CaseConsumer<'a> {
        concrete: &'a VerifierConcrete,
    }

    impl ICreateVerifierCaseConsumer for CaseConsumer<'_> {
        type Output = CreateVerifierReturn<VerifierDeclaration>;

        fn consume_create_verifier_case<P, C, D>(
            &self,
            _params: ConsumeCreateVerifierCaseParams,
            payload: ConsumeCreateVerifierCasePayload<'_, P, C, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        {
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_verifier_declaration),
                });

            // Act
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    payload.chain_forms_declaration,
                    payload.chain_declaration,
                    payload.pairing_declaration,
                    payload.encoder,
                    payload.generate,
                    MockIVerifierConsumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.concrete.clone()),
                    ..Default::default()
                }),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let mut results = Vec::new();
    for concrete in VERIFIER_CONCRETES
        .iter()
        .map(|kind| build_verifier_concrete(*kind, VerifierConcreteOverrides))
        .chain([VerifierConcrete::Mock(
            MockIVerifierAdapterFailureMode::NoFailure,
        )])
    {
        for generate in GENERATE_CONCRETES
            .iter()
            .chain(core::iter::once(&GenerateConcrete::Mock))
        {
            for pairing in PAIRING_CONCRETES {
                for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
                    for encoding in ENCODING_CONCRETES {
                        for chain_forms in CHAIN_FORMS_CONCRETES {
                            for delivery_proof in DELIVERY_PROOF_CONCRETES {
                                for random_source in RANDOM_SOURCE_KINDS {
                                    // Act
                                    let created = run_case(
                                        CaseConsumer {
                                            concrete: &concrete,
                                        },
                                        &CaseSelections {
                                            pairing: *pairing,
                                            hash_to_scalar: *hash_to_scalar,
                                            encoding: *encoding,
                                            chain_forms: *chain_forms,
                                            chain_member: ChainMemberIdentifier::Mock,
                                            delivery_proof: *delivery_proof,
                                            random_source: *random_source,
                                            generate: *generate,
                                        },
                                    );
                                    let Ok(success) = created else {
                                        panic!("the case runner admits each case's selections")
                                    };
                                    results.push(success.output);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Assert
    for created in results {
        assert!(created.is_ok());
    }
    // create_verifier_refuses_a_chain_member_declaring_another_member_identifier
}

/// Contract: own entry `every_unmet_requirement_is_named_in_one_refusal`:
///   `create_verifier` over a real member of `VERIFIER_CONCRETES`, both the
///   factory's direct `lookup_verifier_declaration` and the lookup inside
///   `ADMIT_VERIFIER_COMPOSITION_DEPS` overridden by the same
///   production-typed function returning a declaration serving only
///   `FirstGroupOnly`, the chain family's mock member declaring
///   `ChainMemberIdentifier::Mock`, and a pairing declaration at
///   `BothGroups` → `Err(CreateVerifierErrorReturn::Composition(
///   AdmitVerifierCompositionErrorReturn::Incompatible { chain_member:
///   Some(ChainMemberIdentifierDisagreement { required:
///   ChainMemberIdentifier::Base, declared: ChainMemberIdentifier::Mock }),
///   verifier_form: Some(VerifierFormDisagreement { required:
///   &[VerifierGroupArithmetic::FirstGroupOnly], declared:
///   VerifierGroupArithmetic::BothGroups }), chain_forms: None,
///   encoding: None, contract_suite: None }))`, the whole error
///   independently built and compared by `assert_eq!`, with zero constructor
///   and consumer calls. Every unmet requirement is named in the one
///   refusal rather than the first alone, so an admission returning after
///   one disagreement drops the other unreported.
/// Arrange: each member of `VERIFIER_CONCRETES` built by
///   `build_verifier_concrete(member, VerifierConcreteOverrides::default())`,
///   both lookup handles overridden by the block's production-typed
///   function, the chain selection `build_chain_selection` returns for
///   `ChainMemberIdentifier::Mock`, and every member of `PAIRING_CONCRETES`
///   whose declaration declares `BothGroups`, read through the pairing
///   family's real `lookup_pairing_declaration`, crossed with every member
///   of the other families' declared sets.
/// Act:     `create_verifier` per case with the real
///   `admit_verifier_composition` as the composition handle.
/// Assert:  every relayed `CreateVerifierReturn` is `Err(
///   CreateVerifierErrorReturn::Composition(error))` and `error` equals the
///   independently built `AdmitVerifierCompositionErrorReturn::Incompatible`
///   carrying both disagreements whole by `assert_eq!`, and the consumer is
///   called zero times; every other factory result `is_ok()` in place.
/// Boundary: `create_verifier` and the real `admit_verifier_composition`.
/// Mocked:  the production-typed lookup at both handles, the chain family's
///   mock member, and the consumer as a call-counting spy.
#[test]
fn every_unmet_requirement_is_named_in_one_refusal() {
    struct CaseSelections {
        pairing: PairingConcrete,
        hash_to_scalar: hash_to_scalar::HashToScalarConcrete,
        encoding: encoding::EncodingConcrete,
        chain_forms: chain_forms::ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        delivery_proof: proof::DeliveryProofConcrete,
        random_source: random::RandomSourceKind,
        generate: GenerateConcrete,
    }

    fn generate_declaration(kind: GenerateConcrete) -> GenerateDeclaration {
        let Ok(looked_up) = lookup_generate_declaration(
            &LookupGenerateDeclarationDeps,
            LookupGenerateDeclarationParams { identifier: kind },
            LookupGenerateDeclarationPayload,
        );
        looked_up.declaration
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = generate_declaration(selections.generate);
        run_create_verifier_case(
            &build_create_verifier_case_deps(consumer, Default::default()),
            build_create_verifier_case_params(CreateVerifierCaseParamsOverrides {
                pairing: Some(build_create_pairing_params(CreatePairingParamsOverrides {
                    concrete: Some(selections.pairing),
                    ..Default::default()
                })),
                hash_to_scalar: Some(build_create_hash_to_scalar_params(
                    CreateHashToScalarParamsOverrides {
                        concrete: Some(selections.hash_to_scalar),
                    },
                )),
                encoding: Some(build_create_encoding_params(
                    CreateEncodingParamsOverrides {
                        selection: Some(selections.encoding),
                    },
                )),
                chain_forms: Some(build_create_verifier_chain_forms_case_params(
                    CreateVerifierChainFormsCaseParamsOverrides {
                        concrete: Some(selections.chain_forms),
                        identifier: Some(ChainFormsIdentifier::EvmV1),
                    },
                )),
                chain: Some(build_create_chain_params(CreateChainParamsOverrides {
                    selection: Some(build_chain_selection(
                        selections.chain_member,
                        Default::default(),
                    )),
                })),
                delivery_proof: Some(build_create_delivery_proof_params(
                    CreateDeliveryProofParamsOverrides {
                        concrete: Some(selections.delivery_proof),
                        statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    },
                )),
                random_source: Some(build_create_random_source_params(
                    CreateRandomSourceParamsOverrides {
                        kind: Some(selections.random_source),
                    },
                )),
            }),
            build_create_verifier_case_payload(&envelope, &generate, Default::default()),
        )
    }

    fn lookup_only_first_group(
        _deps: &LookupVerifierDeclarationDeps,
        params: LookupVerifierDeclarationParams,
        _payload: LookupVerifierDeclarationPayload,
    ) -> LookupVerifierDeclarationReturn {
        let _: LookupVerifierDeclarationFn = lookup_only_first_group;
        Ok(LookupVerifierDeclarationSuccessReturn {
            declaration: build_verifier_declaration(VerifierDeclarationOverrides {
                identifier: Some(params.identifier),
                verifier_forms: Some(&[VerifierGroupArithmetic::FirstGroupOnly]),
                ..Default::default()
            }),
        })
    }

    struct SpyConsumer<'a> {
        calls: &'a AtomicUsize,
    }

    impl<D: IDeliveryProofAdapter> IVerifierConsumer<D> for SpyConsumer<'_> {
        type Output = ();

        fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
            &self,
            _params: ConsumeVerifierParams,
            _payload: ConsumeVerifierPayload<V>,
        ) -> Self::Output {
            self.calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct CaseConsumer<'a> {
        concrete: &'a VerifierConcrete,
        consumer_calls: &'a AtomicUsize,
    }

    impl ICreateVerifierCaseConsumer for CaseConsumer<'_> {
        type Output = CreateVerifierReturn<()>;

        fn consume_create_verifier_case<P, C, D>(
            &self,
            _params: ConsumeCreateVerifierCaseParams,
            payload: ConsumeCreateVerifierCasePayload<'_, P, C, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        {
            let admit_deps =
                build_admit_verifier_composition_deps(AdmitVerifierCompositionDepsOverrides {
                    lookup_verifier_declaration: Some(lookup_only_first_group),
                });

            // Act
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    payload.chain_forms_declaration,
                    payload.chain_declaration,
                    payload.pairing_declaration,
                    payload.encoder,
                    payload.generate,
                    SpyConsumer {
                        calls: self.consumer_calls,
                    },
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_only_first_group),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.concrete.clone()),
                    ..Default::default()
                }),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let expected = AdmitVerifierCompositionErrorReturn::Incompatible {
        chain_value: None,
        verifier_form: Some(build_verifier_form_disagreement(
            VerifierFormDisagreementOverrides {
                required: Some(&[VerifierGroupArithmetic::FirstGroupOnly]),
                declared: Some(VerifierGroupArithmetic::BothGroups),
            },
        )),
        chain_forms: None,
        encoding: None,
        contract_suite: None,
    };
    let consumer_calls = AtomicUsize::new(0);
    let mut results = Vec::new();
    for kind in VERIFIER_CONCRETES {
        let concrete = build_verifier_concrete(*kind, VerifierConcreteOverrides);
        for generate in GENERATE_CONCRETES
            .iter()
            .chain(core::iter::once(&GenerateConcrete::Mock))
        {
            for pairing in PAIRING_CONCRETES {
                let Ok(pairing_looked_up) = lookup_pairing_declaration(
                    &LookupPairingDeclarationDeps,
                    LookupPairingDeclarationParams { concrete: *pairing },
                    LookupPairingDeclarationPayload,
                );
                if pairing_looked_up.declaration.verifier_group_arithmetic
                    != VerifierGroupArithmetic::BothGroups
                {
                    continue;
                }
                for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
                    for encoding in ENCODING_CONCRETES {
                        for chain_forms in CHAIN_FORMS_CONCRETES {
                            for delivery_proof in DELIVERY_PROOF_CONCRETES {
                                for random_source in RANDOM_SOURCE_KINDS {
                                    // Act
                                    let created = run_case(
                                        CaseConsumer {
                                            concrete: &concrete,
                                            consumer_calls: &consumer_calls,
                                        },
                                        &CaseSelections {
                                            pairing: *pairing,
                                            hash_to_scalar: *hash_to_scalar,
                                            encoding: *encoding,
                                            chain_forms: *chain_forms,
                                            chain_member: ChainMemberIdentifier::Mock,
                                            delivery_proof: *delivery_proof,
                                            random_source: *random_source,
                                            generate: *generate,
                                        },
                                    );
                                    let Ok(success) = created else {
                                        panic!("the case runner admits each case's selections")
                                    };
                                    results.push(success.output);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Assert
    for created in results {
        let Err(CreateVerifierErrorReturn::Composition(error)) = created else {
            panic!("the composition admission names every unmet requirement")
        };
        assert_eq!(error, expected);
    }
    assert_eq!(consumer_calls.load(Ordering::SeqCst), 0);
    // every_unmet_requirement_is_named_in_one_refusal
}

/// Contract: carried `harness-crypto/verifier/lookup_verifier_declaration`
///   entry `every_declared_member_returns_the_declaration_it_owns` as the
///   factory's route observes it: the real `lookup_verifier_declaration`
///   over each member of `VERIFIER_CONCRETES` → the declaration the member
///   owns, the real lookup returning it for the member identifier the
///   selection maps to.
/// Arrange: each member of `VERIFIER_CONCRETES` built by
///   `build_verifier_concrete(member, VerifierConcreteOverrides::default())`.
/// Act:     the real `lookup_verifier_declaration` over the member's
///   identifier.
/// Assert:  the returned declaration equals the independently expected
///   declaration the member owns by `assert_eq!`.
/// Boundary: the real `lookup_verifier_declaration`.
/// Mocked:  nothing.
#[test]
fn every_declared_member_returns_the_declaration_it_owns() {
    // Arrange
    let expected = VerifierDeclaration {
        identifier: VerifierConcreteKind::Evm,
        verifier_forms: &[
            VerifierGroupArithmetic::FirstGroupOnly,
            VerifierGroupArithmetic::BothGroups,
        ],
        statement_versions: &[DeliveryStatementVersionIdentifier::V1],
        adapter_version: 1,
        interface_version: 1,
        chain_forms_identifier: ChainFormsIdentifier::EvmV1,
        chain_value_identifier: ChainValueIdentifier::Base,
        encoding_identifier: EncodingIdentifier::EthereumAbiV1,
        contract_suite: ContractSuiteIdentifier::Evm,
        settings: &[],
    };

    for member in VERIFIER_CONCRETES {
        let _selection = build_verifier_concrete(*member, VerifierConcreteOverrides);

        // Act
        let looked_up = lookup_verifier_declaration(
            &LookupVerifierDeclarationDeps,
            LookupVerifierDeclarationParams {
                identifier: *member,
            },
            LookupVerifierDeclarationPayload,
        );

        // Assert
        let Ok(success) = looked_up;
        assert_eq!(success.declaration, expected);
    }
    // every_declared_member_returns_the_declaration_it_owns
}

/// Contract: carried `harness-crypto/verifier/lookup_verifier_declaration`
///   entry `the_mock_member_returns_the_declaration_it_owns` as the
///   factory's route observes it: the real `lookup_verifier_declaration`
///   over the mock member's identifier → the declaration the mock member
///   owns, every requirement a real provided value.
/// Arrange: the identifier `VerifierConcreteKind::Mock`.
/// Act:     the real `lookup_verifier_declaration` over that identifier.
/// Assert:  the returned declaration equals the independently expected mock
///   declaration by `assert_eq!`.
/// Boundary: the real `lookup_verifier_declaration`.
/// Mocked:  nothing.
#[test]
fn the_mock_member_returns_the_declaration_it_owns() {
    // Arrange
    let expected = VerifierDeclaration {
        identifier: VerifierConcreteKind::Mock,
        verifier_forms: &[
            VerifierGroupArithmetic::FirstGroupOnly,
            VerifierGroupArithmetic::BothGroups,
        ],
        statement_versions: &[DeliveryStatementVersionIdentifier::V1],
        adapter_version: 1,
        interface_version: 1,
        chain_forms_identifier: ChainFormsIdentifier::EvmV1,
        chain_value_identifier: ChainValueIdentifier::Base,
        encoding_identifier: EncodingIdentifier::EthereumAbiV1,
        contract_suite: ContractSuiteIdentifier::Evm,
        settings: &[],
    };

    let _selection = VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure);

    // Act
    let looked_up = lookup_verifier_declaration(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams {
            identifier: VerifierConcreteKind::Mock,
        },
        LookupVerifierDeclarationPayload,
    );

    // Assert
    let Ok(success) = looked_up;
    assert_eq!(success.declaration, expected);
    // the_mock_member_returns_the_declaration_it_owns
}
