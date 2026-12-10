#![cfg(feature = "mocks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::sync::atomic::{AtomicUsize, Ordering};

use chain::{
    ChainMemberIdentifier, ChainValueIdentifier, CreateChainParamsOverrides,
    DECLARED_CHAIN_MEMBERS, IChainAdapter, IEntitlementStateAdapter, build_chain_selection,
    build_create_chain_params,
};
use chain_forms::CHAIN_FORMS_CONCRETES;
use encoding::{CreateEncodingParamsOverrides, ENCODING_CONCRETES, build_create_encoding_params};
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

use harness_crypto::{
    AdmitVerifierCompositionDeps, AdmitVerifierCompositionDepsOverrides,
    AdmitVerifierCompositionErrorReturn, AdmitVerifierCompositionFn,
    AdmitVerifierCompositionParams, AdmitVerifierCompositionPayload,
    AdmitVerifierCompositionReturn, ChainValueIdentifierDisagreementOverrides,
    ConsumeCreateVerifierCaseParams, ConsumeCreateVerifierCasePayload, ConsumeVerifierParams,
    ConsumeVerifierPayload, ContractSuiteIdentifier, CreateVerifierCaseParamsOverrides,
    CreateVerifierCaseReturn, CreateVerifierChainFormsCaseParamsOverrides,
    CreateVerifierDepsOverrides, CreateVerifierErrorReturn, CreateVerifierParamsOverrides,
    CreateVerifierReturn, CreateVerifierSuccessReturn, GenerateDeclarationOverrides,
    ICreateVerifierCaseConsumer, IVerifierAdapter, IVerifierConsumer,
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationFn, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, LookupVerifierDeclarationReturn,
    LookupVerifierDeclarationSuccessReturn, MockIVerifierAdapterFailureMode, VERIFIER_CONCRETES,
    VerifierConcrete, VerifierConcreteKind, VerifierConcreteOverrides, VerifierDeclaration,
    VerifierDeclarationOverrides, VerifyOnChainErrorReturn, VerifyOnChainReturn,
    admit_verifier_composition, build_admit_verifier_composition_deps,
    build_chain_value_identifier_disagreement, build_create_verifier_case_deps,
    build_create_verifier_case_params, build_create_verifier_case_payload,
    build_create_verifier_chain_forms_case_params, build_create_verifier_deps,
    build_create_verifier_params, build_create_verifier_payload, build_generate_declaration,
    build_verifier_concrete, build_verifier_declaration, build_verifier_form_disagreement,
    build_verify_on_chain_params, create_verifier, lookup_verifier_declaration,
    run_create_verifier_case,
};

/// Contract: own entry
///   `a_statement_version_the_selected_declaration_does_not_list_is_refused_and_the_declared_version_admitted`,
///   as an outside caller observes it: `create_verifier` over a member of
///   `VERIFIER_CONCRETES`, selected by `build_verifier_concrete(member,
///   VerifierConcreteOverrides::default())`, with `statement_version`
///   `DeliveryStatementVersionIdentifier::V1`, the deps' direct lookup first
///   overridden by a production-typed function returning the selected
///   member's declaration with `statement_versions` empty while the
///   composition admission's deps retain the real lookup, and then the real
///   direct lookup restored →
///   `Err(CreateVerifierErrorReturn::UnsupportedStatementVersion
///   { version: DeliveryStatementVersionIdentifier::V1 })` under the
///   override and `Ok(CreateVerifierSuccessReturn { output: () })` under
///   the real lookup. The version is admitted against the selected member's
///   declaration read through the factory's injected lookup, never named by
///   the caller and never read from a trait constant.
/// Arrange: every member of `VERIFIER_CONCRETES`, crossed with every member
///   of `PAIRING_CONCRETES`, `HASH_TO_SCALAR_CONCRETES`,
///   `ENCODING_CONCRETES`, `CHAIN_FORMS_CONCRETES`,
///   `DELIVERY_PROOF_CONCRETES`, each member of `DECLARED_CHAIN_MEMBERS`
///   with the chain selection `build_chain_selection` returns for the
///   member, and each member of `RANDOM_SOURCE_KINDS`; per case the two
///   lookup handles, each result relayed with the handle its call ran.
/// Act:     `create_verifier` once per handle.
/// Assert:  the relayed result of the overriding call is
///   `Err(CreateVerifierErrorReturn::UnsupportedStatementVersion
///   { version: DeliveryStatementVersionIdentifier::V1 })` and of the real
///   call `Ok(CreateVerifierSuccessReturn { output: () })`; every other
///   factory result `is_ok()` in place.
/// Boundary: `create_chain`, `create_verifier`, and the selected concrete's
///   `try_new`, reached through the crate's public surface with the
///   pairing, hash-to-scalar, encoding, chain-forms, chain, and
///   delivery-proof factories.
/// Mocked:  the deps' direct lookup alone, the composition admission
///   retaining its real lookup; the chain's provider unreached.
#[test]
fn a_statement_version_the_selected_declaration_does_not_list_is_refused_and_the_declared_version_admitted()
 {
    struct CaseSelections {
        pairing: PairingConcrete,
        hash_to_scalar: hash_to_scalar::HashToScalarConcrete,
        encoding: encoding::EncodingConcrete,
        chain_forms: chain_forms::ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        delivery_proof: proof::DeliveryProofConcrete,
        random_source: random::RandomSourceKind,
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = build_generate_declaration(GenerateDeclarationOverrides::default());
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
                        identifier: Some(chain_forms::ChainFormsIdentifier::EvmV1),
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

    fn lookup_without_versions(
        _deps: &LookupVerifierDeclarationDeps,
        params: LookupVerifierDeclarationParams,
        _payload: LookupVerifierDeclarationPayload,
    ) -> LookupVerifierDeclarationReturn {
        let _: LookupVerifierDeclarationFn = lookup_without_versions;
        Ok(LookupVerifierDeclarationSuccessReturn {
            declaration: build_verifier_declaration(VerifierDeclarationOverrides {
                identifier: Some(params.identifier),
                statement_versions: Some(&[]),
                ..Default::default()
            }),
        })
    }

    struct UnitConsumer;

    impl<D: IDeliveryProofAdapter> IVerifierConsumer<D> for UnitConsumer {
        type Output = ();

        fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
            &self,
            _params: ConsumeVerifierParams,
            _payload: ConsumeVerifierPayload<V>,
        ) -> Self::Output {
        }
    }

    struct CaseConsumer<'a> {
        concrete: &'a VerifierConcrete,
    }

    impl ICreateVerifierCaseConsumer for CaseConsumer<'_> {
        type Output = Vec<(bool, CreateVerifierReturn<()>)>;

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
            [true, false]
                .into_iter()
                .map(|overridden| {
                    (
                        overridden,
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
                                UnitConsumer,
                                CreateVerifierDepsOverrides {
                                    admit_verifier_composition: Some(admit_verifier_composition),
                                    admit_verifier_composition_deps: Some(&admit_deps),
                                    lookup_verifier_declaration: Some(if overridden {
                                        lookup_without_versions
                                    } else {
                                        lookup_verifier_declaration
                                    }),
                                },
                            ),
                            build_create_verifier_params(CreateVerifierParamsOverrides {
                                concrete: Some(self.concrete.clone()),
                                statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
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
    for kind in VERIFIER_CONCRETES {
        // Arrange
        let concrete = build_verifier_concrete(*kind, VerifierConcreteOverrides);
        for pairing in PAIRING_CONCRETES {
            for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
                for encoding in ENCODING_CONCRETES {
                    for chain_forms in CHAIN_FORMS_CONCRETES {
                        for chain_member in DECLARED_CHAIN_MEMBERS {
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
                                            chain_member: *chain_member,
                                            delivery_proof: *delivery_proof,
                                            random_source: *random_source,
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
    for (overridden, created) in results {
        if overridden {
            assert!(matches!(
                created,
                Err(CreateVerifierErrorReturn::UnsupportedStatementVersion {
                    version: DeliveryStatementVersionIdentifier::V1,
                })
            ));
        } else {
            assert!(matches!(
                created,
                Ok(CreateVerifierSuccessReturn { output: () })
            ));
        }
    }
    // a_statement_version_the_selected_declaration_does_not_list_is_refused_and_the_declared_version_admitted
}

/// Contract: own entry
///   `an_adapter_handed_to_the_consumer_declares_the_pairings_verifier_form_and_the_params_statement_version`,
///   as an outside caller observes it: `create_verifier` over a member of
///   `VERIFIER_CONCRETES`, selected by `build_verifier_concrete(member,
///   VerifierConcreteOverrides::default())`, and over the mock selection, at
///   `DELIVERY_STATEMENT_VERSION_ONE`, with a consumer that asserts the
///   received payload's `declaration` in place →
///   `Ok(CreateVerifierSuccessReturn { output: () })` carrying the
///   consumer's output, the declaration the consumer received equal to the
///   independently expected declaration the selection owns by `assert_eq!`:
///   its `identifier` the selected member's `VerifierConcreteKind`,
///   `VerifierConcreteKind::Mock` for the mock selection, its
///   `verifier_forms` containing the pairing declaration's
///   `verifier_group_arithmetic`, its `statement_versions` containing
///   `DeliveryStatementVersionIdentifier::V1`, and its `interface_version`
///   equal to `VERIFIER_INTERFACE_VERSION`. The adapter is constructed
///   before the consumer runs and the consumer's output reaches the return
///   unaltered.
/// Arrange: the cases of the version block, crossed in addition with the
///   mock selection `VerifierConcrete::Mock(
///   MockIVerifierAdapterFailureMode::NoFailure)`; the block's consumer
///   asserting the received declaration in place.
/// Act:     `create_verifier` once per case.
/// Assert:  every relayed result is
///   `Ok(CreateVerifierSuccessReturn { output: () })`; every other factory
///   result `is_ok()` in place.
/// Boundary: `create_chain`, `create_verifier`, and the selected concrete's
///   `try_new`, reached through the crate's public surface with the
///   pairing, hash-to-scalar, encoding, chain-forms, chain, and
///   delivery-proof factories.
/// Mocked:  nothing; the composition admission and the lookup real, the
///   chain's provider unreached.
#[test]
fn an_adapter_handed_to_the_consumer_declares_the_pairings_verifier_form_and_the_params_statement_version()
 {
    struct CaseSelections {
        pairing: PairingConcrete,
        hash_to_scalar: hash_to_scalar::HashToScalarConcrete,
        encoding: encoding::EncodingConcrete,
        chain_forms: chain_forms::ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        delivery_proof: proof::DeliveryProofConcrete,
        random_source: random::RandomSourceKind,
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = build_generate_declaration(GenerateDeclarationOverrides::default());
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
                        identifier: Some(chain_forms::ChainFormsIdentifier::EvmV1),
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

    fn expected_declaration(kind: VerifierConcreteKind) -> VerifierDeclaration {
        VerifierDeclaration {
            identifier: kind,
            verifier_forms: &[
                VerifierGroupArithmetic::FirstGroupOnly,
                VerifierGroupArithmetic::BothGroups,
            ],
            statement_versions: &[DeliveryStatementVersionIdentifier::V1],
            adapter_version: 1,
            interface_version: 1,
            chain_forms_identifier: chain_forms::ChainFormsIdentifier::EvmV1,
            chain_value_identifier: ChainValueIdentifier::Base,
            encoding_identifier: encoding::EncodingIdentifier::EthereumAbiV1,
            contract_suite: ContractSuiteIdentifier::Evm,
            settings: &[],
        }
    }

    struct DeclarationConsumer;

    impl<D: IDeliveryProofAdapter> IVerifierConsumer<D> for DeclarationConsumer {
        type Output = ();

        fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
            &self,
            _params: ConsumeVerifierParams,
            payload: ConsumeVerifierPayload<V>,
        ) -> Self::Output {
            // Assert
            assert_eq!(
                payload.declaration,
                expected_declaration(payload.declaration.identifier)
            );
        }
    }

    struct CaseConsumer<'a> {
        concrete: &'a VerifierConcrete,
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
                    DeclarationConsumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(admit_verifier_composition),
                        admit_verifier_composition_deps: Some(&admit_deps),
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.concrete.clone()),
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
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
        // Arrange
        for pairing in PAIRING_CONCRETES {
            for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
                for encoding in ENCODING_CONCRETES {
                    for chain_forms in CHAIN_FORMS_CONCRETES {
                        for chain_member in DECLARED_CHAIN_MEMBERS {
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
                                            chain_member: *chain_member,
                                            delivery_proof: *delivery_proof,
                                            random_source: *random_source,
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
        assert!(matches!(
            created,
            Ok(CreateVerifierSuccessReturn { output: () })
        ));
    }
    // an_adapter_handed_to_the_consumer_declares_the_pairings_verifier_form_and_the_params_statement_version
}

/// Contract: own entry
///   `every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read`,
///   as an outside caller observes it: `verify_on_chain` on the adapter
///   `create_verifier` hands the consumer for a member of
///   `VERIFIER_CONCRETES`, selected by `build_verifier_concrete(member,
///   VerifierConcreteOverrides::default())`, over a real mint statement
///   with the real proof `prove_transfer` returned, and over a real
///   transfer statement with the real proof `prove_mint` returned →
///   `Err(VerifyOnChainErrorReturn::RelationMismatch { statement, proof })`
///   with the relations the case names, decided from the payload before any
///   chain read, so the chain adapter's endpoint is never connected to.
/// Arrange: the cases of the version block at
///   `DELIVERY_STATEMENT_VERSION_ONE`; the statements built by
///   `build_algebraic_mint_statement` and
///   `build_algebraic_transfer_statement` over the received pairing and
///   forms, proved by `prove_transfer` and `prove_mint` over
///   `build_prove_transfer_payload` and `build_prove_mint_payload`, a mint
///   statement with the transfer proof, then a transfer statement with the
///   mint proof, each result relayed with the statement relation its order
///   ran.
/// Act:     `verify_on_chain` on the adapter the consumer receives.
/// Assert:  every relayed `CreateVerifierReturn` is `Ok` whose `output` is
///   `Err(VerifyOnChainErrorReturn::RelationMismatch)` with `statement` and
///   `proof` `Mint`/`Transfer` where the case ran the mint statement, and
///   `Transfer`/`Mint` where it ran the transfer statement; every other
///   factory result `is_ok()` in place.
/// Boundary: `create_chain`, `create_verifier`, the real
///   `admit_verifier_composition` and `lookup_verifier_declaration`, the
///   selected concrete's `try_new`, and `verify_on_chain`, reached through
///   the crate's public surface.
/// Mocked:  nothing; the chain's provider unreached, the refusal decided
///   from the payload before any read.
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
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = build_generate_declaration(GenerateDeclarationOverrides::default());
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
                        identifier: Some(chain_forms::ChainFormsIdentifier::EvmV1),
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

    struct VerifierConsumer<'a, D: IDeliveryProofAdapter> {
        statement: AlgebraicStatement<
            'a,
            D::Forms,
            <D::Pairing as IPairingAdapter>::G1,
            <D::Pairing as IPairingAdapter>::G2,
        >,
        proof: &'a D::Proof,
    }

    impl<'a, D: IDeliveryProofAdapter> IVerifierConsumer<D> for VerifierConsumer<'a, D> {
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
                            VerifierConsumer { statement, proof },
                            CreateVerifierDepsOverrides {
                                admit_verifier_composition: Some(admit_verifier_composition),
                                admit_verifier_composition_deps: Some(&admit_deps),
                                lookup_verifier_declaration: Some(lookup_verifier_declaration),
                            },
                        ),
                        build_create_verifier_params(CreateVerifierParamsOverrides {
                            concrete: Some(self.concrete.clone()),
                            statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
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
    for kind in VERIFIER_CONCRETES {
        // Arrange
        let concrete = build_verifier_concrete(*kind, VerifierConcreteOverrides);
        for pairing in PAIRING_CONCRETES {
            for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
                for encoding in ENCODING_CONCRETES {
                    for chain_forms in CHAIN_FORMS_CONCRETES {
                        for chain_member in DECLARED_CHAIN_MEMBERS {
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
                                            chain_member: *chain_member,
                                            delivery_proof: *delivery_proof,
                                            random_source: *random_source,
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

/// Contract: own entry `create_verifier_carries_the_composition_refusal_unchanged`,
///   as an outside caller observes it: `create_verifier` over a composition
///   admission's handle that returns `Err`, whatever its comparisons are →
///   `Err(CreateVerifierErrorReturn::Composition(error))`, the whole
///   `AdmitVerifierCompositionErrorReturn` independently built and compared
///   by `assert_eq!` inside the outer variant, no part translated or
///   remapped, with the direct lookup, the constructor, and the consumer
///   never called. The composition refusal is the family's flavor, returned
///   before the declaration lookup, before the version is read, and before
///   any construction.
/// Arrange: the cases of the version block; the block's own function typed
///   `AdmitVerifierCompositionFn`, returning `Err(
///   AdmitVerifierCompositionErrorReturn::Incompatible { chain_member:
///   Some(build_chain_member_identifier_disagreement(
///   ChainMemberIdentifierDisagreementOverrides::default())), chain_forms:
///   None, encoding: None, verifier_form: None, contract_suite: None })`
///   for every input, handed as the deps' `admit_verifier_composition`.
/// Act:     `create_verifier` once per case.
/// Assert:  every relayed `CreateVerifierReturn` is `Err(
///   CreateVerifierErrorReturn::Composition(error))` and `error` equals the
///   independently built `AdmitVerifierCompositionErrorReturn` whole by
///   `assert_eq!`; every other factory result `is_ok()` in place.
/// Boundary: `create_chain` and `create_verifier`, reached through the
///   crate's public surface.
/// Mocked:  the composition admission's handle alone.
#[test]
fn create_verifier_carries_the_composition_refusal_unchanged() {
    struct CaseSelections {
        pairing: PairingConcrete,
        hash_to_scalar: hash_to_scalar::HashToScalarConcrete,
        encoding: encoding::EncodingConcrete,
        chain_forms: chain_forms::ChainFormsConcrete,
        chain_member: ChainMemberIdentifier,
        delivery_proof: proof::DeliveryProofConcrete,
        random_source: random::RandomSourceKind,
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = build_generate_declaration(GenerateDeclarationOverrides::default());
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
                        identifier: Some(chain_forms::ChainFormsIdentifier::EvmV1),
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

    fn refusing_composition(
        _deps: &AdmitVerifierCompositionDeps,
        _params: AdmitVerifierCompositionParams,
        _payload: AdmitVerifierCompositionPayload<'_>,
    ) -> AdmitVerifierCompositionReturn {
        let _: AdmitVerifierCompositionFn = refusing_composition;
        Err(AdmitVerifierCompositionErrorReturn::Incompatible {
            chain_value: Some(build_chain_value_identifier_disagreement(
                ChainValueIdentifierDisagreementOverrides::default(),
            )),
            chain_forms: None,
            encoding: None,
            verifier_form: None,
            contract_suite: None,
        })
    }

    struct UnitConsumer;

    impl<D: IDeliveryProofAdapter> IVerifierConsumer<D> for UnitConsumer {
        type Output = ();

        fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
            &self,
            _params: ConsumeVerifierParams,
            _payload: ConsumeVerifierPayload<V>,
        ) -> Self::Output {
        }
    }

    struct CaseConsumer<'a> {
        concrete: &'a VerifierConcrete,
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
                    UnitConsumer,
                    CreateVerifierDepsOverrides {
                        admit_verifier_composition: Some(refusing_composition),
                        admit_verifier_composition_deps: None,
                        lookup_verifier_declaration: Some(lookup_verifier_declaration),
                    },
                ),
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(self.concrete.clone()),
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    ..Default::default()
                }),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let expected = AdmitVerifierCompositionErrorReturn::Incompatible {
        chain_value: Some(build_chain_value_identifier_disagreement(
            ChainValueIdentifierDisagreementOverrides::default(),
        )),
        chain_forms: None,
        encoding: None,
        verifier_form: None,
        contract_suite: None,
    };
    let mut results = Vec::new();
    for kind in VERIFIER_CONCRETES {
        // Arrange
        let concrete = build_verifier_concrete(*kind, VerifierConcreteOverrides);
        for pairing in PAIRING_CONCRETES {
            for hash_to_scalar in HASH_TO_SCALAR_CONCRETES {
                for encoding in ENCODING_CONCRETES {
                    for chain_forms in CHAIN_FORMS_CONCRETES {
                        for chain_member in DECLARED_CHAIN_MEMBERS {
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
                                            chain_member: *chain_member,
                                            delivery_proof: *delivery_proof,
                                            random_source: *random_source,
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
            panic!("the composition admission's refusal is carried unchanged")
        };
        assert_eq!(error, expected);
    }
    // create_verifier_carries_the_composition_refusal_unchanged
}

/// Contract: own entry `every_unmet_requirement_is_named_in_one_refusal`,
///   as an outside caller observes it: `create_verifier` over a real member
///   of `VERIFIER_CONCRETES`, both lookup handles — the deps'
///   `lookup_verifier_declaration` and the lookup inside
///   `ADMIT_VERIFIER_COMPOSITION_DEPS` — overridden by the same
///   production-typed function returning a declaration serving only
///   `FirstGroupOnly`, the chain family's mock member, and the pairing's
///   `BothGroups` member → `Err(CreateVerifierErrorReturn::Composition(
///   AdmitVerifierCompositionErrorReturn::Incompatible { chain_member:
///   Some(ChainMemberIdentifierDisagreement { required:
///   ChainMemberIdentifier::Base, declared: ChainMemberIdentifier::Mock }),
///   verifier_form: Some(VerifierFormDisagreement { required:
///   &[VerifierGroupArithmetic::FirstGroupOnly], declared:
///   VerifierGroupArithmetic::BothGroups }), chain_forms: None,
///   encoding: None, contract_suite: None }))`, the whole error
///   independently built and compared by `assert_eq!`, with zero constructor
///   and consumer calls.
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
/// Boundary: `create_chain` and `create_verifier`, reached through the
///   crate's public surface.
/// Mocked:  the production-typed lookup at both handles, the chain family's
///   mock member, and the constructor and consumer as call-counting spies.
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
    }

    fn run_case<C: ICreateVerifierCaseConsumer>(
        consumer: C,
        selections: &CaseSelections,
    ) -> CreateVerifierCaseReturn<C::Output> {
        let envelope = build_key_agreement_declaration(KeyAgreementDeclarationOverrides::default());
        let generate = build_generate_declaration(GenerateDeclarationOverrides::default());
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
                        identifier: Some(chain_forms::ChainFormsIdentifier::EvmV1),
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
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    ..Default::default()
                }),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let expected = AdmitVerifierCompositionErrorReturn::Incompatible {
        chain_value: None,
        verifier_form: Some(build_verifier_form_disagreement(
            harness_crypto::VerifierFormDisagreementOverrides {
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
        // Arrange
        let concrete = build_verifier_concrete(*kind, VerifierConcreteOverrides);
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
        let Err(CreateVerifierErrorReturn::Composition(error)) = created else {
            panic!("the composition admission names every unmet requirement")
        };
        assert_eq!(error, expected);
    }
    assert_eq!(consumer_calls.load(Ordering::SeqCst), 0);
    // every_unmet_requirement_is_named_in_one_refusal
}

/// Contract: carried `harness-crypto/verifier/lookup_verifier_declaration`
///   entry `every_declared_member_returns_the_declaration_it_owns` as an
///   outside caller observes it: the public `lookup_verifier_declaration`
///   over `VERIFIER_CONCRETES` and the member's identifier → the
///   declaration the member owns.
/// Arrange: `concrete` `Some(build_verifier_concrete(member,
///   VerifierConcreteOverrides::default()))` for each member of
///   `VERIFIER_CONCRETES`.
/// Act:     the public `lookup_verifier_declaration` over the member's
///   identifier.
/// Assert:  the returned declaration equals the independently expected
///   declaration the member owns by `assert_eq!`.
/// Boundary: `lookup_verifier_declaration` through the crate's public
///   surface.
/// Mocked:  nothing.
#[test]
fn every_declared_member_returns_the_declaration_it_owns() {
    fn expected_declaration(kind: VerifierConcreteKind) -> VerifierDeclaration {
        VerifierDeclaration {
            identifier: kind,
            verifier_forms: &[
                VerifierGroupArithmetic::FirstGroupOnly,
                VerifierGroupArithmetic::BothGroups,
            ],
            statement_versions: &[DeliveryStatementVersionIdentifier::V1],
            adapter_version: 1,
            interface_version: 1,
            chain_forms_identifier: chain_forms::ChainFormsIdentifier::EvmV1,
            chain_value_identifier: ChainValueIdentifier::Base,
            encoding_identifier: encoding::EncodingIdentifier::EthereumAbiV1,
            contract_suite: ContractSuiteIdentifier::Evm,
            settings: &[],
        }
    }

    for member in VERIFIER_CONCRETES {
        // Arrange
        let _selection = build_verifier_concrete(*member, VerifierConcreteOverrides);
        let expected = expected_declaration(*member);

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
///   entry `the_mock_member_returns_the_declaration_it_owns` as an outside
///   caller observes it: the public `lookup_verifier_declaration` over
///   `VERIFIER_CONCRETES` and the identifier `VerifierConcreteKind::Mock` →
///   the declaration the mock member owns.
/// Arrange: the identifier `VerifierConcreteKind::Mock`.
/// Act:     the public `lookup_verifier_declaration` over that identifier.
/// Assert:  the returned declaration equals the independently expected mock
///   declaration by `assert_eq!`.
/// Boundary: `lookup_verifier_declaration` through the crate's public
///   surface.
/// Mocked:  nothing.
#[test]
fn the_mock_member_returns_the_declaration_it_owns() {
    fn expected_declaration(kind: VerifierConcreteKind) -> VerifierDeclaration {
        VerifierDeclaration {
            identifier: kind,
            verifier_forms: &[
                VerifierGroupArithmetic::FirstGroupOnly,
                VerifierGroupArithmetic::BothGroups,
            ],
            statement_versions: &[DeliveryStatementVersionIdentifier::V1],
            adapter_version: 1,
            interface_version: 1,
            chain_forms_identifier: chain_forms::ChainFormsIdentifier::EvmV1,
            chain_value_identifier: ChainValueIdentifier::Base,
            encoding_identifier: encoding::EncodingIdentifier::EthereumAbiV1,
            contract_suite: ContractSuiteIdentifier::Evm,
            settings: &[],
        }
    }

    // Arrange
    let expected = expected_declaration(VerifierConcreteKind::Mock);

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
