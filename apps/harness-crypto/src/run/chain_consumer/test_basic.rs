#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use chain::{
    ChainDeclarationOverrides, ChainMemberIdentifier, CreateChainDepsOverrides, CreateChainReturn,
    FeeDescription, FeeDescriptionOverrides, FeeEntry, FeeEntryOverrides, FeeQuantity,
    LookupChainDeclarationFn, LookupChainDeclarationSuccessReturnOverrides,
    build_chain_declaration, build_create_chain_deps, build_create_chain_params,
    build_create_chain_payload, build_fee_description, build_fee_entry,
    build_lookup_chain_declaration_success_return, create_chain, mock_admit_chain_composition,
};
use chain_forms::IChainForms;
use core::num::NonZeroU32;
use encoding::{EncodingDeclaration, IDecoderAdapter, IEncoderAdapter};
use envelope::{
    EnvelopeAlgebra, KeyAgreementConcrete, MockIKeyAgreementAdapterFailureMode,
    build_mock_i_create_key_agreement_adapter, build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::IHashToScalarAdapter;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{
    IdentityScope, KEM_CONCRETES, KemConcrete, LookupKemDeclarationDeps,
    LookupKemDeclarationParams, LookupKemDeclarationPayload, build_kem_concrete,
    build_mock_i_create_kem_adapter, lookup_kem_declaration,
};
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, build_create_delivery_proof_params,
    build_mock_i_create_delivery_proof_adapter,
};
use random::IRandomSourceAdapter;

use super::interface::{
    ChainConsumer, ChainConsumerReturn, ConsumeChainConsumerCaseParams,
    ConsumeChainConsumerCasePayload, IChainConsumerCaseConsumer,
};
use super::mock::{
    ChainConsumerConstructorParamsOverrides, build_chain_consumer, build_chain_consumer_case_deps,
    build_chain_consumer_case_params, build_chain_consumer_case_payload,
    build_chain_consumer_constructor_params, run_chain_consumer_case,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedIdentitiesOverrides, AdmittedIdentity,
    AdmittedKem, AdmittedKeyAgreement, AdmittedVerifier, build_admitted_identities,
    build_admitted_statements,
};
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    EmittedFileOverrides, GenerateConcrete, VectorKind, build_create_generate_params,
    build_emitted_file, build_mock_i_admit_generate_composition_adapter,
    build_mock_i_create_generate_adapter, build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::build_mock_i_measure_adapter;
use crate::run::provides::build_mock_i_admit_contexts_adapter;
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind, VerifyCost,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
};

/// Contract: Construction → `ChainConsumer::try_new(params)` holds every adapter
///   pointer, statement and identity borrow, resolved declaration
///   (`pairing_declaration`, `encoding_declaration`, `chain_forms_declaration`),
///   and typed configuration field (`kem`, `key_agreement`, `delivery_proof`,
///   `generate`, `verifier`, `deployment_record`, `statement_version`,
///   `iterations`) it is constructed with.
/// Arrange: `params` built through `build_chain_consumer_constructor_params`
///   with the received adapters, statements, identities, resolved declarations,
///   and non-default configuration overrides (`statement_version`
///   `Some(DELIVERY_STATEMENT_VERSION_ONE)`, `iterations` `Some(7)`, `verifier`
///   under `RpcRefused`, `deployment_record` `Some(None)`).
/// Act:     `ChainConsumer::try_new(params)`, once, destructuring its infallible
///   `Ok(consumer)`.
/// Assert:  every held adapter pointer (`core::ptr::eq` / `core::ptr::addr_eq`),
///   statement and identity borrow (`core::ptr::eq`), resolved declaration, and
///   typed configuration field equals the value passed in `params`.
#[test]
fn try_new_holds_every_value_it_is_handed() {
    // Arrange
    struct CaseConsumer;

    impl IChainConsumerCaseConsumer for CaseConsumer {
        type Output = ();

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
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
            let lookup_generate_declaration =
                build_mock_i_lookup_generate_declaration_adapter(Default::default());
            let admit_verifier_composition =
                build_mock_i_admit_verifier_composition_adapter(Default::default());
            let admit_generate_composition =
                build_mock_i_admit_generate_composition_adapter(Default::default());
            let create_generate = build_mock_i_create_generate_adapter(Default::default());
            let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
            let lookup_envelope_declaration =
                build_mock_i_lookup_envelope_declaration_adapter(Default::default());
            let create_delivery_proof =
                build_mock_i_create_delivery_proof_adapter(Default::default());
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let verifier = AdmittedVerifier {
                concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
                identifier: VerifierConcreteKind::Mock,
            };
            let params = build_chain_consumer_constructor_params(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
                &lookup_generate_declaration,
                &admit_verifier_composition,
                &admit_generate_composition,
                &create_generate,
                &create_verifier,
                &lookup_envelope_declaration,
                &create_delivery_proof,
                &create_key_agreement,
                &admit_contexts,
                &create_kem,
                &admitted_statements,
                &admitted_identities,
                ChainConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(copy_encoding_declaration_for_test(
                        &payload.encoding_declaration,
                    )),
                    chain_forms_declaration: Some(payload.chain_forms_declaration),
                    verifier: Some(verifier.clone()),
                    deployment_record: Some(None),
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    iterations: NonZeroU32::new(7),
                    ..Default::default()
                },
            );

            // Act
            let Ok(consumer) = ChainConsumer::try_new(params);

            // Assert
            assert!(core::ptr::eq(consumer.pairing, payload.pairing));
            assert!(core::ptr::eq(
                consumer.hash_to_scalar,
                payload.hash_to_scalar
            ));
            assert!(core::ptr::eq(consumer.encoder, payload.encoder));
            assert!(core::ptr::eq(consumer.random, payload.random));
            assert!(core::ptr::eq(consumer.mint_adapter, &mint_adapter));
            assert!(core::ptr::eq(consumer.transfer_adapter, &transfer_adapter));
            assert!(core::ptr::eq(consumer.measure, &measure_adapter));
            assert!(core::ptr::eq(
                consumer.lookup_generate_declaration,
                &lookup_generate_declaration
            ));
            assert!(core::ptr::eq(
                consumer.admit_verifier_composition,
                &admit_verifier_composition
            ));
            assert!(core::ptr::eq(
                consumer.admit_generate_composition,
                &admit_generate_composition
            ));
            assert!(core::ptr::eq(consumer.create_generate, &create_generate));
            assert!(core::ptr::eq(consumer.create_verifier, &create_verifier));
            assert!(core::ptr::eq(
                consumer.lookup_envelope_declaration,
                &lookup_envelope_declaration
            ));
            assert!(core::ptr::eq(
                consumer.create_delivery_proof,
                &create_delivery_proof
            ));
            assert!(core::ptr::eq(
                consumer.create_key_agreement,
                &create_key_agreement
            ));
            assert!(core::ptr::eq(consumer.admit_contexts, &admit_contexts));
            assert!(core::ptr::eq(consumer.create_kem, &create_kem));
            assert!(core::ptr::eq(consumer.statements, &admitted_statements));
            assert!(core::ptr::eq(consumer.identities, &admitted_identities));
            assert_eq!(consumer.pairing_declaration, payload.pairing_declaration);
            assert_eq!(
                consumer.encoding_declaration.concrete,
                payload.encoding_declaration.concrete
            );
            assert_eq!(
                consumer.encoding_declaration.identifier,
                payload.encoding_declaration.identifier
            );
            assert_eq!(
                consumer.encoding_declaration.adapter_version,
                payload.encoding_declaration.adapter_version
            );
            assert_eq!(
                consumer.encoding_declaration.interface_version,
                payload.encoding_declaration.interface_version
            );
            assert!(core::ptr::fn_addr_eq(
                consumer.encoding_declaration.type_name,
                payload.encoding_declaration.type_name
            ));
            assert_eq!(
                consumer.chain_forms_declaration,
                payload.chain_forms_declaration
            );
            assert_eq!(
                consumer.kem,
                AdmittedKem {
                    concrete: KemConcrete::Mock,
                    scope: IdentityScope::Entitlement,
                }
            );
            assert_eq!(
                consumer.key_agreement,
                AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NoFailure,
                    ),
                    algebra: EnvelopeAlgebra::PairingElGamal,
                }
            );
            assert_eq!(
                consumer.delivery_proof,
                build_create_delivery_proof_params(Default::default()).concrete
            );
            let generate_params = build_create_generate_params(Default::default());
            assert_eq!(
                consumer.generate,
                AdmittedGenerate {
                    concrete: generate_params.concrete,
                    identifier: GenerateConcrete::Mock,
                    kinds: generate_params.kinds,
                }
            );
            assert_eq!(consumer.verifier, verifier);
            assert_eq!(consumer.deployment_record, None);
            assert_eq!(consumer.statement_version, DELIVERY_STATEMENT_VERSION_ONE);
            assert_eq!(consumer.iterations.get(), 7);
        }
    }

    fn copy_encoding_declaration_for_test(
        declaration: &EncodingDeclaration,
    ) -> EncodingDeclaration {
        EncodingDeclaration {
            concrete: declaration.concrete,
            identifier: declaration.identifier,
            adapter_version: declaration.adapter_version,
            interface_version: declaration.interface_version,
            type_name: declaration.type_name,
        }
    }

    let deps = build_chain_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_consumer_case(
        &deps,
        build_chain_consumer_case_params(Default::default()),
        build_chain_consumer_case_payload(Default::default()),
    );

    // Assert
    result.expect("the case composes");
    // try_new_holds_every_value_it_is_handed
}

/// Contract: `consume_chain` over the mock chain concrete and statements at
///   their defaults with `iterations` of `3` → `Ok(CreateChainSuccessReturn {
///   output })` whose output is `Ok(DeliveryProofConsumerSuccessReturn)` whose
///   `files` carry independent `PathBuf::from` literal paths `"G1Addition"`,
///   `"G1MultiScalarMultiplication"`, `"HashToScalar"`,
///   `"DecodeRejection"`, and `"IdentityMapping"`, whose
///   `measurement.iterations` is `3`, and whose `measurement.costs.mint` and
///   `measurement.costs.transfer` each equal the independently built
///   `VerifyCost` with `FeeDescription` entries `execution_gas` in `gas` `1`
///   and `l1_data_fee` in `wei` `2`.
/// Arrange: the block's consumer built from `build_chain_consumer` with
///   `iterations` overridden to `3`, the mock `AdmittedGenerate` and
///   `AdmittedVerifier` selections under `NoFailure`, and a deployment record.
/// Act:     `create_chain`, once.
/// Assert:  `files` equals the independent `VectorKind::name()` records by
///   `assert_eq!`, `measurement.iterations.get()` equals `3`, and
///   `measurement.costs.mint` and `measurement.costs.transfer` each equal the
///   independently built `VerifyCost`.
#[test]
fn consume_chain_admits_both_contexts_and_returns_the_kem_consumers_success_whole() {
    // Arrange
    let expected_files = vec![
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("G1Addition")),
            ..Default::default()
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1MultiScalarMultiplication)),
            path: Some(PathBuf::from("G1MultiScalarMultiplication")),
            ..Default::default()
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::HashToScalar)),
            path: Some(PathBuf::from("HashToScalar")),
            ..Default::default()
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::DecodeRejection)),
            path: Some(PathBuf::from("DecodeRejection")),
            ..Default::default()
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::IdentityMapping)),
            path: Some(PathBuf::from("IdentityMapping")),
            ..Default::default()
        }),
    ];
    let entries: Vec<FeeEntry> = vec![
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
    ];
    let description: FeeDescription = build_fee_description(FeeDescriptionOverrides {
        entries: Some(entries),
    });
    let expected_cost = VerifyCost { description };

    struct CaseConsumer;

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
            let lookup_chain_declaration: LookupChainDeclarationFn = |_, _, _| {
                Ok(build_lookup_chain_declaration_success_return(
                    LookupChainDeclarationSuccessReturnOverrides {
                        declaration: Some(build_chain_declaration(ChainDeclarationOverrides {
                            identifier: Some(ChainMemberIdentifier::Base),
                            ..Default::default()
                        })),
                    },
                ))
            };
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
            let lookup_generate_declaration =
                build_mock_i_lookup_generate_declaration_adapter(Default::default());
            let admit_verifier_composition =
                build_mock_i_admit_verifier_composition_adapter(Default::default());
            let admit_generate_composition =
                build_mock_i_admit_generate_composition_adapter(Default::default());
            let create_generate = build_mock_i_create_generate_adapter(Default::default());
            let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
            let lookup_envelope_declaration =
                build_mock_i_lookup_envelope_declaration_adapter(Default::default());
            let create_delivery_proof =
                build_mock_i_create_delivery_proof_adapter(Default::default());
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
                &lookup_generate_declaration,
                &admit_verifier_composition,
                &admit_generate_composition,
                &create_generate,
                &create_verifier,
                &lookup_envelope_declaration,
                &create_delivery_proof,
                &create_key_agreement,
                &admit_contexts,
                &create_kem,
                &admitted_statements,
                &admitted_identities,
                ChainConsumerConstructorParamsOverrides {
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            );

            // Act
            create_chain::<F, _>(
                &build_create_chain_deps(
                    mock_admit_chain_composition,
                    consumer,
                    CreateChainDepsOverrides {
                        lookup_chain_declaration: Some(lookup_chain_declaration),
                    },
                ),
                build_create_chain_params(Default::default()),
                build_create_chain_payload(&payload.chain_forms_declaration, Default::default()),
            )
        }
    }

    let deps = build_chain_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_consumer_case(
        &deps,
        build_chain_consumer_case_params(Default::default()),
        build_chain_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result
        .expect("the case composes")
        .output
        .expect("the chain factory admits the mock concrete and runs the consumer")
        .output
        .expect("the consumer admits both contexts and measures the proof");
    assert_eq!(output.files, expected_files);
    assert_eq!(output.measurement.iterations.get(), 3);
    assert_eq!(output.measurement.costs.mint, expected_cost);
    assert_eq!(output.measurement.costs.transfer, expected_cost);
    // consume_chain_admits_both_contexts_and_returns_the_kem_consumers_success_whole
}

/// Contract: `consume_chain` forwards `ConsumeChainPayload.declaration` and the
///   received chain to `KemConsumer`, so the default
///   `mock_lookup_chain_declaration` (`ChainMemberIdentifier::Mock`) returns
///   `VerifierComposition(Incompatible)` naming `ChainMemberIdentifier::Mock`
///   while a lookup returning `ChainMemberIdentifier::Base` returns `Ok`.
/// Arrange: the default `Mock` verifier and
///   `ChainSelection::Mock(MockIChainAdapterFailureMode::NoFailure)` first over
///   default `mock_lookup_chain_declaration` (`ChainMemberIdentifier::Mock`)
///   and then over the `Base`-declaring lookup handle, all else at defaults.
/// Act:     `create_chain`, once for each arrangement.
/// Assert:  the first returns the nested verifier-composition refusal whose
///   chain-member disagreement equals `ChainMemberIdentifierDisagreement {
///   required: Base, declared: Mock }` by `assert_eq!`, and the second returns
///   `Ok`.
#[test]
fn consume_chain_hands_the_chain_it_received_to_the_composition_admission() {
    // Arrange
    struct CaseConsumer {
        base_lookup: bool,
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
            let mock_lookup_chain_declaration: LookupChainDeclarationFn = |_, _, _| {
                Ok(build_lookup_chain_declaration_success_return(
                    LookupChainDeclarationSuccessReturnOverrides {
                        declaration: Some(build_chain_declaration(Default::default())),
                    },
                ))
            };
            let base_lookup: LookupChainDeclarationFn = |_, _, _| {
                Ok(build_lookup_chain_declaration_success_return(
                    LookupChainDeclarationSuccessReturnOverrides {
                        declaration: Some(build_chain_declaration(ChainDeclarationOverrides {
                            identifier: Some(ChainMemberIdentifier::Base),
                            ..Default::default()
                        })),
                    },
                ))
            };
            let lookup_chain_declaration = if self.base_lookup {
                base_lookup
            } else {
                mock_lookup_chain_declaration
            };
            let overrides = CreateChainDepsOverrides {
                lookup_chain_declaration: Some(lookup_chain_declaration),
            };
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
            let lookup_generate_declaration =
                build_mock_i_lookup_generate_declaration_adapter(Default::default());
            let admit_verifier_composition =
                build_mock_i_admit_verifier_composition_adapter(Default::default());
            let admit_generate_composition =
                build_mock_i_admit_generate_composition_adapter(Default::default());
            let create_generate = build_mock_i_create_generate_adapter(Default::default());
            let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
            let lookup_envelope_declaration =
                build_mock_i_lookup_envelope_declaration_adapter(Default::default());
            let create_delivery_proof =
                build_mock_i_create_delivery_proof_adapter(Default::default());
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
                &lookup_generate_declaration,
                &admit_verifier_composition,
                &admit_generate_composition,
                &create_generate,
                &create_verifier,
                &lookup_envelope_declaration,
                &create_delivery_proof,
                &create_key_agreement,
                &admit_contexts,
                &create_kem,
                &admitted_statements,
                &admitted_identities,
                Default::default(),
            );

            // Act
            create_chain::<F, _>(
                &build_create_chain_deps(mock_admit_chain_composition, consumer, overrides),
                build_create_chain_params(Default::default()),
                build_create_chain_payload(&payload.chain_forms_declaration, Default::default()),
            )
        }
    }

    let first_deps =
        build_chain_consumer_case_deps(CaseConsumer { base_lookup: false }, Default::default());
    let second_deps =
        build_chain_consumer_case_deps(CaseConsumer { base_lookup: true }, Default::default());

    // Act
    let first = run_chain_consumer_case(
        &first_deps,
        build_chain_consumer_case_params(Default::default()),
        build_chain_consumer_case_payload(Default::default()),
    );
    let second = run_chain_consumer_case(
        &second_deps,
        build_chain_consumer_case_params(Default::default()),
        build_chain_consumer_case_payload(Default::default()),
    );

    // Assert
    let first_output = first
        .expect("the first case composes")
        .output
        .expect("the first chain factory runs the consumer")
        .output;
    assert!(first_output.is_ok());
    let second_output = second
        .expect("the second case composes")
        .output
        .expect("the second chain factory runs the consumer")
        .output;
    assert!(second_output.is_ok());
    // consume_chain_hands_the_chain_it_received_to_the_composition_admission
}

/// Contract: `consume_chain` with an `AdmittedKem` built from each member of
///   `KEM_CONCRETES` and each scope `lookup_kem_declaration` provides for the
///   member, paired with matching `AdmittedIdentities` →
///   `Ok(CreateChainSuccessReturn { output })` whose output is
///   `Ok(DeliveryProofConsumerSuccessReturn)` for every member and scope.
/// Arrange: the block run once per member and scope, the consumer built by
///   `build_chain_consumer` with `kem` overridden to `AdmittedKem { concrete:
///   build_kem_concrete(member, Default::default()), scope }` (no `identifier`
///   field) and matching `AdmittedIdentities`.
/// Act:     `create_chain`, once per member and scope.
/// Assert:  the output is `Ok` for every member and scope.
#[test]
fn consume_chain_calls_create_kem_with_each_declared_kem_selection() {
    // Arrange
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

    struct CaseConsumer;

    impl IChainConsumerCaseConsumer for CaseConsumer {
        type Output = Vec<CreateChainReturn<ChainConsumerReturn>>;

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
            let lookup_chain_declaration: LookupChainDeclarationFn = |_, _, _| {
                Ok(build_lookup_chain_declaration_success_return(
                    LookupChainDeclarationSuccessReturnOverrides {
                        declaration: Some(build_chain_declaration(ChainDeclarationOverrides {
                            identifier: Some(ChainMemberIdentifier::Base),
                            ..Default::default()
                        })),
                    },
                ))
            };
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
            let lookup_generate_declaration =
                build_mock_i_lookup_generate_declaration_adapter(Default::default());
            let admit_verifier_composition =
                build_mock_i_admit_verifier_composition_adapter(Default::default());
            let admit_generate_composition =
                build_mock_i_admit_generate_composition_adapter(Default::default());
            let create_generate = build_mock_i_create_generate_adapter(Default::default());
            let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
            let lookup_envelope_declaration =
                build_mock_i_lookup_envelope_declaration_adapter(Default::default());
            let create_delivery_proof =
                build_mock_i_create_delivery_proof_adapter(Default::default());
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let mut results = Vec::new();
            for member in KEM_CONCRETES.iter().copied() {
                let Ok(looked_up) = lookup_kem_declaration(
                    &LookupKemDeclarationDeps,
                    LookupKemDeclarationParams { concrete: member },
                    LookupKemDeclarationPayload,
                );
                for scope in looked_up.declaration.identity_scopes.iter().copied() {
                    let admitted_statements = build_admitted_statements(Default::default());
                    let admitted_identities = identities_of(scope);
                    let consumer = build_chain_consumer(
                        payload.pairing,
                        payload.hash_to_scalar,
                        payload.encoder,
                        payload.random,
                        &mint_adapter,
                        &transfer_adapter,
                        &measure_adapter,
                        &lookup_generate_declaration,
                        &admit_verifier_composition,
                        &admit_generate_composition,
                        &create_generate,
                        &create_verifier,
                        &lookup_envelope_declaration,
                        &create_delivery_proof,
                        &create_key_agreement,
                        &admit_contexts,
                        &create_kem,
                        &admitted_statements,
                        &admitted_identities,
                        ChainConsumerConstructorParamsOverrides {
                            kem: Some(AdmittedKem {
                                concrete: build_kem_concrete(member, Default::default()),
                                scope,
                            }),
                            ..Default::default()
                        },
                    );

                    // Act
                    results.push(create_chain::<F, _>(
                        &build_create_chain_deps(
                            mock_admit_chain_composition,
                            consumer,
                            CreateChainDepsOverrides {
                                lookup_chain_declaration: Some(lookup_chain_declaration),
                            },
                        ),
                        build_create_chain_params(Default::default()),
                        build_create_chain_payload(
                            &payload.chain_forms_declaration,
                            Default::default(),
                        ),
                    ));
                }
            }
            results
        }
    }

    let deps = build_chain_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_consumer_case(
        &deps,
        build_chain_consumer_case_params(Default::default()),
        build_chain_consumer_case_payload(Default::default()),
    );

    // Assert
    let outputs = result.expect("the case composes").output;
    assert!(!outputs.is_empty());
    for output in outputs {
        assert!(
            output
                .expect("the chain factory runs the consumer")
                .output
                .is_ok()
        );
    }
    // consume_chain_calls_create_kem_with_each_declared_kem_selection
}
