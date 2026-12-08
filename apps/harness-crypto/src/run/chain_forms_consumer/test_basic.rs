#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use chain::{
    ChainMemberIdentifier, ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS, FeeDescription,
    FeeDescriptionOverrides, FeeEntry, FeeEntryOverrides, FeeQuantity, build_chain_selection,
    build_fee_description, build_fee_entry,
};
use chain_forms::{
    CreateChainFormsParamsOverrides, CreateChainFormsReturn, build_create_chain_forms_deps,
    build_create_chain_forms_params, build_create_chain_forms_payload, create_chain_forms,
};
use core::num::NonZeroU32;
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::{EnvelopeAlgebra, KeyAgreementConcrete, MockIKeyAgreementAdapterFailureMode};
use kem::{IdentityScope, KemConcrete};
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    MockIDeliveryProofAdapterFailureMode,
};

use super::interface::{
    ChainFormsConsumer, ChainFormsConsumerErrorReturn, ChainFormsConsumerReturn,
    ConsumeChainFormsConsumerCaseParams, ConsumeChainFormsConsumerCasePayload,
    IChainFormsConsumerCaseConsumer,
};
use super::mock::{
    ChainFormsConsumerConstructorParamsOverrides, build_chain_forms_consumer,
    build_chain_forms_consumer_case_deps, build_chain_forms_consumer_case_params,
    build_chain_forms_consumer_case_payload, build_chain_forms_consumer_constructor_params,
    run_chain_forms_consumer_case,
};
use crate::config::provides::{
    AdmittedGenerate, AdmittedKem, AdmittedKeyAgreement, AdmittedVerifier,
    build_admitted_identities, build_admitted_statements,
};
use crate::generate::provides::{
    EmittedFileOverrides, GenerateConcrete, VectorKind, build_create_generate_params,
    build_emitted_file,
};
use crate::run::provides::{
    ChainConsumerErrorReturn, DeliveryProofConsumerErrorReturn, KemConsumerErrorReturn,
    KeyAgreementConsumerErrorReturn,
};
use crate::verifier::provides::{
    AdmitVerifierCompositionErrorReturn, ChainMemberIdentifierDisagreementOverrides,
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind, VerifyCost,
    build_chain_member_identifier_disagreement,
};

/// Contract: Consumed → the files the mock generate concrete returns and the
///   measurement the verifier step returns are the output whole, the files in
///   write order and the measurement's iteration count the consumer's and its
///   costs the verifier's accepted cost.
/// Arrange: the default params (with `chain` defaulting to
///   `DECLARED_CHAIN_MEMBERS[0]` and the mock KEM, key agreement, delivery
///   proof, generate, and verifier concretes under `NoFailure`); `iterations`
///   of `3`, a count other than the builder's default; expected `EmittedFile`
///   records built by `build_emitted_file` with `kind`
///   `Some(VectorKind::G1Addition)`,
///   `Some(VectorKind::G1MultiScalarMultiplication)`,
///   `Some(VectorKind::HashToScalar)`, `Some(VectorKind::DecodeRejection)`, and
///   `Some(VectorKind::IdentityMapping)` and independent `PathBuf::from`
///   literal paths `"g1_addition"`, `"g1_multi_scalar_multiplication"`,
///   `"hash_to_scalar"`, `"decode_rejection"`, and `"identity_mapping"`, and
///   the expected `VerifyCost` built independently with `FeeDescription`
///   entries `execution_gas` in `gas` `1` and `l1_data_fee` in `wei` `2` rather
///   than `build_verify_cost(Default::default())`.
/// Act:     `create_chain_forms`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateChainFormsSuccessReturn { output:
///   Ok(DeliveryProofConsumerSuccessReturn { files, measurement }) })`,
///   `files` equals the expected files in that order by `assert_eq!`,
///   `measurement.iterations.get()` equals `3`, and `measurement.costs.mint`
///   and `measurement.costs.transfer` each equal the expected cost.
#[test]
fn consume_chain_forms_returns_the_files_and_the_measurement_both_steps_computed() {
    // Arrange
    let expected_files = vec![
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("g1_addition")),
            purposes: None,
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1MultiScalarMultiplication)),
            path: Some(PathBuf::from("g1_multi_scalar_multiplication")),
            purposes: None,
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::HashToScalar)),
            path: Some(PathBuf::from("hash_to_scalar")),
            purposes: None,
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::DecodeRejection)),
            path: Some(PathBuf::from("decode_rejection")),
            purposes: None,
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::IdentityMapping)),
            path: Some(PathBuf::from("identity_mapping")),
            purposes: None,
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

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, E>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            );

            // Act
            create_chain_forms(
                &build_create_chain_forms_deps(consumer, payload.encoder, Default::default()),
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    encoder: Some(payload.encoding_declaration.concrete),
                    ..Default::default()
                }),
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    let deps = build_chain_forms_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_forms_consumer_case(
        &deps,
        build_chain_forms_consumer_case_params(Default::default()),
        build_chain_forms_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result
        .expect("the case composes")
        .output
        .expect("the forms factory admits the mock forms and runs the consumer")
        .output
        .expect("the consumer constructs the chain and measures the proof");
    assert_eq!(output.files, expected_files);
    assert_eq!(output.measurement.iterations.get(), 3);
    assert_eq!(output.measurement.costs.mint, expected_cost);
    assert_eq!(output.measurement.costs.transfer, expected_cost);
    // consume_chain_forms_returns_the_files_and_the_measurement_both_steps_computed
}

/// Contract: `consume_chain_forms` with a `chain` built by
///   `build_chain_selection` from each member of `DECLARED_CHAIN_MEMBERS` →
///   `Ok(CreateChainFormsSuccessReturn { output })` whose output is
///   `Ok(DeliveryProofConsumerSuccessReturn)`, against
///   `ChainMemberIdentifier::Mock` → `VerifierComposition(Incompatible)`
///   naming `ChainMemberIdentifier::Mock`.
/// Arrange: the block run once per member of `DECLARED_CHAIN_MEMBERS` via
///   `build_chain_selection` and once for
///   `build_chain_selection(ChainMemberIdentifier::Mock, Default::default())`.
/// Act:     `create_chain_forms` once per arrangement.
/// Assert:  each member of `DECLARED_CHAIN_MEMBERS` returns `Ok`, and
///   `ChainMemberIdentifier::Mock` returns
///   `Err(ChainFormsConsumerErrorReturn::ChainConsumer(
///   ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::
///   KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::
///   DeliveryProofConsumer(DeliveryProofConsumerErrorReturn::
///   VerifierComposition(error))))))` carrying
///   `ChainMemberIdentifierDisagreement { required: Base, declared: Mock }`
///   asserted by `assert_eq!`.
#[test]
fn consume_chain_forms_calls_create_chain_with_each_declared_chain_selection() {
    // Arrange
    struct CaseConsumer {
        member: ChainMemberIdentifier,
    }

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsConsumerReturn>;

        fn consume_chain_forms_consumer_case<P, E>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_forms_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    chain: Some(build_chain_selection(
                        self.member,
                        ChainSelectionOverrides::default(),
                    )),
                    ..Default::default()
                },
            );

            // Act
            create_chain_forms(
                &build_create_chain_forms_deps(consumer, payload.encoder, Default::default()),
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    encoder: Some(payload.encoding_declaration.concrete),
                    ..Default::default()
                }),
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    let mut declared_results = Vec::new();
    for member in DECLARED_CHAIN_MEMBERS {
        let deps = build_chain_forms_consumer_case_deps(
            CaseConsumer { member: *member },
            Default::default(),
        );

        // Act
        declared_results.push(run_chain_forms_consumer_case(
            &deps,
            build_chain_forms_consumer_case_params(Default::default()),
            build_chain_forms_consumer_case_payload(Default::default()),
        ));
    }
    let mock_deps = build_chain_forms_consumer_case_deps(
        CaseConsumer {
            member: ChainMemberIdentifier::Mock,
        },
        Default::default(),
    );
    let mock_result = run_chain_forms_consumer_case(
        &mock_deps,
        build_chain_forms_consumer_case_params(Default::default()),
        build_chain_forms_consumer_case_payload(Default::default()),
    );

    // Assert
    for result in declared_results {
        let output = result
            .expect("the case composes")
            .output
            .expect("the forms factory admits the mock forms and runs the consumer")
            .output;
        assert!(output.is_ok());
    }
    let mock_output = mock_result
        .expect("the case composes")
        .output
        .expect("the forms factory admits the mock forms and runs the consumer")
        .output;
    match mock_output {
        Err(ChainFormsConsumerErrorReturn::ChainConsumer(
            ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(
                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                    DeliveryProofConsumerErrorReturn::VerifierComposition(error),
                ),
            )),
        )) => match error {
            AdmitVerifierCompositionErrorReturn::Incompatible { chain_member, .. } => {
                assert_eq!(
                    chain_member,
                    Some(build_chain_member_identifier_disagreement(
                        ChainMemberIdentifierDisagreementOverrides {
                            required: Some(ChainMemberIdentifier::Base),
                            declared: Some(ChainMemberIdentifier::Mock),
                        },
                    ))
                );
            }
        },
        _ => panic!("the mock chain selection reaches verifier composition"),
    }
    // consume_chain_forms_calls_create_chain_with_each_declared_chain_selection
}

/// Contract: Construction → the consumer holds the adapters, the resolved
///   `pairing_declaration` and `encoding_declaration`, the admitted statements,
///   the admitted identities, and the configured values it is constructed
///   with.
/// Arrange: `params` built via `build_chain_forms_consumer_constructor_params`
///   over `AdmittedStatements` and `AdmittedIdentities` built with
///   `build_admitted_statements` and `build_admitted_identities` at their
///   defaults, `payload.pairing_declaration`, `payload.encoding_declaration`,
///   `chain` overridden to `build_chain_selection(ChainMemberIdentifier::Mock,
///   ChainSelectionOverrides::default())` (differing from the
///   `DECLARED_CHAIN_MEMBERS[0]` default), `statement_version` set to
///   `DELIVERY_STATEMENT_VERSION_ONE`, `iterations` of `7`, `verifier` of
///   `AdmittedVerifier { concrete:
///   VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }`, `deployment_record` of `None`,
///   and the received adapters.
/// Act:     `ChainFormsConsumer::try_new(params)`, once, inside the case
///   consumer's method, destructuring its infallible `Ok(consumer)`.
/// Assert:  the consumer's `chain` equals the built selection, its
///   `pairing_declaration` and `encoding_declaration` equal the values passed
///   in `params`, its `verifier` equals the arranged verifier, its
///   `deployment_record` equals `None`, its `statements` and `identities` are
///   the built values' borrows by `core::ptr::eq`, its `pairing` and `encoder`
///   are the received borrows by `core::ptr::eq`, its `hash_to_scalar` and
///   `random` are the received adapters by `core::ptr::addr_eq`, its
///   `statement_version` equals `DeliveryStatementVersionIdentifier::V1`, its
///   `iterations.get()` equals `7`, and its `kem`, `key_agreement`,
///   `delivery_proof`, and `generate` equal independently constructed expected
///   values rather than builder defaults.
#[test]
fn try_new_holds_every_value_it_is_handed() {
    // Arrange
    struct CaseConsumer;

    impl IChainFormsConsumerCaseConsumer for CaseConsumer {
        type Output = ();

        fn consume_chain_forms_consumer_case<P, E>(
            &self,
            _params: ConsumeChainFormsConsumerCaseParams,
            payload: ConsumeChainFormsConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let verifier = AdmittedVerifier {
                concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
                identifier: VerifierConcreteKind::Mock,
            };
            let chain = build_chain_selection(
                ChainMemberIdentifier::Mock,
                ChainSelectionOverrides::default(),
            );
            let params = build_chain_forms_consumer_constructor_params(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                ChainFormsConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    encoding_declaration: Some(payload.encoding_declaration),
                    chain: Some(chain.clone()),
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    iterations: NonZeroU32::new(7),
                    verifier: Some(verifier.clone()),
                    deployment_record: Some(None),
                    ..Default::default()
                },
            );

            // Act
            let Ok(consumer) = ChainFormsConsumer::try_new(params);

            // Assert
            assert_eq!(consumer.chain, chain);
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
            assert_eq!(consumer.verifier, verifier);
            assert_eq!(consumer.deployment_record, None);
            assert!(core::ptr::eq(consumer.statements, &admitted_statements));
            assert!(core::ptr::eq(consumer.identities, &admitted_identities));
            assert!(core::ptr::eq(consumer.pairing, payload.pairing));
            assert!(core::ptr::eq(consumer.encoder, payload.encoder));
            assert!(core::ptr::addr_eq(
                consumer.hash_to_scalar,
                payload.hash_to_scalar
            ));
            assert!(core::ptr::addr_eq(consumer.random, payload.random));
            assert_eq!(
                consumer.statement_version,
                DeliveryStatementVersionIdentifier::V1
            );
            assert_eq!(consumer.iterations.get(), 7);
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
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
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
        }
    }

    let deps = build_chain_forms_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_chain_forms_consumer_case(
        &deps,
        build_chain_forms_consumer_case_params(Default::default()),
        build_chain_forms_consumer_case_payload(Default::default()),
    );

    // Assert
    result.expect("the case composes");
    // try_new_holds_every_value_it_is_handed
}
