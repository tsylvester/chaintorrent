#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use chain::{
    ChainMemberIdentifier, ChainSelectionOverrides, FeeDescriptionOverrides, FeeEntryOverrides,
    FeeQuantity, build_chain_selection, build_fee_description, build_fee_entry,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS, ChainFormsConcrete, ChainFormsIdentifier,
    build_chain_forms_concrete,
};
use core::num::NonZeroU32;
use encoding::{
    CreateEncodingDepsOverrides, CreateEncodingParamsOverrides, CreateEncodingReturn,
    CreateEncodingSuccessReturn, ENCODING_CONCRETES, IDecoderAdapter, build_create_encoding_deps,
    build_create_encoding_params, build_create_encoding_payload, build_encoding_concrete,
    create_encoding, lookup_encoding_declaration,
};
use envelope::{EnvelopeAlgebra, KeyAgreementConcrete, MockIKeyAgreementAdapterFailureMode};
use kem::{IdentityScope, KemConcrete};
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    DELIVERY_STATEMENT_VERSION_ONE, DeliveryProofConcrete, DeliveryStatementVersionIdentifier,
    MockIDeliveryProofAdapterFailureMode,
};

use super::interface::{
    ConsumeEncodingConsumerCaseParams, ConsumeEncodingConsumerCasePayload, EncodingConsumer,
    EncodingConsumerReturn, IEncodingConsumerCaseConsumer,
};
use super::mock::{
    EncodingConsumerConstructorParamsOverrides, build_encoding_consumer,
    build_encoding_consumer_case_deps, build_encoding_consumer_case_params,
    build_encoding_consumer_case_payload, build_encoding_consumer_constructor_params,
    run_encoding_consumer_case,
};
use crate::config::provides::{
    AdmittedChainForms, AdmittedGenerate, AdmittedKem, AdmittedKeyAgreement, AdmittedVerifier,
    build_admitted_identities, build_admitted_statements,
};
use crate::generate::provides::{
    EmittedFileOverrides, GenerateConcrete, GenerateSelection, MockIGenerateAdapterFailureMode,
    VectorKind, build_create_generate_params, build_emitted_file,
};
use crate::run::provides::DeliveryProofConsumerSuccessReturn;
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind, VerifyCostOverrides,
    build_verify_cost,
};

/// Contract: Consumed → the files the mock generate concrete returns and the
///   measurement the verifier step returns are the output whole, the files in
///   write order and the measurement's iteration count the consumer's and its
///   costs the verifier's accepted cost.
/// Arrange: the default params (with `chain` defaulting to
///   `DECLARED_CHAIN_MEMBERS[0]` and the mock forms, KEM, key agreement,
///   delivery proof, generate, and verifier concretes under `NoFailure`, and
///   the mock encoding selection); `iterations` of `3`, a count other than
///   the builder's default; expected `EmittedFile` records built by
///   `build_emitted_file` with `kind` `Some(VectorKind::G1Addition)`,
///   `Some(VectorKind::G1MultiScalarMultiplication)`,
///   `Some(VectorKind::HashToScalar)`, `Some(VectorKind::DecodeRejection)`,
///   and `Some(VectorKind::IdentityMapping)` and independent `PathBuf::from`
///   literal paths `"g1_addition"`, `"g1_multi_scalar_multiplication"`,
///   `"hash_to_scalar"`, `"decode_rejection"`, and `"identity_mapping"`, and
///   the expected `VerifyCost` built independently with `FeeDescription`
///   entries `execution_gas` in `gas` `1` and `l1_data_fee` in `wei` `2`
///   rather than `build_verify_cost(Default::default())`.
/// Act:     `create_encoding`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateEncodingSuccessReturn { output:
///   Ok(DeliveryProofConsumerSuccessReturn { files, measurement }) })`,
///   `files` equals the expected files in that order by `assert_eq!`,
///   `measurement.iterations.get()` equals `3`, and `measurement.costs.mint`
///   and `measurement.costs.transfer` each equal the expected cost.
#[test]
fn consume_encoding_returns_the_files_and_the_measurement_both_steps_computed() {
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
    let expected_cost = build_verify_cost(VerifyCostOverrides {
        description: Some(build_fee_description(FeeDescriptionOverrides {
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
        })),
    });

    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, E>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer: EncodingConsumer<'_, P> = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            );
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(Default::default()),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let deps = build_encoding_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_encoding_consumer_case(
        &deps,
        build_encoding_consumer_case_params(Default::default()),
        build_encoding_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result
        .expect("the case composes")
        .output
        .expect("the factory admits the mock concrete and runs the consumer")
        .output
        .expect("the consumer calls the forms function and the chain beneath it");
    assert_eq!(output.files, expected_files);
    assert_eq!(output.measurement.iterations.get(), 3);
    assert_eq!(output.measurement.costs.mint, expected_cost);
    assert_eq!(output.measurement.costs.transfer, expected_cost);
    // consume_encoding_returns_the_files_and_the_measurement_both_steps_computed
}

/// Contract: Construction → the consumer holds the adapters, the resolved
///   `pairing_declaration`, the admitted statements, the admitted identities,
///   and the configured values it is constructed with.
/// Arrange: `params` built via `build_encoding_consumer_constructor_params`
///   over `AdmittedStatements` and `AdmittedIdentities` built with
///   `build_admitted_statements` and `build_admitted_identities` at their
///   defaults, `payload.pairing_declaration`, `statement_version` set to
///   `DELIVERY_STATEMENT_VERSION_ONE`, `iterations` of `7`, `chain`
///   overridden to `build_chain_selection(ChainMemberIdentifier::Mock,
///   ChainSelectionOverrides::default())` (differing from the
///   `DECLARED_CHAIN_MEMBERS[0]` default), `verifier` of `AdmittedVerifier {
///   concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }`, `deployment_record` of `None`,
///   and the received adapters.
/// Act:     `EncodingConsumer::try_new(params)`, once, inside the case
///   consumer's method, destructuring its infallible `Ok(consumer)`.
/// Assert:  the consumer's `chain` equals the built selection, its
///   `pairing_declaration` equals the value passed in `params`, its `verifier`
///   equals that `AdmittedVerifier`, its `deployment_record` equals `None`, its
///   `statements` and `identities` are the built values' borrows by
///   `core::ptr::eq`, its `pairing` is the received borrow by `core::ptr::eq`,
///   its `hash_to_scalar` and `random` are the received adapters by
///   `core::ptr::addr_eq`, its `statement_version` equals
///   `DeliveryStatementVersionIdentifier::V1`, its `iterations.get()` equals
///   `7`, and its `chain_forms`, `kem`, `key_agreement`, `delivery_proof`, and
///   `generate` equal independently constructed expected values rather than
///   builder defaults.
#[test]
fn try_new_holds_every_value_it_is_handed() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = ();

        fn consume_encoding_consumer_case<P, E>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let expected_chain = build_chain_selection(
                ChainMemberIdentifier::Mock,
                ChainSelectionOverrides::default(),
            );
            let expected_verifier = AdmittedVerifier {
                concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
                identifier: VerifierConcreteKind::Mock,
            };
            let params = build_encoding_consumer_constructor_params(
                payload.pairing,
                payload.hash_to_scalar,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain: Some(expected_chain.clone()),
                    verifier: Some(expected_verifier.clone()),
                    deployment_record: Some(None),
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    iterations: NonZeroU32::new(7),
                    ..Default::default()
                },
            );
            let Ok(consumer) = EncodingConsumer::try_new(params);
            assert_eq!(consumer.chain, expected_chain);
            assert_eq!(consumer.pairing_declaration, payload.pairing_declaration);
            assert_eq!(consumer.verifier, expected_verifier);
            assert_eq!(consumer.deployment_record, None);
            assert!(core::ptr::eq(consumer.statements, &admitted_statements));
            assert!(core::ptr::eq(consumer.identities, &admitted_identities));
            assert!(core::ptr::eq(consumer.pairing, payload.pairing));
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
                consumer.chain_forms,
                AdmittedChainForms {
                    concrete: ChainFormsConcrete::Mock,
                    identifier: ChainFormsIdentifier::EvmV1,
                },
            );
            assert_eq!(
                consumer.kem,
                AdmittedKem {
                    concrete: KemConcrete::Mock,
                    scope: IdentityScope::Entitlement,
                },
            );
            assert_eq!(
                consumer.key_agreement,
                AdmittedKeyAgreement {
                    concrete: KeyAgreementConcrete::Mock(
                        MockIKeyAgreementAdapterFailureMode::NoFailure,
                    ),
                    algebra: EnvelopeAlgebra::PairingElGamal,
                },
            );
            assert_eq!(
                consumer.delivery_proof,
                DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
            );
            assert_eq!(
                consumer.generate,
                AdmittedGenerate {
                    concrete: GenerateSelection::Mock(MockIGenerateAdapterFailureMode::NoFailure),
                    identifier: GenerateConcrete::Mock,
                    kinds: build_create_generate_params(Default::default()).kinds,
                },
            );
        }
    }

    let deps = build_encoding_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_encoding_consumer_case(
        &deps,
        build_encoding_consumer_case_params(Default::default()),
        build_encoding_consumer_case_payload(Default::default()),
    );

    // Assert
    let _ = result.expect("the case composes");
    // try_new_holds_every_value_it_is_handed
}

/// Contract: Selection → the chain-forms factory is called with the held
///   selection's `concrete` and `identifier` and the handed encoder's concrete
///   identifier, so a selection the factory admits over the encoder it is
///   handed constructs.
/// Arrange: the consumer constructed with `chain_forms` as
///   `AdmittedChainForms { concrete: build_chain_forms_concrete(
///   CHAIN_FORMS_CONCRETES[0], Default::default()), identifier:
///   CHAIN_FORMS_IDENTIFIERS[0] }`, passing `CreateEncodingParamsOverrides {
///   selection: Some(build_encoding_concrete(ENCODING_CONCRETES[0],
///   Default::default())) }` to `create_encoding`, with the builder's defaults
///   elsewhere.
/// Act:     `create_encoding`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateEncodingSuccessReturn { output:
///   Ok(DeliveryProofConsumerSuccessReturn { .. }) })`.
#[test]
fn consume_encoding_passes_the_held_chain_forms_selection_to_the_chain_forms_factory() {
    // Arrange
    struct CaseConsumer;

    impl IEncodingConsumerCaseConsumer for CaseConsumer {
        type Output = CreateEncodingReturn<EncodingConsumerReturn>;

        fn consume_encoding_consumer_case<P, E>(
            &self,
            _params: ConsumeEncodingConsumerCaseParams,
            payload: ConsumeEncodingConsumerCasePayload<'_, P, E>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IDecoderAdapter,
        {
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer: EncodingConsumer<'_, P> = build_encoding_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.random,
                &admitted_statements,
                &admitted_identities,
                EncodingConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain_forms: Some(AdmittedChainForms {
                        concrete: build_chain_forms_concrete(
                            CHAIN_FORMS_CONCRETES[0],
                            Default::default(),
                        ),
                        identifier: CHAIN_FORMS_IDENTIFIERS[0],
                    }),
                    ..Default::default()
                },
            );
            create_encoding(
                &build_create_encoding_deps(
                    consumer,
                    CreateEncodingDepsOverrides {
                        lookup: Some(lookup_encoding_declaration),
                    },
                ),
                build_create_encoding_params(CreateEncodingParamsOverrides {
                    selection: Some(build_encoding_concrete(
                        ENCODING_CONCRETES[0],
                        Default::default(),
                    )),
                }),
                build_create_encoding_payload(Default::default()),
            )
        }
    }

    let deps = build_encoding_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_encoding_consumer_case(
        &deps,
        build_encoding_consumer_case_params(Default::default()),
        build_encoding_consumer_case_payload(Default::default()),
    );

    // Assert
    let output = result.expect("the case composes").output;
    assert!(matches!(
        output,
        Ok(CreateEncodingSuccessReturn {
            output: Ok(DeliveryProofConsumerSuccessReturn { .. }),
        })
    ));
    // consume_encoding_passes_the_held_chain_forms_selection_to_the_chain_forms_factory
}
