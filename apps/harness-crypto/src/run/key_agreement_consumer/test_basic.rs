#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use chain::{
    FeeDescription, FeeDescriptionOverrides, FeeEntry, FeeEntryOverrides, FeeQuantity,
    IChainAdapter, IEntitlementStateAdapter, build_fee_description, build_fee_entry,
};
use core::num::NonZeroU32;
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::{
    CreateKeyAgreementReturn, KeyAgreementConcrete, MockIKeyAgreementAdapterFailureMode,
    build_create_key_agreement_deps, build_create_key_agreement_params,
    build_create_key_agreement_payload, build_mock_i_lookup_envelope_declaration_adapter,
    create_key_agreement,
};
use hash_to_scalar::IHashToScalarAdapter;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{ICredentialKemAdapter, KemIdentity, SetupScope};
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, DELIVERY_STATEMENT_VERSION_ONE,
    DeliveryContextOverrides, DeliveryStatementVersionIdentifier, MintPurpose, TransferPurpose,
    build_delivery_context, build_mock_i_create_delivery_proof_adapter,
};
use random::IRandomSourceAdapter;

use super::interface::{
    ConsumeKeyAgreementConsumerCaseParams, ConsumeKeyAgreementConsumerCasePayload,
    IKeyAgreementConsumerCaseConsumer, KeyAgreementConsumer, KeyAgreementConsumerReturn,
};
use super::mock::{
    KeyAgreementConsumerConstructorParamsOverrides, build_key_agreement_consumer,
    build_key_agreement_consumer_case_deps, build_key_agreement_consumer_case_params,
    build_key_agreement_consumer_case_payload, build_key_agreement_consumer_constructor_params,
    run_key_agreement_consumer_case,
};
use crate::config::provides::AdmittedVerifier;
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    EmittedFileOverrides, VectorKind, build_emitted_file,
    build_mock_i_admit_generate_composition_adapter, build_mock_i_create_generate_adapter,
    build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::build_mock_i_measure_adapter;
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind, VerifyCost,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
};

/// Contract: Consumed → the files the mock generate concrete returns and the
///   measurement the verifier step returns are the output whole, the files in
///   write order and the measurement's iteration count the consumer's and its
///   costs the verifier's accepted cost.
/// Arrange: the default params, which select the mock delivery proof,
///   generate, and verifier concretes under `NoFailure`; `iterations` of `3`,
///   a count other than the builder's default; the expected files built by
///   `build_emitted_file` with `kind` `Some(VectorKind::G1Addition)`,
///   `Some(VectorKind::G1MultiScalarMultiplication)`,
///   `Some(VectorKind::HashToScalar)`, `Some(VectorKind::DecodeRejection)`,
///   and `Some(VectorKind::IdentityMapping)` and independent `PathBuf::from`
///   literal paths `"G1Addition"`, `"G1MultiScalarMultiplication"`,
///   `"HashToScalar"`, `"DecodeRejection"`, and `"IdentityMapping"`; and
///   the expected `VerifyCost` built independently with `FeeDescription`
///   entries `execution_gas` in `gas` `1` and `l1_data_fee` in `wei` `2`.
/// Act:     `create_key_agreement`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateKeyAgreementSuccessReturn { output:
///   Ok(DeliveryProofConsumerSuccessReturn { files, measurement }) })`,
///   `files` equals the expected files in that order by `assert_eq!`,
///   `measurement.iterations.get()` equals `3`, and `measurement.costs.mint`
///   and `measurement.costs.transfer` each equal the expected cost.
#[test]
fn consume_key_agreement_returns_the_files_and_the_measurement_both_steps_computed() {
    // Arrange
    let expected_files = vec![
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("G1Addition")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1MultiScalarMultiplication)),
            path: Some(PathBuf::from("G1MultiScalarMultiplication")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::HashToScalar)),
            path: Some(PathBuf::from("HashToScalar")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::DecodeRejection)),
            path: Some(PathBuf::from("DecodeRejection")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::IdentityMapping)),
            path: Some(PathBuf::from("IdentityMapping")),
            purposes: Some(Vec::new()),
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

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKeyAgreementReturn<KeyAgreementConsumerReturn>;

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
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
            let consumer = build_key_agreement_consumer(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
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
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                payload.identities.clone(),
                payload.identities[0],
                KeyAgreementConsumerConstructorParamsOverrides {
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            );
            create_key_agreement(
                &build_create_key_agreement_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    consumer,
                    Default::default(),
                ),
                build_create_key_agreement_params(Default::default()),
                build_create_key_agreement_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];
    let deps = build_key_agreement_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_key_agreement_consumer_case(
        &deps,
        build_key_agreement_consumer_case_params(Default::default()),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    let output = result
        .expect("the case composes")
        .output
        .expect("the factory admits the mock concrete and runs the consumer")
        .output
        .expect("the consumer emits and measures");
    assert_eq!(output.files, expected_files);
    assert_eq!(output.measurement.iterations.get(), 3);
    assert_eq!(output.measurement.costs.mint, expected_cost);
    assert_eq!(output.measurement.costs.transfer, expected_cost);
    // consume_key_agreement_returns_the_files_and_the_measurement_both_steps_computed
}

/// Contract: Construction → the consumer holds the adapters, the resolved
///   declarations (`pairing_declaration`, `chain_declaration`,
///   `encoding_declaration`, `chain_forms_declaration`), the concrete
///   identifiers (`kem_concrete`, `key_agreement_concrete`), the mint context,
///   the transfer context, the identities, the proof identity, and the
///   configured values it is constructed with.
/// Arrange: `params` built through
///   `build_key_agreement_consumer_constructor_params` with a mint context
///   built with `expiry` `Some(11)` and `MintPurpose::Replacement`, a transfer
///   context built with `expiry` `Some(12)` and `TransferPurpose::Grant`,
///   `statement_version` `Some(DELIVERY_STATEMENT_VERSION_ONE)`, `iterations`
///   of `7`, `verifier` of `AdmittedVerifier { concrete:
///   VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }`, `deployment_record` of `None`,
///   the received `pairing_declaration`, `chain_declaration`,
///   `encoding_declaration`, `chain_forms_declaration`, and `kem_concrete`,
///   `KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure)`,
///   and the received adapters, chain, and identities.
/// Act:     `KeyAgreementConsumer::try_new(params)`, once, inside the case
///   consumer's method, destructuring its infallible `Ok(consumer)`.
/// Assert:  the consumer's `verifier` equals the arranged `AdmittedVerifier`,
///   `deployment_record` equals `None`, the declarations and concrete
///   identifiers equal the values passed in `params`, `mint.expiry` equals
///   `11` and `mint.purpose.code()` equals `4`, `transfer.expiry` equals `12`
///   and `transfer.purpose.code()` equals `3`, `statement_version` equals
///   `DeliveryStatementVersionIdentifier::V1`, `iterations.get()` equals `7`,
///   `pairing`, `chain`, `encoder`, and `kem` are the received borrows by
///   `core::ptr::eq`, `hash_to_scalar` and `random` match by
///   `core::ptr::addr_eq`, and `identities` and `proof_identity` hold the
///   received values, compared in length and each element's `setup_scope` and
///   `identity` by the kinds the received scope reports.
#[test]
fn try_new_holds_every_value_it_is_handed() {
    // Arrange
    struct CaseConsumer;

    impl IKeyAgreementConsumerCaseConsumer for CaseConsumer {
        type Output = ();

        fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
            &self,
            _params: ConsumeKeyAgreementConsumerCaseParams,
            payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
        {
            type Forms<C> = <C as IEntitlementStateAdapter>::Forms;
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
            let mint = build_delivery_context::<Forms<C>, MintPurpose>(
                MintPurpose::Replacement,
                DeliveryContextOverrides {
                    expiry: Some(11),
                    ..Default::default()
                },
            );
            let transfer = build_delivery_context::<Forms<C>, TransferPurpose>(
                TransferPurpose::Grant,
                DeliveryContextOverrides {
                    expiry: Some(12),
                    ..Default::default()
                },
            );
            let verifier = AdmittedVerifier {
                concrete: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
                identifier: VerifierConcreteKind::Mock,
            };
            let key_agreement_concrete =
                KeyAgreementConcrete::Mock(MockIKeyAgreementAdapterFailureMode::NoFailure);
            let params = build_key_agreement_consumer_constructor_params(
                payload.pairing,
                payload.chain,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
                payload.kem,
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
                mint,
                transfer,
                payload.identities.clone(),
                payload.identities[0],
                KeyAgreementConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain_declaration: Some(payload.chain_declaration),
                    encoding_declaration: Some(copy_encoding_declaration_for_test(
                        &payload.encoding_declaration,
                    )),
                    chain_forms_declaration: Some(payload.chain_forms_declaration),
                    kem_concrete: Some(payload.kem_concrete),
                    key_agreement_concrete: Some(key_agreement_concrete),
                    verifier: Some(verifier.clone()),
                    deployment_record: Some(None),
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    iterations: NonZeroU32::new(7),
                    ..Default::default()
                },
            );

            // Act
            let Ok(consumer) = KeyAgreementConsumer::try_new(params);

            // Assert
            assert_eq!(consumer.verifier, verifier);
            assert_eq!(consumer.deployment_record, None);
            assert_eq!(consumer.pairing_declaration, payload.pairing_declaration);
            assert_eq!(consumer.chain_declaration, payload.chain_declaration);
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
            assert_eq!(
                consumer.chain_forms_declaration,
                payload.chain_forms_declaration
            );
            assert_eq!(consumer.kem_concrete, payload.kem_concrete);
            assert_eq!(consumer.key_agreement_concrete, key_agreement_concrete);
            assert_eq!(consumer.mint.expiry, 11);
            assert_eq!(consumer.mint.purpose.code(), 4);
            assert_eq!(consumer.transfer.expiry, 12);
            assert_eq!(consumer.transfer.purpose.code(), 3);
            assert_eq!(
                consumer.statement_version,
                DeliveryStatementVersionIdentifier::V1
            );
            assert_eq!(consumer.iterations.get(), 7);
            assert!(core::ptr::eq(consumer.pairing, payload.pairing));
            assert!(core::ptr::eq(consumer.chain, payload.chain));
            assert!(core::ptr::eq(consumer.encoder, payload.encoder));
            assert!(core::ptr::eq(consumer.kem, payload.kem));
            assert!(core::ptr::eq(
                consumer.hash_to_scalar,
                payload.hash_to_scalar
            ));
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
            assert_eq!(consumer.identities.len(), payload.identities.len());
            for (held, expected) in consumer
                .identities
                .iter()
                .chain(core::iter::once(&consumer.proof_identity))
                .zip(
                    payload
                        .identities
                        .iter()
                        .chain(core::iter::once(&payload.identities[0])),
                )
            {
                match (held.setup_scope, expected.setup_scope) {
                    (SetupScope::Entitlement, SetupScope::Entitlement) => {}
                    (
                        SetupScope::Asset { root: held_root },
                        SetupScope::Asset {
                            root: expected_root,
                        },
                    ) => assert_eq!(held_root, expected_root),
                    _ => panic!("a held setup scope is the received scope's kind"),
                }
                match (held.identity, expected.identity) {
                    (
                        KemIdentity::Entitlement {
                            canonical: held_canonical,
                        },
                        KemIdentity::Entitlement {
                            canonical: expected_canonical,
                        },
                    ) => assert_eq!(held_canonical, expected_canonical),
                    (
                        KemIdentity::Asset { root: held_root },
                        KemIdentity::Asset {
                            root: expected_root,
                        },
                    ) => assert_eq!(held_root, expected_root),
                    _ => panic!("a held identity is the received identity's kind"),
                }
            }
        }
    }

    fn copy_encoding_declaration_for_test(
        declaration: &encoding::EncodingDeclaration,
    ) -> encoding::EncodingDeclaration {
        encoding::EncodingDeclaration {
            concrete: declaration.concrete,
            identifier: declaration.identifier,
            adapter_version: declaration.adapter_version,
            interface_version: declaration.interface_version,
            type_name: declaration.type_name,
        }
    }

    let canonicals: [&[u8]; 2] = [
        b"example-package@1.0.0".as_slice(),
        b"example-package@2.0.0".as_slice(),
    ];
    let first_root = build_root(Default::default());
    let second_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots = [&first_root, &second_root];
    let deps = build_key_agreement_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_key_agreement_consumer_case(
        &deps,
        build_key_agreement_consumer_case_params(Default::default()),
        build_key_agreement_consumer_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    result.expect("the case composes");
    // try_new_holds_every_value_it_is_handed
}
