#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use chain::{
    FeeDescription, FeeDescriptionOverrides, FeeEntry, FeeEntryOverrides, FeeQuantity,
    IChainAdapter, IEntitlementStateAdapter, build_fee_description, build_fee_entry,
};
use core::num::NonZeroU32;
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::{
    EnvelopeAlgebra, KeyAgreementConcrete, MockIKeyAgreementAdapterFailureMode,
    build_mock_i_create_key_agreement_adapter, build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::IHashToScalarAdapter;
use hashing::build_root;
use kem::{
    CreateKemReturn, KemConcrete, KemIdentity, SetupScope, build_create_kem_deps,
    build_create_kem_params, build_create_kem_payload, create_kem,
};
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, DELIVERY_STATEMENT_VERSION_ONE,
    DeliveryContextOverrides, DeliveryStatementVersionIdentifier, MintPurpose, TransferPurpose,
    build_create_delivery_proof_params, build_delivery_context,
    build_mock_i_create_delivery_proof_adapter,
};
use random::IRandomSourceAdapter;

use super::interface::{
    ConsumeKemConsumerCaseParams, ConsumeKemConsumerCasePayload, IKemConsumerCaseConsumer,
    KemConsumer, KemConsumerReturn,
};
use super::mock::{
    KemConsumerConstructorParamsOverrides, build_kem_consumer, build_kem_consumer_case_deps,
    build_kem_consumer_case_params, build_kem_consumer_case_payload,
    build_kem_consumer_constructor_params, run_kem_consumer_case,
};
use super::pair_identities;
use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentitiesOverrides, AdmittedIdentity, AdmittedKeyAgreement,
    AdmittedVerifier, build_admitted_identities,
};
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    EmittedFileOverrides, GenerateConcrete, VectorKind, build_create_generate_params,
    build_emitted_file, build_mock_i_admit_generate_composition_adapter,
    build_mock_i_create_generate_adapter, build_mock_i_lookup_generate_declaration_adapter,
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
/// Arrange: the default params, which select the mock key agreement, delivery
///   proof, generate, and verifier concretes under `NoFailure`; `iterations`
///   of `3`, a count other than the builder's default; the expected files built
///   by `build_emitted_file` with `kind` `Some(VectorKind::G1Addition)`,
///   `Some(VectorKind::G1MultiScalarMultiplication)`,
///   `Some(VectorKind::HashToScalar)`, `Some(VectorKind::DecodeRejection)`,
///   and `Some(VectorKind::IdentityMapping)` and independent `PathBuf::from`
///   literal paths `"G1Addition"`, `"G1MultiScalarMultiplication"`,
///   `"HashToScalar"`, `"DecodeRejection"`, and `"IdentityMapping"`; and
///   the expected `VerifyCost` built independently with `FeeDescription`
///   entries `execution_gas` in `gas` `1` and `l1_data_fee` in `wei` `2`.
/// Act:     `create_kem`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateKemSuccessReturn { output:
///   Ok(DeliveryProofConsumerSuccessReturn { files, measurement }) })`,
///   `files` equals the expected files in that order by `assert_eq!`,
///   `measurement.iterations.get()` equals `3`, and `measurement.costs.mint`
///   and `measurement.costs.transfer` each equal the expected cost.
#[test]
fn consume_kem_returns_the_files_and_the_measurement_both_steps_computed() {
    // Arrange
    let expected_files = vec![
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("G1Addition")),
            purposes: None,
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1MultiScalarMultiplication)),
            path: Some(PathBuf::from("G1MultiScalarMultiplication")),
            purposes: None,
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::HashToScalar)),
            path: Some(PathBuf::from("HashToScalar")),
            purposes: None,
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::DecodeRejection)),
            path: Some(PathBuf::from("DecodeRejection")),
            purposes: None,
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::IdentityMapping)),
            path: Some(PathBuf::from("IdentityMapping")),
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

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = CreateKemReturn<KemConsumerReturn>;

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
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
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_kem_consumer(
                payload.pairing,
                payload.chain,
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
                build_delivery_context::<Forms<C>, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<Forms<C>, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                &admitted_identities,
                KemConsumerConstructorParamsOverrides {
                    iterations: NonZeroU32::new(3),
                    ..Default::default()
                },
            );
            create_kem(
                &build_create_kem_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    consumer,
                    Default::default(),
                ),
                build_create_kem_params(Default::default()),
                build_create_kem_payload(Default::default()),
            )
        }
    }

    let deps = build_kem_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_kem_consumer_case(
        &deps,
        build_kem_consumer_case_params(Default::default()),
        build_kem_consumer_case_payload(Default::default()),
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
    // consume_kem_returns_the_files_and_the_measurement_both_steps_computed
}

/// Contract: Construction → the consumer holds the adapters, the resolved
///   declarations (`pairing_declaration`, `chain_declaration`,
///   `encoding_declaration`, `chain_forms_declaration`), `kem_concrete`, the
///   mint context, the transfer context, the admitted identities, and the
///   configured values it is constructed with.
/// Arrange: `params` built through `build_kem_consumer_constructor_params`
///   with a mint context built with `expiry` `Some(11)` and
///   `MintPurpose::Replacement`, a transfer context built with `expiry`
///   `Some(12)` and `TransferPurpose::Grant`, `statement_version`
///   `Some(DELIVERY_STATEMENT_VERSION_ONE)`, `iterations` of `7`, `verifier` of
///   `AdmittedVerifier { concrete:
///   VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused),
///   identifier: VerifierConcreteKind::Mock }`, `deployment_record` of `None`,
///   the received `pairing_declaration`, `chain_declaration`,
///   `encoding_declaration`, and `chain_forms_declaration`, `KemConcrete::Mock`,
///   an `AdmittedIdentities` whose `proof` and `mapping` are the default
///   entitlement identities, and the received adapters and chain.
/// Act:     `KemConsumer::try_new(params)`, once, inside the case consumer's
///   method, destructuring its infallible `Ok(consumer)`.
/// Assert:  the consumer's `verifier` equals the arranged `AdmittedVerifier`,
///   `deployment_record` equals `None`, the declarations and `kem_concrete`
///   equal the values passed in `params`, `mint.expiry` equals `11` and
///   `mint.purpose.code()` equals `4`, `transfer.expiry` equals `12` and
///   `transfer.purpose.code()` equals `3`, `statement_version` equals
///   `DeliveryStatementVersionIdentifier::V1`, `iterations.get()` equals `7`,
///   `pairing`, `chain`, `encoder`, and `identities` are the received borrows
///   by `core::ptr::eq`, `hash_to_scalar` and `random` match by
///   `core::ptr::addr_eq`, and `key_agreement`, `delivery_proof`, and
///   `generate` equal independently constructed expected values.
#[test]
fn try_new_holds_every_value_it_is_handed() {
    // Arrange
    struct CaseConsumer;

    impl IKemConsumerCaseConsumer for CaseConsumer {
        type Output = ();

        fn consume_kem_consumer_case<P, C, H, E, R>(
            &self,
            _params: ConsumeKemConsumerCaseParams,
            payload: ConsumeKemConsumerCasePayload<'_, P, C, H, E, R>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            C: IChainAdapter,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            R: IRandomSourceAdapter,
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
            let create_key_agreement =
                build_mock_i_create_key_agreement_adapter(Default::default());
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
            let admitted_identities = build_admitted_identities(Default::default());
            let params = build_kem_consumer_constructor_params(
                payload.pairing,
                payload.chain,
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
                mint,
                transfer,
                &admitted_identities,
                KemConsumerConstructorParamsOverrides {
                    pairing_declaration: Some(payload.pairing_declaration),
                    chain_declaration: Some(payload.chain_declaration),
                    encoding_declaration: Some(copy_encoding_declaration_for_test(
                        &payload.encoding_declaration,
                    )),
                    chain_forms_declaration: Some(payload.chain_forms_declaration),
                    kem_concrete: Some(KemConcrete::Mock),
                    verifier: Some(verifier.clone()),
                    deployment_record: Some(None),
                    statement_version: Some(DELIVERY_STATEMENT_VERSION_ONE),
                    iterations: NonZeroU32::new(7),
                    ..Default::default()
                },
            );

            // Act
            let Ok(consumer) = KemConsumer::try_new(params);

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
            assert!(core::ptr::fn_addr_eq(
                consumer.encoding_declaration.type_name,
                payload.encoding_declaration.type_name
            ));
            assert_eq!(
                consumer.chain_forms_declaration,
                payload.chain_forms_declaration
            );
            assert_eq!(consumer.kem_concrete, KemConcrete::Mock);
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
            assert!(core::ptr::eq(consumer.identities, &admitted_identities));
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
            assert!(core::ptr::eq(
                consumer.create_key_agreement,
                &create_key_agreement
            ));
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
                build_create_delivery_proof_params(Default::default()).concrete,
            );
            let generate_params = build_create_generate_params(Default::default());
            assert_eq!(
                consumer.generate,
                AdmittedGenerate {
                    concrete: generate_params.concrete,
                    identifier: GenerateConcrete::Mock,
                    kinds: generate_params.kinds,
                },
            );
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

    let deps = build_kem_consumer_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_kem_consumer_case(
        &deps,
        build_kem_consumer_case_params(Default::default()),
        build_kem_consumer_case_payload(Default::default()),
    );

    // Assert
    result.expect("the case composes");
    // try_new_holds_every_value_it_is_handed
}

/// Contract: Pairing → the proof identity and each mapping identity, in the
///   order held, are paired as `SetupScope::Entitlement` with
///   `KemIdentity::Entitlement` over the canonical bytes for an entitlement
///   identity and as `SetupScope::Asset` with `KemIdentity::Asset` over the
///   root for an asset identity, each borrowing the held value.
/// Arrange: an `AdmittedIdentities` built with `build_admitted_identities`
///   whose `proof` is `AdmittedIdentity::Entitlement { canonical:
///   vec![0xaa, 0x01] }` and whose `mapping` is `AdmittedIdentity::Asset {
///   root }` over `build_root` at its defaults followed by
///   `AdmittedIdentity::Entitlement { canonical: vec![0xbb, 0x02] }`, as
///   independent literals; the pairing function reached by the unit-visible
///   helper the module exposes to its tests, `pair_identities`, declared
///   `pub(super)` under `#[cfg(test)]` in `mod.rs`.
/// Act:     `pair_identities` over the arranged identities, once.
/// Assert:  reading `paired.proof_identity` and `paired.identities` from the
///   returned `PairedIdentities` struct, `paired.proof_identity.setup_scope`
///   matches `SetupScope::Entitlement` and `paired.proof_identity.identity`
///   matches `KemIdentity::Entitlement { canonical }` with `canonical` equal
///   to `[0xaa, 0x01]`; `paired.identities` holds two values, the first with
///   `setup_scope` matching `SetupScope::Asset { root }` and `identity`
///   matching `KemIdentity::Asset { root }` with both `root` borrows
///   `core::ptr::eq` to the held root, the second with
///   `SetupScope::Entitlement` and `KemIdentity::Entitlement` over
///   `[0xbb, 0x02]`, the patterns naming every field.
#[test]
fn consume_kem_pairs_each_admitted_identity_with_the_setup_scope_its_variant_names() {
    // Arrange
    let root = build_root(Default::default());
    let admitted = build_admitted_identities(AdmittedIdentitiesOverrides {
        proof: Some(AdmittedIdentity::Entitlement {
            canonical: vec![0xaa, 0x01],
        }),
        mapping: Some(vec![
            AdmittedIdentity::Asset { root },
            AdmittedIdentity::Entitlement {
                canonical: vec![0xbb, 0x02],
            },
        ]),
    });

    // Act
    let paired = pair_identities(&admitted);

    // Assert
    assert!(matches!(
        paired.proof_identity.setup_scope,
        SetupScope::Entitlement
    ));
    match paired.proof_identity.identity {
        KemIdentity::Entitlement { canonical } => {
            assert_eq!(canonical, [0xaa, 0x01].as_slice());
        }
        KemIdentity::Asset { root: _ } => {
            panic!("the proof identity pairs as its variant states")
        }
    }
    assert_eq!(paired.identities.len(), 2);
    let AdmittedIdentity::Asset { root: held_root } = &admitted.mapping[0] else {
        panic!("the arranged first mapping identity is the asset variant")
    };
    match (
        paired.identities[0].setup_scope,
        paired.identities[0].identity,
    ) {
        (
            SetupScope::Asset { root: scope_root },
            KemIdentity::Asset {
                root: identity_root,
            },
        ) => {
            assert!(core::ptr::eq(scope_root, held_root));
            assert!(core::ptr::eq(identity_root, held_root));
        }
        _ => panic!("the first mapping identity pairs as its variant states"),
    }
    match (
        paired.identities[1].setup_scope,
        paired.identities[1].identity,
    ) {
        (SetupScope::Entitlement, KemIdentity::Entitlement { canonical }) => {
            assert_eq!(canonical, [0xbb, 0x02].as_slice());
        }
        _ => panic!("the second mapping identity pairs as its variant states"),
    }
    // consume_kem_pairs_each_admitted_identity_with_the_setup_scope_its_variant_names
}
