#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::interface::{VerifierConsumer, VerifierConsumerReturn};
use super::mock::{
    VerifierConsumerConstructorParamsOverrides, build_verifier_consumer,
    build_verifier_consumer_constructor_params,
};
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{GenerateDeclaration, build_generate_declaration};
use crate::measure::provides::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, IMeasureCaseConsumer,
    build_measure_case_deps, build_measure_case_params, build_measure_case_payload,
    build_mock_i_measure_adapter, run_measure_case,
};
use crate::verifier::provides::{
    CreateVerifierReturn, IVerifierAdapter, VerifyCostOverrides, build_create_verifier_deps,
    build_create_verifier_params, build_create_verifier_payload, build_verify_cost,
    create_verifier,
};
use chain::{
    ChainMemberIdentifier, FeeDescriptionOverrides, FeeEntryOverrides, FeeQuantityOverrides,
    IChainAdapter, LookupChainDeclarationDeps, LookupChainDeclarationParams,
    LookupChainDeclarationPayload, build_fee_description, build_fee_entry, build_fee_quantity,
    lookup_chain_declaration,
};
use chain_forms::{
    ChainFormsConcrete, LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use core::num::NonZeroU32;
use encoding::{
    EncodingConcrete, IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload, lookup_encoding_declaration,
};
use envelope::IKeyAgreementAdapter;
use hash_to_scalar::IHashToScalarAdapter;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::{ICredentialKemAdapter, KemIdentity, SetupScope};
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, DeliveryContextOverrides,
    IDeliveryProofAdapter, MintPurpose, TransferPurpose, build_delivery_context,
};
use random::IRandomSourceAdapter;

/// Contract: Measured → the success `measure` returns is the output whole, its
///   iteration count the consumer's and its costs the verifier's accepted cost.
/// Arrange: the default params, which select
///   `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)`;
///   `iterations` of `3`, a count other than the builder's default; expected
///   `VerifyCost` built independently through `build_verify_cost` with
///   descriptions declaring `execution_gas` in `gas` with quantity `1` and
///   `l1_data_fee` in `wei` with quantity `2`, never the mock builder's
///   default.
/// Act:     `create_verifier`, once, inside the consumer.
/// Assert:  the output matches `Ok(CreateVerifierSuccessReturn { output:
///   Ok(MeasureSuccessReturn { measurement }) })`,
///   `measurement.iterations.get()` equals `3`, and `measurement.costs.mint`
///   and `measurement.costs.transfer` each equal the expected cost.
#[test]
fn consume_verifier_returns_the_measurement_measure_computes() {
    // Arrange
    let expected_cost = build_verify_cost(VerifyCostOverrides {
        description: Some(build_fee_description(FeeDescriptionOverrides {
            entries: Some(vec![
                build_fee_entry(FeeEntryOverrides {
                    name: Some("execution_gas"),
                    unit: Some("gas"),
                    quantity: Some(build_fee_quantity(FeeQuantityOverrides { value: Some(1) })),
                }),
                build_fee_entry(FeeEntryOverrides {
                    name: Some("l1_data_fee"),
                    unit: Some("wei"),
                    quantity: Some(build_fee_quantity(FeeQuantityOverrides { value: Some(2) })),
                }),
            ]),
        })),
    });

    struct CaseConsumer<'a> {
        generate: &'a GenerateDeclaration,
    }

    impl IMeasureCaseConsumer for CaseConsumer<'_> {
        type Output = CreateVerifierReturn<VerifierConsumerReturn>;

        fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
            &self,
            _params: ConsumeMeasureCaseParams,
            payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            C: IChainAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
            V: IVerifierAdapter<DeliveryProof = D>,
            R: IRandomSourceAdapter,
            I: IRandomSourceAdapter,
        {
            let chain_forms_declaration = lookup_chain_forms_declaration(
                &LookupChainFormsDeclarationDeps,
                LookupChainFormsDeclarationParams {
                    concrete: ChainFormsConcrete::Mock,
                },
                LookupChainFormsDeclarationPayload,
            )
            .expect("the mock chain forms declaration is declared")
            .declaration;
            let chain_declaration = lookup_chain_declaration(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: ChainMemberIdentifier::Mock,
                },
                LookupChainDeclarationPayload,
            )
            .expect("the mock chain declaration is declared")
            .declaration;
            let encoding_declaration = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams {
                    concrete: EncodingConcrete::Mock,
                },
                LookupEncodingDeclarationPayload,
            )
            .expect("the mock encoding declaration is declared")
            .declaration;
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
            let mint = build_delivery_context::<C::Forms, MintPurpose>(
                DELIVERY_PURPOSE_MINT,
                Default::default(),
            );
            let transfer = build_delivery_context::<C::Forms, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                Default::default(),
            );
            let consumer = build_verifier_consumer(
                payload.pairing,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
                mint,
                transfer,
                payload.identity,
                VerifierConsumerConstructorParamsOverrides {
                    iterations: NonZeroU32::new(3),
                },
            );
            create_verifier(
                &build_create_verifier_deps(
                    payload.pairing,
                    payload.chain,
                    payload.delivery_proof,
                    &chain_forms_declaration,
                    &chain_declaration,
                    &payload.pairing_declaration,
                    &encoding_declaration,
                    self.generate,
                    consumer,
                    Default::default(),
                ),
                build_create_verifier_params(Default::default()),
                build_create_verifier_payload(Default::default()),
            )
        }
    }

    let canonical: &[u8] = b"pkg@1.0.0#1";
    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let deps = build_measure_case_deps(
        CaseConsumer {
            generate: &generate,
        },
        Default::default(),
    );

    // Act
    let result = run_measure_case(
        &deps,
        build_measure_case_params(Default::default()),
        build_measure_case_payload(canonical, &root, &generate, Default::default()),
    );

    // Assert
    let output = result
        .expect("the case composes")
        .output
        .expect("the factory admits the mock concrete and runs the consumer")
        .output
        .expect("measure admits the case");
    assert_eq!(output.measurement.iterations.get(), 3);
    assert_eq!(output.measurement.costs.mint, expected_cost);
    assert_eq!(output.measurement.costs.transfer, expected_cost);
    // consume_verifier_returns_the_measurement_measure_computes
}

/// Contract: Construction → the consumer holds the adapters, the mint context,
///   the transfer context, the identity, and the iteration count it is
///   constructed with.
/// Arrange: a mint context built with `expiry` `Some(11)` and a transfer
///   context built with `expiry` `Some(12)`, `iterations` of `7`, and the
///   received adapters and identity packed into `params` through
///   `build_verifier_consumer_constructor_params`.
/// Act:     the single production call `VerifierConsumer::try_new(params)`,
///   destructuring its infallible `Ok(consumer)` inside the case consumer's
///   method.
/// Assert:  the consumer's `mint.expiry` equals `11`, its `transfer.expiry`
///   equals `12`, its `iterations.get()` equals `7`, its `pairing`, `kem`,
///   `key_agreement`, and `delivery_proof` are the received borrows by
///   `core::ptr::eq`, its `random` is the received source by
///   `core::ptr::addr_eq`, and its `identity` holds the received setup scope
///   and identity compared by the kinds the received scope reports.
#[test]
fn try_new_holds_every_value_it_is_handed() {
    // Arrange
    struct CaseConsumer;

    impl IMeasureCaseConsumer for CaseConsumer {
        type Output = ();

        fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
            &self,
            _params: ConsumeMeasureCaseParams,
            payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            H: IHashToScalarAdapter<P::Scalar>,
            E: IEncoderAdapter + IDecoderAdapter,
            C: IChainAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
            V: IVerifierAdapter<DeliveryProof = D>,
            R: IRandomSourceAdapter,
            I: IRandomSourceAdapter,
        {
            // Arrange
            let mint_adapter = build_mock_i_mint_adapter(Default::default());
            let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
            let measure_adapter = build_mock_i_measure_adapter(Default::default());
            let mint = build_delivery_context::<C::Forms, MintPurpose>(
                DELIVERY_PURPOSE_MINT,
                DeliveryContextOverrides {
                    expiry: Some(11),
                    ..Default::default()
                },
            );
            let transfer = build_delivery_context::<C::Forms, TransferPurpose>(
                DELIVERY_PURPOSE_TRANSFER,
                DeliveryContextOverrides {
                    expiry: Some(12),
                    ..Default::default()
                },
            );
            let params = build_verifier_consumer_constructor_params(
                payload.pairing,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
                mint,
                transfer,
                payload.identity,
                VerifierConsumerConstructorParamsOverrides {
                    iterations: NonZeroU32::new(7),
                },
            );

            // Act
            let Ok(consumer) = VerifierConsumer::try_new(params);

            // Assert
            assert_eq!(consumer.mint.expiry, 11);
            assert_eq!(consumer.transfer.expiry, 12);
            assert_eq!(consumer.iterations.get(), 7);
            assert!(core::ptr::eq(consumer.pairing, payload.pairing));
            assert!(core::ptr::eq(consumer.kem, payload.kem));
            assert!(core::ptr::eq(consumer.key_agreement, payload.key_agreement));
            assert!(core::ptr::eq(
                consumer.delivery_proof,
                payload.delivery_proof
            ));
            assert!(core::ptr::eq(consumer.random, payload.random));
            assert!(core::ptr::eq(consumer.mint_adapter, &mint_adapter));
            assert!(core::ptr::eq(consumer.transfer_adapter, &transfer_adapter));
            assert!(core::ptr::eq(consumer.measure, &measure_adapter));
            match (consumer.identity.setup_scope, payload.identity.setup_scope) {
                (SetupScope::Entitlement, SetupScope::Entitlement) => {}
                (
                    SetupScope::Asset { root: held_root },
                    SetupScope::Asset {
                        root: expected_root,
                    },
                ) => assert_eq!(held_root, expected_root),
                _ => panic!("a held setup scope is the received scope's kind"),
            }
            match (consumer.identity.identity, payload.identity.identity) {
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

    let canonical: &[u8] = b"pkg@1.0.0#1";
    let root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x44; 32]),
    });
    let generate = build_generate_declaration(Default::default());
    let deps = build_measure_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_measure_case(
        &deps,
        build_measure_case_params(Default::default()),
        build_measure_case_payload(canonical, &root, &generate, Default::default()),
    );

    // Assert
    assert!(result.is_ok());
    // try_new_holds_every_value_it_is_handed
}
