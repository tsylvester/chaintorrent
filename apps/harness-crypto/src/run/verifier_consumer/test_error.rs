#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::interface::{VerifierConsumer, VerifierConsumerReturn};
use super::mock::build_verifier_consumer;
use crate::generate::provides::{GenerateDeclaration, build_generate_declaration};
use crate::measure::provides::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, IMeasureCaseConsumer, MeasureErrorReturn,
    build_measure_case_deps, build_measure_case_params, build_measure_case_payload,
    run_measure_case,
};
use crate::verifier::provides::{
    CreateVerifierParamsOverrides, CreateVerifierReturn, CreateVerifierSuccessReturn,
    IVerifierAdapter, MockIVerifierAdapterFailureMode,
    MockIVerifierAdapterVerifyOnChainErrorReturn, VerifierConcrete, VerifyOnChainErrorReturn,
    build_create_verifier_deps, build_create_verifier_params, build_create_verifier_payload,
    create_verifier,
};
use chain::{
    ChainMemberIdentifier, IChainAdapter, LookupChainDeclarationDeps, LookupChainDeclarationParams,
    LookupChainDeclarationPayload, lookup_chain_declaration,
};
use chain_forms::{
    ChainFormsConcrete, LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use encoding::{
    EncodingConcrete, IDecoderAdapter, IEncoderAdapter, LookupEncodingDeclarationDeps,
    LookupEncodingDeclarationParams, LookupEncodingDeclarationPayload, lookup_encoding_declaration,
};
use envelope::IKeyAgreementAdapter;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, DeliveryRelation, IDeliveryProofAdapter,
    MintPurpose, TransferPurpose, build_delivery_context,
};

/// Contract: Refused → the refusal `measure` returns is the output whole,
///   neither converted nor summarized.
/// Arrange: `build_create_verifier_params` overriding `concrete` with
///   `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::RpcRefused)`.
/// Act:     `create_verifier`, once, inside the consumer.
/// Assert:  the output matches
///   `Ok(CreateVerifierSuccessReturn { output:
///   Err(MeasureErrorReturn::Verifier { relation: DeliveryRelation::Mint,
///   error: VerifyOnChainErrorReturn::Mock(
///   MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused) }) })`, the
///   pattern naming every field because `MeasureErrorReturn` omits `PartialEq`.
#[test]
fn consume_verifier_returns_measures_refusal_whole() {
    // Arrange
    struct CaseConsumer<'a> {
        generate: &'a GenerateDeclaration,
    }

    impl IMeasureCaseConsumer for CaseConsumer<'_> {
        type Output = CreateVerifierReturn<VerifierConsumerReturn>;

        fn consume_measure_case<P, E, C, K, A, D, V>(
            &self,
            _params: ConsumeMeasureCaseParams,
            payload: ConsumeMeasureCasePayload<'_, P, E, C, K, A, D, V>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            C: IChainAdapter,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
            V: IVerifierAdapter<DeliveryProof = D>,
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
            let consumer: VerifierConsumer<'_, P, K, A, D> = build_verifier_consumer(
                payload.pairing,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.random,
                build_delivery_context::<C::Forms, MintPurpose>(
                    DELIVERY_PURPOSE_MINT,
                    Default::default(),
                ),
                build_delivery_context::<C::Forms, TransferPurpose>(
                    DELIVERY_PURPOSE_TRANSFER,
                    Default::default(),
                ),
                payload.identity,
                Default::default(),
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
                build_create_verifier_params(CreateVerifierParamsOverrides {
                    concrete: Some(VerifierConcrete::Mock(
                        MockIVerifierAdapterFailureMode::RpcRefused,
                    )),
                    ..Default::default()
                }),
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
    let output = result.expect("the case composes").output;
    assert!(matches!(
        output,
        Ok(CreateVerifierSuccessReturn {
            output: Err(MeasureErrorReturn::Verifier {
                relation: DeliveryRelation::Mint,
                error: VerifyOnChainErrorReturn::Mock(
                    MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused
                ),
            }),
        })
    ));
    // consume_verifier_returns_measures_refusal_whole
}
