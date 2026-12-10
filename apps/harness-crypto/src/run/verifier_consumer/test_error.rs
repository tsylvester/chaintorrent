#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::interface::VerifierConsumerReturn;
use super::mock::build_verifier_consumer;
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{GenerateDeclaration, build_generate_declaration};
use crate::measure::provides::{
    ConsumeMeasureCaseParams, ConsumeMeasureCasePayload, IMeasureCaseConsumer, MeasureErrorReturn,
    MockIMeasureAdapterFailureMode, MockIMeasureAdapterOverrides, build_measure_case_deps,
    build_measure_case_params, build_measure_case_payload, build_mock_i_measure_adapter,
    run_measure_case,
};
use crate::verifier::provides::{
    CreateVerifierReturn, CreateVerifierSuccessReturn, IVerifierAdapter,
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
use hash_to_scalar::IHashToScalarAdapter;
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{
    DELIVERY_PURPOSE_MINT, DELIVERY_PURPOSE_TRANSFER, IDeliveryProofAdapter, MintPurpose,
    TransferPurpose, build_delivery_context,
};
use random::{FillBytesErrorReturn, IRandomSourceAdapter};

/// Contract: Refused → the refusal `measure` returns is the output whole,
///   neither converted nor summarized.
/// Arrange: `MockIMeasureAdapter` under
///   `MockIMeasureAdapterFailureMode::RandomSourceRefused`.
/// Act:     `create_verifier`, once, inside the consumer.
/// Assert:  the output matches
///   `Ok(CreateVerifierSuccessReturn { output:
///   Err(MeasureErrorReturn::RandomSource(
///   FillBytesErrorReturn::MockIRandomSourceAdapter)) })`.
#[test]
fn consume_verifier_returns_measures_refusal_whole() {
    // Arrange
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
            let measure_adapter = build_mock_i_measure_adapter(MockIMeasureAdapterOverrides {
                failure_mode: Some(MockIMeasureAdapterFailureMode::RandomSourceRefused),
            });
            let consumer = build_verifier_consumer(
                payload.pairing,
                payload.kem,
                payload.key_agreement,
                payload.delivery_proof,
                payload.random,
                &mint_adapter,
                &transfer_adapter,
                &measure_adapter,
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
    let output = result.expect("the case composes").output;
    assert!(matches!(
        output,
        Ok(CreateVerifierSuccessReturn {
            output: Err(MeasureErrorReturn::RandomSource(
                FillBytesErrorReturn::MockIRandomSourceAdapter,
            )),
        })
    ));
    // consume_verifier_returns_measures_refusal_whole
}
