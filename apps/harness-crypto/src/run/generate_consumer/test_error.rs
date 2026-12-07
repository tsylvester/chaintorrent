#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain_forms::IChainForms;
use encoding::{IDecoderAdapter, IEncoderAdapter};
use envelope::IKeyAgreementAdapter;
use hashing::{Root, RootConstructorParamsOverrides, build_root};
use kem::ICredentialKemAdapter;
use pairing::{IPairingArithmetic, IPairingReference};
use proof::{IDeliveryProofAdapter, MintPurpose, TransferPurpose, build_delivery_context};

use super::interface::{GenerateConsumer, GenerateConsumerReturn};
use super::mock::build_generate_consumer;
use crate::generate::provides::{
    ConsumeCreateGenerateCaseParams, ConsumeCreateGenerateCasePayload,
    CreateGenerateParamsOverrides, CreateGenerateReturn, EmitErrorReturn, GenerateSelection,
    ICreateGenerateCaseConsumer, MockIGenerateAdapterEmitErrorReturn,
    MockIGenerateAdapterFailureMode, build_create_generate_case_deps,
    build_create_generate_case_params, build_create_generate_case_payload,
    build_create_generate_deps, build_create_generate_params, build_create_generate_payload,
    create_generate, run_create_generate_case,
};

/// Contract: Refused → the refusal `emit` returns is the output whole, neither
///   converted nor summarized.
/// Arrange: `build_create_generate_params` overriding `concrete` with
///   `GenerateSelection::Mock(MockIGenerateAdapterFailureMode::WriteRefused)`
///   against the counterfactual
///   `GenerateSelection::Mock(MockIGenerateAdapterFailureMode::NoFailure)`
///   success selection.
/// Act:     `create_generate`, once, inside the consumer.
/// Assert:  the output matches
///   `Err(EmitErrorReturn::Mock(MockIGenerateAdapterEmitErrorReturn::WriteRefused))`,
///   the pattern naming every field because `EmitErrorReturn` omits `PartialEq`.
#[test]
fn consume_generate_returns_the_concretes_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl ICreateGenerateCaseConsumer for CaseConsumer {
        type Output = CreateGenerateReturn<GenerateConsumerReturn>;

        fn consume_create_generate_case<P, E, F, K, A, D>(
            &self,
            _params: ConsumeCreateGenerateCaseParams,
            payload: ConsumeCreateGenerateCasePayload<'_, P, E, K, A, D>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
            D: IDeliveryProofAdapter<Pairing = P, Forms = F>,
        {
            let proof_identity = payload.identities[0];
            let consumer: GenerateConsumer<'_, F> = build_generate_consumer(
                build_delivery_context::<F, MintPurpose>(MintPurpose::Mint, Default::default()),
                build_delivery_context::<F, TransferPurpose>(
                    TransferPurpose::Transfer,
                    Default::default(),
                ),
                payload.identities,
                proof_identity,
                Default::default(),
            );
            create_generate(
                &build_create_generate_deps(
                    payload.pairing,
                    payload.pairing_declaration.concrete,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.encoding_declaration.concrete,
                    payload.random,
                    payload.kem,
                    payload.kem_declaration.concrete,
                    payload.key_agreement,
                    payload.key_agreement_declaration.concrete,
                    payload.delivery_proof,
                    payload.proof_declaration.concrete,
                    payload.chain_forms_declaration.concrete,
                    consumer,
                    Default::default(),
                ),
                build_create_generate_params(CreateGenerateParamsOverrides {
                    concrete: Some(GenerateSelection::Mock(
                        MockIGenerateAdapterFailureMode::WriteRefused,
                    )),
                    ..Default::default()
                }),
                build_create_generate_payload(Default::default()),
            )
        }
    }

    let canonicals: [&[u8]; 2] = [b"example-package@1.0.0", b"example-package@2.0.0"];
    let root_default = build_root(Default::default());
    let root_marked = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x11; 32]),
    });
    let roots: [&Root; 2] = [&root_default, &root_marked];
    let deps = build_create_generate_case_deps(CaseConsumer, Default::default());

    // Act
    let result = run_create_generate_case(
        &deps,
        build_create_generate_case_params(Default::default()),
        build_create_generate_case_payload(&canonicals, &roots, Default::default()),
    );

    // Assert
    let output = result
        .expect("the case composes")
        .output
        .expect("the factory admits the mock concrete and runs the consumer")
        .output;
    assert!(matches!(
        output,
        Err(EmitErrorReturn::Mock(
            MockIGenerateAdapterEmitErrorReturn::WriteRefused
        ))
    ));
    // consume_generate_returns_the_concretes_refusal_whole
}
