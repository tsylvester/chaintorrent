#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{
    ChainDeclarationOverrides, ChainMemberIdentifier, CreateChainDepsOverrides, CreateChainReturn,
    CreateChainSuccessReturn, LookupChainDeclarationFn,
    LookupChainDeclarationSuccessReturnOverrides, build_chain_declaration, build_create_chain_deps,
    build_create_chain_params, build_create_chain_payload,
    build_lookup_chain_declaration_success_return, create_chain, mock_admit_chain_composition,
};
use chain_forms::IChainForms;
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, FromFieldErrorReturn, IDecoderAdapter, IEncoderAdapter,
};
use envelope::{
    build_mock_i_create_key_agreement_adapter, build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::IHashToScalarAdapter;
use kem::{
    AdmitKemCompositionErrorReturn, CreateKemErrorReturn, IdentityScope, KemConcrete,
    MockICreateKemAdapterFailureMode, MockICreateKemAdapterOverrides,
    build_mock_i_create_kem_adapter,
};
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};
use proof::build_mock_i_create_delivery_proof_adapter;
use random::IRandomSourceAdapter;

use super::interface::{
    ChainConsumerErrorReturn, ChainConsumerReturn, ConsumeChainConsumerCaseParams,
    ConsumeChainConsumerCasePayload, IChainConsumerCaseConsumer,
};
use super::mock::{
    ChainConsumerConstructorParamsOverrides, build_chain_consumer, build_chain_consumer_case_deps,
    build_chain_consumer_case_params, build_chain_consumer_case_payload, run_chain_consumer_case,
};
use crate::config::provides::{
    AdmittedStatementsOverrides, AdmittedVerifier, CanonicalDeliveryContextOverrides,
    build_admitted_identities, build_admitted_statements, build_canonical_delivery_context,
};
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    build_mock_i_admit_generate_composition_adapter, build_mock_i_create_generate_adapter,
    build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::build_mock_i_measure_adapter;
use crate::run::provides::{
    AdmitContextsErrorReturn, DeliveryContextField, DeliveryProofConsumerErrorReturn,
    KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn, MockIAdmitContextsAdapterFailureMode,
    MockIAdmitContextsAdapterOverrides, build_mock_i_admit_contexts_adapter,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
};

#[test]
fn consume_chain_returns_the_mint_refusal_with_its_field_and_admits_nothing_after() {
    // Arrange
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
            let admit_contexts =
                build_mock_i_admit_contexts_adapter(MockIAdmitContextsAdapterOverrides {
                    failure_mode: Some(MockIAdmitContextsAdapterFailureMode::MintRefused),
                });
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                mint: Some(build_canonical_delivery_context(
                    CanonicalDeliveryContextOverrides {
                        source_entitlement: Some(CanonicalFieldValue::Unsigned64(1)),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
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
    let Ok(CreateChainSuccessReturn {
        output: Err(ChainConsumerErrorReturn::MintContext(error)),
    }) = result.expect("the case composes").output
    else {
        panic!("the mint context refusal is the output")
    };
    assert_eq!(
        error,
        AdmitContextsErrorReturn::Field {
            field: DeliveryContextField::SourceEntitlement,
            error: FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned256,
            },
        }
    );
    // consume_chain_returns_the_mint_refusal_with_its_field_and_admits_nothing_after
}

#[test]
fn consume_chain_returns_the_mint_refusal_when_both_contexts_are_refused() {
    // Arrange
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
            let admit_contexts =
                build_mock_i_admit_contexts_adapter(MockIAdmitContextsAdapterOverrides {
                    failure_mode: Some(MockIAdmitContextsAdapterFailureMode::MintRefused),
                });
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                mint: Some(build_canonical_delivery_context(
                    CanonicalDeliveryContextOverrides {
                        source_entitlement: Some(CanonicalFieldValue::Unsigned64(1)),
                        ..Default::default()
                    },
                )),
                transfer: Some(build_canonical_delivery_context(
                    CanonicalDeliveryContextOverrides {
                        old_interval: Some(CanonicalFieldValue::Unsigned256([0x43; 32])),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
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
    let Ok(CreateChainSuccessReturn {
        output: Err(ChainConsumerErrorReturn::MintContext(error)),
    }) = result.expect("the case composes").output
    else {
        panic!("the mint context refusal is the output")
    };
    assert_eq!(
        error,
        AdmitContextsErrorReturn::Field {
            field: DeliveryContextField::SourceEntitlement,
            error: FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned256,
            },
        }
    );
    // consume_chain_returns_the_mint_refusal_when_both_contexts_are_refused
}

#[test]
fn consume_chain_returns_the_transfer_refusal_with_its_field_after_the_mint_context_was_admitted() {
    // Arrange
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
            let admit_contexts =
                build_mock_i_admit_contexts_adapter(MockIAdmitContextsAdapterOverrides {
                    failure_mode: Some(MockIAdmitContextsAdapterFailureMode::TransferRefused),
                });
            let create_kem = build_mock_i_create_kem_adapter(Default::default());
            let admitted_statements = build_admitted_statements(AdmittedStatementsOverrides {
                transfer: Some(build_canonical_delivery_context(
                    CanonicalDeliveryContextOverrides {
                        old_interval: Some(CanonicalFieldValue::Unsigned256([0x43; 32])),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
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
    let Ok(CreateChainSuccessReturn {
        output: Err(ChainConsumerErrorReturn::TransferContext(error)),
    }) = result.expect("the case composes").output
    else {
        panic!("the transfer context refusal is the output")
    };
    assert_eq!(
        error,
        AdmitContextsErrorReturn::Field {
            field: DeliveryContextField::OldInterval,
            error: FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned64,
            },
        }
    );
    // consume_chain_returns_the_transfer_refusal_with_its_field_after_the_mint_context_was_admitted
}

#[test]
fn consume_chain_returns_the_kem_consumers_refusal_whole() {
    // Arrange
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
                    verifier: Some(AdmittedVerifier {
                        concrete: VerifierConcrete::Mock(
                            MockIVerifierAdapterFailureMode::RpcRefused,
                        ),
                        identifier: VerifierConcreteKind::Mock,
                    }),
                    deployment_record: Some(None),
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
    let Ok(CreateChainSuccessReturn {
        output:
            Err(ChainConsumerErrorReturn::KemConsumer(KemConsumerErrorReturn::KeyAgreementConsumer(
                KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
                    DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve },
                ),
            ))),
    }) = result.expect("the case composes").output
    else {
        panic!("the missing deployment-record refusal is the output")
    };
    assert_eq!(curve, PairingCurve::Bn254);
    // consume_chain_returns_the_kem_consumers_refusal_whole
}

#[test]
fn consume_chain_returns_the_kem_factorys_refusal_whole() {
    // Arrange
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
            let create_kem = build_mock_i_create_kem_adapter(MockICreateKemAdapterOverrides {
                failure_mode: Some(MockICreateKemAdapterFailureMode::Incompatible),
            });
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
                &build_create_chain_deps(
                    mock_admit_chain_composition,
                    consumer,
                    Default::default(),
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
    let Ok(CreateChainSuccessReturn {
        output: Err(ChainConsumerErrorReturn::Kem(error)),
    }) = result.expect("the case composes").output
    else {
        panic!("the kem factory refusal is the output")
    };
    assert_eq!(
        error,
        CreateKemErrorReturn::Composition(AdmitKemCompositionErrorReturn::Incompatible {
            concrete: KemConcrete::Mock,
            declared: &[],
            required: IdentityScope::Entitlement,
        })
    );
}
// consume_chain_returns_the_kem_factorys_refusal_whole
