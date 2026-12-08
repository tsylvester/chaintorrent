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
use pairing::{IPairingArithmetic, IPairingReference, PairingCurve};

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
use crate::run::provides::{
    AdmitContextsErrorReturn, DeliveryContextField, DeliveryProofConsumerErrorReturn,
    KemConsumerErrorReturn, KeyAgreementConsumerErrorReturn,
};
use crate::verifier::provides::{
    MockIVerifierAdapterFailureMode, VerifierConcrete, VerifierConcreteKind,
};

/// Contract: a mint canonical context holding a wrong-kind source entitlement →
///   `Err(ChainConsumerErrorReturn::MintContext(AdmitContextsErrorReturn::Field {
///   field: DeliveryContextField::SourceEntitlement, error }))` with `error` the
///   form's refusal, the transfer context not admitted, `create_kem` not called.
/// Arrange: statements built by `build_admitted_statements` over a mint context
///   from `build_canonical_delivery_context` with a source entitlement of a kind
///   the entitlement form does not declare, the transfer context valid.
/// Act:     `create_chain`, once.
/// Assert:  destructure `Ok(CreateChainSuccessReturn { output:
///   Err(ChainConsumerErrorReturn::MintContext(error)) })` and assert `error`
///   equals the source-entitlement field refusal by `assert_eq!` using literal
///   `CanonicalFieldKind` variants.
#[test]
fn consume_chain_returns_the_mint_refusal_with_its_field_and_admits_nothing_after() {
    // Arrange
    struct CaseConsumer;

    impl IChainConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainReturn<ChainConsumerReturn>;

        fn consume_chain_consumer_case<P, E, F>(
            &self,
            _params: ConsumeChainConsumerCaseParams,
            payload: ConsumeChainConsumerCasePayload<'_, P, E, F>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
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

/// Contract: a mint canonical context and a transfer canonical context each
///   holding a wrong-kind value → `Err(ChainConsumerErrorReturn::MintContext(…))`,
///   the transfer context not admitted.
/// Arrange: the mint context wrong in its source entitlement and the transfer
///   context wrong in its old interval.
/// Act:     `create_chain`, once.
/// Assert:  the output is the `MintContext` refusal, asserting the inner
///   `AdmitContextsErrorReturn` whole by `assert_eq!`, and no `TransferContext`
///   refusal.
#[test]
fn consume_chain_returns_the_mint_refusal_when_both_contexts_are_refused() {
    // Arrange
    struct CaseConsumer;

    impl IChainConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainReturn<ChainConsumerReturn>;

        fn consume_chain_consumer_case<P, E, F>(
            &self,
            _params: ConsumeChainConsumerCaseParams,
            payload: ConsumeChainConsumerCasePayload<'_, P, E, F>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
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

/// Contract: a valid mint context and a transfer canonical context holding a
///   wrong-kind old interval → `Err(ChainConsumerErrorReturn::TransferContext(
///   AdmitContextsErrorReturn::Field { field: DeliveryContextField::OldInterval,
///   error }))`, `create_kem` not called.
/// Arrange: a valid mint context and a transfer context whose old interval holds
///   a value of a kind the interval form does not declare.
/// Act:     `create_chain`, once.
/// Assert:  destructure `Ok(CreateChainSuccessReturn { output:
///   Err(ChainConsumerErrorReturn::TransferContext(error)) })` and assert `error`
///   equals the old-interval field refusal by `assert_eq!`.
#[test]
fn consume_chain_returns_the_transfer_refusal_with_its_field_after_the_mint_context_was_admitted() {
    // Arrange
    struct CaseConsumer;

    impl IChainConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainReturn<ChainConsumerReturn>;

        fn consume_chain_consumer_case<P, E, F>(
            &self,
            _params: ConsumeChainConsumerCaseParams,
            payload: ConsumeChainConsumerCasePayload<'_, P, E, F>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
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

/// Contract: a consumer with `deployment_record` `None` →
///   `Ok(CreateChainSuccessReturn { output: Err(ChainConsumerErrorReturn::KemConsumer(
///   KemConsumerErrorReturn::KeyAgreementConsumer(KeyAgreementConsumerErrorReturn::DeliveryProofConsumer(
///   DeliveryProofConsumerErrorReturn::MissingDeploymentRecord { curve })))) })`,
///   the refusal unchanged.
/// Arrange: `deployment_record` `Some(None)` with `verifier` under `RpcRefused`
///   and the `Base`-declaring chain lookup, every other value at defaults.
/// Act:     `create_chain`, once.
/// Assert:  destructure the nested missing-deployment-record refusal and assert
///   `curve` equals `PairingCurve::Bn254` by `assert_eq!`.
#[test]
fn consume_chain_returns_the_kem_consumers_refusal_whole() {
    // Arrange
    struct CaseConsumer;

    impl IChainConsumerCaseConsumer for CaseConsumer {
        type Output = CreateChainReturn<ChainConsumerReturn>;

        fn consume_chain_consumer_case<P, E, F>(
            &self,
            _params: ConsumeChainConsumerCaseParams,
            payload: ConsumeChainConsumerCasePayload<'_, P, E, F>,
        ) -> Self::Output
        where
            P: IPairingArithmetic + IPairingReference,
            E: IEncoderAdapter + IDecoderAdapter,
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
            let admitted_statements = build_admitted_statements(Default::default());
            let admitted_identities = build_admitted_identities(Default::default());
            let consumer = build_chain_consumer(
                payload.pairing,
                payload.hash_to_scalar,
                payload.encoder,
                payload.random,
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
