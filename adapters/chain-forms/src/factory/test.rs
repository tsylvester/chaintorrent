use super::interface::*;
use super::mock::*;
use super::{create_chain_forms, create_chain_forms_case};
use crate::admit_chain_forms_composition::provides::{
    AdmitChainFormsCompositionDeps, AdmitChainFormsCompositionErrorReturn,
    AdmitChainFormsCompositionParams, AdmitChainFormsCompositionPayload,
    AdmitChainFormsCompositionReturn, ChainFormsCompositionDisagreement,
    admit_chain_forms_composition,
};
use crate::factory::provides::{
    ChainFormsDeclaration, ChainFormsIdentifier, MOCK_I_CHAIN_FORMS_DECLARATION,
    build_chain_forms_declaration,
};
use crate::lookup_chain_forms_declaration::provides::{
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use encoding::{
    CreateEncodingParams, ENCODING_CONCRETES, EncodingIdentifier, IDecoderAdapter, IEncoderAdapter,
    lookup_encoding_declaration,
};

/// Contract: `create_chain_forms` over a deps whose `admit_chain_forms_composition`
///   handle returns `Err(AdmitChainFormsCompositionErrorReturn::Incompatible
///   { concrete, disagreements })` → `Err(CreateChainFormsErrorReturn::
///   Composition(error))` carrying the same error, with no declaration lookup,
///   no construction, and no consumer call beyond the admission handle.
/// Arrange: deps built with `admit_chain_forms_composition` overridden by a
///   function mock returning `Err` holding `Incompatible { concrete:
///   params.concrete, disagreements }` — a
///   `ChainFormsCompositionDisagreement::Forms`; params from
///   `build_create_chain_forms_params` at its defaults; the case consumer
///   returns `create_chain_forms`'s result whole.
/// Act:     `create_chain_forms` through `create_chain_forms_case`, whose
///   encoding level supplies the encoder and its declaration.
/// Assert:  the case result is `Ok` holding the `Err(CreateChainFormsErrorReturn
///   ::Composition(error))` `create_chain_forms` returned, `error` the error
///   the injected handle returned, by `assert_eq!`.
#[test]
fn a_composition_refusal_is_carried_whole_before_construction() {
    fn refuse_admit_chain_forms_composition(
        _deps: &AdmitChainFormsCompositionDeps,
        params: AdmitChainFormsCompositionParams,
        _payload: AdmitChainFormsCompositionPayload,
    ) -> AdmitChainFormsCompositionReturn {
        Err(AdmitChainFormsCompositionErrorReturn::Incompatible {
            concrete: params.concrete,
            disagreements: vec![ChainFormsCompositionDisagreement::Forms {
                declared: MOCK_I_CHAIN_FORMS_DECLARATION.identifier,
                required: params.required_forms,
            }],
        })
    }

    struct CaseConsumer {
        params: CreateChainFormsParams,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsDeclaration>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.encoder = payload.declaration.concrete;
            let deps: CreateChainFormsDeps<'_, MockIChainFormsConsumer, E> =
                build_create_chain_forms_deps(
                    MockIChainFormsConsumer,
                    payload.encoder,
                    CreateChainFormsDepsOverrides {
                        admit_chain_forms_composition: Some(refuse_admit_chain_forms_composition),
                        ..Default::default()
                    },
                );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    // Arrange
    let params: CreateChainFormsParams =
        build_create_chain_forms_params(CreateChainFormsParamsOverrides::default());
    let deps: CreateChainFormsCaseDeps<CaseConsumer> = build_create_chain_forms_case_deps(
        CaseConsumer { params },
        CreateChainFormsCaseDepsOverrides,
    );
    let case_params: CreateChainFormsCaseParams =
        build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides::default());
    let case_payload: CreateChainFormsCasePayload =
        build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

    // Act
    let function: CreateChainFormsCaseFn<CaseConsumer> = create_chain_forms_case;
    let result: CreateChainFormsCaseReturn<CreateChainFormsReturn<ChainFormsDeclaration>> =
        function(&deps, case_params, case_payload);

    // Assert
    let expected: AdmitChainFormsCompositionErrorReturn =
        AdmitChainFormsCompositionErrorReturn::Incompatible {
            concrete: params.concrete,
            disagreements: vec![ChainFormsCompositionDisagreement::Forms {
                declared: MOCK_I_CHAIN_FORMS_DECLARATION.identifier,
                required: params.identifier,
            }],
        };
    assert_eq!(
        result.map(|success| success.output.err()),
        Ok(Some(CreateChainFormsErrorReturn::Composition(expected)))
    );
}
// a_composition_refusal_is_carried_whole_before_construction

/// Contract: `create_chain_forms` over a deps whose
///   `lookup_chain_forms_declaration` returns a declaration built for
///   `params.concrete` → `Ok` whose `output` is that declaration, the
///   `MockIChainFormsConsumer` returning `payload.declaration`, proving the
///   declaration reaches the consumer through the payload rather than a generic
///   or trait constant.
/// Arrange: deps built with `lookup_chain_forms_declaration` overridden by a
///   handle whose declaration `build_chain_forms_declaration` builds differs by
///   `concrete`, `admit_chain_forms_composition` at its mock default returning
///   `Ok`; params overriding `concrete` with `ChainFormsConcrete::Evm` and
///   separately at the `Mock` default.
/// Act:     `create_chain_forms` through `create_chain_forms_case` over each
///   member.
/// Assert:  each case result is `Ok` holding `Ok(CreateChainFormsSuccessReturn
///   { output })`, `output` the declaration the injected lookup returned for
///   that member, by `assert_eq!`.
#[test]
fn the_consumer_receives_the_declaration_the_lookup_returned_for_the_selected_member() {
    struct CaseConsumer {
        params: CreateChainFormsParams,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsDeclaration>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.encoder = payload.declaration.concrete;
            let deps: CreateChainFormsDeps<'_, MockIChainFormsConsumer, E> =
                build_create_chain_forms_deps(
                    MockIChainFormsConsumer,
                    payload.encoder,
                    CreateChainFormsDepsOverrides {
                        lookup_chain_forms_declaration: Some(
                            |_: &LookupChainFormsDeclarationDeps,
                             params: LookupChainFormsDeclarationParams,
                             _: LookupChainFormsDeclarationPayload| {
                                let Ok(mut looked_up) = lookup_chain_forms_declaration(
                                    &LookupChainFormsDeclarationDeps,
                                    params,
                                    LookupChainFormsDeclarationPayload,
                                );
                                looked_up.declaration =
                                    build_chain_forms_declaration(ChainFormsDeclarationOverrides {
                                        concrete: Some(params.concrete),
                                        ..Default::default()
                                    });
                                Ok(looked_up)
                            },
                        ),
                        ..Default::default()
                    },
                );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    for params_overrides in [
        CreateChainFormsParamsOverrides {
            concrete: Some(ChainFormsConcrete::Evm),
            ..Default::default()
        },
        CreateChainFormsParamsOverrides::default(),
    ] {
        // Arrange
        let params: CreateChainFormsParams = build_create_chain_forms_params(params_overrides);
        let deps: CreateChainFormsCaseDeps<CaseConsumer> = build_create_chain_forms_case_deps(
            CaseConsumer { params },
            CreateChainFormsCaseDepsOverrides,
        );
        let case_params: CreateChainFormsCaseParams =
            build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides::default());
        let case_payload: CreateChainFormsCasePayload =
            build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

        // Act
        let function: CreateChainFormsCaseFn<CaseConsumer> = create_chain_forms_case;
        let result: CreateChainFormsCaseReturn<CreateChainFormsReturn<ChainFormsDeclaration>> =
            function(&deps, case_params, case_payload);

        // Assert
        let expected_declaration: ChainFormsDeclaration =
            build_chain_forms_declaration(ChainFormsDeclarationOverrides {
                concrete: Some(params.concrete),
                ..Default::default()
            });
        assert_eq!(
            result.map(|success| success.output.map(|inner| inner.output)),
            Ok(Ok(expected_declaration))
        );
    }
}
// the_consumer_receives_the_declaration_the_lookup_returned_for_the_selected_member

/// Contract: `create_chain_forms_case` whose case consumer runs
///   `create_chain_forms` with `concrete` `Evm`, `identifier`
///   `ChainFormsIdentifier::EvmV1`, and `encoder` set from
///   `ConsumeCreateChainFormsCasePayload.declaration.concrete` → the case
///   result is `Ok` and the output it holds is an `Ok`.
/// Arrange: the block's case consumer over params from
///   `build_create_chain_forms_params` overriding `concrete` with
///   `ChainFormsConcrete::Evm` and `identifier` with
///   `ChainFormsIdentifier::EvmV1`, `encoder` assigned from the payload's
///   `declaration.concrete`; case params from
///   `build_create_chain_forms_case_params` overriding `encoding` with a
///   `CreateEncodingParams` selecting each member of `ENCODING_CONCRETES` whose
///   looked-up declaration carries `EncodingIdentifier::EthereumAbiV1`; the
///   `Evm` selection over those encoders is the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)` over
///   each qualifying encoder member.
/// Assert:  each case result is `Ok`, and the output it holds is an `Ok`, by
///   `assert_eq!`.
#[test]
fn create_chain_forms_admits_and_constructs_the_evm_forms_through_the_case() {
    struct CaseConsumer {
        params: CreateChainFormsParams,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsDeclaration>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.encoder = payload.declaration.concrete;
            let deps: CreateChainFormsDeps<'_, MockIChainFormsConsumer, E> =
                build_create_chain_forms_deps(
                    MockIChainFormsConsumer,
                    payload.encoder,
                    CreateChainFormsDepsOverrides {
                        lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                        admit_chain_forms_composition: Some(admit_chain_forms_composition),
                        ..Default::default()
                    },
                );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    for &encoder in ENCODING_CONCRETES {
        let Ok(encoder_looked_up) = lookup_encoding_declaration(
            &encoding::LookupEncodingDeclarationDeps,
            encoding::LookupEncodingDeclarationParams { concrete: encoder },
            encoding::LookupEncodingDeclarationPayload,
        );
        if encoder_looked_up.declaration.identifier != EncodingIdentifier::EthereumAbiV1 {
            continue;
        }

        // Arrange
        let params: CreateChainFormsParams =
            build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                concrete: Some(ChainFormsConcrete::Evm),
                identifier: Some(ChainFormsIdentifier::EvmV1),
                ..Default::default()
            });
        let deps: CreateChainFormsCaseDeps<CaseConsumer> = build_create_chain_forms_case_deps(
            CaseConsumer { params },
            CreateChainFormsCaseDepsOverrides,
        );
        let case_params: CreateChainFormsCaseParams =
            build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
                encoding: Some(CreateEncodingParams { selection: encoder }),
            });
        let case_payload: CreateChainFormsCasePayload =
            build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

        // Act
        let function: CreateChainFormsCaseFn<CaseConsumer> = create_chain_forms_case;
        let result: CreateChainFormsCaseReturn<CreateChainFormsReturn<ChainFormsDeclaration>> =
            function(&deps, case_params, case_payload);

        // Assert
        assert_eq!(result.map(|success| success.output.is_ok()), Ok(true));
    }
}
// create_chain_forms_admits_and_constructs_the_evm_forms_through_the_case

/// Contract: `create_chain_forms_case` whose case consumer runs
///   `create_chain_forms` with `concrete` `Mock`, `identifier`
///   `MOCK_I_CHAIN_FORMS_DECLARATION.identifier`, and `encoder` from the
///   payload's `declaration.concrete` → the case result is `Ok` and the output
///   it holds is an `Ok`.
/// Arrange: the block's case consumer over params from
///   `build_create_chain_forms_params` at its defaults; case params from
///   `build_create_chain_forms_case_params` at its defaults, which select the
///   mock encoding member, whose declaration's `concrete` the case consumer
///   passes as `encoder`; the `Mock` selection is the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  the case result is `Ok`, and the output it holds is an `Ok`, by
///   `assert_eq!`.
#[test]
fn create_chain_forms_admits_and_constructs_the_mock_concrete_through_the_case() {
    struct CaseConsumer {
        params: CreateChainFormsParams,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<ChainFormsDeclaration>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.encoder = payload.declaration.concrete;
            let deps: CreateChainFormsDeps<'_, MockIChainFormsConsumer, E> =
                build_create_chain_forms_deps(
                    MockIChainFormsConsumer,
                    payload.encoder,
                    CreateChainFormsDepsOverrides {
                        lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                        admit_chain_forms_composition: Some(admit_chain_forms_composition),
                        ..Default::default()
                    },
                );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    // Arrange
    let params: CreateChainFormsParams =
        build_create_chain_forms_params(CreateChainFormsParamsOverrides::default());
    let deps: CreateChainFormsCaseDeps<CaseConsumer> = build_create_chain_forms_case_deps(
        CaseConsumer { params },
        CreateChainFormsCaseDepsOverrides,
    );
    let case_params: CreateChainFormsCaseParams =
        build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides::default());
    let case_payload: CreateChainFormsCasePayload =
        build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

    // Act
    let function: CreateChainFormsCaseFn<CaseConsumer> = create_chain_forms_case;
    let result: CreateChainFormsCaseReturn<CreateChainFormsReturn<ChainFormsDeclaration>> =
        function(&deps, case_params, case_payload);

    // Assert
    assert_eq!(result.map(|success| success.output.is_ok()), Ok(true));
}
// create_chain_forms_admits_and_constructs_the_mock_concrete_through_the_case
