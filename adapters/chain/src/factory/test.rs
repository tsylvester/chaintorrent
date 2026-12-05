#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::create_chain;
use super::interface::{
    BatchPageLimitParams, BatchPageLimitPayload, BatchPageLimitSuccessReturn,
    ChainIdentifierParams, ChainIdentifierPayload, ChainIdentifierSuccessReturn,
    ChainMemberIdentifier, ChainSelection, ConsumeChainParams, ConsumeChainPayload,
    CreateChainErrorReturn, CreateChainParams, CreateChainPayload, CreateChainReturn,
    EndpointParams, EndpointPayload, EndpointSuccessReturn, EntitlementContractParams,
    EntitlementContractPayload, EntitlementContractSuccessReturn, IChainAdapter, IChainConsumer,
    IChainForms,
};
use super::mock::{
    ChainEndpointOverrides, CreateChainDepsOverrides, CreateChainParamsOverrides,
    MOCK_I_CHAIN_ADAPTER_DECLARATION, build_chain_endpoint, build_create_chain_deps,
    build_create_chain_params,
};
use crate::admit_chain_composition::provides::{
    AdmitChainCompositionDeps, AdmitChainCompositionErrorReturn, AdmitChainCompositionFn,
    AdmitChainCompositionParams, AdmitChainCompositionPayload, AdmitChainCompositionReturn,
    ChainFormsIdentifierDisagreementOverrides, build_chain_forms_identifier_disagreement,
    mock_admit_chain_composition,
};
use crate::base::provides::{
    BaseChainSettingsOverrides, BaseChainTryNewErrorReturn, build_base_chain_settings,
};
use crate::lookup_chain_declaration::provides::{
    LookupChainDeclarationDeps, LookupChainDeclarationFn, LookupChainDeclarationParams,
    LookupChainDeclarationPayload, LookupChainDeclarationReturn,
    LookupChainDeclarationSuccessReturn, mock_lookup_chain_declaration,
};
use chain_forms::{
    ConsumeChainFormsParams, ConsumeChainFormsPayload, ConsumeCreateChainFormsCaseParams,
    ConsumeCreateChainFormsCasePayload, CreateChainFormsParamsOverrides, CreateChainFormsReturn,
    IChainFormsConsumer, ICreateChainFormsCaseConsumer, build_create_chain_forms_case_deps,
    build_create_chain_forms_case_params, build_create_chain_forms_case_payload,
    build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms, create_chain_forms_case,
};
use core::cell::Cell;
use encoding::{
    CanonicalFieldValue, ICanonicalField, IDecoderAdapter, IEncoderAdapter, ToFieldParams,
};

#[derive(Debug, PartialEq, Eq)]
pub struct ChainReading {
    pub endpoint: String,
    pub chain_identifier: CanonicalFieldValue,
    pub entitlement_contract: CanonicalFieldValue,
    pub limit: u64,
}

#[derive(Clone)]
struct FormsConsumer<C> {
    params: CreateChainParams,
    admit_chain_composition: AdmitChainCompositionFn,
    lookup_chain_declaration: LookupChainDeclarationFn,
    consumer: C,
}

impl<C: IChainConsumer + Clone> IChainFormsConsumer for FormsConsumer<C> {
    type Output = CreateChainReturn<C::Output>;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        create_chain::<F, _>(
            &build_create_chain_deps(
                self.admit_chain_composition,
                self.consumer.clone(),
                CreateChainDepsOverrides {
                    lookup_chain_declaration: Some(self.lookup_chain_declaration),
                },
            ),
            self.params.clone(),
            CreateChainPayload {
                forms: &payload.declaration,
            },
        )
    }
}

struct CaseConsumer<C> {
    consumer: FormsConsumer<C>,
}

impl<C: IChainConsumer + Clone> ICreateChainFormsCaseConsumer for CaseConsumer<C> {
    type Output = CreateChainFormsReturn<CreateChainReturn<C::Output>>;

    fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeCreateChainFormsCaseParams,
        payload: ConsumeCreateChainFormsCasePayload<'_, E>,
    ) -> Self::Output {
        create_chain_forms(
            &build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                Default::default(),
            ),
            build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                encoder: Some(payload.declaration.concrete),
                ..Default::default()
            }),
            build_create_chain_forms_payload(Default::default()),
        )
    }
}

/// Contract: `create_chain`, the mock selection admitted →
///   `Ok(CreateChainSuccessReturn { output })` whose output is the
///   `payload.declaration.identifier` the consumer read, the consumer called
///   once.
/// Arrange: params from `build_create_chain_params` at its defaults, the
///   mock selection; deps whose `lookup_chain_declaration` is a handle of the
///   production `LookupChainDeclarationFn` type returning
///   `MOCK_I_CHAIN_ADAPTER_DECLARATION`; a chain consumer that adds one to a
///   `Cell<u32>` it borrows and returns `payload.declaration.identifier`; the
///   case runner at its defaults.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  the case result and the inner result are `Ok`; the output equals
///   the independent literal `ChainMemberIdentifier::Mock` by `assert_eq!`;
///   the counter equals `1`.
#[test]
fn create_chain_hands_the_mock_concrete_to_the_consumer_exactly_once() {
    #[derive(Clone)]
    struct CountingConsumer<'a> {
        calls: &'a Cell<u32>,
    }

    impl IChainConsumer for CountingConsumer<'_> {
        type Output = ChainMemberIdentifier;

        fn consume_chain<K: IChainAdapter>(
            &self,
            _params: ConsumeChainParams,
            payload: ConsumeChainPayload<K>,
        ) -> Self::Output {
            self.calls.set(self.calls.get() + 1);
            payload.declaration.identifier
        }
    }

    fn lookup_mock_declaration(
        _deps: &LookupChainDeclarationDeps,
        _params: LookupChainDeclarationParams,
        _payload: LookupChainDeclarationPayload,
    ) -> LookupChainDeclarationReturn {
        Ok(LookupChainDeclarationSuccessReturn {
            declaration: MOCK_I_CHAIN_ADAPTER_DECLARATION,
        })
    }

    // Arrange
    let calls = Cell::new(0);
    let lookup_chain_declaration: LookupChainDeclarationFn = lookup_mock_declaration;
    let deps = build_create_chain_forms_case_deps(
        CaseConsumer {
            consumer: FormsConsumer {
                params: build_create_chain_params(Default::default()),
                admit_chain_composition: mock_admit_chain_composition,
                lookup_chain_declaration,
                consumer: CountingConsumer { calls: &calls },
            },
        },
        Default::default(),
    );
    let case_params = build_create_chain_forms_case_params(Default::default());
    let case_payload = build_create_chain_forms_case_payload(Default::default());

    // Act
    let result = create_chain_forms_case(&deps, case_params, case_payload);

    // Assert
    let output = result
        .expect("the encoding case admits the encoding concrete")
        .output
        .expect("the forms factory admits the mock forms concrete")
        .output
        .expect("the composition admission admits the mock selection")
        .output;
    assert_eq!(output, ChainMemberIdentifier::Mock);
    assert_eq!(calls.get(), 1);
}
// create_chain_hands_the_mock_concrete_to_the_consumer_exactly_once

/// Contract: `create_chain`, the `Base` selection → `Ok` whose output is the
///   endpoint text, the canonical chain identifier and entitlement contract,
///   and the limit of the concrete over the settings the selection carries.
/// Arrange: params whose selection is `ChainSelection::Base` over
///   `build_base_chain_settings` overriding `endpoint` with
///   `build_chain_endpoint` over the text `http://localhost:8545`, the chain
///   identifier `84532` big-endian, the entitlement-contract bytes each
///   `0xaa`, and `batch_page_limit` with `128`, values that differ from the
///   declared defaults; a chain consumer that returns `ChainReading` over the
///   `text` of `endpoint`, `chain_identifier` and `entitlement_contract` read
///   through `to_field`, and the `limit` of `batch_page_limit`.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  the output equals `ChainReading` holding the text
///   `http://localhost:8545`, the canonical chain identifier `84532`, the
///   canonical contract of forty `a` digits, and the limit `128`, each field
///   independently asserted by `assert_eq!`.
#[test]
fn create_chain_constructs_the_base_concrete_over_the_settings_the_selection_carries() {
    #[derive(Clone)]
    struct ReadingConsumer;

    impl IChainConsumer for ReadingConsumer {
        type Output = ChainReading;

        fn consume_chain<K: IChainAdapter>(
            &self,
            _params: ConsumeChainParams,
            payload: ConsumeChainPayload<K>,
        ) -> Self::Output {
            let Ok(EndpointSuccessReturn { endpoint }) =
                payload.adapter.endpoint(EndpointParams, EndpointPayload);
            let ChainIdentifierSuccessReturn { chain_identifier } = payload
                .adapter
                .chain_identifier(ChainIdentifierParams, ChainIdentifierPayload)
                .expect("the base chain identifier reads");
            let chain_identifier = ICanonicalField::to_field(ToFieldParams, &chain_identifier)
                .expect("the chain identifier form yields its field")
                .field;
            let EntitlementContractSuccessReturn {
                contract: entitlement_contract,
            } = payload
                .adapter
                .entitlement_contract(EntitlementContractParams, EntitlementContractPayload)
                .expect("the base entitlement contract reads");
            let entitlement_contract =
                ICanonicalField::to_field(ToFieldParams, &entitlement_contract)
                    .expect("the entitlement contract form yields its field")
                    .field;
            let Ok(BatchPageLimitSuccessReturn { limit }) = payload
                .adapter
                .batch_page_limit(BatchPageLimitParams, BatchPageLimitPayload);
            ChainReading {
                endpoint: endpoint.text,
                chain_identifier,
                entitlement_contract,
                limit,
            }
        }
    }

    // Arrange
    let deps = build_create_chain_forms_case_deps(
        CaseConsumer {
            consumer: FormsConsumer {
                params: build_create_chain_params(CreateChainParamsOverrides {
                    selection: Some(ChainSelection::Base {
                        settings: build_base_chain_settings(BaseChainSettingsOverrides {
                            endpoint: Some(build_chain_endpoint(ChainEndpointOverrides {
                                text: Some("http://localhost:8545".to_string()),
                            })),
                            chain_identifier: Some([
                                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                0, 0, 0, 0, 0, 0, 0, 1, 0x4a, 0x34,
                            ]),
                            entitlement_contract: Some([0xaa; 20]),
                            batch_page_limit: Some(128),
                            ..Default::default()
                        }),
                    }),
                }),
                admit_chain_composition: mock_admit_chain_composition,
                lookup_chain_declaration: mock_lookup_chain_declaration,
                consumer: ReadingConsumer,
            },
        },
        Default::default(),
    );
    let case_params = build_create_chain_forms_case_params(Default::default());
    let case_payload = build_create_chain_forms_case_payload(Default::default());

    // Act
    let result = create_chain_forms_case(&deps, case_params, case_payload);

    // Assert
    let output = result
        .expect("the encoding case admits the encoding concrete")
        .output
        .expect("the forms factory admits the mock forms concrete")
        .output
        .expect("the composition admission admits the base selection")
        .output;
    assert_eq!(output.endpoint, "http://localhost:8545".to_string());
    assert_eq!(
        output.chain_identifier,
        CanonicalFieldValue::Unsigned256([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            1, 0x4a, 0x34,
        ])
    );
    assert_eq!(
        output.entitlement_contract,
        CanonicalFieldValue::FixedBytes20([0xaa; 20])
    );
    assert_eq!(output.limit, 128);
}
// create_chain_constructs_the_base_concrete_over_the_settings_the_selection_carries

/// Contract: `create_chain`, the Base concrete refusing its endpoint text →
///   `Err(CreateChainErrorReturn::Base(BaseChainTryNewErrorReturn::Endpoint(error)))`,
///   the consumer not called.
/// Arrange: params whose selection is `ChainSelection::Base` over
///   `build_base_chain_settings` overriding `endpoint` with
///   `build_chain_endpoint` over the text `ftp://example.test`; a chain
///   consumer that adds one to a `Cell<u32>` and returns `()`.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  the error matches `CreateChainErrorReturn::Base(
///   BaseChainTryNewErrorReturn::Endpoint(error))` with the error's rendered
///   text containing `invalid URL scheme: ftp`; the counter equals `0`.
#[test]
fn create_chain_returns_a_base_constructor_refusal_whole_and_does_not_call_the_consumer() {
    #[derive(Clone)]
    struct CountingConsumer<'a> {
        calls: &'a Cell<u32>,
    }

    impl IChainConsumer for CountingConsumer<'_> {
        type Output = ();

        fn consume_chain<K: IChainAdapter>(
            &self,
            _params: ConsumeChainParams,
            _payload: ConsumeChainPayload<K>,
        ) -> Self::Output {
            self.calls.set(self.calls.get() + 1);
        }
    }

    // Arrange
    let calls = Cell::new(0);
    let deps = build_create_chain_forms_case_deps(
        CaseConsumer {
            consumer: FormsConsumer {
                params: build_create_chain_params(CreateChainParamsOverrides {
                    selection: Some(ChainSelection::Base {
                        settings: build_base_chain_settings(BaseChainSettingsOverrides {
                            endpoint: Some(build_chain_endpoint(ChainEndpointOverrides {
                                text: Some("ftp://example.test".to_string()),
                            })),
                            ..Default::default()
                        }),
                    }),
                }),
                admit_chain_composition: mock_admit_chain_composition,
                lookup_chain_declaration: mock_lookup_chain_declaration,
                consumer: CountingConsumer { calls: &calls },
            },
        },
        Default::default(),
    );
    let case_params = build_create_chain_forms_case_params(Default::default());
    let case_payload = build_create_chain_forms_case_payload(Default::default());

    // Act
    let result = create_chain_forms_case(&deps, case_params, case_payload);

    // Assert
    let inner = result
        .expect("the encoding case admits the encoding concrete")
        .output
        .expect("the forms factory admits the mock forms concrete")
        .output;
    let Err(CreateChainErrorReturn::Base(BaseChainTryNewErrorReturn::Endpoint(error))) = inner
    else {
        panic!("expected a Base endpoint transport refusal");
    };
    assert!(
        error.to_string().contains("invalid URL scheme: ftp"),
        "{error}"
    );
    assert_eq!(calls.get(), 0);
}
// create_chain_returns_a_base_constructor_refusal_whole_and_does_not_call_the_consumer

/// Contract: `create_chain`, the composition admission refusing →
///   `Err(CreateChainErrorReturn::Composition(error))` carrying the refusal
///   unchanged, nothing constructed and the consumer not called.
/// Arrange: params at their defaults; a block-declared handle of the
///   production type `AdmitChainCompositionFn` that returns
///   `Err(AdmitChainCompositionErrorReturn::Incompatible { forms:
///   build_chain_forms_identifier_disagreement(
///   ChainFormsIdentifierDisagreementOverrides::default()) })`; a chain
///   consumer that adds one to a `Cell<u32>` and returns `()`.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  the error matches `CreateChainErrorReturn::Composition(error)`
///   with `error` equal to the independently built refusal by `assert_eq!`;
///   the counter equals `0`.
#[test]
fn create_chain_returns_the_composition_refusal_whole_and_constructs_nothing() {
    #[derive(Clone)]
    struct CountingConsumer<'a> {
        calls: &'a Cell<u32>,
    }

    impl IChainConsumer for CountingConsumer<'_> {
        type Output = ();

        fn consume_chain<K: IChainAdapter>(
            &self,
            _params: ConsumeChainParams,
            _payload: ConsumeChainPayload<K>,
        ) -> Self::Output {
            self.calls.set(self.calls.get() + 1);
        }
    }

    fn refuse_composition(
        _deps: &AdmitChainCompositionDeps,
        _params: AdmitChainCompositionParams,
        _payload: AdmitChainCompositionPayload<'_>,
    ) -> AdmitChainCompositionReturn {
        Err(AdmitChainCompositionErrorReturn::Incompatible {
            forms: build_chain_forms_identifier_disagreement(
                ChainFormsIdentifierDisagreementOverrides::default(),
            ),
        })
    }

    // Arrange
    let calls = Cell::new(0);
    let deps = build_create_chain_forms_case_deps(
        CaseConsumer {
            consumer: FormsConsumer {
                params: build_create_chain_params(Default::default()),
                admit_chain_composition: refuse_composition,
                lookup_chain_declaration: mock_lookup_chain_declaration,
                consumer: CountingConsumer { calls: &calls },
            },
        },
        Default::default(),
    );
    let case_params = build_create_chain_forms_case_params(Default::default());
    let case_payload = build_create_chain_forms_case_payload(Default::default());

    // Act
    let result = create_chain_forms_case(&deps, case_params, case_payload);

    // Assert
    let inner = result
        .expect("the encoding case admits the encoding concrete")
        .output
        .expect("the forms factory admits the mock forms concrete")
        .output;
    let Err(CreateChainErrorReturn::Composition(error)) = inner else {
        panic!("expected a composition refusal");
    };
    assert_eq!(
        error,
        AdmitChainCompositionErrorReturn::Incompatible {
            forms: build_chain_forms_identifier_disagreement(
                ChainFormsIdentifierDisagreementOverrides::default(),
            ),
        }
    );
    assert_eq!(calls.get(), 0);
}
// create_chain_returns_the_composition_refusal_whole_and_constructs_nothing
