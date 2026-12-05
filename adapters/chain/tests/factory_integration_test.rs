#![cfg(feature = "mocks")]

use chain::{
    ADMIT_CHAIN_SELECTION_DEPS, AdmitChainCompositionFn, AdmitChainSelectionParamsOverrides,
    BatchPageLimitParams, BatchPageLimitPayload, BatchPageLimitSuccessReturn, ChainDeclaration,
    ChainIdentifierParams, ChainIdentifierPayload, ChainIdentifierSuccessReturn,
    ChainMemberIdentifier, ChainSelection, ConsumeChainParams, ConsumeChainPayload,
    CreateChainDepsOverrides, CreateChainParams, CreateChainParamsOverrides, CreateChainPayload,
    CreateChainReturn, CurrentReferenceAtErrorReturn, CurrentReferenceAtParams,
    CurrentReferenceAtPayload, CurrentReferenceAtReturn, DECLARED_CHAIN_MEMBERS, EndpointParams,
    EndpointPayload, EndpointSuccessReturn, EntitlementContractParams, EntitlementContractPayload,
    EntitlementContractSuccessReturn, IChainAdapter, IChainConsumer, LookupChainDeclarationDeps,
    LookupChainDeclarationParams, LookupChainDeclarationPayload,
    MockIChainAdapterCurrentReferenceAtErrorReturn, MockIChainAdapterFailureMode, SettlementTier,
    admit_chain_selection, build_admit_chain_selection_params, build_chain_selection,
    build_create_chain_deps, build_create_chain_params, create_chain, lookup_chain_declaration,
    mock_admit_chain_composition,
};
use chain_forms::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ChainFormsIdentifier, ConsumeChainFormsParams,
    ConsumeChainFormsPayload, ConsumeCreateChainFormsCaseParams,
    ConsumeCreateChainFormsCasePayload, CreateChainFormsParamsOverrides, CreateChainFormsReturn,
    IChainForms, IChainFormsConsumer, ICreateChainFormsCaseConsumer, build_chain_forms_concrete,
    build_create_chain_forms_case_deps, build_create_chain_forms_case_params,
    build_create_chain_forms_case_payload, build_create_chain_forms_deps,
    build_create_chain_forms_params, build_create_chain_forms_payload, create_chain_forms,
    create_chain_forms_case,
};
use encoding::{
    CanonicalFieldValue, CreateEncodingParams, ENCODING_CONCRETES, EncodingConcrete,
    EncodingDeclaration, EncodingIdentifier, ICanonicalField, IDecoderAdapter, IEncoderAdapter,
    LookupEncodingDeclarationDeps, LookupEncodingDeclarationParams,
    LookupEncodingDeclarationPayload, ToFieldParamsOverrides, build_encoding_concrete,
    build_to_field_params, lookup_encoding_declaration,
};
use serde_json::json;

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
                    lookup_chain_declaration: Some(lookup_chain_declaration),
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
    forms_concrete: ChainFormsConcrete,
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
                concrete: Some(build_chain_forms_concrete(
                    self.forms_concrete,
                    Default::default(),
                )),
                encoder: Some(build_encoding_concrete(
                    payload.declaration.concrete,
                    Default::default(),
                )),
                ..Default::default()
            }),
            build_create_chain_forms_payload(Default::default()),
        )
    }
}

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
        let chain_identifier = match payload
            .adapter
            .chain_identifier(ChainIdentifierParams, ChainIdentifierPayload)
        {
            Ok(ChainIdentifierSuccessReturn { chain_identifier }) => {
                match ICanonicalField::to_field(
                    build_to_field_params(ToFieldParamsOverrides),
                    &chain_identifier,
                ) {
                    Ok(success) => success.field,
                    Err(error) => match error {},
                }
            }
            Err(_) => CanonicalFieldValue::Unsigned256([0xff; 32]),
        };
        let entitlement_contract = match payload
            .adapter
            .entitlement_contract(EntitlementContractParams, EntitlementContractPayload)
        {
            Ok(EntitlementContractSuccessReturn { contract }) => {
                match ICanonicalField::to_field(
                    build_to_field_params(ToFieldParamsOverrides),
                    &contract,
                ) {
                    Ok(success) => success.field,
                    Err(error) => match error {},
                }
            }
            Err(_) => CanonicalFieldValue::FixedBytes20([0xff; 20]),
        };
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

fn declared_abi_encodings() -> Vec<CreateEncodingParams> {
    ENCODING_CONCRETES
        .iter()
        .copied()
        .filter_map(|concrete: EncodingConcrete| {
            let Ok(looked_up) = lookup_encoding_declaration(
                &LookupEncodingDeclarationDeps,
                LookupEncodingDeclarationParams { concrete },
                LookupEncodingDeclarationPayload,
            );
            let declaration: EncodingDeclaration = looked_up.declaration;
            if declaration.identifier == EncodingIdentifier::EthereumAbiV1 {
                Some(CreateEncodingParams {
                    selection: build_encoding_concrete(concrete, Default::default()),
                })
            } else {
                None
            }
        })
        .collect()
}

/// Contract: own entry `every_declared_member_is_constructed_under_the_declaration_it_owns`.
/// Arrange: each member of `DECLARED_CHAIN_MEMBERS` and the mock member, the
///   selection from `build_chain_selection`; a chain consumer that returns
///   `payload.declaration`; the run over each concrete of `CHAIN_FORMS_CONCRETES`
///   with each encoding declaring `EncodingIdentifier::EthereumAbiV1`.
/// Act:     `create_chain_forms_case`.
/// Assert:  each result is `Ok`, the declaration's `identifier` equals the
///   identifier of the member the iteration selected, and its `forms_identifier`
///   equals `ChainFormsIdentifier::EvmV1`, each independently asserted.
/// Boundary: the public `create_chain` over the real forms concrete.
/// Mocked:  the composition admission, `mock_admit_chain_composition` the handle.
#[test]
fn create_chain_hands_each_declared_member_to_the_consumer_under_its_declaration_for_an_outside_caller()
 {
    #[derive(Clone)]
    struct DeclaringConsumer;

    impl IChainConsumer for DeclaringConsumer {
        type Output = ChainDeclaration;

        fn consume_chain<K: IChainAdapter>(
            &self,
            _params: ConsumeChainParams,
            payload: ConsumeChainPayload<K>,
        ) -> Self::Output {
            payload.declaration
        }
    }

    for identifier in DECLARED_CHAIN_MEMBERS
        .iter()
        .copied()
        .chain(core::iter::once(ChainMemberIdentifier::Mock))
    {
        for forms_concrete in CHAIN_FORMS_CONCRETES.iter().copied() {
            // Arrange
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    forms_concrete,
                    consumer: FormsConsumer {
                        params: build_create_chain_params(CreateChainParamsOverrides {
                            selection: Some(build_chain_selection(identifier, Default::default())),
                        }),
                        admit_chain_composition: mock_admit_chain_composition,
                        consumer: DeclaringConsumer,
                    },
                },
                Default::default(),
            );
            for encoding in declared_abi_encodings() {
                let case_params = build_create_chain_forms_case_params(
                    chain_forms::CreateChainFormsCaseParamsOverrides {
                        encoding: Some(encoding),
                    },
                );
                let case_payload = build_create_chain_forms_case_payload(Default::default());

                // Act
                let result = create_chain_forms_case(&deps, case_params, case_payload);

                // Assert
                assert!(result.is_ok());
                let declaration = result
                    .ok()
                    .and_then(|success| success.output.ok())
                    .and_then(|success| success.output.ok())
                    .map(|success| success.output);
                let Ok(looked_up) = lookup_chain_declaration(
                    &LookupChainDeclarationDeps,
                    LookupChainDeclarationParams { identifier },
                    LookupChainDeclarationPayload,
                );
                assert!(declaration.is_some());
                if let Some(declaration) = declaration {
                    assert_eq!(declaration, looked_up.declaration);
                    assert_eq!(declaration.identifier, identifier);
                    assert_eq!(declaration.forms_identifier, ChainFormsIdentifier::EvmV1);
                }
            }
        }
    }
}
// create_chain_hands_each_declared_member_to_the_consumer_under_its_declaration_for_an_outside_caller

/// Contract: carried entry `the_declared_settings_are_admitted_through_the_real_constructors`,
///   as observed from outside.
/// Arrange: the public `admit_chain_selection` with `&ADMIT_CHAIN_SELECTION_DEPS`
///   over `ChainMemberIdentifier::Base` and `serde_json::json!({})`; a chain
///   consumer that returns `ChainReading` over the endpoint text, canonical
///   chain identifier and entitlement contract, and page limit.
/// Act:     `create_chain_forms_case`.
/// Assert:  the output equals `ChainReading` holding the declared defaults as
///   independent literals asserted by `assert_eq!`.
/// Boundary: the public `admit_chain_selection` and `create_chain`.
/// Mocked:  the composition admission, `mock_admit_chain_composition` the handle.
#[test]
fn create_chain_constructs_over_the_declared_defaults_the_selection_admission_returns_for_an_outside_caller()
 {
    // Arrange
    let admitted = admit_chain_selection(
        &ADMIT_CHAIN_SELECTION_DEPS,
        build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
            identifier: Some(ChainMemberIdentifier::Base),
        }),
        json!({}),
    );
    assert!(admitted.is_ok());
    let selection = admitted.ok().map(|success| success.selection);
    for forms_concrete in CHAIN_FORMS_CONCRETES.iter().copied() {
        let deps = build_create_chain_forms_case_deps(
            CaseConsumer {
                forms_concrete,
                consumer: FormsConsumer {
                    params: build_create_chain_params(CreateChainParamsOverrides {
                        selection: selection.clone(),
                    }),
                    admit_chain_composition: mock_admit_chain_composition,
                    consumer: ReadingConsumer,
                },
            },
            Default::default(),
        );
        for encoding in declared_abi_encodings() {
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(encoding),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(Default::default());

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok());
            let reading = result
                .ok()
                .and_then(|success| success.output.ok())
                .and_then(|success| success.output.ok())
                .map(|success| success.output);
            assert!(reading.is_some());
            if let Some(reading) = reading {
                assert_eq!(reading.endpoint, "https://mainnet.base.org".to_string());
                assert_eq!(
                    reading.chain_identifier,
                    CanonicalFieldValue::Unsigned256([
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0x21, 0x05,
                    ])
                );
                assert_eq!(
                    reading.entitlement_contract,
                    CanonicalFieldValue::FixedBytes20([0; 20])
                );
                assert_eq!(reading.limit, 64);
            }
        }
    }
}
// create_chain_constructs_over_the_declared_defaults_the_selection_admission_returns_for_an_outside_caller

/// Contract: own entry `a_value_the_selection_admission_returned_reaches_the_chain_the_factory_constructs`.
/// Arrange: the public `admit_chain_selection` with `&ADMIT_CHAIN_SELECTION_DEPS`
///   over `ChainMemberIdentifier::Base` and the document supplying endpoint
///   `http://localhost:8545`, chain identifier `84532`, entitlement-contract
///   bytes each `0xaa`, and limit `128`; the same consumer.
/// Act:     `create_chain_forms_case`.
/// Assert:  the output equals `ChainReading` holding the supplied values, each
///   independently asserted by `assert_eq!`.
/// Boundary: the public `admit_chain_selection` and `create_chain`.
/// Mocked:  the composition admission, `mock_admit_chain_composition` the handle.
#[test]
fn create_chain_constructs_over_the_value_the_selection_admission_returns_for_an_outside_caller() {
    // Arrange
    let admitted = admit_chain_selection(
        &ADMIT_CHAIN_SELECTION_DEPS,
        build_admit_chain_selection_params(AdmitChainSelectionParamsOverrides {
            identifier: Some(ChainMemberIdentifier::Base),
        }),
        json!({
            "endpoint": "http://localhost:8545",
            "chain_identifier": "84532",
            "entitlement_contract": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "batch_page_limit": "128"
        }),
    );
    assert!(admitted.is_ok());
    let selection = admitted.ok().map(|success| success.selection);
    for forms_concrete in CHAIN_FORMS_CONCRETES.iter().copied() {
        let deps = build_create_chain_forms_case_deps(
            CaseConsumer {
                forms_concrete,
                consumer: FormsConsumer {
                    params: build_create_chain_params(CreateChainParamsOverrides {
                        selection: selection.clone(),
                    }),
                    admit_chain_composition: mock_admit_chain_composition,
                    consumer: ReadingConsumer,
                },
            },
            Default::default(),
        );
        for encoding in declared_abi_encodings() {
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(encoding),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(Default::default());

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok());
            let reading = result
                .ok()
                .and_then(|success| success.output.ok())
                .and_then(|success| success.output.ok())
                .map(|success| success.output);
            assert!(reading.is_some());
            if let Some(reading) = reading {
                assert_eq!(reading.endpoint, "http://localhost:8545".to_string());
                assert_eq!(
                    reading.chain_identifier,
                    CanonicalFieldValue::Unsigned256([
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 1, 0x4a, 0x34,
                    ])
                );
                assert_eq!(
                    reading.entitlement_contract,
                    CanonicalFieldValue::FixedBytes20([0xaa; 20])
                );
                assert_eq!(reading.limit, 128);
            }
        }
    }
}
// create_chain_constructs_over_the_value_the_selection_admission_returns_for_an_outside_caller

/// Contract: own entry `the_failure_mode_a_mock_selection_names_is_the_failure_mode_of_the_chain_constructed`.
/// Arrange: `ChainSelection::Mock { failure_mode }` for `NoFailure` and
///   `TransportRefused`; a chain consumer that returns the result of
///   `current_reference_at` for `SettlementTier::Soft`.
/// Act:     `create_chain_forms_case`.
/// Assert:  under `NoFailure` an `Ok` whose reference's `ordinal` equals `30`;
///   under `TransportRefused` the output's outer variant matches
///   `CurrentReferenceAtErrorReturn::Mock` and the complete mock error equals
///   `MockIChainAdapterCurrentReferenceAtErrorReturn::TransportRefused` by
///   `assert_eq!`.
/// Boundary: the public `create_chain`.
/// Mocked:  the composition admission, `mock_admit_chain_composition` the handle,
///   the mock member the family's own mock concrete.
#[test]
fn create_chain_runs_the_mock_concrete_under_the_failure_mode_the_selection_names_for_an_outside_caller()
 {
    #[derive(Clone)]
    struct ReferencingConsumer;

    impl IChainConsumer for ReferencingConsumer {
        type Output = CurrentReferenceAtReturn;

        fn consume_chain<K: IChainAdapter>(
            &self,
            _params: ConsumeChainParams,
            payload: ConsumeChainPayload<K>,
        ) -> Self::Output {
            payload.adapter.current_reference_at(
                CurrentReferenceAtParams {
                    tier: SettlementTier::Soft,
                },
                CurrentReferenceAtPayload,
            )
        }
    }

    for failure_mode in [
        MockIChainAdapterFailureMode::NoFailure,
        MockIChainAdapterFailureMode::TransportRefused,
    ] {
        for forms_concrete in CHAIN_FORMS_CONCRETES.iter().copied() {
            // Arrange
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    forms_concrete,
                    consumer: FormsConsumer {
                        params: build_create_chain_params(CreateChainParamsOverrides {
                            selection: Some(ChainSelection::Mock { failure_mode }),
                        }),
                        admit_chain_composition: mock_admit_chain_composition,
                        consumer: ReferencingConsumer,
                    },
                },
                Default::default(),
            );
            for encoding in declared_abi_encodings() {
                let case_params = build_create_chain_forms_case_params(
                    chain_forms::CreateChainFormsCaseParamsOverrides {
                        encoding: Some(encoding),
                    },
                );
                let case_payload = build_create_chain_forms_case_payload(Default::default());

                // Act
                let result = create_chain_forms_case(&deps, case_params, case_payload);

                // Assert
                assert!(result.is_ok());
                let reference = result
                    .ok()
                    .and_then(|success| success.output.ok())
                    .and_then(|success| success.output.ok())
                    .map(|success| success.output);
                assert!(reference.is_some());
                if let Some(reference) = reference {
                    match failure_mode {
                        MockIChainAdapterFailureMode::NoFailure => {
                            assert!(reference.is_ok());
                            if let Ok(success) = reference {
                                assert_eq!(success.reference.ordinal(), 30);
                            }
                        }
                        MockIChainAdapterFailureMode::TransportRefused => {
                            assert!(matches!(
                                reference,
                                Err(CurrentReferenceAtErrorReturn::Mock(
                                    MockIChainAdapterCurrentReferenceAtErrorReturn::TransportRefused
                                ))
                            ));
                            if let Err(CurrentReferenceAtErrorReturn::Mock(error)) = reference {
                                assert_eq!(
                                    error,
                                    MockIChainAdapterCurrentReferenceAtErrorReturn::TransportRefused
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
// create_chain_runs_the_mock_concrete_under_the_failure_mode_the_selection_names_for_an_outside_caller

// Public-surface enumeration: the own entries
// `every_declared_member_is_constructed_under_the_declaration_it_owns`,
// `a_value_the_selection_admission_returned_reaches_the_chain_the_factory_constructs`,
// and `the_failure_mode_a_mock_selection_names_is_the_failure_mode_of_the_chain_constructed`;
// the carried `chain/admit_chain_selection` entries
// `the_declared_settings_are_admitted_through_the_real_constructors` and
// `a_base_selection_carries_settings_admitted_from_its_own_document`;
// the carried `chain/lookup_chain_declaration` entry
// `every_chain_member_declaration_is_read_without_constructing_the_member`;
// and the carried forms round-trips
// `chain_forms_entitlement_survives_its_field_round_trip` and
// `chain_forms_chain_identifier_survives_its_field_round_trip`,
// each proven by the blocks above.
