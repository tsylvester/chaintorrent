#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::create_chain;
use super::interface::{
    BatchPageLimitParams, BatchPageLimitPayload, BatchPageLimitSuccessReturn, ChainDeclaration,
    ChainIdentifierParams, ChainIdentifierPayload, ChainIdentifierSuccessReturn,
    ChainMemberIdentifier, ChainSelection, ChainValueIdentifier, ConsumeChainParams,
    ConsumeChainPayload, CreateChainParams, CreateChainPayload, CreateChainReturn,
    CurrentReferenceAtErrorReturn, CurrentReferenceAtParams, CurrentReferenceAtPayload,
    CurrentReferenceAtReturn, DECLARED_CHAIN_MEMBERS, EndpointParams, EndpointPayload,
    EndpointSuccessReturn, EntitlementContractParams, EntitlementContractPayload,
    EntitlementContractSuccessReturn, IChainAdapter, IChainConsumer, IChainForms,
    MockIChainAdapterCurrentReferenceAtErrorReturn, MockIChainAdapterFailureMode, SettlementTier,
};
use super::mock::{
    CreateChainDepsOverrides, CreateChainParamsOverrides, build_chain_selection,
    build_create_chain_deps, build_create_chain_params,
};
use crate::admit_chain_composition::provides::{AdmitChainCompositionFn, admit_chain_composition};
use crate::admit_chain_selection::provides::{
    ADMIT_CHAIN_SELECTION_DEPS, AdmitChainSelectionParamsOverrides, admit_chain_selection,
    build_admit_chain_selection_params,
};
use crate::lookup_chain_declaration::provides::lookup_chain_declaration;
use chain_forms::{
    ChainFormsIdentifier, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    ConsumeCreateChainFormsCaseParams, ConsumeCreateChainFormsCasePayload,
    CreateChainFormsParamsOverrides, CreateChainFormsReturn, IChainFormsConsumer,
    ICreateChainFormsCaseConsumer, build_create_chain_forms_case_deps,
    build_create_chain_forms_case_params, build_create_chain_forms_case_payload,
    build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms, create_chain_forms_case,
};
use encoding::{
    CanonicalFieldValue, ICanonicalField, IDecoderAdapter, IEncoderAdapter, ToFieldParams,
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

/// Contract: own entry
///   `every_declared_member_is_constructed_under_the_declaration_it_owns`,
///   absorbing the two `chain/admit_chain_composition` entries.
/// Arrange: the block's body written once and run over each member of
///   `DECLARED_CHAIN_MEMBERS` and the mock member, the params' selection from
///   `build_chain_selection(identifier, Default::default())`; a chain consumer
///   that returns `payload.declaration`.
/// Act:     `create_chain_forms_case` over the block's case consumer.
/// Assert:  the result is `Ok`; the declaration's `identifier` equals the
///   identifier of the member the iteration selected, its `value_identifier`
///   equals `ChainValueIdentifier::Base`, and its `forms_identifier` equals
///   `ChainFormsIdentifier::EvmV1`, each independently asserted.
/// Boundary: `create_chain_forms_case`, `create_chain_forms`, `create_chain`
///   handed the real `admit_chain_composition` as its handle, the real
///   `lookup_chain_declaration` reached through `ADMIT_CHAIN_COMPOSITION_DEPS`
///   and the direct call `create_chain` makes, and the selected concrete's
///   producer.
/// Mocked:  nothing a network serves, the Base concrete's providers being
///   constructed and never called; the encoding concrete is the family's mock.
#[test]
fn every_declared_member_is_constructed_under_the_declaration_it_owns() {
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
        // Arrange
        let deps = build_create_chain_forms_case_deps(
            CaseConsumer {
                consumer: FormsConsumer {
                    params: build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(build_chain_selection(identifier, Default::default())),
                    }),
                    admit_chain_composition,
                    consumer: DeclaringConsumer,
                },
            },
            Default::default(),
        );
        let case_params = build_create_chain_forms_case_params(Default::default());
        let case_payload = build_create_chain_forms_case_payload(Default::default());

        // Act
        let result = create_chain_forms_case(&deps, case_params, case_payload);

        // Assert
        let declaration = result
            .expect("the encoding case admits the encoding concrete")
            .output
            .expect("the forms factory admits the mock forms concrete")
            .output
            .expect("the composition admission admits the member")
            .output;
        assert_eq!(declaration.identifier, identifier);
        assert_eq!(declaration.value_identifier, ChainValueIdentifier::Base);
        assert_eq!(declaration.forms_identifier, ChainFormsIdentifier::EvmV1);
    }
}
// every_declared_member_is_constructed_under_the_declaration_it_owns

/// Contract: own entry
///   `a_value_the_selection_admission_returned_reaches_the_chain_the_factory_constructs`,
///   carrying the `chain/admit_chain_selection` entry.
/// Arrange: `admit_chain_selection` with `&ADMIT_CHAIN_SELECTION_DEPS` over
///   `ChainMemberIdentifier::Base` and a document supplying endpoint
///   `http://localhost:8545`, chain identifier `84532`, entitlement-contract
///   bytes each `0xaa`, and limit `128`; a chain consumer that returns
///   `ChainReading` over the `text` of `endpoint`, `chain_identifier` and
///   `entitlement_contract` read through `to_field`, and the `limit` of
///   `batch_page_limit`.
/// Act:     `create_chain_forms_case` over the block's case consumer.
/// Assert:  the output equals `ChainReading` holding the text
///   `http://localhost:8545`, the canonical chain identifier `84532`, the
///   canonical contract of forty `a` digits, and the limit `128`, each field
///   independently asserted by `assert_eq!`.
/// Boundary: `admit_chain_selection` over `ADMIT_CHAIN_SELECTION_DEPS`, the
///   member's guard, the real declaration lookup, the member's settings
///   admission, `create_chain` over its real `lookup_chain_declaration`, and
///   `BaseChain::try_new`.
/// Mocked:  nothing.
#[test]
fn a_value_the_selection_admission_returned_reaches_the_chain_the_factory_constructs() {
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
    let selection = admit_chain_selection(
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
    )
    .expect("the document admits")
    .selection;
    let deps = build_create_chain_forms_case_deps(
        CaseConsumer {
            consumer: FormsConsumer {
                params: build_create_chain_params(CreateChainParamsOverrides {
                    selection: Some(selection),
                }),
                admit_chain_composition,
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
// a_value_the_selection_admission_returned_reaches_the_chain_the_factory_constructs

/// Contract: own entry
///   `the_failure_mode_a_mock_selection_names_is_the_failure_mode_of_the_chain_constructed`.
/// Arrange: the block's body written once and run over `NoFailure` and
///   `TransportRefused`, the params' selection `ChainSelection::Mock {
///   failure_mode }`; a chain consumer that returns the result of
///   `current_reference_at` for `SettlementTier::Soft`.
/// Act:     `create_chain_forms_case` over the block's case consumer.
/// Assert:  under `NoFailure` the result is `Ok` holding a reference whose
///   `ordinal` equals `30`; under `TransportRefused` the output's outer variant
///   matches `CurrentReferenceAtErrorReturn::Mock` and the complete mock error
///   equals `MockIChainAdapterCurrentReferenceAtErrorReturn::TransportRefused`
///   by `assert_eq!`.
/// Boundary: `create_chain_forms_case`, `create_chain` over its real
///   `lookup_chain_declaration`, and the mock concrete's producer and
///   `current_reference_at`.
/// Mocked:  nothing; the mock concrete is the family's own.
#[test]
fn the_failure_mode_a_mock_selection_names_is_the_failure_mode_of_the_chain_constructed() {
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
        // Arrange
        let deps = build_create_chain_forms_case_deps(
            CaseConsumer {
                consumer: FormsConsumer {
                    params: build_create_chain_params(CreateChainParamsOverrides {
                        selection: Some(ChainSelection::Mock { failure_mode }),
                    }),
                    admit_chain_composition,
                    consumer: ReferencingConsumer,
                },
            },
            Default::default(),
        );
        let case_params = build_create_chain_forms_case_params(Default::default());
        let case_payload = build_create_chain_forms_case_payload(Default::default());

        // Act
        let result = create_chain_forms_case(&deps, case_params, case_payload);

        // Assert
        let reference = result
            .expect("the encoding case admits the encoding concrete")
            .output
            .expect("the forms factory admits the mock forms concrete")
            .output
            .expect("the composition admission admits the mock selection")
            .output;
        match failure_mode {
            MockIChainAdapterFailureMode::NoFailure => {
                assert_eq!(
                    reference
                        .expect("the mock concrete answers under no failure")
                        .reference
                        .ordinal(),
                    30
                );
            }
            MockIChainAdapterFailureMode::TransportRefused => {
                let Err(CurrentReferenceAtErrorReturn::Mock(error)) = reference else {
                    panic!("expected the mock transport refusal");
                };
                assert_eq!(
                    error,
                    MockIChainAdapterCurrentReferenceAtErrorReturn::TransportRefused
                );
            }
        }
    }
}
// the_failure_mode_a_mock_selection_names_is_the_failure_mode_of_the_chain_constructed

// Enumeration: the own entries
// `every_declared_member_is_constructed_under_the_declaration_it_owns`,
// `a_value_the_selection_admission_returned_reaches_the_chain_the_factory_constructs`,
// and `the_failure_mode_a_mock_selection_names_is_the_failure_mode_of_the_chain_constructed`;
// the absorbed `chain/admit_chain_composition` entries
// `every_declared_member_is_admitted_against_the_forms_identifier_it_lists`
// and `the_mock_member_is_admitted_against_the_forms_identifier_it_lists`;
// the carried `chain/admit_chain_selection` entry
// `a_base_selection_carries_settings_admitted_from_its_own_document`;
// the carried `chain/lookup_chain_declaration` entry
// `every_chain_member_declaration_is_read_without_constructing_the_member`;
// the carried forms round-trips
// `chain_forms_entitlement_survives_its_field_round_trip` and
// `chain_forms_chain_identifier_survives_its_field_round_trip`;
// and the absorbed entry
// `chain_forms_handed_to_the_consumer_carry_the_required_declaration`,
// each proven by the blocks above.
