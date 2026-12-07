#![allow(clippy::expect_used)]

use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, CHAIN_FORMS_CONCRETES, CHAIN_FORMS_INTERFACE_VERSION,
    ChainFormsConcrete, ChainFormsConcreteOverrides, ChainFormsDeclaration, ChainFormsIdentifier,
    ConsumeChainFormsParams, ConsumeChainFormsPayload, ConsumeCreateChainFormsCaseParams,
    ConsumeCreateChainFormsCasePayload, CreateChainFormsCaseParamsOverrides,
    CreateChainFormsCaseReturn, CreateChainFormsDepsOverrides, CreateChainFormsParamsOverrides,
    CreateChainFormsPayloadOverrides, CreateChainFormsReturn, IChainForms, IChainFormsConsumer,
    ICreateChainFormsCaseConsumer, LookupChainFormsDeclarationDeps,
    LookupChainFormsDeclarationParams, LookupChainFormsDeclarationPayload,
    admit_chain_forms_composition, build_chain_forms_concrete, build_create_chain_forms_case_deps,
    build_create_chain_forms_case_params, build_create_chain_forms_case_payload,
    build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms, create_chain_forms_case,
    lookup_chain_forms_declaration,
};
use domain::{
    PARAMETER_SET_IDENTIFIER_LENGTH, ParameterSetIdentifierConstructorParamsOverrides,
    SUITE_IDENTIFIER_LENGTH, SuiteIdentifierConstructorParamsOverrides,
    build_parameter_set_identifier, build_suite_identifier,
};
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, CreateEncodingParams, ENCODING_CONCRETES,
    ENCODING_IDENTIFIERS, ENCODING_INTERFACE_VERSION, EncodingConcrete, EncodingConcreteOverrides,
    EncodingDeclaration, FromFieldErrorReturn, ICanonicalField, IDecoderAdapter, IEncoderAdapter,
    LookupEncodingDeclarationDeps, LookupEncodingDeclarationParams,
    LookupEncodingDeclarationPayload, build_encoding_concrete, build_from_field_params,
    build_to_field_params, lookup_encoding_declaration,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use proof::MintPurpose;

use super::admit_contexts;
use super::delivery_context_field::provides::DeliveryContextField;
use super::interface::{AdmitContextsErrorReturn, AdmitContextsParams, AdmitContextsReturn};
use super::mock::{
    AdmitContextsParamsOverrides, build_admit_contexts_deps, build_admit_contexts_params,
    build_admit_contexts_payload,
};
use crate::config::provides::{
    CanonicalDeliveryContext, CanonicalDeliveryContextOverrides, build_canonical_delivery_context,
};

struct CaseConsumer<C> {
    params: chain_forms::CreateChainFormsParams,
    identifier: ChainFormsIdentifier,
    consumer: C,
}

impl<C: IChainFormsConsumer + Clone> ICreateChainFormsCaseConsumer for CaseConsumer<C> {
    type Output = (EncodingDeclaration, CreateChainFormsReturn<C::Output>);

    fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeCreateChainFormsCaseParams,
        payload: ConsumeCreateChainFormsCasePayload<'_, E>,
    ) -> Self::Output {
        let encoding_declaration = EncodingDeclaration {
            concrete: payload.declaration.concrete,
            identifier: payload.declaration.identifier,
            adapter_version: payload.declaration.adapter_version,
            interface_version: payload.declaration.interface_version,
            type_name: payload.declaration.type_name,
        };
        let mut params = self.params;
        params.identifier = self.identifier;
        params.encoder = payload.declaration.concrete;
        let deps = build_create_chain_forms_deps(
            self.consumer.clone(),
            payload.encoder,
            CreateChainFormsDepsOverrides {
                lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                admit_chain_forms_composition: Some(admit_chain_forms_composition),
                admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
            },
        );
        let output = create_chain_forms(
            &deps,
            params,
            build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
        );
        (encoding_declaration, output)
    }
}

fn lookup_forms_declaration(member: ChainFormsConcrete) -> ChainFormsDeclaration {
    lookup_chain_forms_declaration(
        &LookupChainFormsDeclarationDeps,
        LookupChainFormsDeclarationParams { concrete: member },
        LookupChainFormsDeclarationPayload,
    )
    .expect("a declared chain forms member has a declaration")
    .declaration
}

fn lookup_encoding(member: EncodingConcrete) -> EncodingDeclaration {
    lookup_encoding_declaration(
        &LookupEncodingDeclarationDeps,
        LookupEncodingDeclarationParams { concrete: member },
        LookupEncodingDeclarationPayload,
    )
    .expect("a declared encoding member has a declaration")
    .declaration
}

fn for_each_compatible_pair(mut block: impl FnMut(ChainFormsConcrete, EncodingConcrete)) {
    for forms_member in CHAIN_FORMS_CONCRETES.iter().copied() {
        let forms_member = build_chain_forms_concrete(forms_member, ChainFormsConcreteOverrides);
        let forms_declaration = lookup_forms_declaration(forms_member);
        for encoding_member in ENCODING_CONCRETES.iter().copied() {
            let encoding_member =
                build_encoding_concrete(encoding_member, EncodingConcreteOverrides);
            let encoding_declaration = lookup_encoding(encoding_member);
            if encoding_declaration.identifier == forms_declaration.encoding_identifier {
                block(forms_member, encoding_member);
            }
        }
    }
}

fn run_case<C: IChainFormsConsumer + Clone>(
    consumer: C,
    forms_member: ChainFormsConcrete,
    encoding_member: EncodingConcrete,
) -> CreateChainFormsCaseReturn<(EncodingDeclaration, CreateChainFormsReturn<C::Output>)> {
    let forms_declaration = lookup_forms_declaration(forms_member);
    let params = build_create_chain_forms_params(CreateChainFormsParamsOverrides {
        concrete: Some(build_chain_forms_concrete(
            forms_member,
            ChainFormsConcreteOverrides,
        )),
        identifier: Some(forms_declaration.identifier),
        ..Default::default()
    });
    let deps = build_create_chain_forms_case_deps(
        CaseConsumer {
            params,
            identifier: forms_declaration.identifier,
            consumer,
        },
        Default::default(),
    );
    create_chain_forms_case(
        &deps,
        build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
            encoding: Some(CreateEncodingParams {
                selection: encoding_member,
            }),
        }),
        build_create_chain_forms_case_payload(Default::default()),
    )
}

fn admit_mint_context<F: IChainForms>(
    params: AdmitContextsParams,
    context: &CanonicalDeliveryContext,
) -> AdmitContextsReturn<F, MintPurpose> {
    admit_contexts(
        &build_admit_contexts_deps(Default::default()),
        params,
        build_admit_contexts_payload(context, MintPurpose::Mint, Default::default()),
    )
}

fn arranged_domain_context() -> CanonicalDeliveryContext {
    build_canonical_delivery_context(CanonicalDeliveryContextOverrides {
        suite_identifier: Some(build_suite_identifier(
            SuiteIdentifierConstructorParamsOverrides {
                identifier: Some([0x55; SUITE_IDENTIFIER_LENGTH]),
                version: Some(7),
            },
        )),
        asset_root: Some(build_root(RootConstructorParamsOverrides {
            bytes: Some([0x56; 32]),
        })),
        parameter_set_identifier: Some(build_parameter_set_identifier(
            ParameterSetIdentifierConstructorParamsOverrides {
                bytes: Some([0x57; PARAMETER_SET_IDENTIFIER_LENGTH]),
            },
        )),
        expiry: Some(42),
        ..Default::default()
    })
}

/// Contract: the own entry
///   `every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value`:
///   `admit_contexts` inside the consumer over every declared forms concrete and
///   compatible encoding returns `Ok` whose eight forms round-trip to the
///   independent canonical literals and whose domain values and expiry are
///   carried unchanged.
/// Arrange: the context overridden with suite bytes `[0x55; SUITE_IDENTIFIER_LENGTH]`
///   version `7`, root bytes `[0x56; 32]`, parameter-set bytes
///   `[0x57; PARAMETER_SET_IDENTIFIER_LENGTH]`, and expiry `42`; the default
///   params; `MintPurpose::Mint`; independent domain expectations from the
///   same literals; every compatible forms/encoding pair.
/// Act:     `admit_contexts`, once per pair, inside the consumer.
/// Assert:  each case and inner factory result is `Ok`; in place `to_field`
///   over the eight admitted forms returns `Unsigned256([0x21; 32])`,
///   `FixedBytes20([0x31; 20])`, `Unsigned256([0x41; 32])`,
///   `Unsigned256([0x42; 32])`, `Unsigned64(1)`, `Unsigned64(2)`,
///   `FixedBytes20([0x61; 20])`, and `FixedBytes20([0x62; 20])`, and the
///   domain values and expiry equal the independent expectations.
/// Boundary: `create_chain_forms_case`, `create_encoding`,
///   `lookup_encoding_declaration`, `create_chain_forms`,
///   `admit_chain_forms_composition` with both internal lookups,
///   `lookup_chain_forms_declaration`, the selected producer,
///   `consume_chain_forms`, `admit_contexts`, and each form's `from_field`
///   and `to_field`.
/// Mocked:  none.
#[test]
fn every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value() {
    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        expected: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result = admit_mint_context::<F>(self.params.clone(), self.context);
            let context = result.expect("the canonical context admits").context;
            assert_eq!(
                F::ChainIdentifier::to_field(
                    build_to_field_params(Default::default()),
                    &context.chain
                )
                .expect("the chain identifier form yields its field")
                .field,
                CanonicalFieldValue::Unsigned256([0x21; 32])
            );
            assert_eq!(
                F::Identity::to_field(
                    build_to_field_params(Default::default()),
                    &context.entitlement_contract
                )
                .expect("the entitlement contract form yields its field")
                .field,
                CanonicalFieldValue::FixedBytes20([0x31; 20])
            );
            assert_eq!(
                F::Entitlement::to_field(
                    build_to_field_params(Default::default()),
                    &context.source_entitlement
                )
                .expect("the source entitlement form yields its field")
                .field,
                CanonicalFieldValue::Unsigned256([0x41; 32])
            );
            assert_eq!(
                F::Entitlement::to_field(
                    build_to_field_params(Default::default()),
                    &context.target_entitlement
                )
                .expect("the target entitlement form yields its field")
                .field,
                CanonicalFieldValue::Unsigned256([0x42; 32])
            );
            assert_eq!(
                F::Interval::to_field(
                    build_to_field_params(Default::default()),
                    &context.old_interval
                )
                .expect("the old interval form yields its field")
                .field,
                CanonicalFieldValue::Unsigned64(1)
            );
            assert_eq!(
                F::Interval::to_field(
                    build_to_field_params(Default::default()),
                    &context.new_interval
                )
                .expect("the new interval form yields its field")
                .field,
                CanonicalFieldValue::Unsigned64(2)
            );
            assert_eq!(
                F::Identity::to_field(build_to_field_params(Default::default()), &context.seller)
                    .expect("the seller form yields its field")
                    .field,
                CanonicalFieldValue::FixedBytes20([0x61; 20])
            );
            assert_eq!(
                F::Identity::to_field(build_to_field_params(Default::default()), &context.buyer)
                    .expect("the buyer form yields its field")
                    .field,
                CanonicalFieldValue::FixedBytes20([0x62; 20])
            );
            assert_eq!(context.suite_identifier, self.expected.suite_identifier);
            assert_eq!(context.asset_root, self.expected.asset_root);
            assert_eq!(
                context.parameter_set_identifier,
                self.expected.parameter_set_identifier
            );
            assert_eq!(context.expiry, self.expected.expiry);
            assert!(matches!(context.purpose, MintPurpose::Mint));
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = arranged_domain_context();
        let expected = arranged_domain_context();
        let params = build_admit_contexts_params(Default::default());
        let consumer = Consumer {
            context: &context,
            expected: &expected,
            params,
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        assert!(result.is_ok());
        assert!(result.is_ok_and(|success| success.output.1.is_ok()));
    });
}
// every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value

/// Contract: the own entry
///   `a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete`:
///   one wrong-kind form-typed value returns the chain identifier's own
///   refusal variant or the `DeliveryContextField` variant of the field that
///   held the value, with the literal expected kind, over every declared forms
///   concrete and compatible encoding.
/// Arrange: for each forms member, compatible encoding member, and each of
///   the eight form-typed values, the defaults overriding that value alone —
///   `chain_identifier` and `entitlement_contract` in
///   `build_admit_contexts_params`, the other six in
///   `build_canonical_delivery_context` — to
///   `CanonicalFieldValue::Text("not a field of this form".to_string())`.
/// Act:     `admit_contexts`, once per pair and field, inside the consumer.
/// Assert:  `result.err()` equals the whole expected refusal with literal
///   `Unsigned256` for the chain identifier and entitlements, `FixedBytes20`
///   for the identities, and `Unsigned64` for the intervals; no form's `KIND`
///   or arranged value is read.
/// Boundary: as the rebuild block states.
/// Mocked:  none.
#[test]
fn a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete() {
    #[derive(Clone, Copy)]
    enum RefusedField {
        ChainIdentifier,
        Other(DeliveryContextField),
    }

    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
        field: RefusedField,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result: AdmitContextsReturn<F, MintPurpose> =
                admit_mint_context(self.params.clone(), self.context);
            let expected = match self.field {
                RefusedField::ChainIdentifier => {
                    AdmitContextsErrorReturn::ChainIdentifier(FromFieldErrorReturn::WrongKind {
                        expected: CanonicalFieldKind::Unsigned256,
                    })
                }
                RefusedField::Other(field) => {
                    let expected = match field {
                        DeliveryContextField::EntitlementContract
                        | DeliveryContextField::Seller
                        | DeliveryContextField::Buyer => CanonicalFieldKind::FixedBytes20,
                        DeliveryContextField::SourceEntitlement
                        | DeliveryContextField::TargetEntitlement => {
                            CanonicalFieldKind::Unsigned256
                        }
                        DeliveryContextField::OldInterval | DeliveryContextField::NewInterval => {
                            CanonicalFieldKind::Unsigned64
                        }
                    };
                    AdmitContextsErrorReturn::Field {
                        field,
                        error: FromFieldErrorReturn::WrongKind { expected },
                    }
                }
            };
            assert_eq!(result.err(), Some(expected));
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        for field in [
            RefusedField::ChainIdentifier,
            RefusedField::Other(DeliveryContextField::EntitlementContract),
            RefusedField::Other(DeliveryContextField::SourceEntitlement),
            RefusedField::Other(DeliveryContextField::TargetEntitlement),
            RefusedField::Other(DeliveryContextField::OldInterval),
            RefusedField::Other(DeliveryContextField::NewInterval),
            RefusedField::Other(DeliveryContextField::Seller),
            RefusedField::Other(DeliveryContextField::Buyer),
        ] {
            // Arrange
            let refused = CanonicalFieldValue::Text("not a field of this form".to_string());
            let params = match field {
                RefusedField::ChainIdentifier => {
                    build_admit_contexts_params(AdmitContextsParamsOverrides {
                        chain_identifier: Some(refused.clone()),
                        ..Default::default()
                    })
                }
                RefusedField::Other(DeliveryContextField::EntitlementContract) => {
                    build_admit_contexts_params(AdmitContextsParamsOverrides {
                        entitlement_contract: Some(refused.clone()),
                        ..Default::default()
                    })
                }
                _ => build_admit_contexts_params(Default::default()),
            };
            let overrides = match field {
                RefusedField::ChainIdentifier
                | RefusedField::Other(DeliveryContextField::EntitlementContract) => {
                    CanonicalDeliveryContextOverrides::default()
                }
                RefusedField::Other(DeliveryContextField::SourceEntitlement) => {
                    CanonicalDeliveryContextOverrides {
                        source_entitlement: Some(refused.clone()),
                        ..Default::default()
                    }
                }
                RefusedField::Other(DeliveryContextField::TargetEntitlement) => {
                    CanonicalDeliveryContextOverrides {
                        target_entitlement: Some(refused.clone()),
                        ..Default::default()
                    }
                }
                RefusedField::Other(DeliveryContextField::OldInterval) => {
                    CanonicalDeliveryContextOverrides {
                        old_interval: Some(refused.clone()),
                        ..Default::default()
                    }
                }
                RefusedField::Other(DeliveryContextField::NewInterval) => {
                    CanonicalDeliveryContextOverrides {
                        new_interval: Some(refused.clone()),
                        ..Default::default()
                    }
                }
                RefusedField::Other(DeliveryContextField::Seller) => {
                    CanonicalDeliveryContextOverrides {
                        seller: Some(refused.clone()),
                        ..Default::default()
                    }
                }
                RefusedField::Other(DeliveryContextField::Buyer) => {
                    CanonicalDeliveryContextOverrides {
                        buyer: Some(refused.clone()),
                        ..Default::default()
                    }
                }
            };
            let context = build_canonical_delivery_context(overrides);
            let consumer = Consumer {
                context: &context,
                params,
                field,
            };

            // Act
            let result = run_case(consumer, forms_member, encoding_member);

            // Assert
            assert!(result.is_ok());
            assert!(result.is_ok_and(|success| success.output.1.is_ok()));
        }
    });
}
// a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete

/// Contract: `chain_forms_handed_to_the_consumer_carry_the_required_declaration` —
///   the consumer's payload declaration equals the independently looked-up
///   declaration of the selected forms member, carrying that member and
///   `CHAIN_FORMS_INTERFACE_VERSION`, while `admit_contexts` succeeds through
///   the real route.
/// Arrange: the default params and context; each compatible forms/encoding
///   pair; the expected declaration independently looked up for the member.
/// Act:     `create_chain_forms_case` over the real route and
///   `admit_contexts` inside the consumer.
/// Assert:  the case and inner results are `Ok`, and the output declaration
///   equals the independent declaration whole.
/// Boundary: as the rebuild block states.
/// Mocked:  none.
#[test]
fn chain_forms_handed_to_the_consumer_carry_the_required_declaration() {
    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ChainFormsDeclaration;

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result = admit_mint_context::<F>(self.params.clone(), self.context);
            assert!(result.is_ok());
            payload.declaration
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = build_canonical_delivery_context(Default::default());
        let params = build_admit_contexts_params(Default::default());
        let expected = lookup_forms_declaration(forms_member);
        let consumer = Consumer {
            context: &context,
            params,
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        let success = result.expect("the case runner admits the pair");
        let inner = success
            .output
            .1
            .expect("the selected chain forms concrete is created");
        assert_eq!(inner.output, expected);
        assert_eq!(inner.output.concrete, forms_member);
        assert_eq!(
            inner.output.interface_version,
            CHAIN_FORMS_INTERFACE_VERSION
        );
    });
}
// chain_forms_handed_to_the_consumer_carry_the_required_declaration

/// Contract: `every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`
///   — the real composition admission and `admit_contexts` succeed for every
///   declared forms member with the encoding member its declaration requires.
/// Arrange: the default params and context and each compatible pair, using
///   the real lookup and composition functions in the factory deps.
/// Act:     `create_chain_forms_case` over the real route and
///   `admit_contexts` inside the consumer.
/// Assert:  the case result, factory result, and admission result are `Ok`.
/// Boundary: as the rebuild block states.
/// Mocked:  none.
#[test]
fn every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires() {
    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result = admit_mint_context::<F>(self.params.clone(), self.context);
            assert!(result.is_ok());
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = build_canonical_delivery_context(Default::default());
        let params = build_admit_contexts_params(Default::default());
        let consumer = Consumer {
            context: &context,
            params,
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        assert!(result.is_ok());
        assert!(result.is_ok_and(|success| success.output.1.is_ok()));
    });
}
// every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires

/// Contract: `chain_forms_identity_survives_its_field_round_trip` — ascending
///   `FixedBytes20` bytes pass through `F::Identity` unchanged and the kind is
///   literal `CanonicalFieldKind::FixedBytes20`, while `admit_contexts` succeeds.
/// Arrange: the default params and context, every compatible pair, and the
///   ascending twenty-byte literal.
/// Act:     the real route, `admit_contexts`, `from_field`, and `to_field`.
/// Assert:  the case and factory results are `Ok`, the returned field equals
///   the arranged literal, and the kind equals `FixedBytes20`.
/// Boundary: as the rebuild block states.
/// Mocked:  none.
#[test]
fn chain_forms_identity_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result = admit_mint_context::<F>(self.params.clone(), self.context);
            assert!(result.is_ok());
            let arranged = CanonicalFieldValue::FixedBytes20([
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
            ]);
            let built = F::Identity::from_field(
                build_from_field_params(Default::default()),
                arranged.clone(),
            )
            .expect("the identity form admits its declared kind");
            let returned =
                F::Identity::to_field(build_to_field_params(Default::default()), &built.value)
                    .expect("the identity form yields its field");
            assert_eq!(returned.field, arranged);
            assert_eq!(F::Identity::KIND, CanonicalFieldKind::FixedBytes20);
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = build_canonical_delivery_context(Default::default());
        let params = build_admit_contexts_params(Default::default());
        let consumer = Consumer {
            context: &context,
            params,
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        assert!(result.is_ok());
        assert!(result.is_ok_and(|success| success.output.1.is_ok()));
    });
}
// chain_forms_identity_survives_its_field_round_trip

/// Contract: `chain_forms_entitlement_survives_its_field_round_trip` —
///   ascending `Unsigned256` bytes pass through `F::Entitlement` unchanged and
///   the kind is literal `CanonicalFieldKind::Unsigned256`.
/// Arrange: as the identity block, over the thirty-two-byte ascending literal.
/// Act:     the real route, `admit_contexts`, `from_field`, and `to_field`.
/// Assert:  the case and factory results are `Ok`, the returned field equals
///   the arranged literal, and the kind equals `Unsigned256`.
/// Boundary: as the rebuild block states.
/// Mocked:  none.
#[test]
fn chain_forms_entitlement_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result = admit_mint_context::<F>(self.params.clone(), self.context);
            assert!(result.is_ok());
            let arranged = CanonicalFieldValue::Unsigned256([
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F, 0x20,
            ]);
            let built = F::Entitlement::from_field(
                build_from_field_params(Default::default()),
                arranged.clone(),
            )
            .expect("the entitlement form admits its declared kind");
            let returned =
                F::Entitlement::to_field(build_to_field_params(Default::default()), &built.value)
                    .expect("the entitlement form yields its field");
            assert_eq!(returned.field, arranged);
            assert_eq!(F::Entitlement::KIND, CanonicalFieldKind::Unsigned256);
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = build_canonical_delivery_context(Default::default());
        let params = build_admit_contexts_params(Default::default());
        let consumer = Consumer {
            context: &context,
            params,
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        assert!(result.is_ok());
        assert!(result.is_ok_and(|success| success.output.1.is_ok()));
    });
}
// chain_forms_entitlement_survives_its_field_round_trip

/// Contract: `chain_forms_interval_survives_its_field_round_trip` —
///   `0x0102_0304_0506_0708` passes through `F::Interval` unchanged and the
///   kind is literal `CanonicalFieldKind::Unsigned64`.
/// Arrange: the default params and context, every compatible pair, and the
///   literal interval.
/// Act:     the real route, `admit_contexts`, `from_field`, and `to_field`.
/// Assert:  the case and factory results are `Ok`, the returned field equals
///   the arranged literal, and the kind equals `Unsigned64`.
/// Boundary: as the rebuild block states.
/// Mocked:  none.
#[test]
fn chain_forms_interval_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result = admit_mint_context::<F>(self.params.clone(), self.context);
            assert!(result.is_ok());
            let arranged = CanonicalFieldValue::Unsigned64(0x0102_0304_0506_0708);
            let built = F::Interval::from_field(
                build_from_field_params(Default::default()),
                arranged.clone(),
            )
            .expect("the interval form admits its declared kind");
            let returned =
                F::Interval::to_field(build_to_field_params(Default::default()), &built.value)
                    .expect("the interval form yields its field");
            assert_eq!(returned.field, arranged);
            assert_eq!(F::Interval::KIND, CanonicalFieldKind::Unsigned64);
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = build_canonical_delivery_context(Default::default());
        let params = build_admit_contexts_params(Default::default());
        let consumer = Consumer {
            context: &context,
            params,
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        assert!(result.is_ok());
        assert!(result.is_ok_and(|success| success.output.1.is_ok()));
    });
}
// chain_forms_interval_survives_its_field_round_trip

/// Contract: `chain_forms_chain_identifier_survives_its_field_round_trip` —
///   ascending `Unsigned256` bytes pass through `F::ChainIdentifier` unchanged
///   and the kind is literal `CanonicalFieldKind::Unsigned256`.
/// Arrange: as the entitlement block, over `F::ChainIdentifier`.
/// Act:     the real route, `admit_contexts`, `from_field`, and `to_field`.
/// Assert:  the case and factory results are `Ok`, the returned field equals
///   the arranged literal, and the kind equals `Unsigned256`.
/// Boundary: as the rebuild block states.
/// Mocked:  none.
#[test]
fn chain_forms_chain_identifier_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result = admit_mint_context::<F>(self.params.clone(), self.context);
            assert!(result.is_ok());
            let arranged = CanonicalFieldValue::Unsigned256([
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F, 0x20,
            ]);
            let built = F::ChainIdentifier::from_field(
                build_from_field_params(Default::default()),
                arranged.clone(),
            )
            .expect("the chain identifier form admits its declared kind");
            let returned = F::ChainIdentifier::to_field(
                build_to_field_params(Default::default()),
                &built.value,
            )
            .expect("the chain identifier form yields its field");
            assert_eq!(returned.field, arranged);
            assert_eq!(F::ChainIdentifier::KIND, CanonicalFieldKind::Unsigned256);
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = build_canonical_delivery_context(Default::default());
        let params = build_admit_contexts_params(Default::default());
        let consumer = Consumer {
            context: &context,
            params,
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        assert!(result.is_ok());
        assert!(result.is_ok_and(|success| success.output.1.is_ok()));
    });
}
// chain_forms_chain_identifier_survives_its_field_round_trip

/// Contract: `every_concrete_is_handed_to_the_consumer_under_its_own_declaration`
///   — `ConsumeCreateChainFormsCasePayload.declaration` carries the selected
///   encoding concrete, an identifier in `ENCODING_IDENTIFIERS`, and
///   `ENCODING_INTERFACE_VERSION`, while `admit_contexts` succeeds through the
///   real route.
/// Arrange: the default params and context, every compatible pair, and the
///   independently looked-up encoding declaration of the selected member.
/// Act:     `create_chain_forms_case` over the real route and
///   `admit_contexts` inside the consumer.
/// Assert:  the case and factory results are `Ok`; the carried declaration's
///   concrete equals the selected member and its identifier and interface
///   version equal the independent declaration, with the identifier contained
///   in `ENCODING_IDENTIFIERS` and the version equal to
///   `ENCODING_INTERFACE_VERSION`.
/// Boundary: as the rebuild block states.
/// Mocked:  none.
#[test]
fn every_concrete_is_handed_to_the_consumer_under_its_own_declaration() {
    #[derive(Clone)]
    struct Consumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for Consumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result = admit_mint_context::<F>(self.params.clone(), self.context);
            assert!(result.is_ok());
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = build_canonical_delivery_context(Default::default());
        let params = build_admit_contexts_params(Default::default());
        let expected = lookup_encoding(encoding_member);
        let consumer = Consumer {
            context: &context,
            params,
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        let success = result.expect("the case runner admits the pair");
        let (declaration, output) = success.output;
        assert!(output.is_ok());
        assert_eq!(declaration.concrete, encoding_member);
        assert_eq!(declaration.identifier, expected.identifier);
        assert!(ENCODING_IDENTIFIERS.contains(&declaration.identifier));
        assert_eq!(declaration.interface_version, expected.interface_version);
        assert_eq!(declaration.interface_version, ENCODING_INTERFACE_VERSION);
    });
}
// every_concrete_is_handed_to_the_consumer_under_its_own_declaration

// Private-surface enumeration: the own entries
//   `every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value`
//   and `a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete`;
//   the absorbed entries `chain_forms_handed_to_the_consumer_carry_the_required_declaration`,
//   `every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`,
//   `chain_forms_identity_survives_its_field_round_trip`,
//   `chain_forms_entitlement_survives_its_field_round_trip`,
//   `chain_forms_interval_survives_its_field_round_trip`,
//   `chain_forms_chain_identifier_survives_its_field_round_trip`, and
//   `every concrete is handed to the consumer under its own declaration`, each
//   proven by the block of the same name above.
