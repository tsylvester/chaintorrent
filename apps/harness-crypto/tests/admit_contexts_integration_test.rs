#![cfg(feature = "mocks")]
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
    LookupEncodingDeclarationPayload, build_encoding_concrete, build_to_field_params,
    lookup_encoding_declaration,
};
use harness_crypto::{
    AdmitContextsErrorReturn, AdmitContextsParams, AdmitContextsParamsOverrides,
    AdmitContextsReturn, CanonicalDeliveryContext, CanonicalDeliveryContextOverrides,
    DeliveryContextField, admit_contexts, build_admit_contexts_deps, build_admit_contexts_params,
    build_admit_contexts_payload, build_canonical_delivery_context,
};
use hashing::{RootConstructorParamsOverrides, build_root};
use proof::MintPurpose;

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

fn assert_field<T: ICanonicalField>(value: &T, expected: CanonicalFieldValue) {
    assert_eq!(
        T::to_field(build_to_field_params(Default::default()), value)
            .expect("an admitted form yields its field")
            .field,
        expected
    );
}

/// Contract: the own entry
///   `every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value`
///   as an outside caller observes it: `admit_contexts` through `harness_crypto`
///   returns `Ok` whose eight forms round-trip to the independent canonical
///   literals and whose domain values and expiry are carried unchanged.
/// Arrange: for each forms `member` in `CHAIN_FORMS_CONCRETES` built by
///   `build_chain_forms_concrete` and each compatible encoding `member` found
///   by declaration filtering, the overridden domain context, expiry `42`,
///   default params, independent expectations, and `MintPurpose::Mint`.
/// Act:     `admit_contexts` through `harness_crypto`, once per pair, inside
///   the consumer reached by the public `create_chain_forms_case` route.
/// Assert:  each case and factory result is `Ok`; the eight fields equal
///   `Unsigned256([0x21; 32])`, `FixedBytes20([0x31; 20])`,
///   `Unsigned256([0x41; 32])`, `Unsigned256([0x42; 32])`, `Unsigned64(1)`,
///   `Unsigned64(2)`, `FixedBytes20([0x61; 20])`, and
///   `FixedBytes20([0x62; 20])`; domain values and expiry equal the
///   independent expectations.
/// Boundary: the public call `admit_contexts` over `create_chain_forms_case`,
///   `create_encoding`, `lookup_encoding_declaration`, `create_chain_forms`,
///   `admit_chain_forms_composition` with both internal lookups,
///   `lookup_chain_forms_declaration`, the selected producer,
///   `consume_chain_forms`, and each form's `from_field` and `to_field`.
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
            assert_field::<F::ChainIdentifier>(
                &context.chain,
                CanonicalFieldValue::Unsigned256([0x21; 32]),
            );
            assert_field::<F::Identity>(
                &context.entitlement_contract,
                CanonicalFieldValue::FixedBytes20([0x31; 20]),
            );
            assert_field::<F::Entitlement>(
                &context.source_entitlement,
                CanonicalFieldValue::Unsigned256([0x41; 32]),
            );
            assert_field::<F::Entitlement>(
                &context.target_entitlement,
                CanonicalFieldValue::Unsigned256([0x42; 32]),
            );
            assert_field::<F::Interval>(&context.old_interval, CanonicalFieldValue::Unsigned64(1));
            assert_field::<F::Interval>(&context.new_interval, CanonicalFieldValue::Unsigned64(2));
            assert_field::<F::Identity>(
                &context.seller,
                CanonicalFieldValue::FixedBytes20([0x61; 20]),
            );
            assert_field::<F::Identity>(
                &context.buyer,
                CanonicalFieldValue::FixedBytes20([0x62; 20]),
            );
            assert_eq!(context.suite_identifier, self.expected.suite_identifier);
            assert_eq!(context.asset_root, self.expected.asset_root);
            assert_eq!(
                context.parameter_set_identifier,
                self.expected.parameter_set_identifier
            );
            assert_eq!(context.expiry, self.expected.expiry);
        }
    }

    for_each_compatible_pair(|forms_member, encoding_member| {
        // Arrange
        let context = arranged_domain_context();
        let expected = arranged_domain_context();
        let consumer = Consumer {
            context: &context,
            expected: &expected,
            params: build_admit_contexts_params(Default::default()),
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
///   `a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete`
///   as an outside caller observes it: one wrong-kind value returns the chain
///   identifier's own variant or names the `DeliveryContextField` that held
///   the value, with the literal expected kind.
/// Arrange: for each compatible forms/encoding pair and each of the eight
///   form-typed values, the defaults overriding that value alone —
///   `chain_identifier` and `entitlement_contract` in
///   `build_admit_contexts_params`, the other six in
///   `build_canonical_delivery_context` — to
///   `CanonicalFieldValue::Text("not a field of this form".to_string())`.
/// Act:     `admit_contexts` through `harness_crypto`, once per pair and
///   field, inside the consumer.
/// Assert:  `result.err()` equals the whole expected refusal with literal
///   `Unsigned256`, `FixedBytes20`, or `Unsigned64`, never a form's `KIND` or
///   the arrangement.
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

/// Contract: `each_declared_member_is_looked_up_to_the_declaration_it_owns`
///   as an outside caller observes it: the real route carries the forms
///   declaration owning the selected member and `CHAIN_FORMS_INTERFACE_VERSION`.
/// Arrange: each forms `member` in `CHAIN_FORMS_CONCRETES` and compatible
///   encoding `member`, the default params and context, and the independently
///   looked-up forms declaration.
/// Act:     route through `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition` with its internal
///   lookups, the selected producer, `consume_chain_forms`, and
///   `admit_contexts` through `harness_crypto`.
/// Assert:  the consumer output declaration equals the independent declaration
///   whole, carries the selected member and interface version, the encoding
///   declaration carries the selected encoding member, and `admit_contexts`
///   returns `Ok`.
/// Boundary: the public real route above.
/// Mocked:  none.
#[test]
fn each_declared_member_is_looked_up_to_the_declaration_it_owns() {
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
        let expected = lookup_forms_declaration(forms_member);
        let consumer = Consumer {
            context: &context,
            params: build_admit_contexts_params(Default::default()),
        };

        // Act
        let result = run_case(consumer, forms_member, encoding_member);

        // Assert
        let success = result.expect("the case runner admits the pair");
        let (encoding_declaration, output) = success.output;
        let inner = output.expect("the selected chain forms concrete is created");
        assert_eq!(encoding_declaration.concrete, encoding_member);
        assert_eq!(inner.output, expected);
        assert_eq!(inner.output.concrete, forms_member);
        assert_eq!(
            inner.output.interface_version,
            CHAIN_FORMS_INTERFACE_VERSION
        );
    });
}
// each_declared_member_is_looked_up_to_the_declaration_it_owns

/// Contract: `declared_member_declaration_through_the_public_surface` as an
///   outside caller observes it: the encoding declaration carried to the case
///   consumer is the declaration of the selected encoding member.
/// Arrange: each forms `member` in `CHAIN_FORMS_CONCRETES` and compatible
///   encoding `member`, the default params and context, and the independently
///   looked-up encoding declaration.
/// Act:     route through `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition` with its internal
///   lookups, the selected producer, `consume_chain_forms`, and
///   `admit_contexts` through `harness_crypto`.
/// Assert:  the carried declaration's concrete equals the selected encoding
///   member, its identifier is in `ENCODING_IDENTIFIERS`, its interface
///   version equals `ENCODING_INTERFACE_VERSION` and the independent
///   declaration's, and `admit_contexts` returns `Ok`.
/// Boundary: the public real route above.
/// Mocked:  none.
#[test]
fn declared_member_declaration_through_the_public_surface() {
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
        let expected = lookup_encoding(encoding_member);
        let consumer = Consumer {
            context: &context,
            params: build_admit_contexts_params(Default::default()),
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
// declared_member_declaration_through_the_public_surface

// Public-surface enumeration: the own entries
//   `every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value`
//   and `a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete`,
//   and the carried entries `each_declared_member_is_looked_up_to_the_declaration_it_owns`
//   and `declared_member_declaration_through_the_public_surface`, each proven
//   by the block of the same name above.
