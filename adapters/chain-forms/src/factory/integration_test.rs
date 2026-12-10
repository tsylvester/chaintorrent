use super::provides::{
    CHAIN_FORMS_CONCRETES, ChainFormsConcrete, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    ConsumeCreateChainFormsCaseParams, ConsumeCreateChainFormsCasePayload,
    CreateChainFormsCaseDepsOverrides, CreateChainFormsCaseParamsOverrides,
    CreateChainFormsCasePayloadOverrides, CreateChainFormsDepsOverrides, CreateChainFormsParams,
    CreateChainFormsParamsOverrides, CreateChainFormsPayloadOverrides, CreateChainFormsReturn,
    IChainFormsConsumer, ICreateChainFormsCaseConsumer, build_create_chain_forms_case_deps,
    build_create_chain_forms_case_params, build_create_chain_forms_case_payload,
    build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms, create_chain_forms_case,
};
use crate::admit_chain_forms_composition::provides::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, admit_chain_forms_composition,
};
use crate::factory::provides::{
    CHAIN_FORMS_INTERFACE_VERSION, ChainFormsDeclaration, ChainFormsIdentifier,
    DeriveKeyIdentifierParams, DeriveKeyIdentifierPayload, IChainForms, IIdentityForm, IntentCall,
    IntentField, SignedIntentParams, SignedIntentPayload,
};
use crate::lookup_chain_forms_declaration::provides::lookup_chain_forms_declaration;
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, CreateEncodingParams, ENCODING_CONCRETES,
    EncodingConcrete, EncodingIdentifier, ICanonicalField, IDecoderAdapter, IEncoderAdapter,
    build_from_field_params, build_to_field_params, lookup_encoding_declaration,
};
use signature::{SIGNATURE_SCHEME_IDENTIFIERS, SignatureSchemeIdentifier};

fn encoders_declaring_the_required_identifier() -> Vec<EncodingConcrete> {
    ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|&encoder| {
            let Ok(looked_up) = lookup_encoding_declaration(
                &encoding::LookupEncodingDeclarationDeps,
                encoding::LookupEncodingDeclarationParams { concrete: encoder },
                encoding::LookupEncodingDeclarationPayload,
            );
            looked_up.declaration.identifier == EncodingIdentifier::EthereumAbiV1
        })
        .chain(core::iter::once(EncodingConcrete::Mock))
        .collect()
}

/// Contract: own entry `chain_forms_handed_to_the_consumer_carry_the_required_declaration`:
///   `create_chain_forms` with a consumer returning `payload.declaration`, a
///   selection, `params.identifier`, and `params.encoder` →
///   `Ok(CreateChainFormsSuccessReturn { output })` with `output.identifier`
///   equal to `params.identifier` and `output.interface_version` equal to
///   `CHAIN_FORMS_INTERFACE_VERSION`.
/// Arrange: the block's forms consumer with `Output` `ChainFormsDeclaration`,
///   whose method returns `payload.declaration`; the case consumer holds the
///   selection's `CreateChainFormsParams` and the forms consumer, builds deps
///   with the real `lookup_chain_forms_declaration`,
///   `admit_chain_forms_composition`, and `ADMIT_CHAIN_FORMS_COMPOSITION_DEPS`
///   over `payload.encoder`, sets `params.encoder` from
///   `payload.declaration.concrete`, and returns `create_chain_forms`'s result
///   whole; params from `build_create_chain_forms_params` overriding `concrete`
///   with each selection in turn, `identifier`
///   `Some(ChainFormsIdentifier::EvmV1)`; case params selecting each encoding
///   member whose looked-up declaration carries
///   `EncodingIdentifier::EthereumAbiV1` and `EncodingConcrete::Mock`; each
///   selection of the declared set and the `Mock` selection is the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each selection the result is `Ok`, and the output's
///   `identifier` equals `ChainFormsIdentifier::EvmV1` and its
///   `interface_version` equals `CHAIN_FORMS_INTERFACE_VERSION`.
/// Boundary: the in-crate chain `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition`, its two internal
///   declaration lookups, `lookup_chain_forms_declaration`, the selected
///   concrete's producer, and `consume_chain_forms`.
/// Mocked:  the encoding family's concrete is the outer-edge collaborator,
///   each real concrete declaring `EncodingIdentifier::EthereumAbiV1` for the
///   `Evm` selection; the `Mock` selection and the mock encoding concrete
///   stand for no real concrete, so its run proves only that the mock
///   concrete answers the entry.
#[test]
fn chain_forms_handed_to_the_consumer_carry_the_required_declaration() {
    #[derive(Clone)]
    struct Consumer;

    impl IChainFormsConsumer for Consumer {
        type Output = ChainFormsDeclaration;

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            payload.declaration
        }
    }

    struct CaseConsumer {
        params: CreateChainFormsParams,
        consumer: Consumer,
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
            let deps = build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> = encoders_declaring_the_required_identifier();
    for selection in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(ChainFormsConcrete::Mock))
    {
        for &encoder in &encoders {
            // Arrange
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    concrete: Some(selection),
                    identifier: Some(ChainFormsIdentifier::EvmV1),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                CreateChainFormsCaseDepsOverrides,
            );
            let case_params =
                build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                });
            let case_payload =
                build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok(), "the case runner refused the selection");
            let Ok(success) = result else { return };
            assert!(
                success.output.is_ok(),
                "create_chain_forms refused the selection"
            );
            let Ok(inner) = success.output else { return };
            let declaration: ChainFormsDeclaration = inner.output;
            assert_eq!(declaration.identifier, ChainFormsIdentifier::EvmV1);
            assert_eq!(declaration.interface_version, CHAIN_FORMS_INTERFACE_VERSION);
        }
    }
}
// chain_forms_handed_to_the_consumer_carry_the_required_declaration

/// Contract: own entry `chain_forms_identity_survives_its_field_round_trip`:
///   `F::Identity` built by `from_field` over
///   `CanonicalFieldValue::FixedBytes20` of the ascending bytes and yielded
///   back by `to_field` → the field returned equals the field given, and
///   `F::Identity::KIND` is `CanonicalFieldKind::FixedBytes20`.
/// Arrange: the block's consumer with `Output` `()`, whose method calls
///   `from_field` with `build_from_field_params` and the ascending field,
///   takes the form from the `Ok` arm, calls `to_field` with
///   `build_to_field_params` over it, and asserts in place that the returned
///   field equals the arranged field and that `F::Identity::KIND` is
///   `CanonicalFieldKind::FixedBytes20`; deps, params, and payload as in the
///   declaration block; each selection of the declared set and the `Mock`
///   selection is the variation, and the ascending bytes differ as a whole
///   from every builder default.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each selection the result is `Ok`, the field `to_field`
///   returns equals the arranged field, and the form's `KIND` is the kind the
///   contract states.
/// Boundary: the in-crate chain `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition`, its lookups,
///   `lookup_chain_forms_declaration`, the selected concrete's producer,
///   `consume_chain_forms`, and the identity form's `from_field`, `to_field`,
///   and `try_new`.
/// Mocked:  the encoding family's concrete is the outer-edge collaborator,
///   each real concrete declaring `EncodingIdentifier::EthereumAbiV1` for the
///   `Evm` selection; the `Mock` selection and the mock encoding concrete
///   stand for no real concrete.
#[test]
fn chain_forms_identity_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer;

    impl IChainFormsConsumer for Consumer {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let arranged: CanonicalFieldValue = CanonicalFieldValue::FixedBytes20([
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
            ]);
            let result = F::Identity::from_field(
                build_from_field_params(Default::default()),
                arranged.clone(),
            );
            assert!(
                result.is_ok(),
                "the identity form's from_field refused its declared kind"
            );
            let Ok(built) = result else { return };
            let Ok(returned) =
                F::Identity::to_field(build_to_field_params(Default::default()), &built.value);
            assert_eq!(returned.field, arranged);
            assert_eq!(F::Identity::KIND, CanonicalFieldKind::FixedBytes20);
        }
    }

    struct CaseConsumer {
        params: CreateChainFormsParams,
        consumer: Consumer,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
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
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> = encoders_declaring_the_required_identifier();
    for selection in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(ChainFormsConcrete::Mock))
    {
        for &encoder in &encoders {
            // Arrange
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    concrete: Some(selection),
                    identifier: Some(ChainFormsIdentifier::EvmV1),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                CreateChainFormsCaseDepsOverrides,
            );
            let case_params =
                build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                });
            let case_payload =
                build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok(), "the case runner refused the selection");
            let Ok(success) = result else { return };
            assert!(
                success.output.is_ok(),
                "create_chain_forms refused the selection"
            );
        }
    }
}
// chain_forms_identity_survives_its_field_round_trip

/// Contract: own entry `chain_forms_entitlement_survives_its_field_round_trip`:
///   `F::Entitlement` built by `from_field` over
///   `CanonicalFieldValue::Unsigned256` of the ascending bytes and yielded
///   back by `to_field` → the field returned equals the field given, and
///   `F::Entitlement::KIND` is `CanonicalFieldKind::Unsigned256`.
/// Arrange: as the identity block, over `F::Entitlement`,
///   `CanonicalFieldValue::Unsigned256`, and the thirty-two-byte ascending
///   literal; each selection of the declared set and the `Mock` selection is
///   the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each selection the result is `Ok`, the field `to_field`
///   returns equals the arranged field, and the form's `KIND` is the kind the
///   contract states.
/// Boundary: the in-crate chain `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition`, its lookups,
///   `lookup_chain_forms_declaration`, the selected concrete's producer,
///   `consume_chain_forms`, and the entitlement form's `from_field`,
///   `to_field`, and `try_new`.
/// Mocked:  the encoding family's concrete is the outer-edge collaborator,
///   each real concrete declaring `EncodingIdentifier::EthereumAbiV1` for the
///   `Evm` selection; the `Mock` selection and the mock encoding concrete
///   stand for no real concrete.
#[test]
fn chain_forms_entitlement_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer;

    impl IChainFormsConsumer for Consumer {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let arranged: CanonicalFieldValue = CanonicalFieldValue::Unsigned256([
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F, 0x20,
            ]);
            let result = F::Entitlement::from_field(
                build_from_field_params(Default::default()),
                arranged.clone(),
            );
            assert!(
                result.is_ok(),
                "the entitlement form's from_field refused its declared kind"
            );
            let Ok(built) = result else { return };
            let Ok(returned) =
                F::Entitlement::to_field(build_to_field_params(Default::default()), &built.value);
            assert_eq!(returned.field, arranged);
            assert_eq!(F::Entitlement::KIND, CanonicalFieldKind::Unsigned256);
        }
    }

    struct CaseConsumer {
        params: CreateChainFormsParams,
        consumer: Consumer,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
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
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> = encoders_declaring_the_required_identifier();
    for selection in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(ChainFormsConcrete::Mock))
    {
        for &encoder in &encoders {
            // Arrange
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    concrete: Some(selection),
                    identifier: Some(ChainFormsIdentifier::EvmV1),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                CreateChainFormsCaseDepsOverrides,
            );
            let case_params =
                build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                });
            let case_payload =
                build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok(), "the case runner refused the selection");
            let Ok(success) = result else { return };
            assert!(
                success.output.is_ok(),
                "create_chain_forms refused the selection"
            );
        }
    }
}
// chain_forms_entitlement_survives_its_field_round_trip

/// Contract: own entry `chain_forms_interval_survives_its_field_round_trip`:
///   `F::Interval` built by `from_field` over
///   `CanonicalFieldValue::Unsigned64` of `0x0102_0304_0506_0708` and yielded
///   back by `to_field` → the field returned equals the field given, and
///   `F::Interval::KIND` is `CanonicalFieldKind::Unsigned64`.
/// Arrange: as the identity block, over `F::Interval`,
///   `CanonicalFieldValue::Unsigned64`, and the value
///   `0x0102_0304_0506_0708`, which differs from every builder default and
///   whose upper 32 bits are non-zero; each selection of the declared set and
///   the `Mock` selection is the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each selection the result is `Ok`, the field `to_field`
///   returns equals the arranged field, and the form's `KIND` is the kind the
///   contract states.
/// Boundary: the in-crate chain `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition`, its lookups,
///   `lookup_chain_forms_declaration`, the selected concrete's producer,
///   `consume_chain_forms`, and the interval form's `from_field`, `to_field`,
///   and `try_new`.
/// Mocked:  the encoding family's concrete is the outer-edge collaborator,
///   each real concrete declaring `EncodingIdentifier::EthereumAbiV1` for the
///   `Evm` selection; the `Mock` selection and the mock encoding concrete
///   stand for no real concrete.
#[test]
fn chain_forms_interval_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer;

    impl IChainFormsConsumer for Consumer {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let arranged: CanonicalFieldValue =
                CanonicalFieldValue::Unsigned64(0x0102_0304_0506_0708);
            let result = F::Interval::from_field(
                build_from_field_params(Default::default()),
                arranged.clone(),
            );
            assert!(
                result.is_ok(),
                "the interval form's from_field refused its declared kind"
            );
            let Ok(built) = result else { return };
            let Ok(returned) =
                F::Interval::to_field(build_to_field_params(Default::default()), &built.value);
            assert_eq!(returned.field, arranged);
            assert_eq!(F::Interval::KIND, CanonicalFieldKind::Unsigned64);
        }
    }

    struct CaseConsumer {
        params: CreateChainFormsParams,
        consumer: Consumer,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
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
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> = encoders_declaring_the_required_identifier();
    for selection in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(ChainFormsConcrete::Mock))
    {
        for &encoder in &encoders {
            // Arrange
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    concrete: Some(selection),
                    identifier: Some(ChainFormsIdentifier::EvmV1),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                CreateChainFormsCaseDepsOverrides,
            );
            let case_params =
                build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                });
            let case_payload =
                build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok(), "the case runner refused the selection");
            let Ok(success) = result else { return };
            assert!(
                success.output.is_ok(),
                "create_chain_forms refused the selection"
            );
        }
    }
}
// chain_forms_interval_survives_its_field_round_trip

/// Contract: own entry `chain_forms_chain_identifier_survives_its_field_round_trip`:
///   `F::ChainIdentifier` built by `from_field` over
///   `CanonicalFieldValue::Unsigned256` of the ascending bytes and yielded
///   back by `to_field` → the field returned equals the field given, and
///   `F::ChainIdentifier::KIND` is `CanonicalFieldKind::Unsigned256`.
/// Arrange: as the identity block, over `F::ChainIdentifier`,
///   `CanonicalFieldValue::Unsigned256`, and the thirty-two-byte ascending
///   literal; each selection of the declared set and the `Mock` selection is
///   the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each selection the result is `Ok`, the field `to_field`
///   returns equals the arranged field, and the form's `KIND` is the kind the
///   contract states.
/// Boundary: the in-crate chain `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition`, its lookups,
///   `lookup_chain_forms_declaration`, the selected concrete's producer,
///   `consume_chain_forms`, and the chain-identifier form's `from_field`,
///   `to_field`, and `try_new`.
/// Mocked:  the encoding family's concrete is the outer-edge collaborator,
///   each real concrete declaring `EncodingIdentifier::EthereumAbiV1` for the
///   `Evm` selection; the `Mock` selection and the mock encoding concrete
///   stand for no real concrete.
#[test]
fn chain_forms_chain_identifier_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer;

    impl IChainFormsConsumer for Consumer {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let arranged: CanonicalFieldValue = CanonicalFieldValue::Unsigned256([
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F, 0x20,
            ]);
            let result = F::ChainIdentifier::from_field(
                build_from_field_params(Default::default()),
                arranged.clone(),
            );
            assert!(
                result.is_ok(),
                "the chain-identifier form's from_field refused its declared kind"
            );
            let Ok(built) = result else { return };
            let Ok(returned) = F::ChainIdentifier::to_field(
                build_to_field_params(Default::default()),
                &built.value,
            );
            assert_eq!(returned.field, arranged);
            assert_eq!(F::ChainIdentifier::KIND, CanonicalFieldKind::Unsigned256);
        }
    }

    struct CaseConsumer {
        params: CreateChainFormsParams,
        consumer: Consumer,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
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
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> = encoders_declaring_the_required_identifier();
    for selection in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(ChainFormsConcrete::Mock))
    {
        for &encoder in &encoders {
            // Arrange
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    concrete: Some(selection),
                    identifier: Some(ChainFormsIdentifier::EvmV1),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                CreateChainFormsCaseDepsOverrides,
            );
            let case_params =
                build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                });
            let case_payload =
                build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok(), "the case runner refused the selection");
            let Ok(success) = result else { return };
            assert!(
                success.output.is_ok(),
                "create_chain_forms refused the selection"
            );
        }
    }
}
// chain_forms_chain_identifier_survives_its_field_round_trip

/// Contract: own entry `chain_forms_key_identifier_survives_its_field_round_trip`:
///   `<F::Identity as IIdentityForm>::derive_key_identifier` over a scheme and
///   a key, its key identifier yielded by `to_field` and rebuilt by
///   `from_field` → the rebuilt key identifier equals the derived one, and its
///   `KIND` is `CanonicalFieldKind::FixedBytes32`.
/// Arrange: the block's forms consumer with `Output` `()`, whose method calls
///   `derive_key_identifier` with `DeriveKeyIdentifierParams` and a
///   `DeriveKeyIdentifierPayload` holding a real member of
///   `SIGNATURE_SCHEME_IDENTIFIERS` and a key of thirty-three ascending bytes,
///   takes the key identifier from the `Ok` arm, calls `to_field` with
///   `build_to_field_params` over it, rebuilds by `from_field` with
///   `build_from_field_params` over the returned field, and asserts in place
///   that the rebuilt key identifier equals the derived one and that its
///   `KIND` is `CanonicalFieldKind::FixedBytes32`; the case consumer, case
///   params, and payloads as in the declaration block; each selection of the
///   declared set and the `Mock` selection is the variation, and the scheme
///   member and key differ from every builder default.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each selection the case result is `Ok`, the inner result is
///   `Ok`, and the in-place assertions of the forms consumer hold.
/// Boundary: the in-crate chain `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition`, its lookups,
///   `lookup_chain_forms_declaration`, the selected concrete's producer,
///   `consume_chain_forms`, `derive_key_identifier`, and the key identifier
///   form's `to_field` and `from_field`.
/// Mocked:  the encoding family's concrete is the outer-edge collaborator,
///   each real concrete declaring `EncodingIdentifier::EthereumAbiV1` for the
///   `Evm` selection; the `Mock` selection and the mock encoding concrete
///   stand for no real concrete.
#[test]
fn chain_forms_key_identifier_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer;

    impl IChainFormsConsumer for Consumer {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let scheme: SignatureSchemeIdentifier = SignatureSchemeIdentifier::Ed25519;
            assert!(SIGNATURE_SCHEME_IDENTIFIERS.contains(&scheme));
            let key: [u8; 33] = [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F, 0x20, 0x21,
            ];
            let Ok(derived) = <F::Identity as IIdentityForm>::derive_key_identifier(
                DeriveKeyIdentifierParams,
                DeriveKeyIdentifierPayload { scheme, key: &key },
            );
            let key_identifier = derived.key_identifier;
            let Ok(returned) = <F::Identity as IIdentityForm>::KeyIdentifier::to_field(
                build_to_field_params(Default::default()),
                &key_identifier,
            );
            let rebuilt = <F::Identity as IIdentityForm>::KeyIdentifier::from_field(
                build_from_field_params(Default::default()),
                returned.field,
            );
            assert!(
                rebuilt.is_ok(),
                "the key-identifier form's from_field refused its declared kind"
            );
            let Ok(rebuilt) = rebuilt else { return };
            assert_eq!(rebuilt.value, key_identifier);
            assert_eq!(
                <F::Identity as IIdentityForm>::KeyIdentifier::KIND,
                CanonicalFieldKind::FixedBytes32
            );
        }
    }

    struct CaseConsumer {
        params: CreateChainFormsParams,
        consumer: Consumer,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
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
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> = encoders_declaring_the_required_identifier();
    for selection in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(ChainFormsConcrete::Mock))
    {
        for &encoder in &encoders {
            // Arrange
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    concrete: Some(selection),
                    identifier: Some(ChainFormsIdentifier::EvmV1),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                CreateChainFormsCaseDepsOverrides,
            );
            let case_params =
                build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                });
            let case_payload =
                build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok(), "the case runner refused the selection");
            let Ok(success) = result else { return };
            assert!(
                success.output.is_ok(),
                "create_chain_forms refused the selection"
            );
        }
    }
}
// chain_forms_key_identifier_survives_its_field_round_trip

/// Contract: own entry `chain_forms_signed_intent_survives_its_field_round_trip`:
///   `forms.signed_intent` over a chain, a contract, an acting identity, a
///   nonce, an expiry, and a call, its intent yielded by `to_field` and
///   rebuilt by `from_field` → the rebuilt intent equals the one produced,
///   and `F::SignedIntent::KIND` is `CanonicalFieldKind::FixedBytes32`.
/// Arrange: the block's forms consumer with `Output` `()`, whose method builds
///   the chain by `F::ChainIdentifier::from_field` over
///   `CanonicalFieldValue::Unsigned256` of the ascending bytes, the contract
///   and the acting identity by `F::Identity::from_field` over
///   `CanonicalFieldValue::FixedBytes20` of the twenty ascending bytes and of
///   the twenty bytes whose position `i` holds `21 - i`, the nonce as
///   `CanonicalFieldValue::Unsigned64` of `0x0102_0304_0506_0708`, the expiry
///   as `CanonicalFieldValue::Unsigned64` of `0x0807_0605_0403_0201`, and a
///   call whose operation is `transfer` and whose one field is named `amount`
///   and holds `CanonicalFieldValue::Unsigned256` of the ascending bytes; it
///   calls `signed_intent` with `SignedIntentParams` and a
///   `SignedIntentPayload` over them, takes the intent from the `Ok` arm,
///   calls `to_field` over it, rebuilds by `from_field` over the returned
///   field, and asserts in place that the rebuilt intent equals the one
///   produced and that `F::SignedIntent::KIND` is
///   `CanonicalFieldKind::FixedBytes32`; the case consumer, case params, and
///   payloads as in the declaration block; each selection of the declared set
///   and the `Mock` selection is the variation, and every input differs from
///   every builder default.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each selection the case result is `Ok`, the inner result is
///   `Ok`, and the in-place assertions of the forms consumer hold.
/// Boundary: the in-crate chain `create_chain_forms_case`, `create_encoding`,
///   `create_chain_forms`, `admit_chain_forms_composition`, its lookups,
///   `lookup_chain_forms_declaration`, the selected concrete's producer,
///   `consume_chain_forms`, `signed_intent`, and the intent form's `to_field`
///   and `from_field`.
/// Mocked:  the encoding family's concrete is the outer-edge collaborator,
///   each real concrete declaring `EncodingIdentifier::EthereumAbiV1` for the
///   `Evm` selection; the `Mock` selection and the mock encoding concrete
///   stand for no real concrete.
#[test]
fn chain_forms_signed_intent_survives_its_field_round_trip() {
    #[derive(Clone)]
    struct Consumer;

    impl IChainFormsConsumer for Consumer {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let chain = F::ChainIdentifier::from_field(
                build_from_field_params(Default::default()),
                CanonicalFieldValue::Unsigned256([
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                    0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A,
                    0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
                ]),
            );
            assert!(
                chain.is_ok(),
                "the chain-identifier form's from_field refused its declared kind"
            );
            let Ok(chain) = chain else { return };
            let contract = F::Identity::from_field(
                build_from_field_params(Default::default()),
                CanonicalFieldValue::FixedBytes20([
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                    0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
                ]),
            );
            assert!(
                contract.is_ok(),
                "the identity form's from_field refused its declared kind"
            );
            let Ok(contract) = contract else { return };
            let acting = F::Identity::from_field(
                build_from_field_params(Default::default()),
                CanonicalFieldValue::FixedBytes20([
                    0x14, 0x13, 0x12, 0x11, 0x10, 0x0F, 0x0E, 0x0D, 0x0C, 0x0B, 0x0A, 0x09, 0x08,
                    0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
                ]),
            );
            assert!(
                acting.is_ok(),
                "the identity form's from_field refused its declared kind"
            );
            let Ok(acting) = acting else { return };
            let call: IntentCall = IntentCall {
                operation: "transfer".to_string(),
                fields: vec![IntentField {
                    name: "amount".to_string(),
                    value: CanonicalFieldValue::Unsigned256([
                        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
                        0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                        0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
                    ]),
                }],
            };
            let produced = payload.forms.signed_intent(
                SignedIntentParams,
                SignedIntentPayload {
                    chain: &chain.value,
                    contract: &contract.value,
                    identity: &acting.value,
                    nonce: CanonicalFieldValue::Unsigned64(0x0102_0304_0506_0708),
                    expiry: CanonicalFieldValue::Unsigned64(0x0807_0605_0403_0201),
                    call: &call,
                },
            );
            assert!(
                produced.is_ok(),
                "signed_intent refused the admitted inputs"
            );
            let Ok(produced) = produced else { return };
            let intent = produced.signed_intent;
            let Ok(returned) =
                F::SignedIntent::to_field(build_to_field_params(Default::default()), &intent);
            let rebuilt = F::SignedIntent::from_field(
                build_from_field_params(Default::default()),
                returned.field,
            );
            assert!(
                rebuilt.is_ok(),
                "the signed-intent form's from_field refused its declared kind"
            );
            let Ok(rebuilt) = rebuilt else { return };
            assert_eq!(rebuilt.value, intent);
            assert_eq!(F::SignedIntent::KIND, CanonicalFieldKind::FixedBytes32);
        }
    }

    struct CaseConsumer {
        params: CreateChainFormsParams,
        consumer: Consumer,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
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
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> = encoders_declaring_the_required_identifier();
    for selection in CHAIN_FORMS_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(ChainFormsConcrete::Mock))
    {
        for &encoder in &encoders {
            // Arrange
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(CreateChainFormsParamsOverrides {
                    concrete: Some(selection),
                    identifier: Some(ChainFormsIdentifier::EvmV1),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                CreateChainFormsCaseDepsOverrides,
            );
            let case_params =
                build_create_chain_forms_case_params(CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                });
            let case_payload =
                build_create_chain_forms_case_payload(CreateChainFormsCasePayloadOverrides);

            // Act
            let result = create_chain_forms_case(&deps, case_params, case_payload);

            // Assert
            assert!(result.is_ok(), "the case runner refused the selection");
            let Ok(success) = result else { return };
            assert!(
                success.output.is_ok(),
                "create_chain_forms refused the selection"
            );
        }
    }
}
// chain_forms_signed_intent_survives_its_field_round_trip
