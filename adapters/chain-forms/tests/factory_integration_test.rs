#![cfg(feature = "mocks")]

use chain_forms::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, ADMIT_CHAIN_FORMS_SELECTION_DEPS,
    AdmitChainFormsSelectionParams, CHAIN_FORMS_CONCRETES, CHAIN_FORMS_INTERFACE_VERSION,
    ChainFormsDeclaration, ChainFormsIdentifier, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    ConsumeCreateChainFormsCaseParams, ConsumeCreateChainFormsCasePayload,
    CreateChainFormsErrorReturn, CreateChainFormsParams, DeriveKeyIdentifierParams,
    DeriveKeyIdentifierPayload, IChainForms, IChainFormsConsumer, ICreateChainFormsCaseConsumer,
    IIdentityForm, IntentCall, IntentField, SignedIntentParams, SignedIntentPayload,
    admit_chain_forms_composition, admit_chain_forms_selection, build_create_chain_forms_case_deps,
    build_create_chain_forms_case_params, build_create_chain_forms_case_payload,
    build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms, create_chain_forms_case,
    lookup_chain_forms_declaration,
};
use encoding::{
    AdmitEncodingSelectionDeps, AdmitEncodingSelectionParams, CanonicalFieldKind,
    CanonicalFieldValue, CreateEncodingParams, ENCODING_CONCRETES, EncodingConcrete,
    EncodingIdentifier, ICanonicalField, IDecoderAdapter, IEncoderAdapter,
    admit_encoding_selection, build_from_field_params, build_to_field_params,
    lookup_encoding_declaration,
};
use signature::{SIGNATURE_SCHEME_IDENTIFIERS, SignatureSchemeIdentifier};

fn admitted_encoding_selections_declaring_the_required_identifier() -> Vec<EncodingConcrete> {
    ENCODING_CONCRETES
        .iter()
        .copied()
        .filter(|&member| {
            let Ok(looked_up) = lookup_encoding_declaration(
                &encoding::LookupEncodingDeclarationDeps,
                encoding::LookupEncodingDeclarationParams { concrete: member },
                encoding::LookupEncodingDeclarationPayload,
            );
            looked_up.declaration.identifier == EncodingIdentifier::EthereumAbiV1
        })
        .filter_map(|member| {
            let result = admit_encoding_selection(
                &AdmitEncodingSelectionDeps,
                AdmitEncodingSelectionParams { concrete: member },
                serde_json::Value::Null,
            );
            assert!(
                result.is_ok(),
                "a declared member with no setting supplied is admitted"
            );
            let Ok(admitted) = result else { return None };
            Some(admitted.selection)
        })
        .collect()
}

/// Contract: own entry `chain_forms_handed_to_the_consumer_carry_the_required_declaration`
///   over the declared set: `create_chain_forms` with a consumer returning
///   `payload.declaration`, an admitted concrete, `params.identifier`, and
///   `params.encoder` → `Ok(CreateChainFormsSuccessReturn { output })` with
///   `output.identifier` equal to `params.identifier` and
///   `output.interface_version` equal to `CHAIN_FORMS_INTERFACE_VERSION`.
/// Arrange: the block's forms consumer with `Output` `ChainFormsDeclaration`,
///   whose method returns `payload.declaration`; the case consumer holds the
///   admitted selection's `CreateChainFormsParams` and the forms consumer,
///   places `ChainFormsIdentifier::EvmV1` in `params.identifier` and
///   `payload.declaration.concrete` in `params.encoder`, builds deps over
///   `payload.encoder` holding the real `lookup_chain_forms_declaration`,
///   `admit_chain_forms_composition`, and `ADMIT_CHAIN_FORMS_COMPOSITION_DEPS`,
///   and returns `create_chain_forms`'s result whole; each member of the
///   declared set admitted through `admit_chain_forms_selection` with
///   `serde_json::Value::Null`, its returned `selection` carried in
///   `params.concrete`; each encoding member whose looked-up declaration
///   carries `EncodingIdentifier::EthereumAbiV1` admitted through
///   `admit_encoding_selection` with `serde_json::Value::Null`, its returned
///   selection carried in `CreateEncodingParams { selection }`; each member of
///   the declared set is the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each member the result is `Ok`, and the output's `concrete`
///   equals the member, `identifier` equals `ChainFormsIdentifier::EvmV1`, and
///   `interface_version` equals `CHAIN_FORMS_INTERFACE_VERSION`.
/// Boundary: the public `create_chain_forms_case`; the real chain is
///   `admit_chain_forms_selection`, `lookup_encoding_declaration`,
///   `admit_encoding_selection`, `create_chain_forms_case`, `create_encoding`,
///   the real concrete declaring `EthereumAbiV1`, `create_chain_forms`,
///   `admit_chain_forms_composition`, its internal lookups,
///   `lookup_chain_forms_declaration`, the concrete's producer, and
///   `consume_chain_forms`.
/// Mocked:  nothing.
#[test]
fn create_chain_forms_hands_forms_carrying_the_required_declaration_to_an_outside_consumer() {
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
        type Output = Result<
            chain_forms::CreateChainFormsSuccessReturn<ChainFormsDeclaration>,
            CreateChainFormsErrorReturn,
        >;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.identifier = ChainFormsIdentifier::EvmV1;
            params.encoder = payload.declaration.concrete;
            let deps = build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                chain_forms::CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(chain_forms::CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> =
        admitted_encoding_selections_declaring_the_required_identifier();
    for &member in CHAIN_FORMS_CONCRETES {
        // Arrange
        let admitted_member = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            AdmitChainFormsSelectionParams { concrete: member },
            serde_json::Value::Null,
        );
        assert!(
            admitted_member.is_ok(),
            "a declared member with no setting supplied is admitted"
        );
        let Ok(admitted_member) = admitted_member else {
            return;
        };
        for &encoder in &encoders {
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(chain_forms::CreateChainFormsParamsOverrides {
                    concrete: Some(admitted_member.selection),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                chain_forms::CreateChainFormsCaseDepsOverrides,
            );
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(
                chain_forms::CreateChainFormsCasePayloadOverrides,
            );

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
            assert_eq!(declaration.concrete, member);
            assert_eq!(declaration.identifier, ChainFormsIdentifier::EvmV1);
            assert_eq!(declaration.interface_version, CHAIN_FORMS_INTERFACE_VERSION);
        }
    }
}
// create_chain_forms_hands_forms_carrying_the_required_declaration_to_an_outside_consumer

/// Contract: own entry `chain_forms_identity_survives_its_field_round_trip`
///   over the declared set: `F::Identity` built by `from_field` over
///   `CanonicalFieldValue::FixedBytes20` of the ascending bytes and yielded
///   back by `to_field` → the field returned equals the field given, and
///   `F::Identity::KIND` is `CanonicalFieldKind::FixedBytes20`.
/// Arrange: the block's consumer with `Output` `()`, whose method calls
///   `from_field` with `build_from_field_params` and the ascending field,
///   takes the form from the `Ok` arm, calls `to_field` with
///   `build_to_field_params` over it, and asserts in place that the returned
///   field equals the arranged field and that `F::Identity::KIND` is
///   `CanonicalFieldKind::FixedBytes20`; deps, params, and payload as in the
///   declaration block; each member of the declared set is the variation, and
///   the ascending bytes differ as a whole from every builder default.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each member the result is `Ok`, the field `to_field` returns
///   equals the arranged field, and the form's `KIND` is the kind the contract
///   states.
/// Boundary: the public `create_chain_forms_case`; the real chain is
///   `create_chain_forms_case`, `create_encoding`, the real concrete declaring
///   `EthereumAbiV1`, `create_chain_forms`, `admit_chain_forms_composition`,
///   its lookups, `lookup_chain_forms_declaration`, the concrete's producer,
///   `consume_chain_forms`, and the identity form's `from_field`, `to_field`,
///   and `try_new`.
/// Mocked:  nothing.
#[test]
fn create_chain_forms_hands_an_outside_consumer_an_identity_form_that_survives_its_field_round_trip()
 {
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
        type Output =
            Result<chain_forms::CreateChainFormsSuccessReturn<()>, CreateChainFormsErrorReturn>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.identifier = ChainFormsIdentifier::EvmV1;
            params.encoder = payload.declaration.concrete;
            let deps = build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                chain_forms::CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(chain_forms::CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> =
        admitted_encoding_selections_declaring_the_required_identifier();
    for &member in CHAIN_FORMS_CONCRETES {
        // Arrange
        let admitted_member = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            AdmitChainFormsSelectionParams { concrete: member },
            serde_json::Value::Null,
        );
        assert!(
            admitted_member.is_ok(),
            "a declared member with no setting supplied is admitted"
        );
        let Ok(admitted_member) = admitted_member else {
            return;
        };
        for &encoder in &encoders {
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(chain_forms::CreateChainFormsParamsOverrides {
                    concrete: Some(admitted_member.selection),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                chain_forms::CreateChainFormsCaseDepsOverrides,
            );
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(
                chain_forms::CreateChainFormsCasePayloadOverrides,
            );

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
// create_chain_forms_hands_an_outside_consumer_an_identity_form_that_survives_its_field_round_trip

/// Contract: own entry `chain_forms_entitlement_survives_its_field_round_trip`
///   over the declared set: `F::Entitlement` built by `from_field` over
///   `CanonicalFieldValue::Unsigned256` of the ascending bytes and yielded
///   back by `to_field` → the field returned equals the field given, and
///   `F::Entitlement::KIND` is `CanonicalFieldKind::Unsigned256`.
/// Arrange: as the identity block, over `F::Entitlement`,
///   `CanonicalFieldValue::Unsigned256`, and the thirty-two-byte ascending
///   literal; each member of the declared set is the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each member the result is `Ok`, the field `to_field` returns
///   equals the arranged field, and the form's `KIND` is the kind the contract
///   states.
/// Boundary: the public `create_chain_forms_case`; the real chain is
///   `create_chain_forms_case`, `create_encoding`, the real concrete declaring
///   `EthereumAbiV1`, `create_chain_forms`, `admit_chain_forms_composition`,
///   its lookups, `lookup_chain_forms_declaration`, the concrete's producer,
///   `consume_chain_forms`, and the entitlement form's `from_field`,
///   `to_field`, and `try_new`.
/// Mocked:  nothing.
#[test]
fn create_chain_forms_hands_an_outside_consumer_an_entitlement_form_that_survives_its_field_round_trip()
 {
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
        type Output =
            Result<chain_forms::CreateChainFormsSuccessReturn<()>, CreateChainFormsErrorReturn>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.identifier = ChainFormsIdentifier::EvmV1;
            params.encoder = payload.declaration.concrete;
            let deps = build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                chain_forms::CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(chain_forms::CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> =
        admitted_encoding_selections_declaring_the_required_identifier();
    for &member in CHAIN_FORMS_CONCRETES {
        // Arrange
        let admitted_member = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            AdmitChainFormsSelectionParams { concrete: member },
            serde_json::Value::Null,
        );
        assert!(
            admitted_member.is_ok(),
            "a declared member with no setting supplied is admitted"
        );
        let Ok(admitted_member) = admitted_member else {
            return;
        };
        for &encoder in &encoders {
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(chain_forms::CreateChainFormsParamsOverrides {
                    concrete: Some(admitted_member.selection),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                chain_forms::CreateChainFormsCaseDepsOverrides,
            );
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(
                chain_forms::CreateChainFormsCasePayloadOverrides,
            );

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
// create_chain_forms_hands_an_outside_consumer_an_entitlement_form_that_survives_its_field_round_trip

/// Contract: own entry `chain_forms_interval_survives_its_field_round_trip`
///   over the declared set: `F::Interval` built by `from_field` over
///   `CanonicalFieldValue::Unsigned64` of `0x0102_0304_0506_0708` and yielded
///   back by `to_field` → the field returned equals the field given, and
///   `F::Interval::KIND` is `CanonicalFieldKind::Unsigned64`.
/// Arrange: as the identity block, over `F::Interval`,
///   `CanonicalFieldValue::Unsigned64`, and the value `0x0102_0304_0506_0708`;
///   each member of the declared set is the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each member the result is `Ok`, the field `to_field` returns
///   equals the arranged field, and the form's `KIND` is the kind the contract
///   states.
/// Boundary: the public `create_chain_forms_case`; the real chain is
///   `create_chain_forms_case`, `create_encoding`, the real concrete declaring
///   `EthereumAbiV1`, `create_chain_forms`, `admit_chain_forms_composition`,
///   its lookups, `lookup_chain_forms_declaration`, the concrete's producer,
///   `consume_chain_forms`, and the interval form's `from_field`, `to_field`,
///   and `try_new`.
/// Mocked:  nothing.
#[test]
fn create_chain_forms_hands_an_outside_consumer_an_interval_form_that_survives_its_field_round_trip()
 {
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
        type Output =
            Result<chain_forms::CreateChainFormsSuccessReturn<()>, CreateChainFormsErrorReturn>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.identifier = ChainFormsIdentifier::EvmV1;
            params.encoder = payload.declaration.concrete;
            let deps = build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                chain_forms::CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(chain_forms::CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> =
        admitted_encoding_selections_declaring_the_required_identifier();
    for &member in CHAIN_FORMS_CONCRETES {
        // Arrange
        let admitted_member = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            AdmitChainFormsSelectionParams { concrete: member },
            serde_json::Value::Null,
        );
        assert!(
            admitted_member.is_ok(),
            "a declared member with no setting supplied is admitted"
        );
        let Ok(admitted_member) = admitted_member else {
            return;
        };
        for &encoder in &encoders {
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(chain_forms::CreateChainFormsParamsOverrides {
                    concrete: Some(admitted_member.selection),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                chain_forms::CreateChainFormsCaseDepsOverrides,
            );
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(
                chain_forms::CreateChainFormsCasePayloadOverrides,
            );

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
// create_chain_forms_hands_an_outside_consumer_an_interval_form_that_survives_its_field_round_trip

/// Contract: own entry `chain_forms_chain_identifier_survives_its_field_round_trip`
///   over the declared set: `F::ChainIdentifier` built by `from_field` over
///   `CanonicalFieldValue::Unsigned256` of the ascending bytes and yielded
///   back by `to_field` → the field returned equals the field given, and
///   `F::ChainIdentifier::KIND` is `CanonicalFieldKind::Unsigned256`.
/// Arrange: as the identity block, over `F::ChainIdentifier`,
///   `CanonicalFieldValue::Unsigned256`, and the thirty-two-byte ascending
///   literal; each member of the declared set is the variation.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each member the result is `Ok`, the field `to_field` returns
///   equals the arranged field, and the form's `KIND` is the kind the contract
///   states.
/// Boundary: the public `create_chain_forms_case`; the real chain is
///   `create_chain_forms_case`, `create_encoding`, the real concrete declaring
///   `EthereumAbiV1`, `create_chain_forms`, `admit_chain_forms_composition`,
///   its lookups, `lookup_chain_forms_declaration`, the concrete's producer,
///   `consume_chain_forms`, and the chain-identifier form's `from_field`,
///   `to_field`, and `try_new`.
/// Mocked:  nothing.
#[test]
fn create_chain_forms_hands_an_outside_consumer_a_chain_identifier_form_that_survives_its_field_round_trip()
 {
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
        type Output =
            Result<chain_forms::CreateChainFormsSuccessReturn<()>, CreateChainFormsErrorReturn>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.identifier = ChainFormsIdentifier::EvmV1;
            params.encoder = payload.declaration.concrete;
            let deps = build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                chain_forms::CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(chain_forms::CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> =
        admitted_encoding_selections_declaring_the_required_identifier();
    for &member in CHAIN_FORMS_CONCRETES {
        // Arrange
        let admitted_member = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            AdmitChainFormsSelectionParams { concrete: member },
            serde_json::Value::Null,
        );
        assert!(
            admitted_member.is_ok(),
            "a declared member with no setting supplied is admitted"
        );
        let Ok(admitted_member) = admitted_member else {
            return;
        };
        for &encoder in &encoders {
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(chain_forms::CreateChainFormsParamsOverrides {
                    concrete: Some(admitted_member.selection),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                chain_forms::CreateChainFormsCaseDepsOverrides,
            );
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(
                chain_forms::CreateChainFormsCasePayloadOverrides,
            );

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
// create_chain_forms_hands_an_outside_consumer_a_chain_identifier_form_that_survives_its_field_round_trip

/// Contract: own entry `chain_forms_key_identifier_survives_its_field_round_trip`
///   over the declared set: `<F::Identity as IIdentityForm>::derive_key_identifier`
///   over a scheme and a key, its key identifier yielded by `to_field` and
///   rebuilt by `from_field` → the rebuilt key identifier equals the derived
///   one, and its `KIND` is `CanonicalFieldKind::FixedBytes32`.
/// Arrange: as the private integration test's key identifier block, over each
///   member of `CHAIN_FORMS_CONCRETES` and the encoder its declaration
///   requires, the scheme a real member of `SIGNATURE_SCHEME_IDENTIFIERS`.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each member the case result is `Ok`, the inner result is
///   `Ok`, and the in-place assertions of the forms consumer hold.
/// Boundary: the public `create_chain_forms_case`; the real chain is
///   `create_chain_forms_case`, `create_encoding`, the real concrete declaring
///   `EthereumAbiV1`, `create_chain_forms`, `admit_chain_forms_composition`,
///   its lookups, `lookup_chain_forms_declaration`, the concrete's producer,
///   `consume_chain_forms`, `derive_key_identifier`, and the key identifier
///   form's `to_field` and `from_field`.
/// Mocked:  nothing.
#[test]
fn create_chain_forms_hands_an_outside_consumer_a_key_identifier_that_survives_its_field_round_trip()
 {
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
        type Output =
            Result<chain_forms::CreateChainFormsSuccessReturn<()>, CreateChainFormsErrorReturn>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.identifier = ChainFormsIdentifier::EvmV1;
            params.encoder = payload.declaration.concrete;
            let deps = build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                chain_forms::CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(chain_forms::CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> =
        admitted_encoding_selections_declaring_the_required_identifier();
    for &member in CHAIN_FORMS_CONCRETES {
        // Arrange
        let admitted_member = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            AdmitChainFormsSelectionParams { concrete: member },
            serde_json::Value::Null,
        );
        assert!(
            admitted_member.is_ok(),
            "a declared member with no setting supplied is admitted"
        );
        let Ok(admitted_member) = admitted_member else {
            return;
        };
        for &encoder in &encoders {
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(chain_forms::CreateChainFormsParamsOverrides {
                    concrete: Some(admitted_member.selection),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                chain_forms::CreateChainFormsCaseDepsOverrides,
            );
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(
                chain_forms::CreateChainFormsCasePayloadOverrides,
            );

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
// create_chain_forms_hands_an_outside_consumer_a_key_identifier_that_survives_its_field_round_trip

/// Contract: own entry `chain_forms_signed_intent_survives_its_field_round_trip`
///   over the declared set: `forms.signed_intent` over a chain, a contract, an
///   acting identity, a nonce, an expiry, and a call, its intent yielded by
///   `to_field` and rebuilt by `from_field` → the rebuilt intent equals the
///   one produced, and `F::SignedIntent::KIND` is
///   `CanonicalFieldKind::FixedBytes32`.
/// Arrange: as the private integration test's signed intent block, over each
///   member of `CHAIN_FORMS_CONCRETES` and the encoder its declaration
///   requires.
/// Act:     `create_chain_forms_case(&deps, case_params, case_payload)`.
/// Assert:  for each member the case result is `Ok`, the inner result is
///   `Ok`, and the in-place assertions of the forms consumer hold.
/// Boundary: the public `create_chain_forms_case`; the real chain is
///   `create_chain_forms_case`, `create_encoding`, the real concrete declaring
///   `EthereumAbiV1`, `create_chain_forms`, `admit_chain_forms_composition`,
///   its lookups, `lookup_chain_forms_declaration`, the concrete's producer,
///   `consume_chain_forms`, `signed_intent`, and the intent form's `to_field`
///   and `from_field`.
/// Mocked:  nothing.
#[test]
fn create_chain_forms_hands_an_outside_consumer_forms_that_produce_a_signed_intent_that_survives_its_field_round_trip()
 {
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
        type Output =
            Result<chain_forms::CreateChainFormsSuccessReturn<()>, CreateChainFormsErrorReturn>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            let mut params: CreateChainFormsParams = self.params;
            params.identifier = ChainFormsIdentifier::EvmV1;
            params.encoder = payload.declaration.concrete;
            let deps = build_create_chain_forms_deps(
                self.consumer.clone(),
                payload.encoder,
                chain_forms::CreateChainFormsDepsOverrides {
                    lookup_chain_forms_declaration: Some(lookup_chain_forms_declaration),
                    admit_chain_forms_composition: Some(admit_chain_forms_composition),
                    admit_chain_forms_composition_deps: Some(ADMIT_CHAIN_FORMS_COMPOSITION_DEPS),
                },
            );
            create_chain_forms(
                &deps,
                params,
                build_create_chain_forms_payload(chain_forms::CreateChainFormsPayloadOverrides),
            )
        }
    }

    let encoders: Vec<EncodingConcrete> =
        admitted_encoding_selections_declaring_the_required_identifier();
    for &member in CHAIN_FORMS_CONCRETES {
        // Arrange
        let admitted_member = admit_chain_forms_selection(
            &ADMIT_CHAIN_FORMS_SELECTION_DEPS,
            AdmitChainFormsSelectionParams { concrete: member },
            serde_json::Value::Null,
        );
        assert!(
            admitted_member.is_ok(),
            "a declared member with no setting supplied is admitted"
        );
        let Ok(admitted_member) = admitted_member else {
            return;
        };
        for &encoder in &encoders {
            let params: CreateChainFormsParams =
                build_create_chain_forms_params(chain_forms::CreateChainFormsParamsOverrides {
                    concrete: Some(admitted_member.selection),
                    ..Default::default()
                });
            let deps = build_create_chain_forms_case_deps(
                CaseConsumer {
                    params,
                    consumer: Consumer,
                },
                chain_forms::CreateChainFormsCaseDepsOverrides,
            );
            let case_params = build_create_chain_forms_case_params(
                chain_forms::CreateChainFormsCaseParamsOverrides {
                    encoding: Some(CreateEncodingParams { selection: encoder }),
                },
            );
            let case_payload = build_create_chain_forms_case_payload(
                chain_forms::CreateChainFormsCasePayloadOverrides,
            );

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
// create_chain_forms_hands_an_outside_consumer_forms_that_produce_a_signed_intent_that_survives_its_field_round_trip
