#![allow(clippy::expect_used)]

use chain_forms::{
    ConsumeChainFormsParams, ConsumeChainFormsPayload, ConsumeCreateChainFormsCaseParams,
    ConsumeCreateChainFormsCasePayload, CreateChainFormsReturn, IChainForms, IChainFormsConsumer,
    ICreateChainFormsCaseConsumer, build_create_chain_forms_case_deps,
    build_create_chain_forms_case_params, build_create_chain_forms_case_payload,
    build_create_chain_forms_deps, build_create_chain_forms_params,
    build_create_chain_forms_payload, create_chain_forms, create_chain_forms_case,
};
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, FromFieldErrorReturn, IDecoderAdapter, IEncoderAdapter,
};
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

/// Contract: Chain identifier → a refused chain identifier is returned as
///   `AdmitContextsErrorReturn::ChainIdentifier(error)` with the form's
///   refusal unchanged.
/// Arrange: `build_admit_contexts_params` overriding `chain_identifier` with
///   the text value.
/// Act:     `admit_contexts`, once.
/// Assert:  `result.err()` equals `Some(AdmitContextsErrorReturn::
///   ChainIdentifier(FromFieldErrorReturn::WrongKind { expected:
///   CanonicalFieldKind::Unsigned256 }))`.
#[test]
fn admit_contexts_refuses_a_chain_identifier_of_another_kind() {
    // Arrange
    struct ChainFormsConsumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl IChainFormsConsumer for ChainFormsConsumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result: AdmitContextsReturn<F, MintPurpose> = admit_contexts(
                &build_admit_contexts_deps(Default::default()),
                self.params.clone(),
                build_admit_contexts_payload(self.context, MintPurpose::Mint, Default::default()),
            );
            assert_eq!(
                result.err(),
                Some(AdmitContextsErrorReturn::ChainIdentifier(
                    FromFieldErrorReturn::WrongKind {
                        expected: CanonicalFieldKind::Unsigned256,
                    }
                ))
            );
        }
    }

    struct CaseConsumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer<'_> {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            create_chain_forms(
                &build_create_chain_forms_deps(
                    ChainFormsConsumer {
                        context: self.context,
                        params: self.params.clone(),
                    },
                    payload.encoder,
                    Default::default(),
                ),
                {
                    let mut params = build_create_chain_forms_params(Default::default());
                    params.encoder = payload.declaration.concrete;
                    params
                },
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    let params = build_admit_contexts_params(AdmitContextsParamsOverrides {
        chain_identifier: Some(CanonicalFieldValue::Text(
            "not a field of this form".to_string(),
        )),
        ..Default::default()
    });
    let context = build_canonical_delivery_context(Default::default());
    let deps = build_create_chain_forms_case_deps(
        CaseConsumer {
            context: &context,
            params,
        },
        Default::default(),
    );

    // Act
    let result = create_chain_forms_case(
        &deps,
        build_create_chain_forms_case_params(Default::default()),
        build_create_chain_forms_case_payload(Default::default()),
    );

    // Assert
    assert!(result.is_ok());
    assert!(result.is_ok_and(|success| success.output.is_ok()));
    // admit_contexts_refuses_a_chain_identifier_of_another_kind
}

/// Contract: each field other than the chain identifier → the refusal is
///   `AdmitContextsErrorReturn::Field { field, error }` with the field's
///   variant and the literal expected kind.
/// Arrange: for `EntitlementContract`, `build_admit_contexts_params`
///   overriding `entitlement_contract`; for each of `SourceEntitlement`,
///   `TargetEntitlement`, `OldInterval`, `NewInterval`, `Seller`, and `Buyer`,
///   `build_canonical_delivery_context` overriding that field alone to the
///   text value.
/// Act:     `admit_contexts`, once per field.
/// Assert:  each `result.err()` equals `Some(AdmitContextsErrorReturn::
///   Field { field, error: FromFieldErrorReturn::WrongKind { expected } })`
///   with `expected` `FixedBytes20` for `EntitlementContract`, `Seller`, and
///   `Buyer`, `Unsigned256` for `SourceEntitlement` and `TargetEntitlement`,
///   and `Unsigned64` for `OldInterval` and `NewInterval`.
#[test]
fn admit_contexts_names_the_field_that_held_a_value_of_another_kind() {
    // Arrange
    struct ChainFormsConsumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
        expected: AdmitContextsErrorReturn,
    }

    impl IChainFormsConsumer for ChainFormsConsumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result: AdmitContextsReturn<F, MintPurpose> = admit_contexts(
                &build_admit_contexts_deps(Default::default()),
                self.params.clone(),
                build_admit_contexts_payload(self.context, MintPurpose::Mint, Default::default()),
            );
            assert_eq!(result.err(), Some(self.expected));
        }
    }

    struct CaseConsumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
        expected: AdmitContextsErrorReturn,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer<'_> {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            create_chain_forms(
                &build_create_chain_forms_deps(
                    ChainFormsConsumer {
                        context: self.context,
                        params: self.params.clone(),
                        expected: self.expected,
                    },
                    payload.encoder,
                    Default::default(),
                ),
                {
                    let mut params = build_create_chain_forms_params(Default::default());
                    params.encoder = payload.declaration.concrete;
                    params
                },
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    // Act / Assert — each form-typed field in turn.
    for (field, expected) in [
        (
            DeliveryContextField::EntitlementContract,
            CanonicalFieldKind::FixedBytes20,
        ),
        (
            DeliveryContextField::SourceEntitlement,
            CanonicalFieldKind::Unsigned256,
        ),
        (
            DeliveryContextField::TargetEntitlement,
            CanonicalFieldKind::Unsigned256,
        ),
        (
            DeliveryContextField::OldInterval,
            CanonicalFieldKind::Unsigned64,
        ),
        (
            DeliveryContextField::NewInterval,
            CanonicalFieldKind::Unsigned64,
        ),
        (
            DeliveryContextField::Seller,
            CanonicalFieldKind::FixedBytes20,
        ),
        (
            DeliveryContextField::Buyer,
            CanonicalFieldKind::FixedBytes20,
        ),
    ] {
        let refused = CanonicalFieldValue::Text("not a field of this form".to_string());
        let (params_overrides, context_overrides) = match field {
            DeliveryContextField::EntitlementContract => (
                AdmitContextsParamsOverrides {
                    entitlement_contract: Some(refused),
                    ..Default::default()
                },
                CanonicalDeliveryContextOverrides::default(),
            ),
            DeliveryContextField::SourceEntitlement => (
                AdmitContextsParamsOverrides::default(),
                CanonicalDeliveryContextOverrides {
                    source_entitlement: Some(refused),
                    ..Default::default()
                },
            ),
            DeliveryContextField::TargetEntitlement => (
                AdmitContextsParamsOverrides::default(),
                CanonicalDeliveryContextOverrides {
                    target_entitlement: Some(refused),
                    ..Default::default()
                },
            ),
            DeliveryContextField::OldInterval => (
                AdmitContextsParamsOverrides::default(),
                CanonicalDeliveryContextOverrides {
                    old_interval: Some(refused),
                    ..Default::default()
                },
            ),
            DeliveryContextField::NewInterval => (
                AdmitContextsParamsOverrides::default(),
                CanonicalDeliveryContextOverrides {
                    new_interval: Some(refused),
                    ..Default::default()
                },
            ),
            DeliveryContextField::Seller => (
                AdmitContextsParamsOverrides::default(),
                CanonicalDeliveryContextOverrides {
                    seller: Some(refused),
                    ..Default::default()
                },
            ),
            DeliveryContextField::Buyer => (
                AdmitContextsParamsOverrides::default(),
                CanonicalDeliveryContextOverrides {
                    buyer: Some(refused),
                    ..Default::default()
                },
            ),
        };
        let params = build_admit_contexts_params(params_overrides);
        let context = build_canonical_delivery_context(context_overrides);
        let deps = build_create_chain_forms_case_deps(
            CaseConsumer {
                context: &context,
                params,
                expected: AdmitContextsErrorReturn::Field {
                    field,
                    error: FromFieldErrorReturn::WrongKind { expected },
                },
            },
            Default::default(),
        );
        let result = create_chain_forms_case(
            &deps,
            build_create_chain_forms_case_params(Default::default()),
            build_create_chain_forms_case_payload(Default::default()),
        );
        assert!(result.is_ok());
        assert!(result.is_ok_and(|success| success.output.is_ok()));
    }
    // admit_contexts_names_the_field_that_held_a_value_of_another_kind
}

/// Contract: Ordering → the first refused field in transcript order returns
///   and the later fields are not built.
/// Arrange: the defaults overriding to the text value, in turn,
///   `chain_identifier` and `buyer`; `entitlement_contract` and `seller`;
///   `source_entitlement` and `new_interval`; `target_entitlement` and
///   `old_interval`; `old_interval` and `buyer`; and `seller` and `buyer`.
/// Act:     `admit_contexts`, once per context.
/// Assert:  the results equal the refusals of `chain_identifier` as
///   `ChainIdentifier` (`Unsigned256`), `EntitlementContract` (`FixedBytes20`),
///   `SourceEntitlement` (`Unsigned256`), `TargetEntitlement` (`Unsigned256`),
///   `OldInterval` (`Unsigned64`), and `Seller` (`FixedBytes20`), asserted
///   whole by `assert_eq!` with literal expected kinds, never a form's `KIND`.
#[test]
fn admit_contexts_returns_the_first_refusal_in_transcript_order() {
    // Arrange
    struct ChainFormsConsumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
        expected: AdmitContextsErrorReturn,
    }

    impl IChainFormsConsumer for ChainFormsConsumer<'_> {
        type Output = ();

        fn consume_chain_forms<F: IChainForms>(
            &self,
            _params: ConsumeChainFormsParams,
            _payload: ConsumeChainFormsPayload<F>,
        ) -> Self::Output {
            let result: AdmitContextsReturn<F, MintPurpose> = admit_contexts(
                &build_admit_contexts_deps(Default::default()),
                self.params.clone(),
                build_admit_contexts_payload(self.context, MintPurpose::Mint, Default::default()),
            );
            assert_eq!(result.err(), Some(self.expected));
        }
    }

    struct CaseConsumer<'a> {
        context: &'a CanonicalDeliveryContext,
        params: AdmitContextsParams,
        expected: AdmitContextsErrorReturn,
    }

    impl ICreateChainFormsCaseConsumer for CaseConsumer<'_> {
        type Output = CreateChainFormsReturn<()>;

        fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
            &self,
            _params: ConsumeCreateChainFormsCaseParams,
            payload: ConsumeCreateChainFormsCasePayload<'_, E>,
        ) -> Self::Output {
            create_chain_forms(
                &build_create_chain_forms_deps(
                    ChainFormsConsumer {
                        context: self.context,
                        params: self.params.clone(),
                        expected: self.expected,
                    },
                    payload.encoder,
                    Default::default(),
                ),
                {
                    let mut params = build_create_chain_forms_params(Default::default());
                    params.encoder = payload.declaration.concrete;
                    params
                },
                build_create_chain_forms_payload(Default::default()),
            )
        }
    }

    // Act / Assert — each pair of refused fields in turn.
    for (params_overrides, context_overrides, expected) in [
        (
            AdmitContextsParamsOverrides {
                chain_identifier: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                ..Default::default()
            },
            CanonicalDeliveryContextOverrides {
                buyer: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                ..Default::default()
            },
            AdmitContextsErrorReturn::ChainIdentifier(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned256,
            }),
        ),
        (
            AdmitContextsParamsOverrides {
                entitlement_contract: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                ..Default::default()
            },
            CanonicalDeliveryContextOverrides {
                seller: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                ..Default::default()
            },
            AdmitContextsErrorReturn::Field {
                field: DeliveryContextField::EntitlementContract,
                error: FromFieldErrorReturn::WrongKind {
                    expected: CanonicalFieldKind::FixedBytes20,
                },
            },
        ),
        (
            AdmitContextsParamsOverrides::default(),
            CanonicalDeliveryContextOverrides {
                source_entitlement: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                new_interval: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                ..Default::default()
            },
            AdmitContextsErrorReturn::Field {
                field: DeliveryContextField::SourceEntitlement,
                error: FromFieldErrorReturn::WrongKind {
                    expected: CanonicalFieldKind::Unsigned256,
                },
            },
        ),
        (
            AdmitContextsParamsOverrides::default(),
            CanonicalDeliveryContextOverrides {
                target_entitlement: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                old_interval: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                ..Default::default()
            },
            AdmitContextsErrorReturn::Field {
                field: DeliveryContextField::TargetEntitlement,
                error: FromFieldErrorReturn::WrongKind {
                    expected: CanonicalFieldKind::Unsigned256,
                },
            },
        ),
        (
            AdmitContextsParamsOverrides::default(),
            CanonicalDeliveryContextOverrides {
                old_interval: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                buyer: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                ..Default::default()
            },
            AdmitContextsErrorReturn::Field {
                field: DeliveryContextField::OldInterval,
                error: FromFieldErrorReturn::WrongKind {
                    expected: CanonicalFieldKind::Unsigned64,
                },
            },
        ),
        (
            AdmitContextsParamsOverrides::default(),
            CanonicalDeliveryContextOverrides {
                seller: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                buyer: Some(CanonicalFieldValue::Text(
                    "not a field of this form".to_string(),
                )),
                ..Default::default()
            },
            AdmitContextsErrorReturn::Field {
                field: DeliveryContextField::Seller,
                error: FromFieldErrorReturn::WrongKind {
                    expected: CanonicalFieldKind::FixedBytes20,
                },
            },
        ),
    ] {
        let params = build_admit_contexts_params(params_overrides);
        let context = build_canonical_delivery_context(context_overrides);
        let deps = build_create_chain_forms_case_deps(
            CaseConsumer {
                context: &context,
                params,
                expected,
            },
            Default::default(),
        );
        let result = create_chain_forms_case(
            &deps,
            build_create_chain_forms_case_params(Default::default()),
            build_create_chain_forms_case_payload(Default::default()),
        );
        assert!(result.is_ok());
        assert!(result.is_ok_and(|success| success.output.is_ok()));
    }
    // admit_contexts_returns_the_first_refusal_in_transcript_order
}
