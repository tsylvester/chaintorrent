//! Unit tests for closed bounded `*FormDescriptor` spellings, wire codes, projections, boundary admissions/refusals, and EVM ABI `FieldFrameSchema` definitions.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor};

use super::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, CompatibilitySuiteIdFormDescriptor,
    ContentTermsFormDescriptor, ContentTermsPolicyIdentifier, DeploymentIdFormDescriptor,
    DeploymentIdentityDomain, DeploymentIdentityError, DigestBytes64PaymentAssetViewOverrides,
    ENCODING_VERSION_TAG_BYTES, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides,
    IntervalIndexFormDescriptor, MAX_CAIP19_ASSET_TYPE_BYTES, MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES,
    MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES, MAX_CONTENT_TERMS_ABI_BYTES,
    MAX_CONTENT_TERMS_ENCODED_BYTES, MAX_CONTENT_TERMS_TEXT_BYTES, MAX_LICENSE_IDENTIFIER_BYTES,
    MIN_CAIP19_ASSET_TYPE_BYTES, MIN_CONTENT_TERMS_TEXT_BYTES, MIN_LICENSE_IDENTIFIER_BYTES,
    ParameterSetDigestFormDescriptor, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES, VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES,
    build_caip19_payment_asset_view, build_digest_bytes64_payment_asset_view,
    build_evm_bytes20_principal_view, build_evm_uint256_entitlement_view,
    build_protocol_bytes64_entitlement_view, build_protocol_bytes64_principal_view,
};

/// Covers: IC-05@v2, IC-09@v2, FF-04, LC-10@v2, LI-01@v2, XA-01@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-WIRE-CODE@v2, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN@v2, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// Contract: all eight closed *FormDescriptor sets expose distinct canonical spellings, nonzero wire codes, single_use_form_descriptor, view/policy/asset_kind projections, exact boundary admission/refusal, and validated EVM ABI FieldFrameSchemas across all fifteen variants.
/// Arrange: ALL slices of all eight *FormDescriptor types, multi-variant PrincipalIdView, EntitlementIdView, and PaymentAssetIdView instances, and unrecognized spellings and wire codes for each descriptor domain.
/// Act: evaluate single_use_form_descriptor(), view.form_descriptor(), asset_kind(), policy(), ALL.map(name), ALL.map(wire_code), try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, unknown-name/wire-code refusals, and ALL.map(schema) across all fifteen closed descriptor variants.
/// Assert: projections match, all fifteen spellings are distinct and match exact canonical names and nonzero wire codes, every spelling and wire code round-trips via try_from_* and TryFrom, every unknown spelling and wire code fails closed with exact DeploymentIdentityDomain, and all fifteen schemas match their declared FieldDescriptor sequence and max_encoded_bytes ceiling.
#[test]
fn closed_form_descriptors_expose_canonical_spellings_wire_codes_projections_admissions_and_schemas()
 {
    // Arrange
    let evm_principal_view = PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(
        EvmBytes20PrincipalViewOverrides::default(),
    ));
    let proto_principal_view = PrincipalIdView::ProtocolBytes64(
        build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
    );
    let evm_ent_view = EntitlementIdView::EvmUint256(build_evm_uint256_entitlement_view(
        EvmUint256EntitlementViewOverrides::default(),
    ));
    let proto_ent_view = EntitlementIdView::ProtocolBytes64(
        build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides::default()),
    );
    let digest_asset_view = PaymentAssetIdView::Digest(build_digest_bytes64_payment_asset_view(
        DigestBytes64PaymentAssetViewOverrides::default(),
    ));
    let native_asset_view = PaymentAssetIdView::Caip19Native(build_caip19_payment_asset_view(
        Caip19PaymentAssetViewOverrides::default(),
    ));
    let contract_asset_view = PaymentAssetIdView::Caip19ContractAsset(
        build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
            asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
            ..Caip19PaymentAssetViewOverrides::default()
        }),
    );

    let bad_dep_name = "bad_deployment_form";
    let bad_suite_name = "bad_suite_form";
    let bad_param_name = "none";
    let bad_principal_name = "bad_principal_form";
    let bad_entitlement_name = "bad_entitlement_form";
    let bad_interval_name = "bad_interval_form";
    let bad_payment_name = "bad_payment_asset_form";
    let bad_terms_name = "bad_content_terms_form";

    // Act
    let evm_principal_form = evm_principal_view.form_descriptor();
    let proto_principal_form = proto_principal_view.form_descriptor();
    let evm_ent_form = evm_ent_view.form_descriptor();
    let proto_ent_form = proto_ent_view.form_descriptor();
    let digest_asset_form = digest_asset_view.form_descriptor();
    let native_asset_form = native_asset_view.form_descriptor();
    let contract_asset_form = contract_asset_view.form_descriptor();
    let payment_asset_kinds =
        PaymentAssetIdFormDescriptor::ALL.map(PaymentAssetIdFormDescriptor::asset_kind);
    let content_terms_policies =
        ContentTermsFormDescriptor::ALL.map(ContentTermsFormDescriptor::policy);

    let dep_names = DeploymentIdFormDescriptor::ALL.map(|d| d.name());
    let dep_codes = DeploymentIdFormDescriptor::ALL.map(|d| d.wire_code());
    let suite_names = CompatibilitySuiteIdFormDescriptor::ALL.map(|d| d.name());
    let suite_codes = CompatibilitySuiteIdFormDescriptor::ALL.map(|d| d.wire_code());
    let param_names = ParameterSetDigestFormDescriptor::ALL.map(|d| d.name());
    let param_codes = ParameterSetDigestFormDescriptor::ALL.map(|d| d.wire_code());
    let principal_names = PrincipalIdFormDescriptor::ALL.map(|d| d.name());
    let principal_codes = PrincipalIdFormDescriptor::ALL.map(|d| d.wire_code());
    let entitlement_names = EntitlementIdFormDescriptor::ALL.map(|d| d.name());
    let entitlement_codes = EntitlementIdFormDescriptor::ALL.map(|d| d.wire_code());
    let interval_names = IntervalIndexFormDescriptor::ALL.map(|d| d.name());
    let interval_codes = IntervalIndexFormDescriptor::ALL.map(|d| d.wire_code());
    let payment_names = PaymentAssetIdFormDescriptor::ALL.map(|d| d.name());
    let payment_codes = PaymentAssetIdFormDescriptor::ALL.map(|d| d.wire_code());
    let terms_names = ContentTermsFormDescriptor::ALL.map(|d| d.name());
    let terms_codes = ContentTermsFormDescriptor::ALL.map(|d| d.wire_code());
    let unique_form_names: BTreeSet<&'static str> = dep_names
        .into_iter()
        .chain(suite_names)
        .chain(param_names)
        .chain(principal_names)
        .chain(entitlement_names)
        .chain(interval_names)
        .chain(payment_names)
        .chain(terms_names)
        .collect();

    let dep_admissions = DeploymentIdFormDescriptor::ALL.map(|d| {
        (
            d,
            DeploymentIdFormDescriptor::try_from_name(d.name()),
            DeploymentIdFormDescriptor::try_from(d.name()),
            DeploymentIdFormDescriptor::try_from_wire_code(d.wire_code()),
            DeploymentIdFormDescriptor::try_from(d.wire_code()),
        )
    });
    let suite_admissions = CompatibilitySuiteIdFormDescriptor::ALL.map(|d| {
        (
            d,
            CompatibilitySuiteIdFormDescriptor::try_from_name(d.name()),
            CompatibilitySuiteIdFormDescriptor::try_from(d.name()),
            CompatibilitySuiteIdFormDescriptor::try_from_wire_code(d.wire_code()),
            CompatibilitySuiteIdFormDescriptor::try_from(d.wire_code()),
        )
    });
    let param_admissions = ParameterSetDigestFormDescriptor::ALL.map(|d| {
        (
            d,
            ParameterSetDigestFormDescriptor::try_from_name(d.name()),
            ParameterSetDigestFormDescriptor::try_from(d.name()),
            ParameterSetDigestFormDescriptor::try_from_wire_code(d.wire_code()),
            ParameterSetDigestFormDescriptor::try_from(d.wire_code()),
        )
    });
    let principal_admissions = PrincipalIdFormDescriptor::ALL.map(|d| {
        (
            d,
            PrincipalIdFormDescriptor::try_from_name(d.name()),
            PrincipalIdFormDescriptor::try_from(d.name()),
            PrincipalIdFormDescriptor::try_from_wire_code(d.wire_code()),
            PrincipalIdFormDescriptor::try_from(d.wire_code()),
        )
    });
    let entitlement_admissions = EntitlementIdFormDescriptor::ALL.map(|d| {
        (
            d,
            EntitlementIdFormDescriptor::try_from_name(d.name()),
            EntitlementIdFormDescriptor::try_from(d.name()),
            EntitlementIdFormDescriptor::try_from_wire_code(d.wire_code()),
            EntitlementIdFormDescriptor::try_from(d.wire_code()),
        )
    });
    let interval_admissions = IntervalIndexFormDescriptor::ALL.map(|d| {
        (
            d,
            IntervalIndexFormDescriptor::try_from_name(d.name()),
            IntervalIndexFormDescriptor::try_from(d.name()),
            IntervalIndexFormDescriptor::try_from_wire_code(d.wire_code()),
            IntervalIndexFormDescriptor::try_from(d.wire_code()),
        )
    });
    let payment_admissions = PaymentAssetIdFormDescriptor::ALL.map(|d| {
        (
            d,
            PaymentAssetIdFormDescriptor::try_from_name(d.name()),
            PaymentAssetIdFormDescriptor::try_from(d.name()),
            PaymentAssetIdFormDescriptor::try_from_wire_code(d.wire_code()),
            PaymentAssetIdFormDescriptor::try_from(d.wire_code()),
        )
    });
    let terms_admissions = ContentTermsFormDescriptor::ALL.map(|d| {
        (
            d,
            ContentTermsFormDescriptor::try_from_name(d.name()),
            ContentTermsFormDescriptor::try_from(d.name()),
            ContentTermsFormDescriptor::try_from_wire_code(d.wire_code()),
            ContentTermsFormDescriptor::try_from(d.wire_code()),
        )
    });

    let dep_name_err = DeploymentIdFormDescriptor::try_from_name(bad_dep_name);
    let dep_code_err = DeploymentIdFormDescriptor::try_from_wire_code(0);
    let suite_name_err = CompatibilitySuiteIdFormDescriptor::try_from_name(bad_suite_name);
    let suite_code_err = CompatibilitySuiteIdFormDescriptor::try_from_wire_code(2);
    let param_name_err = ParameterSetDigestFormDescriptor::try_from_name(bad_param_name);
    let param_code_err = ParameterSetDigestFormDescriptor::try_from_wire_code(2);
    let principal_name_err = PrincipalIdFormDescriptor::try_from_name(bad_principal_name);
    let principal_code_err = PrincipalIdFormDescriptor::try_from_wire_code(3);
    let entitlement_name_err = EntitlementIdFormDescriptor::try_from_name(bad_entitlement_name);
    let entitlement_code_err = EntitlementIdFormDescriptor::try_from_wire_code(3);
    let interval_name_err = IntervalIndexFormDescriptor::try_from_name(bad_interval_name);
    let interval_code_err = IntervalIndexFormDescriptor::try_from_wire_code(4);
    let payment_name_err = PaymentAssetIdFormDescriptor::try_from_name(bad_payment_name);
    let payment_code_err = PaymentAssetIdFormDescriptor::try_from_wire_code(4);
    let terms_name_err = ContentTermsFormDescriptor::try_from_name(bad_terms_name);
    let terms_code_err = ContentTermsFormDescriptor::try_from_wire_code(3);

    let dep_schemas = DeploymentIdFormDescriptor::ALL.map(|d| d.schema().expect("dep schema"));
    let suite_schemas =
        CompatibilitySuiteIdFormDescriptor::ALL.map(|d| d.schema().expect("suite schema"));
    let param_schemas =
        ParameterSetDigestFormDescriptor::ALL.map(|d| d.schema().expect("param schema"));
    let principal_schemas =
        PrincipalIdFormDescriptor::ALL.map(|d| d.schema().expect("principal schema"));
    let entitlement_schemas =
        EntitlementIdFormDescriptor::ALL.map(|d| d.schema().expect("entitlement schema"));
    let interval_schemas =
        IntervalIndexFormDescriptor::ALL.map(|d| d.schema().expect("interval schema"));
    let payment_schemas =
        PaymentAssetIdFormDescriptor::ALL.map(|d| d.schema().expect("payment schema"));
    let terms_schemas = ContentTermsFormDescriptor::ALL.map(|d| d.schema().expect("terms schema"));

    // Assert
    assert_eq!(ENCODING_VERSION_TAG_BYTES, 1);
    assert_eq!(VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES, 33);
    assert_eq!(VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES, 65);
    assert_eq!(MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES, 352);
    assert_eq!(MAX_CAIP19_PAYMENT_ASSET_ENCODED_BYTES, 353);
    assert_eq!(MAX_CONTENT_TERMS_ABI_BYTES, 16_800);
    assert_eq!(MAX_CONTENT_TERMS_ENCODED_BYTES, 16_801);
    assert_eq!(
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
        }
    );
    assert_eq!(evm_principal_form, PrincipalIdFormDescriptor::EvmBytes20);
    assert_eq!(
        proto_principal_form,
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(evm_ent_form, EntitlementIdFormDescriptor::EvmUint256);
    assert_eq!(proto_ent_form, EntitlementIdFormDescriptor::ProtocolBytes64);
    assert_eq!(digest_asset_form, PaymentAssetIdFormDescriptor::Digest);
    assert_eq!(
        native_asset_form,
        PaymentAssetIdFormDescriptor::Caip19Native
    );
    assert_eq!(
        contract_asset_form,
        PaymentAssetIdFormDescriptor::Caip19ContractAsset
    );
    assert_eq!(
        payment_asset_kinds,
        [
            None,
            Some(PaymentAssetKindIdentifier::Native),
            Some(PaymentAssetKindIdentifier::ContractAsset),
        ]
    );
    assert_eq!(
        content_terms_policies,
        [
            ContentTermsPolicyIdentifier::RightsHolder,
            ContentTermsPolicyIdentifier::ProjectPackage,
        ]
    );

    assert_eq!(unique_form_names.len(), 15);
    assert_eq!(dep_names, ["deployment_id_bytes64"]);
    assert_eq!(dep_codes, [1_u8]);
    assert_eq!(suite_names, ["compatibility_suite_id_bytes64"]);
    assert_eq!(suite_codes, [1_u8]);
    assert_eq!(param_names, ["parameter_set_digest_bytes64"]);
    assert_eq!(param_codes, [1_u8]);
    assert_eq!(
        principal_names,
        ["principal_id_evm_bytes20", "principal_id_protocol_bytes64"]
    );
    assert_eq!(principal_codes, [1_u8, 2_u8]);
    assert_eq!(
        entitlement_names,
        [
            "entitlement_id_evm_uint256",
            "entitlement_id_protocol_bytes64",
        ]
    );
    assert_eq!(entitlement_codes, [1_u8, 2_u8]);
    assert_eq!(
        interval_names,
        [
            "interval_index_genesis_zero",
            "interval_index_post_genesis_positive",
            "interval_index_unconstrained_u64",
        ]
    );
    assert_eq!(interval_codes, [1_u8, 2_u8, 3_u8]);
    assert_eq!(
        payment_names,
        [
            "payment_asset_digest_bytes64",
            "payment_asset_caip19_native_bytes64",
            "payment_asset_caip19_contract_asset_bytes64",
        ]
    );
    assert_eq!(payment_codes, [1_u8, 2_u8, 3_u8]);
    assert_eq!(
        terms_names,
        [
            "content_terms_rights_holder",
            "content_terms_project_package",
        ]
    );
    assert_eq!(terms_codes, [1_u8, 2_u8]);

    for (desc, by_name, try_name, by_code, try_code) in dep_admissions {
        assert_eq!(by_name, Ok(desc));
        assert_eq!(try_name, Ok(desc));
        assert_eq!(by_code, Ok(desc));
        assert_eq!(try_code, Ok(desc));
    }
    for (desc, by_name, try_name, by_code, try_code) in suite_admissions {
        assert_eq!(by_name, Ok(desc));
        assert_eq!(try_name, Ok(desc));
        assert_eq!(by_code, Ok(desc));
        assert_eq!(try_code, Ok(desc));
    }
    for (desc, by_name, try_name, by_code, try_code) in param_admissions {
        assert_eq!(by_name, Ok(desc));
        assert_eq!(try_name, Ok(desc));
        assert_eq!(by_code, Ok(desc));
        assert_eq!(try_code, Ok(desc));
    }
    for (desc, by_name, try_name, by_code, try_code) in principal_admissions {
        assert_eq!(by_name, Ok(desc));
        assert_eq!(try_name, Ok(desc));
        assert_eq!(by_code, Ok(desc));
        assert_eq!(try_code, Ok(desc));
    }
    for (desc, by_name, try_name, by_code, try_code) in entitlement_admissions {
        assert_eq!(by_name, Ok(desc));
        assert_eq!(try_name, Ok(desc));
        assert_eq!(by_code, Ok(desc));
        assert_eq!(try_code, Ok(desc));
    }
    for (desc, by_name, try_name, by_code, try_code) in interval_admissions {
        assert_eq!(by_name, Ok(desc));
        assert_eq!(try_name, Ok(desc));
        assert_eq!(by_code, Ok(desc));
        assert_eq!(try_code, Ok(desc));
    }
    for (desc, by_name, try_name, by_code, try_code) in payment_admissions {
        assert_eq!(by_name, Ok(desc));
        assert_eq!(try_name, Ok(desc));
        assert_eq!(by_code, Ok(desc));
        assert_eq!(try_code, Ok(desc));
    }
    for (desc, by_name, try_name, by_code, try_code) in terms_admissions {
        assert_eq!(by_name, Ok(desc));
        assert_eq!(try_name, Ok(desc));
        assert_eq!(by_code, Ok(desc));
        assert_eq!(try_code, Ok(desc));
    }

    assert_eq!(
        dep_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::DeploymentIdForm,
            unrecognized_name: "bad_deployment_form".to_owned(),
        })
    );
    assert_eq!(
        dep_code_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::DeploymentIdForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        suite_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::CompatibilitySuiteIdForm,
            unrecognized_name: "bad_suite_form".to_owned(),
        })
    );
    assert_eq!(
        suite_code_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::CompatibilitySuiteIdForm,
            wire_code: 2,
        })
    );
    assert_eq!(
        param_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::ParameterSetDigestForm,
            unrecognized_name: "none".to_owned(),
        })
    );
    assert_eq!(
        param_code_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::ParameterSetDigestForm,
            wire_code: 2,
        })
    );
    assert_eq!(
        principal_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::PrincipalIdForm,
            unrecognized_name: "bad_principal_form".to_owned(),
        })
    );
    assert_eq!(
        principal_code_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::PrincipalIdForm,
            wire_code: 3,
        })
    );
    assert_eq!(
        entitlement_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::EntitlementIdForm,
            unrecognized_name: "bad_entitlement_form".to_owned(),
        })
    );
    assert_eq!(
        entitlement_code_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::EntitlementIdForm,
            wire_code: 3,
        })
    );
    assert_eq!(
        interval_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::IntervalIndexForm,
            unrecognized_name: "bad_interval_form".to_owned(),
        })
    );
    assert_eq!(
        interval_code_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::IntervalIndexForm,
            wire_code: 4,
        })
    );
    assert_eq!(
        payment_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::PaymentAssetIdForm,
            unrecognized_name: "bad_payment_asset_form".to_owned(),
        })
    );
    assert_eq!(
        payment_code_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::PaymentAssetIdForm,
            wire_code: 4,
        })
    );
    assert_eq!(
        terms_name_err,
        Err(DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::ContentTermsForm,
            unrecognized_name: "bad_content_terms_form".to_owned(),
        })
    );
    assert_eq!(
        terms_code_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::ContentTermsForm,
            wire_code: 3,
        })
    );

    assert_eq!(dep_schemas[0].descriptors(), &[FieldDescriptor::Bytes64]);
    assert_eq!(dep_schemas[0].max_encoded_bytes(), BYTES64_IDENTIFIER_BYTES);
    assert_eq!(suite_schemas[0].descriptors(), &[FieldDescriptor::Bytes64]);
    assert_eq!(
        suite_schemas[0].max_encoded_bytes(),
        BYTES64_IDENTIFIER_BYTES
    );
    assert_eq!(param_schemas[0].descriptors(), &[FieldDescriptor::Bytes64]);
    assert_eq!(
        param_schemas[0].max_encoded_bytes(),
        BYTES64_IDENTIFIER_BYTES
    );
    assert_eq!(
        principal_schemas[0].descriptors(),
        &[FieldDescriptor::Bytes20]
    );
    assert_eq!(principal_schemas[0].max_encoded_bytes(), 32);
    assert_eq!(
        principal_schemas[1].descriptors(),
        &[FieldDescriptor::Bytes64]
    );
    assert_eq!(
        principal_schemas[1].max_encoded_bytes(),
        BYTES64_IDENTIFIER_BYTES
    );
    assert_eq!(
        entitlement_schemas[0].descriptors(),
        &[FieldDescriptor::Uint256]
    );
    assert_eq!(entitlement_schemas[0].max_encoded_bytes(), 32);
    assert_eq!(
        entitlement_schemas[1].descriptors(),
        &[FieldDescriptor::Bytes64]
    );
    assert_eq!(
        entitlement_schemas[1].max_encoded_bytes(),
        BYTES64_IDENTIFIER_BYTES
    );
    for schema in &interval_schemas {
        assert_eq!(schema.descriptors(), &[FieldDescriptor::Uint64]);
        assert_eq!(schema.max_encoded_bytes(), 32);
    }
    assert_eq!(
        payment_schemas[0].descriptors(),
        &[FieldDescriptor::Bytes64]
    );
    assert_eq!(
        payment_schemas[0].max_encoded_bytes(),
        BYTES64_IDENTIFIER_BYTES
    );
    let expected_caip_descriptors = [
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: MIN_CAIP19_ASSET_TYPE_BYTES,
            max_bytes: MAX_CAIP19_ASSET_TYPE_BYTES,
        }),
    ];
    for schema in &payment_schemas[1..] {
        assert_eq!(schema.descriptors(), &expected_caip_descriptors);
        assert_eq!(
            schema.max_encoded_bytes(),
            MAX_CAIP19_PAYMENT_ASSET_ABI_BYTES
        );
    }
    let expected_terms_descriptors = [
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: MIN_LICENSE_IDENTIFIER_BYTES,
            max_bytes: MAX_LICENSE_IDENTIFIER_BYTES,
        }),
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: MIN_CONTENT_TERMS_TEXT_BYTES,
            max_bytes: MAX_CONTENT_TERMS_TEXT_BYTES,
        }),
        FieldDescriptor::Bool,
        FieldDescriptor::Bool,
    ];
    for schema in &terms_schemas {
        assert_eq!(schema.descriptors(), &expected_terms_descriptors);
        assert_eq!(schema.max_encoded_bytes(), MAX_CONTENT_TERMS_ABI_BYTES);
    }
} // closed_form_descriptors_expose_canonical_spellings_wire_codes_projections_admissions_and_schemas
