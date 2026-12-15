//! Conformance `Overrides`/`build_*` builders and in-package persisted regression and boundary fixtures for [`super::run_deployment_identity_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use canonical_codec::field_frame::FieldValue;

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    ContentTermsFormDescriptor, ContentTermsProduct, ContentTermsProductConstructorParams,
    ContentTermsProductReceiptParams, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdReceiptParams, InternalBytesReturn, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexReceiptParams,
    MAX_CAIP19_ASSET_TYPE_BYTES, MAX_CONTENT_TERMS_TEXT_BYTES, MAX_LICENSE_IDENTIFIER_BYTES,
    MIN_CONTENT_TERMS_TEXT_BYTES, MIN_LICENSE_IDENTIFIER_BYTES, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, PaymentAssetId, PaymentAssetIdConstructorParams,
    PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParams, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES,
};
use super::mock::{
    CompatibilitySuiteIdConstructorParamsOverrides, DeploymentIdConstructorParamsOverrides,
    EntitlementIdConstructorParamsOverrides, IntervalIndexConstructorParamsOverrides,
    IntervalIndexViewOverrides, ParameterSetDigestConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, build_compatibility_suite_id, build_deployment_id,
    build_entitlement_id, build_interval_index, build_interval_index_view,
    build_parameter_set_digest, build_principal_id,
};
use super::mock_assets_and_terms::{
    Caip19PaymentAssetViewOverrides, ContentTermsProductConstructorParamsOverrides,
    ContentTermsViewOverrides, PaymentAssetIdConstructorParamsOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_caip19_payment_asset_view,
    build_content_terms_product, build_content_terms_view, build_payment_asset_id,
    build_single_use_deployment_id,
};
use super::mock_conformance::{
    DeploymentIdentityConformanceCheck, DeploymentIdentityConformanceDeps,
    DeploymentIdentityConformanceParams, DeploymentIdentityConformancePayload,
    DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityProductSample,
    DeploymentIdentityRegressionCase,
};
use super::mock_malformed::{encode_versioned_raw_evm_frame, prepend_v1_tag};

const DEFAULT_DEPLOYMENT_IDENTITY_CONFORMANCE_SEED: [u8; 32] = [
    0x43, 0x54, 0x44, 0x65, 0x70, 0x6C, 0x6F, 0x79, 0x49, 0x64, 0x65, 0x6E, 0x74, 0x69, 0x74, 0x79,
    0x46, 0x6F, 0x72, 0x6D, 0x53, 0x65, 0x65, 0x64, 0x56, 0x31, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
];

/// Optional field overrides for [`build_deployment_identity_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentIdentityRegressionCaseOverrides {
    pub check: Option<DeploymentIdentityConformanceCheck>,
    pub sample: Option<DeploymentIdentityProductSample>,
}

/// Builds a [`DeploymentIdentityRegressionCase`] (`ValidRoundTrip` by default).
pub fn build_deployment_identity_regression_case(
    overrides: DeploymentIdentityRegressionCaseOverrides,
) -> DeploymentIdentityRegressionCase {
    DeploymentIdentityRegressionCase {
        check: overrides
            .check
            .unwrap_or(DeploymentIdentityConformanceCheck::ValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            DeploymentIdentityProductSample::DeploymentId(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Unit overrides struct for [`build_deployment_identity_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceDepsOverrides;

/// Builds [`DeploymentIdentityConformanceDeps`].
pub fn build_deployment_identity_conformance_deps(
    _overrides: DeploymentIdentityConformanceDepsOverrides,
) -> DeploymentIdentityConformanceDeps {
    DeploymentIdentityConformanceDeps
}

/// Optional field overrides for [`build_deployment_identity_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceParamsOverrides {
    pub proptest_cases: Option<u32>,
    pub seed: Option<[u8; 32]>,
}

/// Builds [`DeploymentIdentityConformanceParams`].
pub fn build_deployment_identity_conformance_params(
    overrides: DeploymentIdentityConformanceParamsOverrides,
) -> DeploymentIdentityConformanceParams {
    DeploymentIdentityConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(16),
        seed: overrides
            .seed
            .unwrap_or(DEFAULT_DEPLOYMENT_IDENTITY_CONFORMANCE_SEED),
    }
}

/// Optional field overrides for [`build_deployment_identity_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeploymentIdentityConformancePayloadOverrides {
    pub regression_cases: Option<Vec<DeploymentIdentityRegressionCase>>,
}

/// Builds [`DeploymentIdentityConformancePayload`] populated with in-package persisted valid and malformed regression fixtures across every closed form descriptor.
pub fn build_deployment_identity_conformance_payload(
    overrides: DeploymentIdentityConformancePayloadOverrides,
) -> DeploymentIdentityConformancePayload {
    DeploymentIdentityConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(in_folder_persisted_regression_cases),
    }
}

/// Optional field overrides for [`build_deployment_identity_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceSuccessReturnOverrides {
    pub cases_verified: Option<usize>,
}

/// Builds [`DeploymentIdentityConformanceSuccessReturn`].
pub fn build_deployment_identity_conformance_success_return(
    overrides: DeploymentIdentityConformanceSuccessReturnOverrides,
) -> DeploymentIdentityConformanceSuccessReturn {
    DeploymentIdentityConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(562),
    }
}

const fn valid_case(sample: DeploymentIdentityProductSample) -> DeploymentIdentityRegressionCase {
    DeploymentIdentityRegressionCase {
        check: DeploymentIdentityConformanceCheck::ValidRoundTrip,
        sample,
    }
}

const fn malformed_case(
    sample: DeploymentIdentityProductSample,
) -> DeploymentIdentityRegressionCase {
    DeploymentIdentityRegressionCase {
        check: DeploymentIdentityConformanceCheck::MalformedRejected,
        sample,
    }
}

pub(super) fn in_folder_boundary_cases() -> Vec<DeploymentIdentityRegressionCase> {
    let max_caip19 = format!(
        "{}:{}/{}:{}",
        "a".repeat(8),
        "1".repeat(32),
        "b".repeat(8),
        "c".repeat(128)
    );
    assert_eq!(max_caip19.len(), MAX_CAIP19_ASSET_TYPE_BYTES);
    let su =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides::default());
    vec![
        valid_case(DeploymentIdentityProductSample::DeploymentId(
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        )),
        valid_case(DeploymentIdentityProductSample::from_single_use_deployment_id(su)),
        valid_case(DeploymentIdentityProductSample::CompatibilitySuiteId(
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default()),
        )),
        valid_case(DeploymentIdentityProductSample::ParameterSetDigest(
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default()),
        )),
        valid_case(DeploymentIdentityProductSample::PrincipalId(
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: None,
            }),
        )),
        valid_case(DeploymentIdentityProductSample::PrincipalId(
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: None,
            }),
        )),
        valid_case(DeploymentIdentityProductSample::EntitlementId(
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
                view: None,
            }),
        )),
        valid_case(DeploymentIdentityProductSample::EntitlementId(
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                view: None,
            }),
        )),
        valid_case(DeploymentIdentityProductSample::IntervalIndex(
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(0),
                })),
            }),
        )),
        valid_case(DeploymentIdentityProductSample::IntervalIndex(
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(u64::MAX),
                })),
            }),
        )),
        valid_case(DeploymentIdentityProductSample::IntervalIndex(
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(0),
                })),
            }),
        )),
        valid_case(DeploymentIdentityProductSample::PaymentAssetId(
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
                view: None,
            }),
        )),
        valid_case(DeploymentIdentityProductSample::PaymentAssetId(
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
                view: Some(PaymentAssetIdView::Caip19Native(
                    build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                        asset_kind: Some(PaymentAssetKindIdentifier::Native),
                        asset_id: None,
                        caip19_asset_type: Some("abc:1/def:2".to_owned()),
                    }),
                )),
            }),
        )),
        valid_case(DeploymentIdentityProductSample::PaymentAssetId(
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
                view: Some(PaymentAssetIdView::Caip19ContractAsset(
                    build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                        asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                        asset_id: None,
                        caip19_asset_type: Some(max_caip19),
                    }),
                )),
            }),
        )),
        valid_case(DeploymentIdentityProductSample::ContentTerms(
            build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                view: Some(build_content_terms_view(ContentTermsViewOverrides {
                    policy: Some(ContentTermsFormDescriptor::RightsHolder.policy()),
                    spdx_or_license_id: Some("X".repeat(MIN_LICENSE_IDENTIFIER_BYTES)),
                    terms_digest: None,
                    terms_text: Some("T".repeat(MIN_CONTENT_TERMS_TEXT_BYTES)),
                    obligates_entitlement_for_use: Some(false),
                    obligates_license_per_distributed_copy: Some(false),
                })),
            }),
        )),
        valid_case(DeploymentIdentityProductSample::ContentTerms(
            build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackage),
                view: Some(build_content_terms_view(ContentTermsViewOverrides {
                    policy: Some(ContentTermsFormDescriptor::ProjectPackage.policy()),
                    spdx_or_license_id: Some("L".repeat(MAX_LICENSE_IDENTIFIER_BYTES)),
                    terms_digest: None,
                    terms_text: Some("P".repeat(MAX_CONTENT_TERMS_TEXT_BYTES)),
                    obligates_entitlement_for_use: Some(true),
                    obligates_license_per_distributed_copy: Some(true),
                })),
            }),
        )),
    ]
}

pub(super) fn in_folder_persisted_regression_cases() -> Vec<DeploymentIdentityRegressionCase> {
    let mut cases = in_folder_boundary_cases();
    let zero64 = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let deploy_schema = DeploymentIdFormDescriptor::CanonicalBytes64
        .schema()
        .expect("deployment schema");
    let evm_principal_schema = PrincipalIdFormDescriptor::EvmBytes20
        .schema()
        .expect("evm principal schema");
    let evm_ent_schema = EntitlementIdFormDescriptor::EvmUint256
        .schema()
        .expect("evm entitlement schema");
    let interval_schema = IntervalIndexFormDescriptor::GenesisZero
        .schema()
        .expect("interval schema");
    let caip_schema = PaymentAssetIdFormDescriptor::Caip19Native
        .schema()
        .expect("caip19 schema");
    let terms_schema = ContentTermsFormDescriptor::ProjectPackage
        .schema()
        .expect("content terms schema");
    let mut dirty_interval = [0_u8; 32];
    dirty_interval[0] = 1_u8;
    let mut bad_ver_65 = vec![0x11_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES];
    bad_ver_65[0] = 2_u8;

    cases.extend([
        malformed_case(DeploymentIdentityProductSample::DeploymentId(
            DeploymentId {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                encoding: encode_versioned_raw_evm_frame(
                    &deploy_schema,
                    vec![FieldValue::Bytes64(zero64)],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::SingleUseDeploymentId {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            single_use_form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES,
            },
            encoding: vec![0x11_u8; VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES],
        }),
        malformed_case(DeploymentIdentityProductSample::SingleUseDeploymentId {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            single_use_form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64
                .single_use_form_descriptor(),
            encoding: vec![0_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES],
        }),
        malformed_case(DeploymentIdentityProductSample::CompatibilitySuiteId(
            CompatibilitySuiteId {
                form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                encoding: Vec::new(),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::ParameterSetDigest(
            ParameterSetDigest {
                form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                encoding: bad_ver_65,
            },
        )),
        malformed_case(DeploymentIdentityProductSample::ParameterSetDigest(
            ParameterSetDigest {
                form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                encoding: vec![1_u8; 66],
            },
        )),
        malformed_case(DeploymentIdentityProductSample::PrincipalId(PrincipalId {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            encoding: encode_versioned_raw_evm_frame(
                &evm_principal_schema,
                vec![FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES])],
            ),
        })),
        malformed_case(DeploymentIdentityProductSample::PrincipalId(PrincipalId {
            form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
            encoding: encode_versioned_raw_evm_frame(
                &deploy_schema,
                vec![FieldValue::Bytes64(zero64)],
            ),
        })),
        malformed_case(DeploymentIdentityProductSample::EntitlementId(
            EntitlementId {
                form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
                encoding: encode_versioned_raw_evm_frame(
                    &evm_ent_schema,
                    vec![FieldValue::Uint256(
                        [0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
                    )],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::EntitlementId(
            EntitlementId {
                form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
                encoding: encode_versioned_raw_evm_frame(
                    &deploy_schema,
                    vec![FieldValue::Bytes64(zero64)],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::IntervalIndex(
            IntervalIndex {
                form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
                encoding: encode_versioned_raw_evm_frame(
                    &interval_schema,
                    vec![FieldValue::Uint64(1)],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::IntervalIndex(
            IntervalIndex {
                form_descriptor: IntervalIndexFormDescriptor::PostGenesisPositive,
                encoding: encode_versioned_raw_evm_frame(
                    &interval_schema,
                    vec![FieldValue::Uint64(0)],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::IntervalIndex(
            IntervalIndex {
                form_descriptor: IntervalIndexFormDescriptor::UnconstrainedU64,
                encoding: prepend_v1_tag(dirty_interval.to_vec()),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::PaymentAssetId(
            PaymentAssetId {
                form_descriptor: PaymentAssetIdFormDescriptor::Digest,
                encoding: encode_versioned_raw_evm_frame(
                    &deploy_schema,
                    vec![FieldValue::Bytes64(zero64)],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::PaymentAssetId(
            PaymentAssetId {
                form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
                encoding: encode_versioned_raw_evm_frame(
                    &caip_schema,
                    vec![
                        FieldValue::Uint8(PaymentAssetKindIdentifier::Native.wire_code()),
                        FieldValue::Bytes64([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                        FieldValue::Bytes(b"BAD:1/slip44:60".to_vec()),
                    ],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::PaymentAssetId(
            PaymentAssetId {
                form_descriptor: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
                encoding: encode_versioned_raw_evm_frame(
                    &caip_schema,
                    vec![
                        FieldValue::Uint8(PaymentAssetKindIdentifier::Native.wire_code()),
                        FieldValue::Bytes64([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                        FieldValue::Bytes(b"eip155:1/erc20:0x1234".to_vec()),
                    ],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::ContentTerms(
            ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::RightsHolder,
                encoding: encode_versioned_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(
                            ContentTermsFormDescriptor::RightsHolder
                                .policy()
                                .wire_code(),
                        ),
                        FieldValue::Bytes(b"   ".to_vec()),
                        FieldValue::Bytes64([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
                        FieldValue::Bytes(b"Terms".to_vec()),
                        FieldValue::Bool(false),
                        FieldValue::Bool(false),
                    ],
                ),
            },
        )),
        malformed_case(DeploymentIdentityProductSample::ContentTerms(
            ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
                encoding: encode_versioned_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(
                            ContentTermsFormDescriptor::ProjectPackage
                                .policy()
                                .wire_code(),
                        ),
                        FieldValue::Bytes(b"Apache-2.0".to_vec()),
                        FieldValue::Bytes64([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
                        FieldValue::Bytes(b"Terms".to_vec()),
                        FieldValue::Bool(true),
                        FieldValue::Bool(false),
                    ],
                ),
            },
        )),
    ]);
    cases
}

pub(super) fn round_trip_deployment_id(p: &DeploymentId) -> InternalBytesReturn {
    let view = p.decode_receipt(DeploymentIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_suite_id(p: &CompatibilitySuiteId) -> InternalBytesReturn {
    let view = p.decode_receipt(CompatibilitySuiteIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(
        CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: p.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

pub(super) fn round_trip_param_digest(p: &ParameterSetDigest) -> InternalBytesReturn {
    let view = p.decode_receipt(ParameterSetDigestReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(
        ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
            form_descriptor: p.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

pub(super) fn round_trip_principal_id(p: &PrincipalId) -> InternalBytesReturn {
    let view = p.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_entitlement_id(p: &EntitlementId) -> InternalBytesReturn {
    let view = p.decode_receipt(EntitlementIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_interval_index(p: &IntervalIndex) -> InternalBytesReturn {
    let view = p.decode_receipt(IntervalIndexReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_payment_asset(p: &PaymentAssetId) -> InternalBytesReturn {
    let view = p.decode_receipt(PaymentAssetIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_content_terms(p: &ContentTermsProduct) -> InternalBytesReturn {
    let view = p.decode_receipt(ContentTermsProductReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(
        ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
            form_descriptor: p.form_descriptor(),
            view,
        })?
        .encoding,
    )
}
