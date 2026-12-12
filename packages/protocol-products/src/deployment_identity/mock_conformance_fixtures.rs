//! Conformance `Overrides`/`build_*` builders and in-package persisted regression and boundary fixtures for [`super::mock_conformance::run_deployment_identity_form_conformance`].

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::FieldValue;

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    ContentTermsFormDescriptor, ContentTermsProduct, ContentTermsProductConstructorParams,
    ContentTermsProductReceiptParams, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdReceiptParams, InternalAdmissionReturn,
    IntervalIndex, IntervalIndexConstructorParams, IntervalIndexFormDescriptor,
    IntervalIndexReceiptParams, MAX_CAIP19_ASSET_TYPE_BYTES, MAX_CONTENT_TERMS_TEXT_BYTES,
    MAX_LICENSE_IDENTIFIER_BYTES, MIN_CONTENT_TERMS_TEXT_BYTES, MIN_LICENSE_IDENTIFIER_BYTES,
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, PaymentAssetId, PaymentAssetIdConstructorParams,
    PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParams, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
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
    build_caip19_payment_asset_view, build_content_terms_product, build_content_terms_view,
    build_payment_asset_id,
};
use super::mock_conformance::{
    DeploymentIdentityConformanceCheck, DeploymentIdentityConformanceDeps,
    DeploymentIdentityConformanceParams, DeploymentIdentityConformancePayload,
    DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityProductSample,
    DeploymentIdentityRegressionCase,
};
use super::mock_malformed::encode_raw_evm_frame;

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

/// Builds a [`DeploymentIdentityRegressionCase`] (`DeploymentIdValidRoundTrip` by default).
pub fn build_deployment_identity_regression_case(
    overrides: DeploymentIdentityRegressionCaseOverrides,
) -> DeploymentIdentityRegressionCase {
    DeploymentIdentityRegressionCase {
        check: overrides
            .check
            .unwrap_or(DeploymentIdentityConformanceCheck::DeploymentIdValidRoundTrip),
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
        cases_verified: overrides.cases_verified.unwrap_or(525),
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
    vec![
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::DeploymentIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::DeploymentId(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::CompatibilitySuiteIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::CompatibilitySuiteId(
                build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides::default(),
                ),
            ),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::ParameterSetDigestValidRoundTrip,
            sample: DeploymentIdentityProductSample::ParameterSetDigest(
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default()),
            ),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PrincipalIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::PrincipalId(build_principal_id(
                PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    view: None,
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PrincipalIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::PrincipalId(build_principal_id(
                PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    view: None,
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::EntitlementIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::EntitlementId(build_entitlement_id(
                EntitlementIdConstructorParamsOverrides {
                    form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
                    view: None,
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::EntitlementIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::EntitlementId(build_entitlement_id(
                EntitlementIdConstructorParamsOverrides {
                    form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                    view: None,
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::IntervalIndexValidRoundTrip,
            sample: DeploymentIdentityProductSample::IntervalIndex(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                    view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                        interval: Some(0),
                    })),
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::IntervalIndexValidRoundTrip,
            sample: DeploymentIdentityProductSample::IntervalIndex(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                    view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                        interval: Some(u64::MAX),
                    })),
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::IntervalIndexValidRoundTrip,
            sample: DeploymentIdentityProductSample::IntervalIndex(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                    view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                        interval: Some(0),
                    })),
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PaymentAssetIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::PaymentAssetId(build_payment_asset_id(
                PaymentAssetIdConstructorParamsOverrides {
                    form_descriptor: Some(PaymentAssetIdFormDescriptor::DigestBytes64),
                    view: None,
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PaymentAssetIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::PaymentAssetId(build_payment_asset_id(
                PaymentAssetIdConstructorParamsOverrides {
                    form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19NativeBytes64),
                    view: Some(PaymentAssetIdView::Caip19NativeBytes64(
                        build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                            asset_kind: Some(PaymentAssetKindIdentifier::Native),
                            asset_id: None,
                            caip19_asset_type: Some("abc:1/def:2".to_owned()),
                        }),
                    )),
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PaymentAssetIdValidRoundTrip,
            sample: DeploymentIdentityProductSample::PaymentAssetId(build_payment_asset_id(
                PaymentAssetIdConstructorParamsOverrides {
                    form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAssetBytes64),
                    view: Some(PaymentAssetIdView::Caip19ContractAssetBytes64(
                        build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                            asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                            asset_id: None,
                            caip19_asset_type: Some(max_caip19),
                        }),
                    )),
                },
            )),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::ContentTermsProductValidRoundTrip,
            sample: DeploymentIdentityProductSample::ContentTermsProduct(
                build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
                    form_descriptor: Some(ContentTermsFormDescriptor::RightsHolderTerms),
                    view: Some(build_content_terms_view(ContentTermsViewOverrides {
                        policy: Some(ContentTermsFormDescriptor::RightsHolderTerms.policy()),
                        spdx_or_license_id: Some("X".repeat(MIN_LICENSE_IDENTIFIER_BYTES)),
                        terms_digest: None,
                        terms_text: Some("T".repeat(MIN_CONTENT_TERMS_TEXT_BYTES)),
                        obligates_entitlement_for_use: Some(false),
                        obligates_license_per_distributed_copy: Some(false),
                    })),
                }),
            ),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::ContentTermsProductValidRoundTrip,
            sample: DeploymentIdentityProductSample::ContentTermsProduct(
                build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
                    form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackageTerms),
                    view: Some(build_content_terms_view(ContentTermsViewOverrides {
                        policy: Some(ContentTermsFormDescriptor::ProjectPackageTerms.policy()),
                        spdx_or_license_id: Some("L".repeat(MAX_LICENSE_IDENTIFIER_BYTES)),
                        terms_digest: None,
                        terms_text: Some("P".repeat(MAX_CONTENT_TERMS_TEXT_BYTES)),
                        obligates_entitlement_for_use: Some(true),
                        obligates_license_per_distributed_copy: Some(true),
                    })),
                }),
            ),
        },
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
    let caip_schema = PaymentAssetIdFormDescriptor::Caip19NativeBytes64
        .schema()
        .expect("caip19 schema");
    let terms_schema = ContentTermsFormDescriptor::ProjectPackageTerms
        .schema()
        .expect("content terms schema");
    let mut dirty_interval = [0_u8; 32];
    dirty_interval[0] = 1_u8;

    cases.extend([
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::DeploymentIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::DeploymentId(DeploymentId {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                encoding: encode_raw_evm_frame(&deploy_schema, vec![FieldValue::Bytes64(zero64)]),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::CompatibilitySuiteIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::CompatibilitySuiteId(CompatibilitySuiteId {
                form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                encoding: Vec::new(),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::ParameterSetDigestMalformedRefusal,
            sample: DeploymentIdentityProductSample::ParameterSetDigest(ParameterSetDigest {
                form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                encoding: vec![0_u8; 65],
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PrincipalIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::PrincipalId(PrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                encoding: encode_raw_evm_frame(
                    &evm_principal_schema,
                    vec![FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES])],
                ),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PrincipalIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::PrincipalId(PrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                encoding: encode_raw_evm_frame(&deploy_schema, vec![FieldValue::Bytes64(zero64)]),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::EntitlementIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::EntitlementId(EntitlementId {
                form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
                encoding: encode_raw_evm_frame(
                    &evm_ent_schema,
                    vec![FieldValue::Uint256(
                        [0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
                    )],
                ),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::EntitlementIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::EntitlementId(EntitlementId {
                form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
                encoding: encode_raw_evm_frame(&deploy_schema, vec![FieldValue::Bytes64(zero64)]),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::IntervalIndexMalformedRefusal,
            sample: DeploymentIdentityProductSample::IntervalIndex(IntervalIndex {
                form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
                encoding: encode_raw_evm_frame(&interval_schema, vec![FieldValue::Uint64(1)]),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::IntervalIndexMalformedRefusal,
            sample: DeploymentIdentityProductSample::IntervalIndex(IntervalIndex {
                form_descriptor: IntervalIndexFormDescriptor::PostGenesisPositive,
                encoding: encode_raw_evm_frame(&interval_schema, vec![FieldValue::Uint64(0)]),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::IntervalIndexMalformedRefusal,
            sample: DeploymentIdentityProductSample::IntervalIndex(IntervalIndex {
                form_descriptor: IntervalIndexFormDescriptor::UnconstrainedU64,
                encoding: dirty_interval.to_vec(),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PaymentAssetIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::PaymentAssetId(PaymentAssetId {
                form_descriptor: PaymentAssetIdFormDescriptor::DigestBytes64,
                encoding: encode_raw_evm_frame(&deploy_schema, vec![FieldValue::Bytes64(zero64)]),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PaymentAssetIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::PaymentAssetId(PaymentAssetId {
                form_descriptor: PaymentAssetIdFormDescriptor::Caip19NativeBytes64,
                encoding: encode_raw_evm_frame(
                    &caip_schema,
                    vec![
                        FieldValue::Uint8(PaymentAssetKindIdentifier::Native.wire_code()),
                        FieldValue::Bytes64([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                        FieldValue::Bytes(b"BAD:1/slip44:60".to_vec()),
                    ],
                ),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::PaymentAssetIdMalformedRefusal,
            sample: DeploymentIdentityProductSample::PaymentAssetId(PaymentAssetId {
                form_descriptor: PaymentAssetIdFormDescriptor::Caip19ContractAssetBytes64,
                encoding: encode_raw_evm_frame(
                    &caip_schema,
                    vec![
                        FieldValue::Uint8(PaymentAssetKindIdentifier::Native.wire_code()),
                        FieldValue::Bytes64([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                        FieldValue::Bytes(b"eip155:1/erc20:0x1234".to_vec()),
                    ],
                ),
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::ContentTermsProductMalformedRefusal,
            sample: DeploymentIdentityProductSample::ContentTermsProduct(ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::RightsHolderTerms,
                encoding: encode_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(
                            ContentTermsFormDescriptor::RightsHolderTerms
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
            }),
        },
        DeploymentIdentityRegressionCase {
            check: DeploymentIdentityConformanceCheck::ContentTermsProductMalformedRefusal,
            sample: DeploymentIdentityProductSample::ContentTermsProduct(ContentTermsProduct {
                form_descriptor: ContentTermsFormDescriptor::ProjectPackageTerms,
                encoding: encode_raw_evm_frame(
                    &terms_schema,
                    vec![
                        FieldValue::Uint8(
                            ContentTermsFormDescriptor::ProjectPackageTerms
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
            }),
        },
    ]);
    cases
}

pub(super) fn round_trip_deployment_id(p: &DeploymentId) -> InternalAdmissionReturn<Vec<u8>> {
    let view = p.decode_receipt(DeploymentIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_suite_id(p: &CompatibilitySuiteId) -> InternalAdmissionReturn<Vec<u8>> {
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

pub(super) fn round_trip_param_digest(p: &ParameterSetDigest) -> InternalAdmissionReturn<Vec<u8>> {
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

pub(super) fn round_trip_principal_id(p: &PrincipalId) -> InternalAdmissionReturn<Vec<u8>> {
    let view = p.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_entitlement_id(p: &EntitlementId) -> InternalAdmissionReturn<Vec<u8>> {
    let view = p.decode_receipt(EntitlementIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_interval_index(p: &IntervalIndex) -> InternalAdmissionReturn<Vec<u8>> {
    let view = p.decode_receipt(IntervalIndexReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_payment_asset(p: &PaymentAssetId) -> InternalAdmissionReturn<Vec<u8>> {
    let view = p.decode_receipt(PaymentAssetIdReceiptParams {
        accepted_form: p.form_descriptor(),
    })?;
    Ok(PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
        form_descriptor: p.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_content_terms(
    p: &ContentTermsProduct,
) -> InternalAdmissionReturn<Vec<u8>> {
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
