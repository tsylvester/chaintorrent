//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for piece-group key, wrapped piece-group key, header-sidecar entry, and form-conformance structs, plus `mock_run_capsule_and_key_forms_conformance`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_parameter_set_digest,
};
use crate::piece_geometry::{
    CounterLayout, GroupIndex, GroupIndexConstructorParamsOverrides, build_group_index,
};

use super::interface::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use super::interface_error::{
    CapsuleAndKeyFormsConformanceCheck, CapsuleAndKeyFormsConformanceDeps,
    CapsuleAndKeyFormsConformanceParams, CapsuleAndKeyFormsConformancePayload,
    CapsuleAndKeyFormsConformanceReturn, CapsuleAndKeyFormsConformanceSuccessReturn,
    CapsuleAndKeyFormsError, CapsuleAndKeyFormsProductSample, CapsuleAndKeyFormsRegressionCase,
};
use super::interface_keys_and_error::{
    PieceGroupKeyProduct, PieceGroupKeyProductConstructorParams, PieceGroupKeyProductReceiptParams,
    PieceGroupKeyView, SidecarEntryProduct, SidecarEntryProductConstructorParams,
    SidecarEntryProductReceiptParams, SidecarEntryView, SingleUsePieceGroupKeyCommitError,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams,
    SingleUsePieceGroupKeyProductReceiptParams, WrappedPieceGroupKeyProduct,
    WrappedPieceGroupKeyProductConstructorParams, WrappedPieceGroupKeyProductReceiptParams,
    WrappedPieceGroupKeyView,
};
use super::interface_products::CapsuleView;
use super::mock::{
    CapsuleProductConstructorParamsOverrides, DEFAULT_PIECE_GROUP_KEY_BYTE,
    DEFAULT_WRAPPED_KEY_BYTE, build_capsule_product, default_capsule_view_for_form,
    wrap_piece_group_key_bytes,
};

/// Optional field overrides for [`build_piece_group_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PieceGroupKeyViewOverrides {
    pub deployment_id: Option<DeploymentId>,
    pub group_index: Option<GroupIndex>,
    pub counter_layout: Option<CounterLayout>,
    pub key_material: Option<SecretWrapper>,
}

/// Builds a valid [`PieceGroupKeyView`].
pub fn build_piece_group_key_view(overrides: PieceGroupKeyViewOverrides) -> PieceGroupKeyView {
    PieceGroupKeyView {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        key_material: overrides.key_material.unwrap_or_else(|| {
            wrap_piece_group_key_bytes(vec![
                DEFAULT_PIECE_GROUP_KEY_BYTE;
                AES_256_PIECE_GROUP_KEY_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_piece_group_key_product_constructor_params`] and [`build_piece_group_key_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PieceGroupKeyProductConstructorParamsOverrides {
    pub form_descriptor: Option<PieceGroupKeyFormDescriptor>,
    pub view: Option<PieceGroupKeyView>,
}

/// Builds valid [`PieceGroupKeyProductConstructorParams`].
pub fn build_piece_group_key_product_constructor_params(
    overrides: PieceGroupKeyProductConstructorParamsOverrides,
) -> PieceGroupKeyProductConstructorParams {
    match overrides.form_descriptor {
        Some(form) => PieceGroupKeyProductConstructorParams {
            form_descriptor: form,
            view: overrides.view.unwrap_or_else(|| {
                build_piece_group_key_view(PieceGroupKeyViewOverrides {
                    counter_layout: Some(form.counter_layout()),
                    ..PieceGroupKeyViewOverrides::default()
                })
            }),
        },
        None => match overrides.view {
            Some(explicit_view) => PieceGroupKeyProductConstructorParams {
                form_descriptor: explicit_view.form_descriptor(),
                view: explicit_view,
            },
            None => {
                let default_form = PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour;
                PieceGroupKeyProductConstructorParams {
                    form_descriptor: default_form,
                    view: build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        counter_layout: Some(default_form.counter_layout()),
                        ..PieceGroupKeyViewOverrides::default()
                    }),
                }
            }
        },
    }
}

/// Builds a real [`PieceGroupKeyProduct`] via [`PieceGroupKeyProduct::try_new`].
pub fn build_piece_group_key_product(
    overrides: PieceGroupKeyProductConstructorParamsOverrides,
) -> PieceGroupKeyProduct {
    PieceGroupKeyProduct::try_new(build_piece_group_key_product_constructor_params(overrides))
        .expect(
            "built PieceGroupKeyProductConstructorParams satisfy PieceGroupKeyProduct invariants",
        )
}

/// Optional field overrides for [`build_piece_group_key_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PieceGroupKeyProductReceiptParamsOverrides {
    pub accepted_form: Option<PieceGroupKeyFormDescriptor>,
}

/// Builds [`PieceGroupKeyProductReceiptParams`].
pub fn build_piece_group_key_product_receipt_params(
    overrides: PieceGroupKeyProductReceiptParamsOverrides,
) -> PieceGroupKeyProductReceiptParams {
    PieceGroupKeyProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
    }
}

/// Optional field overrides for [`build_single_use_piece_group_key_product_constructor_params`] and [`build_single_use_piece_group_key_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SingleUsePieceGroupKeyProductConstructorParamsOverrides {
    pub form_descriptor: Option<PieceGroupKeyFormDescriptor>,
    pub view: Option<PieceGroupKeyView>,
}

/// Builds valid [`SingleUsePieceGroupKeyProductConstructorParams`].
pub fn build_single_use_piece_group_key_product_constructor_params(
    overrides: SingleUsePieceGroupKeyProductConstructorParamsOverrides,
) -> SingleUsePieceGroupKeyProductConstructorParams {
    let built = build_piece_group_key_product_constructor_params(
        PieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: overrides.form_descriptor,
            view: overrides.view,
        },
    );
    SingleUsePieceGroupKeyProductConstructorParams {
        form_descriptor: built.form_descriptor,
        view: built.view,
    }
}

/// Builds a real move-only [`SingleUsePieceGroupKeyProduct`] via [`SingleUsePieceGroupKeyProduct::try_new`].
pub fn build_single_use_piece_group_key_product(
    overrides: SingleUsePieceGroupKeyProductConstructorParamsOverrides,
) -> SingleUsePieceGroupKeyProduct {
    SingleUsePieceGroupKeyProduct::try_new(
        build_single_use_piece_group_key_product_constructor_params(overrides),
    )
    .expect("built SingleUsePieceGroupKeyProductConstructorParams satisfy SingleUsePieceGroupKeyProduct invariants")
}

/// Optional field overrides for [`build_single_use_piece_group_key_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUsePieceGroupKeyProductReceiptParamsOverrides {
    pub accepted_form: Option<PieceGroupKeyFormDescriptor>,
}

/// Builds [`SingleUsePieceGroupKeyProductReceiptParams`].
pub fn build_single_use_piece_group_key_product_receipt_params(
    overrides: SingleUsePieceGroupKeyProductReceiptParamsOverrides,
) -> SingleUsePieceGroupKeyProductReceiptParams {
    SingleUsePieceGroupKeyProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
    }
}

/// Optional field overrides for [`build_single_use_piece_group_key_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUsePieceGroupKeyCommitErrorOverrides {
    pub reason: Option<CapsuleAndKeyFormsError>,
    pub unconsumed: Option<SingleUsePieceGroupKeyProduct>,
}

/// Builds a valid move-only [`SingleUsePieceGroupKeyCommitError`].
pub fn build_single_use_piece_group_key_commit_error(
    overrides: SingleUsePieceGroupKeyCommitErrorOverrides,
) -> SingleUsePieceGroupKeyCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
        )
    });
    let reason = overrides
        .reason
        .unwrap_or(CapsuleAndKeyFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::PieceGroupKey,
                },
            ),
        ));
    SingleUsePieceGroupKeyCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

/// Optional field overrides for [`build_wrapped_piece_group_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrappedPieceGroupKeyViewOverrides {
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    pub counter_layout: Option<CounterLayout>,
    pub deployment_id: Option<DeploymentId>,
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub group_index: Option<GroupIndex>,
    pub wrapped_key_bytes: Option<[u8; AES_256_PIECE_GROUP_KEY_BYTES]>,
}

/// Builds a valid [`WrappedPieceGroupKeyView`].
pub fn build_wrapped_piece_group_key_view(
    overrides: WrappedPieceGroupKeyViewOverrides,
) -> WrappedPieceGroupKeyView {
    WrappedPieceGroupKeyView {
        wrap_suite: overrides
            .wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
        wrapped_key_bytes: overrides
            .wrapped_key_bytes
            .unwrap_or([DEFAULT_WRAPPED_KEY_BYTE; AES_256_PIECE_GROUP_KEY_BYTES]),
    }
}

/// Optional field overrides for [`build_wrapped_piece_group_key_product_constructor_params`] and [`build_wrapped_piece_group_key_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrappedPieceGroupKeyProductConstructorParamsOverrides {
    pub form_descriptor: Option<WrappedPieceGroupKeyFormDescriptor>,
    pub view: Option<WrappedPieceGroupKeyView>,
}

/// Builds valid [`WrappedPieceGroupKeyProductConstructorParams`].
pub fn build_wrapped_piece_group_key_product_constructor_params(
    overrides: WrappedPieceGroupKeyProductConstructorParamsOverrides,
) -> WrappedPieceGroupKeyProductConstructorParams {
    match overrides.form_descriptor {
        Some(form) => WrappedPieceGroupKeyProductConstructorParams {
            form_descriptor: form,
            view: overrides.view.unwrap_or_else(|| {
                build_wrapped_piece_group_key_view(WrappedPieceGroupKeyViewOverrides {
                    wrap_suite: Some(form.wrap_suite()),
                    counter_layout: Some(form.counter_layout()),
                    ..WrappedPieceGroupKeyViewOverrides::default()
                })
            }),
        },
        None => match overrides.view {
            Some(explicit_view) => WrappedPieceGroupKeyProductConstructorParams {
                form_descriptor: explicit_view.form_descriptor(),
                view: explicit_view,
            },
            None => {
                let default_form = WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour;
                WrappedPieceGroupKeyProductConstructorParams {
                    form_descriptor: default_form,
                    view: build_wrapped_piece_group_key_view(WrappedPieceGroupKeyViewOverrides {
                        wrap_suite: Some(default_form.wrap_suite()),
                        counter_layout: Some(default_form.counter_layout()),
                        ..WrappedPieceGroupKeyViewOverrides::default()
                    }),
                }
            }
        },
    }
}

/// Builds a real [`WrappedPieceGroupKeyProduct`] via [`WrappedPieceGroupKeyProduct::try_new`].
pub fn build_wrapped_piece_group_key_product(
    overrides: WrappedPieceGroupKeyProductConstructorParamsOverrides,
) -> WrappedPieceGroupKeyProduct {
    WrappedPieceGroupKeyProduct::try_new(build_wrapped_piece_group_key_product_constructor_params(
        overrides,
    ))
    .expect("built WrappedPieceGroupKeyProductConstructorParams satisfy WrappedPieceGroupKeyProduct invariants")
}

/// Optional field overrides for [`build_wrapped_piece_group_key_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrappedPieceGroupKeyProductReceiptParamsOverrides {
    pub accepted_form: Option<WrappedPieceGroupKeyFormDescriptor>,
}

/// Builds [`WrappedPieceGroupKeyProductReceiptParams`].
pub fn build_wrapped_piece_group_key_product_receipt_params(
    overrides: WrappedPieceGroupKeyProductReceiptParamsOverrides,
) -> WrappedPieceGroupKeyProductReceiptParams {
    WrappedPieceGroupKeyProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour),
    }
}

/// Optional field overrides for [`build_sidecar_entry_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarEntryViewOverrides {
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    pub counter_layout: Option<CounterLayout>,
    pub deployment_id: Option<DeploymentId>,
    pub group_index: Option<GroupIndex>,
    pub capsule: Option<CapsuleView>,
    pub wrapped_key_bytes: Option<[u8; AES_256_PIECE_GROUP_KEY_BYTES]>,
}

/// Builds a valid [`SidecarEntryView`].
pub fn build_sidecar_entry_view(overrides: SidecarEntryViewOverrides) -> SidecarEntryView {
    let wrap_suite = overrides
        .wrap_suite
        .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1);
    let capsule = overrides.capsule.unwrap_or_else(|| {
        default_capsule_view_for_form(CapsuleFormDescriptor::BonehBoyenBls12_381Asset)
    });
    SidecarEntryView {
        wrap_suite,
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
        capsule,
        wrapped_key_bytes: overrides
            .wrapped_key_bytes
            .unwrap_or([DEFAULT_WRAPPED_KEY_BYTE; AES_256_PIECE_GROUP_KEY_BYTES]),
    }
}

/// Optional field overrides for [`build_sidecar_entry_product_constructor_params`] and [`build_sidecar_entry_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarEntryProductConstructorParamsOverrides {
    pub form_descriptor: Option<SidecarEntryFormDescriptor>,
    pub view: Option<SidecarEntryView>,
}

/// Builds valid [`SidecarEntryProductConstructorParams`].
pub fn build_sidecar_entry_product_constructor_params(
    overrides: SidecarEntryProductConstructorParamsOverrides,
) -> SidecarEntryProductConstructorParams {
    match overrides.form_descriptor {
        Some(form) => SidecarEntryProductConstructorParams {
            form_descriptor: form,
            view: overrides.view.unwrap_or_else(|| {
                build_sidecar_entry_view(SidecarEntryViewOverrides {
                    wrap_suite: Some(form.wrap_suite()),
                    capsule: Some(default_capsule_view_for_form(form.capsule_form())),
                    ..SidecarEntryViewOverrides::default()
                })
            }),
        },
        None => match overrides.view {
            Some(explicit_view) => {
                let resolved_form = explicit_view
                    .form_descriptor()
                    .unwrap_or(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256);
                SidecarEntryProductConstructorParams {
                    form_descriptor: resolved_form,
                    view: explicit_view,
                }
            }
            None => {
                let default_form = SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256;
                SidecarEntryProductConstructorParams {
                    form_descriptor: default_form,
                    view: build_sidecar_entry_view(SidecarEntryViewOverrides {
                        wrap_suite: Some(default_form.wrap_suite()),
                        capsule: Some(default_capsule_view_for_form(default_form.capsule_form())),
                        ..SidecarEntryViewOverrides::default()
                    }),
                }
            }
        },
    }
}

/// Builds a real [`SidecarEntryProduct`] via [`SidecarEntryProduct::try_new`].
pub fn build_sidecar_entry_product(
    overrides: SidecarEntryProductConstructorParamsOverrides,
) -> SidecarEntryProduct {
    SidecarEntryProduct::try_new(build_sidecar_entry_product_constructor_params(overrides))
        .expect("built SidecarEntryProductConstructorParams satisfy SidecarEntryProduct invariants")
}

/// Optional field overrides for [`build_sidecar_entry_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarEntryProductReceiptParamsOverrides {
    pub accepted_form: Option<SidecarEntryFormDescriptor>,
}

/// Builds [`SidecarEntryProductReceiptParams`].
pub fn build_sidecar_entry_product_receipt_params(
    overrides: SidecarEntryProductReceiptParamsOverrides,
) -> SidecarEntryProductReceiptParams {
    SidecarEntryProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256),
    }
}

/// Unit overrides struct for [`build_capsule_and_key_forms_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CapsuleAndKeyFormsConformanceDepsOverrides;

/// Builds [`CapsuleAndKeyFormsConformanceDeps`].
pub fn build_capsule_and_key_forms_conformance_deps(
    _overrides: CapsuleAndKeyFormsConformanceDepsOverrides,
) -> CapsuleAndKeyFormsConformanceDeps {
    CapsuleAndKeyFormsConformanceDeps
}

/// Optional field overrides for [`build_capsule_and_key_forms_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CapsuleAndKeyFormsConformanceParamsOverrides {
    pub proptest_cases: Option<u32>,
    pub seed: Option<[u8; 32]>,
}

/// Builds [`CapsuleAndKeyFormsConformanceParams`].
pub fn build_capsule_and_key_forms_conformance_params(
    overrides: CapsuleAndKeyFormsConformanceParamsOverrides,
) -> CapsuleAndKeyFormsConformanceParams {
    CapsuleAndKeyFormsConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(16),
        seed: overrides.seed.unwrap_or([0x5A_u8; 32]),
    }
}

/// Optional field overrides for [`build_capsule_and_key_forms_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CapsuleAndKeyFormsRegressionCaseOverrides {
    pub check: Option<CapsuleAndKeyFormsConformanceCheck>,
    pub sample: Option<CapsuleAndKeyFormsProductSample>,
}

/// Builds [`CapsuleAndKeyFormsRegressionCase`].
pub fn build_capsule_and_key_forms_regression_case(
    overrides: CapsuleAndKeyFormsRegressionCaseOverrides,
) -> CapsuleAndKeyFormsRegressionCase {
    CapsuleAndKeyFormsRegressionCase {
        check: overrides
            .check
            .unwrap_or(CapsuleAndKeyFormsConformanceCheck::CapsuleValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            CapsuleAndKeyFormsProductSample::Capsule(build_capsule_product(
                CapsuleProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_capsule_and_key_forms_conformance_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CapsuleAndKeyFormsConformancePayloadOverrides {
    pub regression_cases: Option<Vec<CapsuleAndKeyFormsRegressionCase>>,
}

/// Builds [`CapsuleAndKeyFormsConformancePayload`].
pub fn build_capsule_and_key_forms_conformance_payload(
    overrides: CapsuleAndKeyFormsConformancePayloadOverrides,
) -> CapsuleAndKeyFormsConformancePayload {
    CapsuleAndKeyFormsConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_capsule_and_key_forms_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CapsuleAndKeyFormsConformanceSuccessReturnOverrides {
    pub cases_verified: Option<usize>,
}

/// Builds [`CapsuleAndKeyFormsConformanceSuccessReturn`].
pub fn build_capsule_and_key_forms_conformance_success_return(
    overrides: CapsuleAndKeyFormsConformanceSuccessReturnOverrides,
) -> CapsuleAndKeyFormsConformanceSuccessReturn {
    CapsuleAndKeyFormsConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Production-typed four-slot function mock for [`super::run_capsule_and_key_forms_conformance`].
pub fn mock_run_capsule_and_key_forms_conformance(
    _deps: &CapsuleAndKeyFormsConformanceDeps,
    _params: CapsuleAndKeyFormsConformanceParams,
    _payload: CapsuleAndKeyFormsConformancePayload,
) -> CapsuleAndKeyFormsConformanceReturn {
    Ok(build_capsule_and_key_forms_conformance_success_return(
        CapsuleAndKeyFormsConformanceSuccessReturnOverrides::default(),
    ))
}
