//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for `CipherIvProduct`, `SingleUseCipherIvProduct`, `CipherSliceProduct`, `RelatedCipherWindowAndSliceSample`, and conformance structs.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseScope,
    SingleUseWrapperError, build_single_use_commit_receipt,
};
use protocol_products::compatibility_suite::PayloadCipherIv;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, GroupIndex,
    GroupIndexConstructorParamsOverrides, PieceGeometry, PieceGeometryConstructorParamsOverrides,
    build_addressable_extent, build_group_index, build_piece_geometry,
};

use super::interface::{
    CIPHER_BLOCK_BYTES, CipherCounterWindow, CipherDeclarationConformanceCheck,
    CipherDeclarationConformanceDeps, CipherDeclarationConformanceParams,
    CipherDeclarationConformancePayload, CipherDeclarationConformanceReturn,
    CipherDeclarationConformanceSuccessReturn, CipherDeclarationError,
    CipherDeclarationProductSample, CipherDeclarationRegressionCase, CipherIvFormDescriptor,
    CipherIvProduct, CipherIvProductConstructorParams, CipherIvReceiptParams, CipherIvView,
    CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
    CipherSliceProductConstructorParams, CipherSliceReceiptParams, CipherSliceView,
    RelatedCipherWindowAndSliceSample, SingleUseCipherIvCommitError,
    SingleUseCipherIvCommitOutcome, SingleUseCipherIvProduct,
    SingleUseCipherIvProductConstructorParams,
};
use super::mock::{
    DEFAULT_CIPHER_IV_BYTE, DEFAULT_SLICE_PAYLOAD_BYTE, DEFAULT_SLICE_PAYLOAD_BYTES,
    ResolveCipherCounterWindowParamsOverrides, build_iv_for_layout,
    build_resolve_cipher_counter_window_params,
};

/// Optional field overrides for [`build_cipher_iv_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherIvViewOverrides {
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
}

/// Builds a valid [`CipherIvView`] (`SixtyFourIvSixtyFour` by default).
pub fn build_cipher_iv_view(overrides: CipherIvViewOverrides) -> CipherIvView {
    CipherIvView {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        initialization_vector: overrides.initialization_vector.unwrap_or_else(|| {
            build_iv_for_layout(CounterLayout::SixtyFourIvSixtyFour, DEFAULT_CIPHER_IV_BYTE)
        }),
    }
}

/// Optional field overrides for [`build_cipher_iv_product_constructor_params`] and [`build_cipher_iv_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherIvProductConstructorParamsOverrides {
    /// Optional replacement [`CipherIvFormDescriptor`].
    pub form_descriptor: Option<CipherIvFormDescriptor>,
    /// Optional replacement [`CipherIvView`].
    pub view: Option<CipherIvView>,
}

/// Builds aligned [`CipherIvProductConstructorParams`].
pub fn build_cipher_iv_product_constructor_params(
    overrides: CipherIvProductConstructorParamsOverrides,
) -> CipherIvProductConstructorParams {
    match (overrides.form_descriptor, overrides.view) {
        (Some(form_descriptor), Some(view)) => CipherIvProductConstructorParams {
            form_descriptor,
            view,
        },
        (Some(form_descriptor), None) => CipherIvProductConstructorParams {
            form_descriptor,
            view: build_cipher_iv_view(CipherIvViewOverrides {
                deployment_id: None,
                initialization_vector: Some(build_iv_for_layout(
                    form_descriptor.counter_layout(),
                    DEFAULT_CIPHER_IV_BYTE,
                )),
            }),
        },
        (None, Some(view)) => CipherIvProductConstructorParams {
            form_descriptor: view.form_descriptor(),
            view,
        },
        (None, None) => {
            let view = build_cipher_iv_view(CipherIvViewOverrides::default());
            CipherIvProductConstructorParams {
                form_descriptor: view.form_descriptor(),
                view,
            }
        }
    }
}

/// Builds a real [`CipherIvProduct`] via [`CipherIvProduct::try_new`].
pub fn build_cipher_iv_product(
    overrides: CipherIvProductConstructorParamsOverrides,
) -> CipherIvProduct {
    CipherIvProduct::try_new(build_cipher_iv_product_constructor_params(overrides))
        .expect("built CipherIvProductConstructorParams satisfy CipherIvProduct invariants")
}

/// Optional field overrides for [`build_cipher_iv_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherIvReceiptParamsOverrides {
    /// Optional replacement accepted [`CipherIvFormDescriptor`].
    pub accepted_form: Option<CipherIvFormDescriptor>,
}

/// Builds [`CipherIvReceiptParams`] (`SixtyFourBit` by default).
pub fn build_cipher_iv_receipt_params(
    overrides: CipherIvReceiptParamsOverrides,
) -> CipherIvReceiptParams {
    CipherIvReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(CipherIvFormDescriptor::SixtyFourBit),
    }
}

/// Optional field overrides for [`build_single_use_cipher_iv_product_constructor_params`] and [`build_single_use_cipher_iv_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseCipherIvProductConstructorParamsOverrides {
    /// Optional replacement [`CipherIvFormDescriptor`].
    pub form_descriptor: Option<CipherIvFormDescriptor>,
    /// Optional replacement [`CipherIvView`].
    pub view: Option<CipherIvView>,
}

/// Builds aligned [`SingleUseCipherIvProductConstructorParams`].
pub fn build_single_use_cipher_iv_product_constructor_params(
    overrides: SingleUseCipherIvProductConstructorParamsOverrides,
) -> SingleUseCipherIvProductConstructorParams {
    let built =
        build_cipher_iv_product_constructor_params(CipherIvProductConstructorParamsOverrides {
            form_descriptor: overrides.form_descriptor,
            view: overrides.view,
        });
    SingleUseCipherIvProductConstructorParams {
        form_descriptor: built.form_descriptor,
        view: built.view,
    }
}

/// Builds a real move-only [`SingleUseCipherIvProduct`] via [`SingleUseCipherIvProduct::try_new`].
pub fn build_single_use_cipher_iv_product(
    overrides: SingleUseCipherIvProductConstructorParamsOverrides,
) -> SingleUseCipherIvProduct {
    SingleUseCipherIvProduct::try_new(build_single_use_cipher_iv_product_constructor_params(
        overrides,
    ))
    .expect("built SingleUseCipherIvProductConstructorParams satisfy SingleUseCipherIvProduct invariants")
}

/// Optional field overrides for [`build_single_use_cipher_iv_commit_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseCipherIvCommitOutcomeOverrides {
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement [`CipherIvProduct`].
    pub cipher_iv: Option<CipherIvProduct>,
}

/// Builds a valid [`SingleUseCipherIvCommitOutcome`].
pub fn build_single_use_cipher_iv_commit_outcome(
    overrides: SingleUseCipherIvCommitOutcomeOverrides,
) -> SingleUseCipherIvCommitOutcome {
    let cipher_iv = overrides.cipher_iv.unwrap_or_else(|| {
        build_cipher_iv_product(CipherIvProductConstructorParamsOverrides::default())
    });
    let default_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: cipher_iv.form_descriptor().encoded_byte_length(),
    };
    SingleUseCipherIvCommitOutcome {
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(default_su_form),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
        cipher_iv,
    }
}

/// Optional field overrides for [`build_single_use_cipher_iv_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseCipherIvCommitErrorOverrides {
    /// Optional replacement [`CipherDeclarationError`] refusal reason.
    pub reason: Option<CipherDeclarationError>,
    /// Optional replacement unconsumed move-only [`SingleUseCipherIvProduct`].
    pub unconsumed: Option<SingleUseCipherIvProduct>,
}

/// Builds a valid move-only [`SingleUseCipherIvCommitError`].
pub fn build_single_use_cipher_iv_commit_error(
    overrides: SingleUseCipherIvCommitErrorOverrides,
) -> SingleUseCipherIvCommitError {
    SingleUseCipherIvCommitError {
        reason: Box::new(
            overrides
                .reason
                .unwrap_or(CipherDeclarationError::SingleUseWrapper(
                    SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                        scope: SingleUseScope::Unscoped,
                    },
                )),
        ),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides::default(),
            )
        })),
    }
}

/// Optional field overrides for [`build_cipher_slice_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherSliceViewOverrides {
    /// Optional replacement [`CipherSlicePayloadKind`].
    pub payload_kind: Option<CipherSlicePayloadKind>,
    /// Optional replacement [`CounterLayout`].
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`GroupIndex`].
    pub group_index: Option<GroupIndex>,
    /// Optional replacement `16`-byte-aligned `group_byte_offset`.
    pub group_byte_offset: Option<u32>,
    /// Optional replacement `starting_block_index`.
    pub starting_block_index: Option<u64>,
    /// Optional replacement `is_final_deployment_slice`.
    pub is_final_deployment_slice: Option<bool>,
    /// Optional replacement `slice_bytes`.
    pub slice_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`CipherSliceView`] (`Plaintext`, `SixtyFourIvSixtyFour`, `32`-byte aligned slice by default).
pub fn build_cipher_slice_view(overrides: CipherSliceViewOverrides) -> CipherSliceView {
    let group_index = overrides
        .group_index
        .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default()));
    let group_byte_offset = overrides.group_byte_offset.unwrap_or(0);
    let default_starting_block =
        group_index.index() * 1_024 + u64::from(group_byte_offset / CIPHER_BLOCK_BYTES);
    let default_slice_len =
        usize::try_from(DEFAULT_SLICE_PAYLOAD_BYTES).expect("default slice len fits in usize");
    let block_len = usize::try_from(CIPHER_BLOCK_BYTES).expect("block len fits in usize");
    let slice_bytes = overrides
        .slice_bytes
        .unwrap_or_else(|| vec![DEFAULT_SLICE_PAYLOAD_BYTE; default_slice_len]);
    let is_final = overrides
        .is_final_deployment_slice
        .unwrap_or(!slice_bytes.len().is_multiple_of(block_len));
    CipherSliceView {
        payload_kind: overrides
            .payload_kind
            .unwrap_or(CipherSlicePayloadKind::Plaintext),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        group_index,
        group_byte_offset,
        starting_block_index: overrides
            .starting_block_index
            .unwrap_or(default_starting_block),
        is_final_deployment_slice: is_final,
        slice_bytes,
    }
}

/// Optional field overrides for [`build_cipher_slice_product_constructor_params`] and [`build_cipher_slice_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherSliceProductConstructorParamsOverrides {
    /// Optional replacement [`CipherSliceFormDescriptor`].
    pub form_descriptor: Option<CipherSliceFormDescriptor>,
    /// Optional replacement [`CipherSliceView`].
    pub view: Option<CipherSliceView>,
}

/// Builds aligned [`CipherSliceProductConstructorParams`].
pub fn build_cipher_slice_product_constructor_params(
    overrides: CipherSliceProductConstructorParamsOverrides,
) -> CipherSliceProductConstructorParams {
    match (overrides.form_descriptor, overrides.view) {
        (Some(form_descriptor), Some(view)) => CipherSliceProductConstructorParams {
            form_descriptor,
            view,
        },
        (Some(form_descriptor), None) => CipherSliceProductConstructorParams {
            form_descriptor,
            view: build_cipher_slice_view(CipherSliceViewOverrides {
                payload_kind: Some(form_descriptor.payload_kind()),
                counter_layout: Some(form_descriptor.counter_layout()),
                ..CipherSliceViewOverrides::default()
            }),
        },
        (None, Some(view)) => CipherSliceProductConstructorParams {
            form_descriptor: view.form_descriptor(),
            view,
        },
        (None, None) => {
            let view = build_cipher_slice_view(CipherSliceViewOverrides::default());
            CipherSliceProductConstructorParams {
                form_descriptor: view.form_descriptor(),
                view,
            }
        }
    }
}

/// Builds a real [`CipherSliceProduct`] via [`CipherSliceProduct::try_new`].
pub fn build_cipher_slice_product(
    overrides: CipherSliceProductConstructorParamsOverrides,
) -> CipherSliceProduct {
    CipherSliceProduct::try_new(build_cipher_slice_product_constructor_params(overrides))
        .expect("built CipherSliceProductConstructorParams satisfy CipherSliceProduct invariants")
}

/// Optional field overrides for [`build_cipher_slice_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherSliceReceiptParamsOverrides {
    /// Optional replacement accepted [`CipherSliceFormDescriptor`].
    pub accepted_form: Option<CipherSliceFormDescriptor>,
}

/// Builds [`CipherSliceReceiptParams`] (`PlaintextSixtyFourIvSixtyFour` by default).
pub fn build_cipher_slice_receipt_params(
    overrides: CipherSliceReceiptParamsOverrides,
) -> CipherSliceReceiptParams {
    CipherSliceReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
    }
}

/// Optional field overrides for [`build_related_cipher_window_and_slice_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelatedCipherWindowAndSliceSampleOverrides {
    /// Optional replacement [`PieceGeometry`].
    pub geometry: Option<PieceGeometry>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement [`CipherCounterWindow`].
    pub window: Option<CipherCounterWindow>,
    /// Optional replacement [`CipherSliceFormDescriptor`].
    pub slice_form: Option<CipherSliceFormDescriptor>,
    /// Optional replacement [`CipherSliceProduct`].
    pub slice_product: Option<CipherSliceProduct>,
}

/// Builds a cross-slot consistent [`RelatedCipherWindowAndSliceSample`].
pub fn build_related_cipher_window_and_slice_sample(
    overrides: RelatedCipherWindowAndSliceSampleOverrides,
) -> RelatedCipherWindowAndSliceSample {
    let layout = overrides
        .slice_form
        .map(CipherSliceFormDescriptor::counter_layout)
        .or_else(|| overrides.geometry.map(|g| g.counter_layout()))
        .or_else(|| {
            overrides
                .initialization_vector
                .map(|iv| iv.counter_layout())
        })
        .unwrap_or(CounterLayout::SixtyFourIvSixtyFour);
    let geometry = overrides.geometry.unwrap_or_else(|| {
        build_piece_geometry(PieceGeometryConstructorParamsOverrides {
            piece_size: None,
            piece_group_size: None,
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(layout),
                    total_bytes: None,
                },
            )),
        })
    });
    let initialization_vector = overrides
        .initialization_vector
        .unwrap_or_else(|| build_iv_for_layout(geometry.counter_layout(), DEFAULT_CIPHER_IV_BYTE));
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| build_deployment_id(DeploymentIdConstructorParamsOverrides::default()));
    let window = overrides.window.unwrap_or_else(|| {
        CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
            &geometry,
            ResolveCipherCounterWindowParamsOverrides {
                initialization_vector: Some(initialization_vector),
                ..ResolveCipherCounterWindowParamsOverrides::default()
            },
        ))
        .expect("default window resolves cleanly against geometry")
    });
    let slice_form = overrides.slice_form.unwrap_or_else(|| {
        CipherSliceFormDescriptor::resolve(
            CipherSlicePayloadKind::Plaintext,
            window.counter_layout(),
        )
    });
    let slice_product = overrides.slice_product.unwrap_or_else(|| {
        build_cipher_slice_product(CipherSliceProductConstructorParamsOverrides {
            form_descriptor: Some(slice_form),
            view: Some(CipherSliceView {
                payload_kind: slice_form.payload_kind(),
                counter_layout: window.counter_layout(),
                deployment_id: deployment_id.clone(),
                group_index: window.group_index(),
                group_byte_offset: window.group_byte_offset(),
                starting_block_index: window.starting_block_index(),
                is_final_deployment_slice: window.is_final_deployment_slice(),
                slice_bytes: vec![
                    DEFAULT_SLICE_PAYLOAD_BYTE;
                    usize::try_from(window.slice_byte_length())
                        .expect("window len fits in usize")
                ],
            }),
        })
    });
    RelatedCipherWindowAndSliceSample {
        geometry,
        deployment_id,
        initialization_vector,
        window,
        slice_form,
        slice_product,
    }
}

/// Unit overrides struct for [`build_cipher_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherDeclarationConformanceDepsOverrides;

/// Builds [`CipherDeclarationConformanceDeps`].
pub fn build_cipher_declaration_conformance_deps(
    _overrides: CipherDeclarationConformanceDepsOverrides,
) -> CipherDeclarationConformanceDeps {
    CipherDeclarationConformanceDeps
}

/// Optional field overrides for [`build_cipher_declaration_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherDeclarationConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`CipherDeclarationConformanceParams`] (`16` cases, deterministic seed by default).
pub fn build_cipher_declaration_conformance_params(
    overrides: CipherDeclarationConformanceParamsOverrides,
) -> CipherDeclarationConformanceParams {
    CipherDeclarationConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(16),
        seed: overrides.seed.unwrap_or([0x6D_u8; 32]),
    }
}

/// Optional field overrides for [`build_cipher_declaration_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CipherDeclarationRegressionCaseOverrides {
    /// Optional replacement [`CipherDeclarationConformanceCheck`].
    pub check: Option<CipherDeclarationConformanceCheck>,
    /// Optional replacement [`CipherDeclarationProductSample`].
    pub sample: Option<CipherDeclarationProductSample>,
}

/// Builds [`CipherDeclarationRegressionCase`] (`IvValidRoundTrip` by default).
pub fn build_cipher_declaration_regression_case(
    overrides: CipherDeclarationRegressionCaseOverrides,
) -> CipherDeclarationRegressionCase {
    CipherDeclarationRegressionCase {
        check: overrides
            .check
            .unwrap_or(CipherDeclarationConformanceCheck::IvValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            CipherDeclarationProductSample::CipherIv(build_cipher_iv_product(
                CipherIvProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_cipher_declaration_conformance_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CipherDeclarationConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<CipherDeclarationRegressionCase>>,
}

/// Builds [`CipherDeclarationConformancePayload`].
pub fn build_cipher_declaration_conformance_payload(
    overrides: CipherDeclarationConformancePayloadOverrides,
) -> CipherDeclarationConformancePayload {
    CipherDeclarationConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cipher_declaration_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherDeclarationConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`CipherDeclarationConformanceSuccessReturn`].
pub fn build_cipher_declaration_conformance_success_return(
    overrides: CipherDeclarationConformanceSuccessReturnOverrides,
) -> CipherDeclarationConformanceSuccessReturn {
    CipherDeclarationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Production-typed four-slot function mock for [`super::run_cipher_declaration_form_conformance`].
pub fn mock_run_cipher_declaration_form_conformance(
    _deps: &CipherDeclarationConformanceDeps,
    _params: CipherDeclarationConformanceParams,
    _payload: CipherDeclarationConformancePayload,
) -> CipherDeclarationConformanceReturn {
    Ok(build_cipher_declaration_conformance_success_return(
        CipherDeclarationConformanceSuccessReturnOverrides::default(),
    ))
}
