//! Reusable `test-support` builders, multi-sample seeded product form builders, untrusted-byte malformed-product wrappers, and shrinking malformed-encoding generators for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use super::interface::{
    EncodeEntropyDrawParams, EncodeEntropyRequestParams, EntropyDeclaration,
    EntropyDeclarationConstructorParams, EntropyDeclarationOrigin, EntropyDrawBounds,
    EntropyDrawBoundsConstructorParams, EntropyDrawFormDescriptor, EntropyDrawProduct,
    EntropyDrawView, EntropyEffectProfile, EntropyHandleScope, EntropyHandleScopeConstructorParams,
    EntropyIdentifier, EntropyInnerSelections, EntropyInput, EntropyInputForms, EntropyOutput,
    EntropyOutputForms, EntropyOutputInheritance, EntropyPlanParams,
    EntropyPostAdmissionFailureCapability, EntropyRequestFormDescriptor, EntropyRequestProduct,
    EntropyRequestView, EntropySlotRelation, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    MIN_ENTROPY_DRAW_BYTE_LENGTH,
};
pub use super::mock_malformed::{
    MalformedEntropyDrawCase, MalformedEntropyRequestCase, declaration_fuzz_seed_corpus,
    malformed_entropy_draw_product_strategy, malformed_entropy_request_product_strategy,
    persisted_malformed_entropy_draw_regressions, persisted_malformed_entropy_request_regressions,
    secret_form_descriptor_for_fuzz_selector,
};
pub use super::mock_proptest::{
    build_seeded_entropy_draw_form_samples, build_seeded_entropy_request_form_samples,
    valid_entropy_draw_product_strategy, valid_entropy_request_product_strategy,
};

const DEFAULT_DRAW_BYTE_LENGTH: usize = 32;
const DEFAULT_DRAW_FILL_BYTE: u8 = 0x5C;

/// Optional field overrides for [`build_entropy_draw_bounds_constructor_params`] and [`build_entropy_draw_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyDrawBoundsConstructorParamsOverrides {
    /// Optional replacement lower draw byte length bound.
    pub min_draw_byte_length: Option<usize>,
    /// Optional replacement upper draw byte length bound.
    pub max_draw_byte_length: Option<usize>,
}

/// Builds a [`EntropyDrawBoundsConstructorParams`] instance with family-domain defaults (`1..=4096`).
pub fn build_entropy_draw_bounds_constructor_params(
    overrides: EntropyDrawBoundsConstructorParamsOverrides,
) -> EntropyDrawBoundsConstructorParams {
    EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: overrides
            .min_draw_byte_length
            .unwrap_or(MIN_ENTROPY_DRAW_BYTE_LENGTH),
        max_draw_byte_length: overrides
            .max_draw_byte_length
            .unwrap_or(MAX_ENTROPY_DRAW_BYTE_LENGTH),
    }
}

/// Builds a validated [`EntropyDrawBounds`] instance from [`build_entropy_draw_bounds_constructor_params`].
pub fn build_entropy_draw_bounds(
    overrides: EntropyDrawBoundsConstructorParamsOverrides,
) -> EntropyDrawBounds {
    EntropyDrawBounds::try_new(build_entropy_draw_bounds_constructor_params(overrides))
        .expect("built EntropyDrawBoundsConstructorParams satisfy family draw bounds")
}

/// Optional field overrides for [`build_entropy_handle_scope_constructor_params`] and [`build_entropy_handle_scope`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyHandleScopeConstructorParamsOverrides {
    /// Optional replacement enclosing member draw bounds.
    pub member_draw_bounds: Option<EntropyDrawBounds>,
    /// Optional replacement holder-scoped draw bounds.
    pub holder_draw_bounds: Option<EntropyDrawBounds>,
}

/// Builds a [`EntropyHandleScopeConstructorParams`] instance whose default holder bounds match `member_draw_bounds`.
pub fn build_entropy_handle_scope_constructor_params(
    overrides: EntropyHandleScopeConstructorParamsOverrides,
) -> EntropyHandleScopeConstructorParams {
    let member_draw_bounds = overrides.member_draw_bounds.unwrap_or_else(|| {
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default())
    });
    let holder_draw_bounds = overrides.holder_draw_bounds.unwrap_or(member_draw_bounds);
    EntropyHandleScopeConstructorParams {
        member_draw_bounds,
        holder_draw_bounds,
    }
}

/// Builds a validated [`EntropyHandleScope`] instance from [`build_entropy_handle_scope_constructor_params`].
pub fn build_entropy_handle_scope(
    overrides: EntropyHandleScopeConstructorParamsOverrides,
) -> EntropyHandleScope {
    EntropyHandleScope::try_new(build_entropy_handle_scope_constructor_params(overrides))
        .expect("built EntropyHandleScopeConstructorParams enclose holder_draw_bounds")
}

/// Optional field overrides for [`build_entropy_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyPlanParamsOverrides {
    /// Optional replacement planned draw byte length.
    pub draw_byte_length: Option<usize>,
}

/// Builds a valid [`EntropyPlanParams`] instance defaulting to `32` bytes.
pub fn build_entropy_plan_params(overrides: EntropyPlanParamsOverrides) -> EntropyPlanParams {
    EntropyPlanParams {
        draw_byte_length: overrides
            .draw_byte_length
            .unwrap_or(DEFAULT_DRAW_BYTE_LENGTH),
    }
}

/// Optional field overrides for [`build_entropy_request_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyRequestFormDescriptorOverrides {
    /// Optional replacement request draw byte length.
    pub draw_byte_length: Option<usize>,
}

/// Builds a valid [`EntropyRequestFormDescriptor`] defaulting to `FreshDraw { draw_byte_length: 32 }`.
pub fn build_entropy_request_form_descriptor(
    overrides: EntropyRequestFormDescriptorOverrides,
) -> EntropyRequestFormDescriptor {
    EntropyRequestFormDescriptor::FreshDraw {
        draw_byte_length: overrides
            .draw_byte_length
            .unwrap_or(DEFAULT_DRAW_BYTE_LENGTH),
    }
}

/// Optional field overrides for [`build_entropy_draw_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyDrawFormDescriptorOverrides {
    /// Optional replacement draw byte length.
    pub draw_byte_length: Option<usize>,
}

/// Builds a valid [`EntropyDrawFormDescriptor`] defaulting to `SecretRandomBytes { draw_byte_length: 32 }`.
pub fn build_entropy_draw_form_descriptor(
    overrides: EntropyDrawFormDescriptorOverrides,
) -> EntropyDrawFormDescriptor {
    EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: overrides
            .draw_byte_length
            .unwrap_or(DEFAULT_DRAW_BYTE_LENGTH),
    }
}

/// Optional field overrides for [`build_entropy_request_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyRequestViewOverrides {
    /// Optional replacement request view draw byte length.
    pub draw_byte_length: Option<usize>,
}

/// Builds a valid [`EntropyRequestView`] defaulting to `32` bytes.
pub fn build_entropy_request_view(overrides: EntropyRequestViewOverrides) -> EntropyRequestView {
    EntropyRequestView {
        draw_byte_length: overrides
            .draw_byte_length
            .unwrap_or(DEFAULT_DRAW_BYTE_LENGTH),
    }
}

/// Optional field overrides for [`build_encode_entropy_request_params`] and [`build_entropy_request_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeEntropyRequestParamsOverrides {
    /// Optional replacement request form descriptor.
    pub form_descriptor: Option<EntropyRequestFormDescriptor>,
    /// Optional replacement request view.
    pub view: Option<EntropyRequestView>,
}

/// Builds [`EncodeEntropyRequestParams`] aligning default `view` width with `form_descriptor` when valid.
pub fn build_encode_entropy_request_params(
    overrides: EncodeEntropyRequestParamsOverrides,
) -> EncodeEntropyRequestParams {
    let form_descriptor = overrides.form_descriptor.unwrap_or_else(|| {
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides::default())
    });
    let view = overrides.view.unwrap_or_else(|| {
        let width = form_descriptor.draw_byte_length();
        let default_width =
            if (MIN_ENTROPY_DRAW_BYTE_LENGTH..=MAX_ENTROPY_DRAW_BYTE_LENGTH).contains(&width) {
                width
            } else {
                DEFAULT_DRAW_BYTE_LENGTH
            };
        EntropyRequestView {
            draw_byte_length: default_width,
        }
    });
    EncodeEntropyRequestParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid encoded [`EntropyRequestProduct`] from [`build_encode_entropy_request_params`].
pub fn build_entropy_request_product(
    overrides: EncodeEntropyRequestParamsOverrides,
) -> EntropyRequestProduct {
    EntropyRequestProduct::encode(build_encode_entropy_request_params(overrides))
        .expect("built EncodeEntropyRequestParams satisfy entropy request bounds")
}

/// Optional field overrides for [`build_entropy_draw_view`].
#[derive(Clone, Default)]
pub struct EntropyDrawViewOverrides {
    /// Optional replacement [`SecretWrapper`] under `SecretFormDescriptor::EntropyDraw`.
    pub random_bytes: Option<SecretWrapper>,
}

/// Builds a valid [`EntropyDrawView`] holding a `32`-byte `SecretFormDescriptor::EntropyDraw` wrapper.
pub fn build_entropy_draw_view(overrides: EntropyDrawViewOverrides) -> EntropyDrawView {
    let random_bytes = overrides.random_bytes.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: DEFAULT_DRAW_BYTE_LENGTH,
            }),
            secret_bytes: Some(vec![DEFAULT_DRAW_FILL_BYTE; DEFAULT_DRAW_BYTE_LENGTH]),
        })
    });
    EntropyDrawView { random_bytes }
}

/// Optional field overrides for [`build_encode_entropy_draw_params`] and [`build_entropy_draw_product`].
#[derive(Clone, Default)]
pub struct EncodeEntropyDrawParamsOverrides {
    /// Optional replacement draw form descriptor.
    pub form_descriptor: Option<EntropyDrawFormDescriptor>,
    /// Optional replacement draw view.
    pub view: Option<EntropyDrawView>,
}

/// Builds [`EncodeEntropyDrawParams`] aligning default `view` bytes with `form_descriptor` when valid.
pub fn build_encode_entropy_draw_params(
    overrides: EncodeEntropyDrawParamsOverrides,
) -> EncodeEntropyDrawParams {
    let form_descriptor = overrides.form_descriptor.unwrap_or_else(|| {
        build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides::default())
    });
    let view = overrides.view.unwrap_or_else(|| {
        let width = form_descriptor.draw_byte_length();
        let default_width =
            if (MIN_ENTROPY_DRAW_BYTE_LENGTH..=MAX_ENTROPY_DRAW_BYTE_LENGTH).contains(&width) {
                width
            } else {
                DEFAULT_DRAW_BYTE_LENGTH
            };
        build_entropy_draw_view(EntropyDrawViewOverrides {
            random_bytes: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: default_width,
                    }),
                    secret_bytes: Some(vec![DEFAULT_DRAW_FILL_BYTE; default_width]),
                },
            )),
        })
    });
    EncodeEntropyDrawParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid encoded [`EntropyDrawProduct`] from [`build_encode_entropy_draw_params`].
pub fn build_entropy_draw_product(
    overrides: EncodeEntropyDrawParamsOverrides,
) -> EntropyDrawProduct {
    EntropyDrawProduct::encode(build_encode_entropy_draw_params(overrides))
        .expect("built EncodeEntropyDrawParams satisfy entropy draw bounds")
}

/// Optional field overrides for [`build_entropy_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntropyInputOverrides {
    /// Optional replacement request slot product.
    pub request: Option<EntropyRequestProduct>,
}

/// Builds a valid [`EntropyInput`] envelope.
pub fn build_entropy_input(overrides: EntropyInputOverrides) -> EntropyInput {
    EntropyInput {
        request: overrides.request.unwrap_or_else(|| {
            build_entropy_request_product(EncodeEntropyRequestParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_entropy_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyInputFormsOverrides {
    /// Optional replacement request slot form descriptor.
    pub request: Option<EntropyRequestFormDescriptor>,
}

/// Builds a valid [`EntropyInputForms`] projection.
pub fn build_entropy_input_forms(overrides: EntropyInputFormsOverrides) -> EntropyInputForms {
    EntropyInputForms {
        request: overrides.request.unwrap_or_else(|| {
            build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_entropy_output`].
#[derive(Clone, Debug, Default)]
pub struct EntropyOutputOverrides {
    /// Optional replacement random-bytes draw product.
    pub random_bytes: Option<EntropyDrawProduct>,
}

/// Builds a valid [`EntropyOutput`] envelope.
pub fn build_entropy_output(overrides: EntropyOutputOverrides) -> EntropyOutput {
    EntropyOutput {
        random_bytes: overrides.random_bytes.unwrap_or_else(|| {
            build_entropy_draw_product(EncodeEntropyDrawParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_entropy_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyOutputFormsOverrides {
    /// Optional replacement draw slot form descriptor.
    pub random_bytes: Option<EntropyDrawFormDescriptor>,
}

/// Builds a valid [`EntropyOutputForms`] projection.
pub fn build_entropy_output_forms(overrides: EntropyOutputFormsOverrides) -> EntropyOutputForms {
    EntropyOutputForms {
        random_bytes: overrides.random_bytes.unwrap_or_else(|| {
            build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_entropy_declaration_constructor_params`] and [`build_entropy_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyDeclarationConstructorParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<EntropyIdentifier>,
    /// Optional replacement lower draw byte length bound.
    pub min_draw_byte_length: Option<usize>,
    /// Optional replacement upper draw byte length bound.
    pub max_draw_byte_length: Option<usize>,
    /// Optional replacement cross-slot relation.
    pub slot_relation: Option<EntropySlotRelation>,
    /// Optional replacement output inheritance rule.
    pub output_inheritance: Option<EntropyOutputInheritance>,
    /// Optional replacement inner selections profile.
    pub inner_selections: Option<EntropyInnerSelections>,
    /// Optional replacement irreversible effect profile.
    pub effect_profile: Option<EntropyEffectProfile>,
    /// Optional replacement post-admission failure capability.
    pub post_admission_failure: Option<EntropyPostAdmissionFailureCapability>,
    /// Optional replacement declaration origin.
    pub origin: Option<EntropyDeclarationOrigin>,
}

/// Builds [`EntropyDeclarationConstructorParams`] for [`EntropyIdentifier::Os`] over `1..=4096`.
pub fn build_entropy_declaration_constructor_params(
    overrides: EntropyDeclarationConstructorParamsOverrides,
) -> EntropyDeclarationConstructorParams {
    EntropyDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(EntropyIdentifier::Os),
        min_draw_byte_length: overrides
            .min_draw_byte_length
            .unwrap_or(MIN_ENTROPY_DRAW_BYTE_LENGTH),
        max_draw_byte_length: overrides
            .max_draw_byte_length
            .unwrap_or(MAX_ENTROPY_DRAW_BYTE_LENGTH),
        slot_relation: overrides
            .slot_relation
            .unwrap_or(EntropySlotRelation::RequestWidthMatchesPlanDrawWidth),
        output_inheritance: overrides
            .output_inheritance
            .unwrap_or(EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams),
        inner_selections: overrides
            .inner_selections
            .unwrap_or(EntropyInnerSelections::None),
        effect_profile: overrides
            .effect_profile
            .unwrap_or(EntropyEffectProfile::NoIrreversibleEffect),
        post_admission_failure: overrides
            .post_admission_failure
            .unwrap_or(EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt),
        origin: overrides.origin.unwrap_or(EntropyDeclarationOrigin::Static),
    }
}

/// Builds a validated [`EntropyDeclaration`] from [`build_entropy_declaration_constructor_params`].
pub fn build_entropy_declaration(
    overrides: EntropyDeclarationConstructorParamsOverrides,
) -> EntropyDeclaration {
    EntropyDeclaration::try_new(build_entropy_declaration_constructor_params(overrides))
        .expect("built EntropyDeclarationConstructorParams satisfy family draw bounds")
}

/// Wraps arbitrary untrusted bytes under `form_descriptor` as a malformed or raw [`EntropyRequestProduct`] for receipt-decoder and fuzz verification.
pub fn wrap_malformed_entropy_request_product(
    form_descriptor: EntropyRequestFormDescriptor,
    raw_encoding: Vec<u8>,
) -> EntropyRequestProduct {
    EntropyRequestProduct {
        form_descriptor,
        encoding: raw_encoding,
    }
}

/// Wraps an arbitrary [`SecretWrapper`] under `form_descriptor` as a malformed or raw [`EntropyDrawProduct`] for receipt-decoder and fuzz verification.
pub fn wrap_malformed_entropy_draw_product(
    form_descriptor: EntropyDrawFormDescriptor,
    raw_encoding: SecretWrapper,
) -> EntropyDrawProduct {
    EntropyDrawProduct {
        form_descriptor,
        encoding: raw_encoding,
    }
}
