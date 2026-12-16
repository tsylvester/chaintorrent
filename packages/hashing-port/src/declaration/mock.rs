//! Reusable `test-support` builders for [`HashingDomainTag`] and input/range single-family boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use super::interface::{
    DecodeHashingByteInputParams, DecodeHashingByteInputSuccessReturn,
    DecodeHashingSecretInputParams, DecodeHashingSecretInputSuccessReturn,
    DecodeHashingSingleUseInputParams, DecodeHashingSingleUseInputSuccessReturn,
    HashingBoundedField, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
    HashingCustomizationMode, HashingDeclarationError, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingSecretInputForm, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParams, HashingSecretInputView,
    HashingSingleUseBorrowedView, HashingSingleUseEncodeError, HashingSingleUseInputForm,
    HashingSingleUseInputProduct, HashingSingleUseInputProductConstructorParams,
    HashingSingleUseInputView, MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
};
pub use super::mock_malformed::{
    arb_malformed_hashing_byte_input_product, arb_malformed_hashing_secret_input_product,
    arb_malformed_hashing_single_use_input_product, arb_malformed_hashing_slice_range_product,
};
pub use super::mock_malformed_outputs::{
    arb_malformed_hashing_bytes64_digest_product,
    arb_malformed_hashing_custody_audit_outcome_product,
    arb_malformed_hashing_secret_xof_output_product, arb_malformed_hashing_verified_bytes_product,
    arb_malformed_hashing_xof_output_product,
};
pub use super::mock_proptest::{
    HashingFormSampleParams, HashingFormSampleParamsOverrides, arb_hashing_byte_input_product,
    arb_hashing_secret_input_product, arb_hashing_single_use_input_product,
    arb_hashing_slice_range_product, build_hashing_byte_input_form_samples,
    build_hashing_form_sample_params, build_hashing_secret_input_form_samples,
    build_hashing_single_use_input_form_samples, build_hashing_slice_range_form_samples,
};
pub use super::mock_proptest_outputs::{
    arb_hashing_bytes64_digest_product, arb_hashing_custody_audit_outcome_product,
    arb_hashing_secret_xof_output_product, arb_hashing_verified_bytes_product,
    arb_hashing_xof_output_product, build_hashing_bytes64_digest_form_samples,
    build_hashing_custody_audit_outcome_form_samples, build_hashing_secret_xof_output_form_samples,
    build_hashing_verified_bytes_form_samples, build_hashing_xof_output_form_samples,
};
pub use super::mock_slice_range::{
    DecodeHashingSliceRangeParamsOverrides, DecodeHashingSliceRangeSuccessReturnOverrides,
    HashingSliceRangeFormOverrides, HashingSliceRangeProductConstructorParamsOverrides,
    HashingSliceRangeViewOverrides, build_decode_hashing_slice_range_params,
    build_decode_hashing_slice_range_success_return, build_hashing_slice_range_form,
    build_hashing_slice_range_product, build_hashing_slice_range_product_constructor_params,
    build_hashing_slice_range_view,
};

const DEFAULT_DOMAIN_TAG: &[u8] = b"chaintorrent.hashing.v1";
const DEFAULT_PUBLIC_MAX_BYTES: u32 = 4_096;
const DEFAULT_PUBLIC_PAYLOAD: &[u8] = b"chaintorrent-default-byte-input";
const DEFAULT_SECRET_BYTES_LEN: usize = 32;
const DEFAULT_SECRET_FILL: u8 = 0x5C;

/// Optional field overrides for [`build_hashing_domain_tag_constructor_params`] and [`build_hashing_domain_tag`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingDomainTagConstructorParamsOverrides {
    /// Optional replacement [`HashingCustomizationMode`].
    pub customization_mode: Option<HashingCustomizationMode>,
    /// Optional replacement domain-separation byte vector.
    pub tag_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`HashingDomainTagConstructorParams`] with mode-consistent tag defaults.
pub fn build_hashing_domain_tag_constructor_params(
    overrides: HashingDomainTagConstructorParamsOverrides,
) -> HashingDomainTagConstructorParams {
    let customization_mode = match (overrides.customization_mode, overrides.tag_bytes.as_ref()) {
        (Some(mode), _) => mode,
        (None, Some(bytes)) if bytes.is_empty() => HashingCustomizationMode::Uncustomized,
        (None, Some(_)) | (None, None) => HashingCustomizationMode::DomainSeparated,
    };
    let tag_bytes = overrides
        .tag_bytes
        .unwrap_or_else(|| match customization_mode {
            HashingCustomizationMode::Uncustomized => Vec::new(),
            HashingCustomizationMode::DomainSeparated => DEFAULT_DOMAIN_TAG.to_vec(),
        });
    HashingDomainTagConstructorParams {
        customization_mode,
        tag_bytes,
    }
}

/// Builds a valid real [`HashingDomainTag`] via [`HashingDomainTag::try_new`].
pub fn build_hashing_domain_tag(
    overrides: HashingDomainTagConstructorParamsOverrides,
) -> HashingDomainTag {
    HashingDomainTag::try_new(build_hashing_domain_tag_constructor_params(overrides))
        .expect("built HashingDomainTagConstructorParams satisfy domain-tag invariants")
}

/// Optional field overrides for [`build_hashing_byte_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingByteInputFormOverrides {
    /// Optional replacement [`HashingByteInputRole`].
    pub input_role: Option<HashingByteInputRole>,
    /// Optional replacement `max_payload_bytes`.
    pub max_payload_bytes: Option<u32>,
}

/// Builds a valid [`HashingByteInputForm`] with documented defaults.
pub fn build_hashing_byte_input_form(
    overrides: HashingByteInputFormOverrides,
) -> HashingByteInputForm {
    HashingByteInputForm {
        input_role: overrides
            .input_role
            .unwrap_or(HashingByteInputRole::AsServedPlaintext),
        max_payload_bytes: overrides
            .max_payload_bytes
            .unwrap_or(DEFAULT_PUBLIC_MAX_BYTES),
    }
}

/// Optional field overrides for [`build_hashing_byte_input_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingByteInputViewOverrides {
    /// Optional replacement [`HashingByteInputRole`].
    pub input_role: Option<HashingByteInputRole>,
    /// Optional replacement `payload_bytes`.
    pub payload_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`HashingByteInputView`] with documented defaults.
pub fn build_hashing_byte_input_view(
    overrides: HashingByteInputViewOverrides,
) -> HashingByteInputView {
    HashingByteInputView {
        input_role: overrides
            .input_role
            .unwrap_or(HashingByteInputRole::AsServedPlaintext),
        payload_bytes: overrides
            .payload_bytes
            .unwrap_or_else(|| DEFAULT_PUBLIC_PAYLOAD.to_vec()),
    }
}

/// Optional field overrides for [`build_hashing_byte_input_product_constructor_params`] and
/// [`build_hashing_byte_input_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingByteInputProductConstructorParamsOverrides {
    /// Optional replacement [`HashingByteInputForm`].
    pub form: Option<HashingByteInputForm>,
    /// Optional replacement [`HashingByteInputView`].
    pub view: Option<HashingByteInputView>,
}

/// Builds a valid [`HashingByteInputProductConstructorParams`] aligned with `form`.
pub fn build_hashing_byte_input_product_constructor_params(
    overrides: HashingByteInputProductConstructorParamsOverrides,
) -> HashingByteInputProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_hashing_byte_input_form(Default::default()));
    let view = overrides.view.unwrap_or_else(|| {
        let max_len = usize::try_from(form.max_payload_bytes).unwrap_or(0);
        let default_len = DEFAULT_PUBLIC_PAYLOAD.len().min(max_len);
        HashingByteInputView {
            input_role: form.input_role,
            payload_bytes: DEFAULT_PUBLIC_PAYLOAD[..default_len].to_vec(),
        }
    });
    HashingByteInputProductConstructorParams { form, view }
}

/// Builds a valid real [`HashingByteInputProduct`] via [`HashingByteInputProduct::try_new`].
pub fn build_hashing_byte_input_product(
    overrides: HashingByteInputProductConstructorParamsOverrides,
) -> HashingByteInputProduct {
    HashingByteInputProduct::try_new(build_hashing_byte_input_product_constructor_params(
        overrides,
    ))
    .expect("built HashingByteInputProductConstructorParams satisfy byte-input product invariants")
}

/// Optional field overrides for [`build_decode_hashing_byte_input_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingByteInputParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingByteInputForm>,
}

/// Builds [`DecodeHashingByteInputParams`] aligned with [`build_hashing_byte_input_product`] defaults.
pub fn build_decode_hashing_byte_input_params(
    overrides: DecodeHashingByteInputParamsOverrides,
) -> DecodeHashingByteInputParams {
    DecodeHashingByteInputParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_byte_input_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_byte_input_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeHashingByteInputSuccessReturnOverrides {
    /// Optional replacement [`HashingByteInputView`].
    pub view: Option<HashingByteInputView>,
}

/// Builds [`DecodeHashingByteInputSuccessReturn`] with documented defaults.
pub fn build_decode_hashing_byte_input_success_return(
    overrides: DecodeHashingByteInputSuccessReturnOverrides,
) -> DecodeHashingByteInputSuccessReturn {
    DecodeHashingByteInputSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_hashing_byte_input_view(Default::default())),
    }
}

pub(super) fn default_hashing_secret_form() -> SecretFormDescriptor {
    SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: DEFAULT_SECRET_BYTES_LEN,
    }
}

pub(super) fn build_secret_wrapper_for_form(
    secret_form: SecretFormDescriptor,
    fill_byte: u8,
) -> SecretWrapper {
    let declared = secret_form.declared_byte_length();
    let aligned_form = if (1..=MAX_HASHING_SECRET_INPUT_BYTES).contains(&declared) {
        secret_form
    } else {
        default_hashing_secret_form()
    };
    let len = aligned_form.declared_byte_length();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(aligned_form),
        secret_bytes: Some(vec![fill_byte; len]),
    })
}

/// Optional field overrides for [`build_hashing_secret_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingSecretInputFormOverrides {
    /// Optional replacement [`SecretFormDescriptor`].
    pub secret_form: Option<SecretFormDescriptor>,
}

/// Builds a valid [`HashingSecretInputForm`] with documented defaults.
pub fn build_hashing_secret_input_form(
    overrides: HashingSecretInputFormOverrides,
) -> HashingSecretInputForm {
    HashingSecretInputForm {
        secret_form: overrides
            .secret_form
            .unwrap_or_else(default_hashing_secret_form),
    }
}

/// Optional field overrides for [`build_hashing_secret_input_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingSecretInputViewOverrides {
    /// Optional replacement [`SecretWrapper`].
    pub secret_bytes: Option<SecretWrapper>,
}

/// Builds a valid [`HashingSecretInputView`] with documented defaults.
pub fn build_hashing_secret_input_view(
    overrides: HashingSecretInputViewOverrides,
) -> HashingSecretInputView {
    HashingSecretInputView {
        secret_bytes: overrides.secret_bytes.unwrap_or_else(|| {
            build_secret_wrapper_for_form(default_hashing_secret_form(), DEFAULT_SECRET_FILL)
        }),
    }
}

/// Optional field overrides for [`build_hashing_secret_input_product_constructor_params`] and
/// [`build_hashing_secret_input_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingSecretInputProductConstructorParamsOverrides {
    /// Optional replacement [`HashingSecretInputForm`].
    pub form: Option<HashingSecretInputForm>,
    /// Optional replacement [`HashingSecretInputView`].
    pub view: Option<HashingSecretInputView>,
}

/// Builds a valid [`HashingSecretInputProductConstructorParams`] aligned with `form`.
pub fn build_hashing_secret_input_product_constructor_params(
    overrides: HashingSecretInputProductConstructorParamsOverrides,
) -> HashingSecretInputProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_hashing_secret_input_form(Default::default()));
    let view = overrides.view.unwrap_or_else(|| HashingSecretInputView {
        secret_bytes: build_secret_wrapper_for_form(form.secret_form, DEFAULT_SECRET_FILL),
    });
    HashingSecretInputProductConstructorParams { form, view }
}

/// Builds a valid real [`HashingSecretInputProduct`] via [`HashingSecretInputProduct::try_new`].
pub fn build_hashing_secret_input_product(
    overrides: HashingSecretInputProductConstructorParamsOverrides,
) -> HashingSecretInputProduct {
    HashingSecretInputProduct::try_new(build_hashing_secret_input_product_constructor_params(
        overrides,
    ))
    .expect("built HashingSecretInputProductConstructorParams satisfy secret-input invariants")
}

/// Optional field overrides for [`build_decode_hashing_secret_input_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingSecretInputParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingSecretInputForm>,
}

/// Builds [`DecodeHashingSecretInputParams`] with documented defaults.
pub fn build_decode_hashing_secret_input_params(
    overrides: DecodeHashingSecretInputParamsOverrides,
) -> DecodeHashingSecretInputParams {
    DecodeHashingSecretInputParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_secret_input_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_secret_input_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeHashingSecretInputSuccessReturnOverrides {
    /// Optional replacement [`HashingSecretInputView`].
    pub view: Option<HashingSecretInputView>,
}

/// Builds [`DecodeHashingSecretInputSuccessReturn`] with documented defaults.
pub fn build_decode_hashing_secret_input_success_return(
    overrides: DecodeHashingSecretInputSuccessReturnOverrides,
) -> DecodeHashingSecretInputSuccessReturn {
    DecodeHashingSecretInputSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_hashing_secret_input_view(Default::default())),
    }
}

pub(super) fn default_hashing_single_use_form() -> SingleUseFormDescriptor {
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: DEFAULT_SECRET_BYTES_LEN,
        },
    }
}

pub(super) fn build_single_use_wrapper_for_form(
    single_use_form: SingleUseFormDescriptor,
) -> SingleUseWrapper {
    let declared = single_use_form.declared_byte_length();
    let aligned = if (1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES).contains(&declared) {
        single_use_form
    } else {
        default_hashing_single_use_form()
    };
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(aligned),
        material: None,
    })
}

/// Optional field overrides for [`build_hashing_single_use_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingSingleUseInputFormOverrides {
    /// Optional replacement [`SingleUseFormDescriptor`].
    pub single_use_form: Option<SingleUseFormDescriptor>,
}

/// Builds a valid [`HashingSingleUseInputForm`] with documented defaults.
pub fn build_hashing_single_use_input_form(
    overrides: HashingSingleUseInputFormOverrides,
) -> HashingSingleUseInputForm {
    HashingSingleUseInputForm {
        single_use_form: overrides
            .single_use_form
            .unwrap_or_else(default_hashing_single_use_form),
    }
}

/// Optional field overrides for [`build_hashing_single_use_input_view`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HashingSingleUseInputViewOverrides {
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub single_use_input: Option<SingleUseWrapper>,
}

/// Builds a valid [`HashingSingleUseInputView`] with documented defaults.
pub fn build_hashing_single_use_input_view(
    overrides: HashingSingleUseInputViewOverrides,
) -> HashingSingleUseInputView {
    HashingSingleUseInputView {
        single_use_input: overrides.single_use_input.unwrap_or_else(|| {
            build_single_use_wrapper_for_form(default_hashing_single_use_form())
        }),
    }
}

/// Optional field overrides for [`build_hashing_single_use_borrowed_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingSingleUseBorrowedViewOverrides {
    /// Optional replacement [`SingleUseFormDescriptor`].
    pub single_use_form: Option<SingleUseFormDescriptor>,
}

/// Builds [`HashingSingleUseBorrowedView`] taking borrowed `single_use_input` ahead of `overrides`.
pub fn build_hashing_single_use_borrowed_view<'a>(
    single_use_input: &'a SingleUseWrapper,
    overrides: HashingSingleUseBorrowedViewOverrides,
) -> HashingSingleUseBorrowedView<'a> {
    HashingSingleUseBorrowedView {
        single_use_form: overrides
            .single_use_form
            .unwrap_or_else(|| single_use_input.form_descriptor()),
        single_use_input,
    }
}

/// Optional field overrides for [`build_hashing_single_use_input_product_constructor_params`] and
/// [`build_hashing_single_use_input_product`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HashingSingleUseInputProductConstructorParamsOverrides {
    /// Optional replacement [`HashingSingleUseInputForm`].
    pub form: Option<HashingSingleUseInputForm>,
    /// Optional replacement [`HashingSingleUseInputView`].
    pub view: Option<HashingSingleUseInputView>,
}

/// Builds a valid [`HashingSingleUseInputProductConstructorParams`] aligned with `form`.
pub fn build_hashing_single_use_input_product_constructor_params(
    overrides: HashingSingleUseInputProductConstructorParamsOverrides,
) -> HashingSingleUseInputProductConstructorParams {
    let form = match (overrides.form, overrides.view.as_ref()) {
        (Some(explicit_form), _) => explicit_form,
        (None, Some(view)) => HashingSingleUseInputForm {
            single_use_form: view.single_use_input.form_descriptor(),
        },
        (None, None) => build_hashing_single_use_input_form(Default::default()),
    };
    let view = overrides.view.unwrap_or_else(|| HashingSingleUseInputView {
        single_use_input: build_single_use_wrapper_for_form(form.single_use_form),
    });
    HashingSingleUseInputProductConstructorParams { form, view }
}

/// Builds a valid real move-only [`HashingSingleUseInputProduct`] via [`HashingSingleUseInputProduct::try_new`].
pub fn build_hashing_single_use_input_product(
    overrides: HashingSingleUseInputProductConstructorParamsOverrides,
) -> HashingSingleUseInputProduct {
    HashingSingleUseInputProduct::try_new(
        build_hashing_single_use_input_product_constructor_params(overrides),
    )
    .expect("built HashingSingleUseInputProductConstructorParams satisfy single-use invariants")
}

/// Optional field overrides for [`build_decode_hashing_single_use_input_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingSingleUseInputParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingSingleUseInputForm>,
}

/// Builds [`DecodeHashingSingleUseInputParams`] with documented defaults.
pub fn build_decode_hashing_single_use_input_params(
    overrides: DecodeHashingSingleUseInputParamsOverrides,
) -> DecodeHashingSingleUseInputParams {
    DecodeHashingSingleUseInputParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_single_use_input_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_single_use_input_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingSingleUseInputSuccessReturnOverrides {
    /// Optional replacement [`SingleUseFormDescriptor`] on the borrowed view.
    pub single_use_form: Option<SingleUseFormDescriptor>,
}

/// Builds [`DecodeHashingSingleUseInputSuccessReturn`] taking borrowed `single_use_input` ahead of `overrides`.
pub fn build_decode_hashing_single_use_input_success_return<'a>(
    single_use_input: &'a SingleUseWrapper,
    overrides: DecodeHashingSingleUseInputSuccessReturnOverrides,
) -> DecodeHashingSingleUseInputSuccessReturn<'a> {
    DecodeHashingSingleUseInputSuccessReturn {
        view: build_hashing_single_use_borrowed_view(
            single_use_input,
            HashingSingleUseBorrowedViewOverrides {
                single_use_form: overrides.single_use_form,
            },
        ),
    }
}

/// Optional field overrides for [`build_hashing_single_use_encode_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HashingSingleUseEncodeErrorOverrides {
    /// Optional replacement [`HashingDeclarationError`] reason.
    pub reason: Option<HashingDeclarationError>,
    /// Optional replacement unconsumed [`SingleUseWrapper`].
    pub unconsumed_input: Option<SingleUseWrapper>,
}

/// Builds a valid move-only [`HashingSingleUseEncodeError`] pairing a refusal reason with an unconsumed
/// [`SingleUseWrapper`].
pub fn build_hashing_single_use_encode_error(
    overrides: HashingSingleUseEncodeErrorOverrides,
) -> HashingSingleUseEncodeError {
    let unconsumed_input = overrides
        .unconsumed_input
        .unwrap_or_else(|| build_single_use_wrapper_for_form(default_hashing_single_use_form()));
    let reason = overrides
        .reason
        .unwrap_or(HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::SingleUseDeclaredBytes,
            min_bytes: 1,
            max_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
            actual_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES + 1,
        });
    HashingSingleUseEncodeError {
        reason,
        unconsumed_input,
    }
}
