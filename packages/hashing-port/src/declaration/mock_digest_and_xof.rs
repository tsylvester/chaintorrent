//! Reusable `test-support` builders for [`HashingBytes64DigestProduct`], [`HashingXofOutputProduct`], and
//! [`HashingSecretXofOutputProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use super::interface::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParams,
    DecodeHashingBytes64DigestSuccessReturn, DecodeHashingSecretXofOutputParams,
    DecodeHashingSecretXofOutputSuccessReturn, DecodeHashingXofOutputParams,
    DecodeHashingXofOutputSuccessReturn, HashingBytes64DigestForm, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestView,
    HashingCustomizationMode, HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecretXofOutputView,
    HashingSecurityTier, HashingXofOutputForm, HashingXofOutputProduct,
    HashingXofOutputProductConstructorParams, HashingXofOutputView,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
};

const DEFAULT_DIGEST_FILL: u8 = 0xA7;
const DEFAULT_XOF_BYTES_LEN: u32 = 64;
const DEFAULT_XOF_FILL: u8 = 0x3D;

/// Optional field overrides for [`build_hashing_bytes64_digest_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingBytes64DigestFormOverrides {
    /// Optional replacement [`HashingSecurityTier`].
    pub security_tier: Option<HashingSecurityTier>,
    /// Optional replacement [`HashingCustomizationMode`].
    pub customization_mode: Option<HashingCustomizationMode>,
}

/// Builds a valid [`HashingBytes64DigestForm`] with documented defaults.
pub fn build_hashing_bytes64_digest_form(
    overrides: HashingBytes64DigestFormOverrides,
) -> HashingBytes64DigestForm {
    HashingBytes64DigestForm {
        security_tier: overrides
            .security_tier
            .unwrap_or(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: overrides
            .customization_mode
            .unwrap_or(HashingCustomizationMode::DomainSeparated),
    }
}

/// Optional field overrides for [`build_hashing_bytes64_digest_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingBytes64DigestViewOverrides {
    /// Optional replacement [`HashingSecurityTier`].
    pub security_tier: Option<HashingSecurityTier>,
    /// Optional replacement [`HashingCustomizationMode`].
    pub customization_mode: Option<HashingCustomizationMode>,
    /// Optional replacement `64`-byte `digest_bytes`.
    pub digest_bytes: Option<[u8; BYTES64_DIGEST_BYTE_LENGTH]>,
}

/// Builds a valid [`HashingBytes64DigestView`] with documented defaults.
pub fn build_hashing_bytes64_digest_view(
    overrides: HashingBytes64DigestViewOverrides,
) -> HashingBytes64DigestView {
    HashingBytes64DigestView {
        security_tier: overrides
            .security_tier
            .unwrap_or(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: overrides
            .customization_mode
            .unwrap_or(HashingCustomizationMode::DomainSeparated),
        digest_bytes: overrides
            .digest_bytes
            .unwrap_or([DEFAULT_DIGEST_FILL; BYTES64_DIGEST_BYTE_LENGTH]),
    }
}

/// Optional field overrides for [`build_hashing_bytes64_digest_product_constructor_params`] and
/// [`build_hashing_bytes64_digest_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingBytes64DigestProductConstructorParamsOverrides {
    /// Optional replacement [`HashingBytes64DigestForm`].
    pub form: Option<HashingBytes64DigestForm>,
    /// Optional replacement [`HashingBytes64DigestView`].
    pub view: Option<HashingBytes64DigestView>,
}

/// Builds a valid [`HashingBytes64DigestProductConstructorParams`] aligned with `form`.
pub fn build_hashing_bytes64_digest_product_constructor_params(
    overrides: HashingBytes64DigestProductConstructorParamsOverrides,
) -> HashingBytes64DigestProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_hashing_bytes64_digest_form(Default::default()));
    let view = overrides.view.unwrap_or(HashingBytes64DigestView {
        security_tier: form.security_tier,
        customization_mode: form.customization_mode,
        digest_bytes: [DEFAULT_DIGEST_FILL; BYTES64_DIGEST_BYTE_LENGTH],
    });
    HashingBytes64DigestProductConstructorParams { form, view }
}

/// Builds a valid real [`HashingBytes64DigestProduct`] via [`HashingBytes64DigestProduct::try_new`].
pub fn build_hashing_bytes64_digest_product(
    overrides: HashingBytes64DigestProductConstructorParamsOverrides,
) -> HashingBytes64DigestProduct {
    HashingBytes64DigestProduct::try_new(build_hashing_bytes64_digest_product_constructor_params(
        overrides,
    ))
    .expect("built HashingBytes64DigestProductConstructorParams satisfy bytes64 digest invariants")
}

/// Optional field overrides for [`build_decode_hashing_bytes64_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingBytes64DigestParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingBytes64DigestForm>,
}

/// Builds [`DecodeHashingBytes64DigestParams`] with documented defaults.
pub fn build_decode_hashing_bytes64_digest_params(
    overrides: DecodeHashingBytes64DigestParamsOverrides,
) -> DecodeHashingBytes64DigestParams {
    DecodeHashingBytes64DigestParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_bytes64_digest_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_bytes64_digest_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingBytes64DigestSuccessReturnOverrides {
    /// Optional replacement [`HashingBytes64DigestView`].
    pub view: Option<HashingBytes64DigestView>,
}

/// Builds [`DecodeHashingBytes64DigestSuccessReturn`] with documented defaults.
pub fn build_decode_hashing_bytes64_digest_success_return(
    overrides: DecodeHashingBytes64DigestSuccessReturnOverrides,
) -> DecodeHashingBytes64DigestSuccessReturn {
    DecodeHashingBytes64DigestSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_hashing_bytes64_digest_view(Default::default())),
    }
}

/// Optional field overrides for [`build_hashing_xof_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingXofOutputFormOverrides {
    /// Optional replacement [`HashingSecurityTier`].
    pub security_tier: Option<HashingSecurityTier>,
    /// Optional replacement [`HashingCustomizationMode`].
    pub customization_mode: Option<HashingCustomizationMode>,
    /// Optional replacement `output_byte_length`.
    pub output_byte_length: Option<u32>,
}

/// Builds a valid [`HashingXofOutputForm`] with documented defaults.
pub fn build_hashing_xof_output_form(
    overrides: HashingXofOutputFormOverrides,
) -> HashingXofOutputForm {
    HashingXofOutputForm {
        security_tier: overrides
            .security_tier
            .unwrap_or(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: overrides
            .customization_mode
            .unwrap_or(HashingCustomizationMode::DomainSeparated),
        output_byte_length: overrides
            .output_byte_length
            .unwrap_or(DEFAULT_XOF_BYTES_LEN),
    }
}

/// Optional field overrides for [`build_hashing_xof_output_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingXofOutputViewOverrides {
    /// Optional replacement [`HashingSecurityTier`].
    pub security_tier: Option<HashingSecurityTier>,
    /// Optional replacement [`HashingCustomizationMode`].
    pub customization_mode: Option<HashingCustomizationMode>,
    /// Optional replacement `output_bytes`.
    pub output_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`HashingXofOutputView`] with documented defaults.
pub fn build_hashing_xof_output_view(
    overrides: HashingXofOutputViewOverrides,
) -> HashingXofOutputView {
    HashingXofOutputView {
        security_tier: overrides
            .security_tier
            .unwrap_or(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: overrides
            .customization_mode
            .unwrap_or(HashingCustomizationMode::DomainSeparated),
        output_bytes: overrides.output_bytes.unwrap_or_else(|| {
            vec![
                DEFAULT_XOF_FILL;
                usize::try_from(DEFAULT_XOF_BYTES_LEN).expect("64 fits in usize")
            ]
        }),
    }
}

/// Optional field overrides for [`build_hashing_xof_output_product_constructor_params`] and
/// [`build_hashing_xof_output_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingXofOutputProductConstructorParamsOverrides {
    /// Optional replacement [`HashingXofOutputForm`].
    pub form: Option<HashingXofOutputForm>,
    /// Optional replacement [`HashingXofOutputView`].
    pub view: Option<HashingXofOutputView>,
}

/// Builds a valid [`HashingXofOutputProductConstructorParams`] aligned with `form`.
pub fn build_hashing_xof_output_product_constructor_params(
    overrides: HashingXofOutputProductConstructorParamsOverrides,
) -> HashingXofOutputProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_hashing_xof_output_form(Default::default()));
    let view = overrides.view.unwrap_or_else(|| {
        let len = usize::try_from(form.output_byte_length)
            .unwrap_or(64)
            .max(1);
        HashingXofOutputView {
            security_tier: form.security_tier,
            customization_mode: form.customization_mode,
            output_bytes: vec![DEFAULT_XOF_FILL; len],
        }
    });
    HashingXofOutputProductConstructorParams { form, view }
}

/// Builds a valid real [`HashingXofOutputProduct`] via [`HashingXofOutputProduct::try_new`].
pub fn build_hashing_xof_output_product(
    overrides: HashingXofOutputProductConstructorParamsOverrides,
) -> HashingXofOutputProduct {
    HashingXofOutputProduct::try_new(build_hashing_xof_output_product_constructor_params(
        overrides,
    ))
    .expect("built HashingXofOutputProductConstructorParams satisfy XOF output invariants")
}

/// Optional field overrides for [`build_decode_hashing_xof_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingXofOutputParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingXofOutputForm>,
}

/// Builds [`DecodeHashingXofOutputParams`] with documented defaults.
pub fn build_decode_hashing_xof_output_params(
    overrides: DecodeHashingXofOutputParamsOverrides,
) -> DecodeHashingXofOutputParams {
    DecodeHashingXofOutputParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_xof_output_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_xof_output_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeHashingXofOutputSuccessReturnOverrides {
    /// Optional replacement [`HashingXofOutputView`].
    pub view: Option<HashingXofOutputView>,
}

/// Builds [`DecodeHashingXofOutputSuccessReturn`] with documented defaults.
pub fn build_decode_hashing_xof_output_success_return(
    overrides: DecodeHashingXofOutputSuccessReturnOverrides,
) -> DecodeHashingXofOutputSuccessReturn {
    DecodeHashingXofOutputSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_hashing_xof_output_view(Default::default())),
    }
}

pub(super) fn default_hashing_secret_xof_form() -> SecretFormDescriptor {
    SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
    }
}

pub(super) fn build_secret_xof_wrapper_for_form(
    secret_form: SecretFormDescriptor,
    fill_byte: u8,
) -> SecretWrapper {
    let declared = secret_form.declared_byte_length();
    let aligned_form = if (1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES).contains(&declared) {
        secret_form
    } else {
        default_hashing_secret_xof_form()
    };
    let len = aligned_form.declared_byte_length();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(aligned_form),
        secret_bytes: Some(vec![fill_byte; len]),
    })
}

/// Optional field overrides for [`build_hashing_secret_xof_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingSecretXofOutputFormOverrides {
    /// Optional replacement [`HashingSecurityTier`].
    pub security_tier: Option<HashingSecurityTier>,
    /// Optional replacement [`HashingCustomizationMode`].
    pub customization_mode: Option<HashingCustomizationMode>,
    /// Optional replacement `output_secret_form`.
    pub output_secret_form: Option<SecretFormDescriptor>,
}

/// Builds a valid [`HashingSecretXofOutputForm`] with documented defaults.
pub fn build_hashing_secret_xof_output_form(
    overrides: HashingSecretXofOutputFormOverrides,
) -> HashingSecretXofOutputForm {
    HashingSecretXofOutputForm {
        security_tier: overrides
            .security_tier
            .unwrap_or(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: overrides
            .customization_mode
            .unwrap_or(HashingCustomizationMode::DomainSeparated),
        output_secret_form: overrides
            .output_secret_form
            .unwrap_or_else(default_hashing_secret_xof_form),
    }
}

/// Optional field overrides for [`build_hashing_secret_xof_output_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingSecretXofOutputViewOverrides {
    /// Optional replacement [`HashingSecurityTier`].
    pub security_tier: Option<HashingSecurityTier>,
    /// Optional replacement [`HashingCustomizationMode`].
    pub customization_mode: Option<HashingCustomizationMode>,
    /// Optional replacement `output_secret`.
    pub output_secret: Option<SecretWrapper>,
}

/// Builds a valid [`HashingSecretXofOutputView`] with documented defaults.
pub fn build_hashing_secret_xof_output_view(
    overrides: HashingSecretXofOutputViewOverrides,
) -> HashingSecretXofOutputView {
    HashingSecretXofOutputView {
        security_tier: overrides
            .security_tier
            .unwrap_or(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: overrides
            .customization_mode
            .unwrap_or(HashingCustomizationMode::DomainSeparated),
        output_secret: overrides.output_secret.unwrap_or_else(|| {
            build_secret_xof_wrapper_for_form(default_hashing_secret_xof_form(), DEFAULT_XOF_FILL)
        }),
    }
}

/// Optional field overrides for [`build_hashing_secret_xof_output_product_constructor_params`] and
/// [`build_hashing_secret_xof_output_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingSecretXofOutputProductConstructorParamsOverrides {
    /// Optional replacement [`HashingSecretXofOutputForm`].
    pub form: Option<HashingSecretXofOutputForm>,
    /// Optional replacement [`HashingSecretXofOutputView`].
    pub view: Option<HashingSecretXofOutputView>,
}

/// Builds a valid [`HashingSecretXofOutputProductConstructorParams`] aligned with `form`.
pub fn build_hashing_secret_xof_output_product_constructor_params(
    overrides: HashingSecretXofOutputProductConstructorParamsOverrides,
) -> HashingSecretXofOutputProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_hashing_secret_xof_output_form(Default::default()));
    let view = overrides
        .view
        .unwrap_or_else(|| HashingSecretXofOutputView {
            security_tier: form.security_tier,
            customization_mode: form.customization_mode,
            output_secret: build_secret_xof_wrapper_for_form(
                form.output_secret_form,
                DEFAULT_XOF_FILL,
            ),
        });
    HashingSecretXofOutputProductConstructorParams { form, view }
}

/// Builds a valid real [`HashingSecretXofOutputProduct`] via [`HashingSecretXofOutputProduct::try_new`].
pub fn build_hashing_secret_xof_output_product(
    overrides: HashingSecretXofOutputProductConstructorParamsOverrides,
) -> HashingSecretXofOutputProduct {
    HashingSecretXofOutputProduct::try_new(
        build_hashing_secret_xof_output_product_constructor_params(overrides),
    )
    .expect("built HashingSecretXofOutputProductConstructorParams satisfy secret XOF invariants")
}

/// Optional field overrides for [`build_decode_hashing_secret_xof_output_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingSecretXofOutputParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingSecretXofOutputForm>,
}

/// Builds [`DecodeHashingSecretXofOutputParams`] with documented defaults.
pub fn build_decode_hashing_secret_xof_output_params(
    overrides: DecodeHashingSecretXofOutputParamsOverrides,
) -> DecodeHashingSecretXofOutputParams {
    DecodeHashingSecretXofOutputParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_secret_xof_output_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_secret_xof_output_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeHashingSecretXofOutputSuccessReturnOverrides {
    /// Optional replacement [`HashingSecretXofOutputView`].
    pub view: Option<HashingSecretXofOutputView>,
}

/// Builds [`DecodeHashingSecretXofOutputSuccessReturn`] with documented defaults.
pub fn build_decode_hashing_secret_xof_output_success_return(
    overrides: DecodeHashingSecretXofOutputSuccessReturnOverrides,
) -> DecodeHashingSecretXofOutputSuccessReturn {
    DecodeHashingSecretXofOutputSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_hashing_secret_xof_output_view(Default::default())),
    }
}
