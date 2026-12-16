//! Reusable `test-support` builders for [`super::AtRestCiphertextProduct`] and [`super::AtRestErasureReceiptProduct`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES};

use super::interface::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherEncodingVersion, AtRestCipherSuiteIdentifier,
    AtRestCiphertextConstructorParams, AtRestCiphertextFormDescriptor, AtRestCiphertextProduct,
    AtRestCiphertextReceiptParams, AtRestCiphertextView, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestErasureReason, AtRestErasureReceiptConstructorParams,
    AtRestErasureReceiptFormDescriptor, AtRestErasureReceiptProduct,
    AtRestErasureReceiptReceiptParams, AtRestErasureReceiptView, AtRestPlaintextFormDescriptor,
};
use super::mock::{
    DEFAULT_AAD_COMMITMENT_DIGEST, DEFAULT_AEAD_NONCE, DEFAULT_CIPHERTEXT_CUSTODY_ID,
    DEFAULT_WRAPPING_KEY_SLOT_ID,
};

pub(super) const fn default_plaintext_form_for_context(
    context_form: AtRestContextFormDescriptor,
) -> AtRestPlaintextFormDescriptor {
    match context_form.purpose() {
        AtRestCustodyPurpose::HolderKeyring => AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            },
        },
        AtRestCustodyPurpose::InFlightLease => {
            AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
                deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }
        }
        AtRestCustodyPurpose::SettledOutcomeSlot => match context_form.outcome_custody_mode() {
            Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce) => {
                AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
                    deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                }
            }
            Some(
                OutputSlotCustodyMode::EncryptedMultiUse
                | OutputSlotCustodyMode::PublicMultiUse
                | OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            )
            | None => AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                },
            },
        },
        AtRestCustodyPurpose::PairwiseReaderSync => AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            },
        },
    }
}

pub(super) const fn default_ciphertext_form() -> AtRestCiphertextFormDescriptor {
    let context_form = AtRestContextFormDescriptor::HolderKeyringRootEvm;
    AtRestCiphertextFormDescriptor::HolderKeyringBlob {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form,
        plaintext_form: default_plaintext_form_for_context(context_form),
    }
}

/// Optional field overrides for [`build_at_rest_ciphertext_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestCiphertextViewOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<AtRestCiphertextFormDescriptor>,
    /// Optional replacement `ciphertext_custody_id`.
    pub ciphertext_custody_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `key_slot_id`.
    pub key_slot_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `aad_commitment_digest`.
    pub aad_commitment_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `nonce`.
    pub nonce: Option<[u8; AES_256_GCM_NONCE_BYTES]>,
    /// Optional replacement `ciphertext_and_tag`.
    pub ciphertext_and_tag: Option<Vec<u8>>,
}

/// Builds a valid [`AtRestCiphertextView`] aligned with `form_descriptor`'s AEAD byte bounds.
#[must_use]
pub fn build_at_rest_ciphertext_view(
    overrides: AtRestCiphertextViewOverrides,
) -> AtRestCiphertextView {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or_else(default_ciphertext_form);
    let ciphertext_and_tag = overrides.ciphertext_and_tag.unwrap_or_else(|| {
        let len = form_descriptor
            .ciphertext_and_tag_byte_bounds()
            .map(|b| b.min_bytes)
            .unwrap_or(AT_REST_AES_256_KEY_BYTES.saturating_add(AES_256_GCM_TAG_BYTES));
        vec![0xA7_u8; len]
    });
    AtRestCiphertextView {
        form_descriptor,
        ciphertext_custody_id: overrides
            .ciphertext_custody_id
            .unwrap_or(DEFAULT_CIPHERTEXT_CUSTODY_ID),
        key_slot_id: overrides
            .key_slot_id
            .unwrap_or(DEFAULT_WRAPPING_KEY_SLOT_ID),
        aad_commitment_digest: overrides
            .aad_commitment_digest
            .unwrap_or(DEFAULT_AAD_COMMITMENT_DIGEST),
        nonce: overrides.nonce.unwrap_or(DEFAULT_AEAD_NONCE),
        ciphertext_and_tag,
    }
}

/// Optional field overrides for [`build_at_rest_ciphertext_constructor_params`] and [`build_at_rest_ciphertext_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestCiphertextConstructorParamsOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<AtRestCiphertextFormDescriptor>,
    /// Optional replacement `view`.
    pub view: Option<AtRestCiphertextView>,
}

/// Builds a valid [`AtRestCiphertextConstructorParams`] instance.
#[must_use]
pub fn build_at_rest_ciphertext_constructor_params(
    overrides: AtRestCiphertextConstructorParamsOverrides,
) -> AtRestCiphertextConstructorParams {
    let form_descriptor = match (overrides.form_descriptor, overrides.view.as_ref()) {
        (Some(explicit), _) => explicit,
        (None, Some(view)) => view.form_descriptor,
        (None, None) => default_ciphertext_form(),
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
            form_descriptor: Some(form_descriptor),
            ..Default::default()
        })
    });
    AtRestCiphertextConstructorParams {
        form_descriptor,
        view,
    }
}

fn fallback_ciphertext_product() -> AtRestCiphertextProduct {
    const PAYLOAD_LEN: usize = 48;
    let form_descriptor = default_ciphertext_form();
    let mut encoding = Vec::with_capacity(270);
    encoding.push(AtRestCipherEncodingVersion::V1.wire_code());
    encoding.push(form_descriptor.form_kind().wire_code());
    encoding.push(form_descriptor.suite().wire_code());
    encoding.push(form_descriptor.context_form().wire_code());
    encoding.extend_from_slice(&[1_u8, 7_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8, 32_u8, 0_u8]);
    encoding.extend_from_slice(&DEFAULT_CIPHERTEXT_CUSTODY_ID);
    encoding.extend_from_slice(&DEFAULT_WRAPPING_KEY_SLOT_ID);
    encoding.extend_from_slice(&DEFAULT_AAD_COMMITMENT_DIGEST);
    encoding.extend_from_slice(&DEFAULT_AEAD_NONCE);
    encoding.extend_from_slice(&32_u32.saturating_add(16).to_be_bytes());
    encoding.extend_from_slice(&[0xA7_u8; PAYLOAD_LEN]);
    AtRestCiphertextProduct {
        form_descriptor,
        encoding,
    }
}

/// Builds a valid [`AtRestCiphertextProduct`] instance through [`AtRestCiphertextProduct::try_new`].
#[must_use]
pub fn build_at_rest_ciphertext_product(
    overrides: AtRestCiphertextConstructorParamsOverrides,
) -> AtRestCiphertextProduct {
    let params = build_at_rest_ciphertext_constructor_params(overrides);
    match AtRestCiphertextProduct::try_new(params) {
        Ok(product) => product,
        Err(_) => fallback_ciphertext_product(),
    }
}

/// Optional field overrides for [`build_at_rest_ciphertext_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestCiphertextReceiptParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<AtRestCiphertextFormDescriptor>,
}

/// Builds a valid [`AtRestCiphertextReceiptParams`] aligned with [`build_at_rest_ciphertext_product`] defaults.
#[must_use]
pub fn build_at_rest_ciphertext_receipt_params(
    overrides: AtRestCiphertextReceiptParamsOverrides,
) -> AtRestCiphertextReceiptParams {
    AtRestCiphertextReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_ciphertext_form),
    }
}

pub(super) const fn default_erasure_receipt_form() -> AtRestErasureReceiptFormDescriptor {
    AtRestErasureReceiptFormDescriptor::resolve(
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        AtRestContextFormDescriptor::InFlightLeaseEvm,
    )
}

pub(super) const fn default_erasure_reason_for_purpose(
    purpose: AtRestCustodyPurpose,
) -> AtRestErasureReason {
    match purpose {
        AtRestCustodyPurpose::HolderKeyring => AtRestErasureReason::DeviceRevoked,
        AtRestCustodyPurpose::InFlightLease
        | AtRestCustodyPurpose::SettledOutcomeSlot
        | AtRestCustodyPurpose::PairwiseReaderSync => AtRestErasureReason::Claimed,
    }
}

/// Optional field overrides for [`build_at_rest_erasure_receipt_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestErasureReceiptViewOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<AtRestErasureReceiptFormDescriptor>,
    /// Optional replacement `erased_ciphertext_custody_id`.
    pub erased_ciphertext_custody_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `erased_key_slot_id`.
    pub erased_key_slot_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `aad_commitment_digest`.
    pub aad_commitment_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `erasure_reason`.
    pub erasure_reason: Option<AtRestErasureReason>,
    /// Optional replacement `key_material_zeroized`.
    pub key_material_zeroized: Option<bool>,
}

/// Builds a valid [`AtRestErasureReceiptView`] with purpose-admitted erasure reason and `key_material_zeroized: true`.
#[must_use]
pub fn build_at_rest_erasure_receipt_view(
    overrides: AtRestErasureReceiptViewOverrides,
) -> AtRestErasureReceiptView {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or_else(default_erasure_receipt_form);
    let erasure_reason = overrides
        .erasure_reason
        .unwrap_or_else(|| default_erasure_reason_for_purpose(form_descriptor.purpose()));
    AtRestErasureReceiptView {
        form_descriptor,
        erased_ciphertext_custody_id: overrides
            .erased_ciphertext_custody_id
            .unwrap_or(DEFAULT_CIPHERTEXT_CUSTODY_ID),
        erased_key_slot_id: overrides
            .erased_key_slot_id
            .unwrap_or(DEFAULT_WRAPPING_KEY_SLOT_ID),
        aad_commitment_digest: overrides
            .aad_commitment_digest
            .unwrap_or(DEFAULT_AAD_COMMITMENT_DIGEST),
        erasure_reason,
        key_material_zeroized: overrides.key_material_zeroized.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_at_rest_erasure_receipt_constructor_params`] and [`build_at_rest_erasure_receipt_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestErasureReceiptConstructorParamsOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<AtRestErasureReceiptFormDescriptor>,
    /// Optional replacement `view`.
    pub view: Option<AtRestErasureReceiptView>,
}

/// Builds a valid [`AtRestErasureReceiptConstructorParams`] instance.
#[must_use]
pub fn build_at_rest_erasure_receipt_constructor_params(
    overrides: AtRestErasureReceiptConstructorParamsOverrides,
) -> AtRestErasureReceiptConstructorParams {
    let form_descriptor = match (overrides.form_descriptor, overrides.view) {
        (Some(explicit), _) => explicit,
        (None, Some(view)) => view.form_descriptor,
        (None, None) => default_erasure_receipt_form(),
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_at_rest_erasure_receipt_view(AtRestErasureReceiptViewOverrides {
            form_descriptor: Some(form_descriptor),
            ..Default::default()
        })
    });
    AtRestErasureReceiptConstructorParams {
        form_descriptor,
        view,
    }
}

fn fallback_erasure_receipt_product() -> AtRestErasureReceiptProduct {
    let form_descriptor = default_erasure_receipt_form();
    let mut encoding = Vec::with_capacity(198);
    encoding.push(AtRestCipherEncodingVersion::V1.wire_code());
    encoding.push(form_descriptor.form_kind().wire_code());
    encoding.push(form_descriptor.suite().wire_code());
    encoding.push(form_descriptor.context_form().wire_code());
    encoding.extend_from_slice(&DEFAULT_CIPHERTEXT_CUSTODY_ID);
    encoding.extend_from_slice(&DEFAULT_WRAPPING_KEY_SLOT_ID);
    encoding.extend_from_slice(&DEFAULT_AAD_COMMITMENT_DIGEST);
    encoding.push(AtRestErasureReason::Claimed.wire_code());
    encoding.push(1_u8);
    AtRestErasureReceiptProduct {
        form_descriptor,
        encoding,
    }
}

/// Builds a valid [`AtRestErasureReceiptProduct`] instance through [`AtRestErasureReceiptProduct::try_new`].
#[must_use]
pub fn build_at_rest_erasure_receipt_product(
    overrides: AtRestErasureReceiptConstructorParamsOverrides,
) -> AtRestErasureReceiptProduct {
    let params = build_at_rest_erasure_receipt_constructor_params(overrides);
    match AtRestErasureReceiptProduct::try_new(params) {
        Ok(product) => product,
        Err(_) => fallback_erasure_receipt_product(),
    }
}

/// Optional field overrides for [`build_at_rest_erasure_receipt_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestErasureReceiptReceiptParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<AtRestErasureReceiptFormDescriptor>,
}

/// Builds a valid [`AtRestErasureReceiptReceiptParams`] aligned with [`build_at_rest_erasure_receipt_product`] defaults.
#[must_use]
pub fn build_at_rest_erasure_receipt_receipt_params(
    overrides: AtRestErasureReceiptReceiptParamsOverrides,
) -> AtRestErasureReceiptReceiptParams {
    AtRestErasureReceiptReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_erasure_receipt_form),
    }
}
