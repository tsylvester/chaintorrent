//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] byte-width bounds, inheritance descriptors, composite commitments, signing keys, single-use signing material, and verifying keys.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES, COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
    ED25519_PUBLIC_KEY_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES,
    SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId,
};

use super::interface::{
    ED25519_SIGNING_KEY_BYTES, MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
    MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, SignatureByteWidthBounds,
    SignatureByteWidthBoundsConstructorParams, SignatureExactByteWidthParams,
    SignatureInheritedProperty, SignatureInputSlot, SignatureKeyUsageIsolation,
    SignatureOperationKind, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};
use super::interface_descriptors::{SignatureOutputFormInheritance, SignatureSlotInheritance};
use super::interface_error::SignatureDeclarationError;
use super::interface_products::{
    CompositeComponentKeyCommitments, SigningKeyConstructorParams, SigningKeyDigestParams,
    SigningKeyProduct, SigningKeyReceiptParams, SigningKeyView, SingleUseSigningMaterial,
    SingleUseSigningMaterialCommitError, VerifyingKeyConstructorParams, VerifyingKeyProduct,
    VerifyingKeyReceiptParams, VerifyingKeyView,
};

pub(super) const DEFAULT_PUBLIC_KEY_COMMITMENT_BYTE: u8 = 0x31;
pub(super) const DEFAULT_MLDSA_COMPONENT_COMMITMENT_BYTE: u8 = 0x42;
pub(super) const DEFAULT_P384_COMPONENT_COMMITMENT_BYTE: u8 = 0x53;
pub(super) const DEFAULT_SIGNING_KEY_BYTE: u8 = 0x64;
pub(super) const DEFAULT_VERIFYING_KEY_BYTE: u8 = 0x75;
pub(super) const DEFAULT_SIGNATURE_BYTE: u8 = 0x86;
pub(super) const DEFAULT_DOMAIN_CONTEXT: &[u8] = b"chaintorrent.signature-port.test.v1";
pub(super) const DEFAULT_MESSAGE_BYTES: &[u8] = b"chaintorrent-unsigned-transcript-payload-v1";
pub(super) const DEFAULT_BOUNDED_MESSAGE_FILL_BYTE: u8 = 0x5A;

const DEFAULT_INHERITED_FIELDS: &[SignatureSlotInheritance] = &[SignatureSlotInheritance {
    property: SignatureInheritedProperty::SchemeId,
    source_slot: SignatureInputSlot::SigningKey,
}];

/// Optional field overrides for [`build_signature_exact_byte_width_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureExactByteWidthParamsOverrides {
    /// Optional replacement exact byte width (`32` by default).
    pub exact_bytes: Option<usize>,
}

/// Builds valid [`SignatureExactByteWidthParams`] defaulting to `32` bytes.
pub fn build_signature_exact_byte_width_params(
    overrides: SignatureExactByteWidthParamsOverrides,
) -> SignatureExactByteWidthParams {
    SignatureExactByteWidthParams {
        exact_bytes: overrides.exact_bytes.unwrap_or(ED25519_SIGNING_KEY_BYTES),
    }
}

/// Optional field overrides for [`build_signature_byte_width_bounds_constructor_params`] and [`build_signature_byte_width_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureByteWidthBoundsConstructorParamsOverrides {
    /// Optional replacement inclusive lower byte-length bound (`1` by default).
    pub min_bytes: Option<usize>,
    /// Optional replacement inclusive upper byte-length bound (`255` by default).
    pub max_bytes: Option<usize>,
}

/// Builds valid [`SignatureByteWidthBoundsConstructorParams`] defaulting to `1..=255`.
pub fn build_signature_byte_width_bounds_constructor_params(
    overrides: SignatureByteWidthBoundsConstructorParamsOverrides,
) -> SignatureByteWidthBoundsConstructorParams {
    SignatureByteWidthBoundsConstructorParams {
        min_bytes: overrides
            .min_bytes
            .unwrap_or(MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES),
        max_bytes: overrides
            .max_bytes
            .unwrap_or(MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES),
    }
}

/// Builds a real [`SignatureByteWidthBounds`] via [`SignatureByteWidthBounds::try_new`].
pub fn build_signature_byte_width_bounds(
    overrides: SignatureByteWidthBoundsConstructorParamsOverrides,
) -> SignatureByteWidthBounds {
    SignatureByteWidthBounds::try_new(build_signature_byte_width_bounds_constructor_params(
        overrides,
    ))
    .expect("built SignatureByteWidthBoundsConstructorParams satisfy min_bytes <= max_bytes")
}

/// Optional field overrides for [`build_signature_slot_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureSlotInheritanceOverrides {
    /// Optional replacement [`SignatureInheritedProperty`].
    pub property: Option<SignatureInheritedProperty>,
    /// Optional replacement [`SignatureInputSlot`].
    pub source_slot: Option<SignatureInputSlot>,
}

/// Builds a valid [`SignatureSlotInheritance`].
pub fn build_signature_slot_inheritance(
    overrides: SignatureSlotInheritanceOverrides,
) -> SignatureSlotInheritance {
    SignatureSlotInheritance {
        property: overrides
            .property
            .unwrap_or(SignatureInheritedProperty::SchemeId),
        source_slot: overrides
            .source_slot
            .unwrap_or(SignatureInputSlot::SigningKey),
    }
}

/// Optional field overrides for [`build_signature_output_form_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureOutputFormInheritanceOverrides {
    /// Optional replacement [`SignatureOperationKind`].
    pub operation: Option<SignatureOperationKind>,
    /// Optional replacement static slice of [`SignatureSlotInheritance`] entries.
    pub inherited_fields: Option<&'static [SignatureSlotInheritance]>,
}

/// Builds a valid [`SignatureOutputFormInheritance`].
pub fn build_signature_output_form_inheritance(
    overrides: SignatureOutputFormInheritanceOverrides,
) -> SignatureOutputFormInheritance {
    SignatureOutputFormInheritance {
        operation: overrides.operation.unwrap_or(SignatureOperationKind::Sign),
        inherited_fields: overrides
            .inherited_fields
            .unwrap_or(DEFAULT_INHERITED_FIELDS),
    }
}

/// Optional field overrides for [`build_composite_component_key_commitments`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompositeComponentKeyCommitmentsOverrides {
    /// Optional replacement `64`-byte `ML-DSA` component key commitment.
    pub mldsa_component_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `P-384` component key commitment.
    pub p384_component_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`CompositeComponentKeyCommitments`] with distinct non-zero `64`-byte commitments.
pub fn build_composite_component_key_commitments(
    overrides: CompositeComponentKeyCommitmentsOverrides,
) -> CompositeComponentKeyCommitments {
    CompositeComponentKeyCommitments {
        mldsa_component_commitment: overrides
            .mldsa_component_commitment
            .unwrap_or([DEFAULT_MLDSA_COMPONENT_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        p384_component_commitment: overrides
            .p384_component_commitment
            .unwrap_or([DEFAULT_P384_COMPONENT_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

fn default_signing_key_form_for_scheme(scheme_id: SignatureSchemeId) -> SigningKeyFormDescriptor {
    match scheme_id {
        SignatureSchemeId::MlDsa87 => SigningKeyFormDescriptor::MlDsa87IdentitySeed,
        SignatureSchemeId::MlDsa65 => SigningKeyFormDescriptor::MlDsa65IdentitySeed,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => {
            SigningKeyFormDescriptor::CompositeMlDsa87P384Seed
        }
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
            SigningKeyFormDescriptor::CompositeMlDsa65P384Seed
        }
        SignatureSchemeId::Ed25519 => SigningKeyFormDescriptor::Ed25519IdentitySeed,
        SignatureSchemeId::Secp256k1 => SigningKeyFormDescriptor::Secp256k1IdentityScalar,
        SignatureSchemeId::EcdsaP256 => SigningKeyFormDescriptor::EcdsaP256IdentityScalar,
        SignatureSchemeId::EcdsaP384 => SigningKeyFormDescriptor::EcdsaP384IdentityScalar,
    }
}

/// Optional field overrides for [`build_signing_key_view`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SigningKeyViewOverrides {
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement [`SignatureKeyUsageIsolation`].
    pub usage_isolation: Option<SignatureKeyUsageIsolation>,
    /// Optional replacement `64`-byte `public_key_commitment`.
    pub public_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `Option<CompositeComponentKeyCommitments>` (outer `Some` overrides presence).
    pub composite_component_commitments: Option<Option<CompositeComponentKeyCommitments>>,
    /// Optional replacement [`boundary_wrappers::secret_wrapper::SecretWrapper`] signing-key material.
    pub signing_key_material: Option<boundary_wrappers::secret_wrapper::SecretWrapper>,
}

/// Builds a valid [`SigningKeyView`] aligned with `scheme_id` and `usage_isolation`.
pub fn build_signing_key_view(overrides: SigningKeyViewOverrides) -> SigningKeyView {
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87);
    let usage_isolation = overrides
        .usage_isolation
        .unwrap_or_else(|| SignatureKeyUsageIsolation::for_scheme(scheme_id));
    let composite_component_commitments =
        overrides
            .composite_component_commitments
            .unwrap_or_else(|| match usage_isolation {
                SignatureKeyUsageIsolation::SingleSchemeIsolated => None,
                SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => {
                    Some(build_composite_component_key_commitments(
                        CompositeComponentKeyCommitmentsOverrides::default(),
                    ))
                }
            });
    let default_form = default_signing_key_form_for_scheme(scheme_id);
    let signing_key_material = overrides.signing_key_material.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(default_form.raw_key_secret_form_descriptor()),
            secret_bytes: Some(vec![
                DEFAULT_SIGNING_KEY_BYTE;
                default_form.key_byte_length()
            ]),
        })
    });
    SigningKeyView {
        scheme_id,
        usage_isolation,
        public_key_commitment: overrides
            .public_key_commitment
            .unwrap_or([DEFAULT_PUBLIC_KEY_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        composite_component_commitments,
        signing_key_material,
    }
}

/// Optional field overrides for [`build_signing_key_constructor_params`], [`build_signing_key_product`], and [`build_single_use_signing_material`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SigningKeyConstructorParamsOverrides {
    /// Optional replacement [`SigningKeyFormDescriptor`].
    pub form_descriptor: Option<SigningKeyFormDescriptor>,
    /// Optional replacement [`SigningKeyView`].
    pub view: Option<SigningKeyView>,
}

/// Builds valid [`SigningKeyConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_signing_key_constructor_params(
    overrides: SigningKeyConstructorParamsOverrides,
) -> SigningKeyConstructorParams {
    let form_descriptor = match (overrides.form_descriptor, overrides.view.as_ref()) {
        (Some(explicit_form), Some(_) | None) => explicit_form,
        (None, Some(explicit_view)) => SigningKeyFormDescriptor::ALL
            .into_iter()
            .find(|candidate| {
                candidate.scheme_id() == explicit_view.scheme_id
                    && candidate.material_kind()
                        == explicit_view
                            .signing_key_material
                            .form_descriptor()
                            .material_kind()
                    && candidate.key_byte_length()
                        == explicit_view
                            .signing_key_material
                            .form_descriptor()
                            .declared_byte_length()
            })
            .unwrap_or_else(|| default_signing_key_form_for_scheme(explicit_view.scheme_id)),
        (None, None) => SigningKeyFormDescriptor::MlDsa87IdentitySeed,
    };
    let view = overrides.view.unwrap_or_else(|| {
        let material = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor.raw_key_secret_form_descriptor()),
            secret_bytes: Some(vec![
                DEFAULT_SIGNING_KEY_BYTE;
                form_descriptor.key_byte_length()
            ]),
        });
        build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(form_descriptor.scheme_id()),
            usage_isolation: Some(form_descriptor.usage_isolation()),
            signing_key_material: Some(material),
            ..SigningKeyViewOverrides::default()
        })
    });
    SigningKeyConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`SigningKeyProduct`] via [`SigningKeyProduct::try_new`].
pub fn build_signing_key_product(
    overrides: SigningKeyConstructorParamsOverrides,
) -> SigningKeyProduct {
    SigningKeyProduct::try_new(build_signing_key_constructor_params(overrides))
        .expect("built SigningKeyConstructorParams satisfy SigningKeyProduct invariants")
}

/// Builds a real move-only [`SingleUseSigningMaterial`] via [`SingleUseSigningMaterial::try_new`].
pub fn build_single_use_signing_material(
    overrides: SigningKeyConstructorParamsOverrides,
) -> SingleUseSigningMaterial {
    SingleUseSigningMaterial::try_new(build_signing_key_constructor_params(overrides))
        .expect("built SigningKeyConstructorParams satisfy SingleUseSigningMaterial invariants")
}

/// Optional field overrides for [`build_signing_key_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SigningKeyReceiptParamsOverrides {
    /// Optional replacement accepted [`SigningKeyFormDescriptor`].
    pub accepted_form: Option<SigningKeyFormDescriptor>,
}

/// Builds [`SigningKeyReceiptParams`].
pub fn build_signing_key_receipt_params(
    overrides: SigningKeyReceiptParamsOverrides,
) -> SigningKeyReceiptParams {
    SigningKeyReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
    }
}

/// Unit overrides struct for [`build_signing_key_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SigningKeyDigestParamsOverrides;

/// Builds [`SigningKeyDigestParams`], taking handed borrows `digest_key` and `context` ahead of `overrides`.
pub fn build_signing_key_digest_params<'a>(
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: SigningKeyDigestParamsOverrides,
) -> SigningKeyDigestParams<'a> {
    SigningKeyDigestParams {
        digest_key,
        context,
    }
}

/// Optional field overrides for [`build_single_use_signing_material_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseSigningMaterialCommitErrorOverrides {
    /// Optional replacement [`SignatureDeclarationError`] refusal reason.
    pub reason: Option<SignatureDeclarationError>,
    /// Optional replacement unconsumed move-only [`SingleUseSigningMaterial`].
    pub unconsumed: Option<SingleUseSigningMaterial>,
}

/// Builds a valid move-only [`SingleUseSigningMaterialCommitError`] pairing a pre-effect refusal reason with an unconsumed [`SingleUseSigningMaterial`].
pub fn build_single_use_signing_material_commit_error(
    overrides: SingleUseSigningMaterialCommitErrorOverrides,
) -> SingleUseSigningMaterialCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default())
    });
    let reason = overrides
        .reason
        .unwrap_or(SignatureDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ));
    SingleUseSigningMaterialCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

fn default_verifying_key_byte_length(scheme_id: SignatureSchemeId) -> usize {
    match scheme_id {
        SignatureSchemeId::MlDsa87 => ML_DSA_87_PUBLIC_KEY_BYTES,
        SignatureSchemeId::MlDsa65 => ML_DSA_65_PUBLIC_KEY_BYTES,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => {
            COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES
        }
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
            COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES
        }
        SignatureSchemeId::Ed25519 => ED25519_PUBLIC_KEY_BYTES,
        SignatureSchemeId::Secp256k1 => SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
        SignatureSchemeId::EcdsaP256 => ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
        SignatureSchemeId::EcdsaP384 => ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
    }
}

/// Optional field overrides for [`build_verifying_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyingKeyViewOverrides {
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement [`SignatureKeyUsageIsolation`].
    pub usage_isolation: Option<SignatureKeyUsageIsolation>,
    /// Optional replacement `64`-byte `key_commitment`.
    pub key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `Option<CompositeComponentKeyCommitments>` (outer `Some` overrides presence).
    pub composite_component_commitments: Option<Option<CompositeComponentKeyCommitments>>,
    /// Optional replacement `public_key_bytes` vector.
    pub public_key_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`VerifyingKeyView`] aligned with `scheme_id` and `usage_isolation`.
pub fn build_verifying_key_view(overrides: VerifyingKeyViewOverrides) -> VerifyingKeyView {
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87);
    let usage_isolation = overrides
        .usage_isolation
        .unwrap_or_else(|| SignatureKeyUsageIsolation::for_scheme(scheme_id));
    let composite_component_commitments =
        overrides
            .composite_component_commitments
            .unwrap_or_else(|| match usage_isolation {
                SignatureKeyUsageIsolation::SingleSchemeIsolated => None,
                SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => {
                    Some(build_composite_component_key_commitments(
                        CompositeComponentKeyCommitmentsOverrides::default(),
                    ))
                }
            });
    let pk_len = default_verifying_key_byte_length(scheme_id);
    VerifyingKeyView {
        scheme_id,
        usage_isolation,
        key_commitment: overrides
            .key_commitment
            .unwrap_or([DEFAULT_PUBLIC_KEY_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        composite_component_commitments,
        public_key_bytes: overrides
            .public_key_bytes
            .unwrap_or_else(|| vec![DEFAULT_VERIFYING_KEY_BYTE; pk_len]),
    }
}

/// Optional field overrides for [`build_verifying_key_constructor_params`] and [`build_verifying_key_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyingKeyConstructorParamsOverrides {
    /// Optional replacement [`VerifyingKeyFormDescriptor`].
    pub form_descriptor: Option<VerifyingKeyFormDescriptor>,
    /// Optional replacement [`VerifyingKeyView`].
    pub view: Option<VerifyingKeyView>,
}

/// Builds valid [`VerifyingKeyConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_verifying_key_constructor_params(
    overrides: VerifyingKeyConstructorParamsOverrides,
) -> VerifyingKeyConstructorParams {
    let form_descriptor = match (overrides.form_descriptor, overrides.view.as_ref()) {
        (Some(explicit_form), Some(_) | None) => explicit_form,
        (None, Some(explicit_view)) => {
            VerifyingKeyFormDescriptor::for_scheme(explicit_view.scheme_id)
        }
        (None, None) => VerifyingKeyFormDescriptor::MlDsa87,
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(form_descriptor.scheme_id()),
            usage_isolation: Some(form_descriptor.usage_isolation()),
            ..VerifyingKeyViewOverrides::default()
        })
    });
    VerifyingKeyConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`VerifyingKeyProduct`] via [`VerifyingKeyProduct::try_new`].
pub fn build_verifying_key_product(
    overrides: VerifyingKeyConstructorParamsOverrides,
) -> VerifyingKeyProduct {
    VerifyingKeyProduct::try_new(build_verifying_key_constructor_params(overrides))
        .expect("built VerifyingKeyConstructorParams satisfy VerifyingKeyProduct invariants")
}

/// Optional field overrides for [`build_verifying_key_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyingKeyReceiptParamsOverrides {
    /// Optional replacement accepted [`VerifyingKeyFormDescriptor`].
    pub accepted_form: Option<VerifyingKeyFormDescriptor>,
}

/// Builds [`VerifyingKeyReceiptParams`].
pub fn build_verifying_key_receipt_params(
    overrides: VerifyingKeyReceiptParamsOverrides,
) -> VerifyingKeyReceiptParams {
    VerifyingKeyReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(VerifyingKeyFormDescriptor::MlDsa87),
    }
}
