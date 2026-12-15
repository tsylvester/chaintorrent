//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for capsule material views, `CapsuleProduct`, `EncapsulatedKeyView`, `EncapsulatedKeyProduct`, `SingleUseEncapsulatedKeyProduct`, `SingleUseEncapsulatedKeyCommitError`, and keyed-digest parameter structs.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
};
use crate::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, build_parameter_set_digest,
};

use super::interface::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, MIN_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_U_BYTES,
};
use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_products::{
    AlternativeDCapsuleMaterialView, BonehBoyenBls12_381CapsuleMaterialView,
    BonehBoyenBn254CapsuleMaterialView, C12MpCapsuleMaterialView, CapsuleProduct,
    CapsuleProductConstructorParams, CapsuleProductReceiptParams, CapsulePublicKeyedDigestParams,
    CapsuleSecretKeyedDigestParams, CapsuleView, EncapsulatedKeyProduct,
    EncapsulatedKeyProductConstructorParams, EncapsulatedKeyProductReceiptParams,
    EncapsulatedKeyView, SingleUseEncapsulatedKeyCommitError, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams, SingleUseEncapsulatedKeyProductReceiptParams,
};

pub(super) const DEFAULT_C12_C_A_BYTE: u8 = 0x41;
pub(super) const DEFAULT_C12_C_U_BYTE: u8 = 0x42;
pub(super) const DEFAULT_BLS_G2_U_BYTE: u8 = 0x51;
pub(super) const DEFAULT_BLS_G1_V_BYTE: u8 = 0x52;
pub(super) const DEFAULT_BLS_G1_W_BYTE: u8 = 0x53;
pub(super) const DEFAULT_BN_G2_U_BYTE: u8 = 0x61;
pub(super) const DEFAULT_BN_G1_V_BYTE: u8 = 0x62;
pub(super) const DEFAULT_BN_G1_W_BYTE: u8 = 0x63;
pub(super) const DEFAULT_ENCAPSULATED_KEY_BYTE: u8 = 0x71;
pub(super) const DEFAULT_PIECE_GROUP_KEY_BYTE: u8 = 0x81;
pub(super) const DEFAULT_WRAPPED_KEY_BYTE: u8 = 0x91;

pub(super) fn canonical_eip2537_g1_bytes(fill: u8) -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(fill);
    }
    out
}

pub(super) fn canonical_eip2537_g2_bytes(fill: u8) -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(fill);
    }
    out
}

pub(super) fn wrap_derived_key_bytes(secret_bytes: Vec<u8>) -> SecretWrapper {
    let declared_byte_length = secret_bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        }),
        secret_bytes: Some(secret_bytes),
    })
}

pub(super) fn wrap_piece_group_key_bytes(secret_bytes: Vec<u8>) -> SecretWrapper {
    let declared_byte_length = secret_bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        }),
        secret_bytes: Some(secret_bytes),
    })
}

/// Optional field overrides for [`build_c12_mp_capsule_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct C12MpCapsuleMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub c_a_bytes: Option<Vec<u8>>,
    pub c_u_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`C12MpCapsuleMaterialView`].
pub fn build_c12_mp_capsule_material_view(
    overrides: C12MpCapsuleMaterialViewOverrides,
) -> C12MpCapsuleMaterialView {
    C12MpCapsuleMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        c_a_bytes: overrides
            .c_a_bytes
            .unwrap_or_else(|| vec![DEFAULT_C12_C_A_BYTE; MIN_C12_MP_CAPSULE_C_A_BYTES]),
        c_u_bytes: overrides
            .c_u_bytes
            .unwrap_or_else(|| vec![DEFAULT_C12_C_U_BYTE; MIN_C12_MP_CAPSULE_C_U_BYTES]),
    }
}

/// Optional field overrides for [`build_boneh_boyen_bls12_381_capsule_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BonehBoyenBls12_381CapsuleMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub point_u_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
    pub point_v_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    pub point_w_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
}

/// Builds a valid [`BonehBoyenBls12_381CapsuleMaterialView`] with canonical `EIP-2537` top-`16`-byte zero-padding.
pub fn build_boneh_boyen_bls12_381_capsule_material_view(
    overrides: BonehBoyenBls12_381CapsuleMaterialViewOverrides,
) -> BonehBoyenBls12_381CapsuleMaterialView {
    BonehBoyenBls12_381CapsuleMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        point_u_g2: overrides
            .point_u_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_U_BYTE)),
        point_v_g1: overrides
            .point_v_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE)),
        point_w_g1: overrides
            .point_w_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_W_BYTE)),
    }
}

/// Optional field overrides for [`build_boneh_boyen_bn254_capsule_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BonehBoyenBn254CapsuleMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub point_u_g2: Option<[u8; BN254_EIP197_G2_BYTES]>,
    pub point_v_g1: Option<[u8; BN254_EIP196_G1_BYTES]>,
    pub point_w_g1: Option<[u8; BN254_EIP196_G1_BYTES]>,
}

/// Builds a valid [`BonehBoyenBn254CapsuleMaterialView`].
pub fn build_boneh_boyen_bn254_capsule_material_view(
    overrides: BonehBoyenBn254CapsuleMaterialViewOverrides,
) -> BonehBoyenBn254CapsuleMaterialView {
    BonehBoyenBn254CapsuleMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        point_u_g2: overrides
            .point_u_g2
            .unwrap_or([DEFAULT_BN_G2_U_BYTE; BN254_EIP197_G2_BYTES]),
        point_v_g1: overrides
            .point_v_g1
            .unwrap_or([DEFAULT_BN_G1_V_BYTE; BN254_EIP196_G1_BYTES]),
        point_w_g1: overrides
            .point_w_g1
            .unwrap_or([DEFAULT_BN_G1_W_BYTE; BN254_EIP196_G1_BYTES]),
    }
}

/// Optional field overrides for [`build_alternative_d_capsule_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDCapsuleMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub c_a_bytes: Option<Vec<u8>>,
    pub c_u_bytes: Option<Vec<u8>>,
    pub point_u_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
    pub point_v_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    pub point_w_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
}

/// Builds a valid [`AlternativeDCapsuleMaterialView`].
pub fn build_alternative_d_capsule_material_view(
    overrides: AlternativeDCapsuleMaterialViewOverrides,
) -> AlternativeDCapsuleMaterialView {
    AlternativeDCapsuleMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        c_a_bytes: overrides
            .c_a_bytes
            .unwrap_or_else(|| vec![DEFAULT_C12_C_A_BYTE; MIN_C12_MP_CAPSULE_C_A_BYTES]),
        c_u_bytes: overrides
            .c_u_bytes
            .unwrap_or_else(|| vec![DEFAULT_C12_C_U_BYTE; MIN_C12_MP_CAPSULE_C_U_BYTES]),
        point_u_g2: overrides
            .point_u_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_U_BYTE)),
        point_v_g1: overrides
            .point_v_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE)),
        point_w_g1: overrides
            .point_w_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_W_BYTE)),
    }
}

pub(super) fn default_capsule_view_for_form(form: CapsuleFormDescriptor) -> CapsuleView {
    match form {
        CapsuleFormDescriptor::C12MpCat5Asset => CapsuleView::C12MpCat5Asset(
            build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides::default()),
        ),
        CapsuleFormDescriptor::C12MpCat3Asset => CapsuleView::C12MpCat3Asset(
            build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides::default()),
        ),
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset => CapsuleView::BonehBoyenBls12_381Asset(
            build_boneh_boyen_bls12_381_capsule_material_view(
                BonehBoyenBls12_381CapsuleMaterialViewOverrides::default(),
            ),
        ),
        CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => {
            CapsuleView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_bls12_381_capsule_material_view(
                    BonehBoyenBls12_381CapsuleMaterialViewOverrides::default(),
                ),
            )
        }
        CapsuleFormDescriptor::BonehBoyenBn254Asset => {
            CapsuleView::BonehBoyenBn254Asset(build_boneh_boyen_bn254_capsule_material_view(
                BonehBoyenBn254CapsuleMaterialViewOverrides::default(),
            ))
        }
        CapsuleFormDescriptor::BonehBoyenBn254Entitlement => {
            CapsuleView::BonehBoyenBn254Entitlement(build_boneh_boyen_bn254_capsule_material_view(
                BonehBoyenBn254CapsuleMaterialViewOverrides::default(),
            ))
        }
        CapsuleFormDescriptor::AlternativeDDualEntitlement => {
            CapsuleView::AlternativeDDualEntitlement(build_alternative_d_capsule_material_view(
                AlternativeDCapsuleMaterialViewOverrides::default(),
            ))
        }
    }
}

/// Optional field overrides for [`build_capsule_product_constructor_params`] and [`build_capsule_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CapsuleProductConstructorParamsOverrides {
    pub form_descriptor: Option<CapsuleFormDescriptor>,
    pub view: Option<CapsuleView>,
}

/// Builds valid [`CapsuleProductConstructorParams`].
pub fn build_capsule_product_constructor_params(
    overrides: CapsuleProductConstructorParamsOverrides,
) -> CapsuleProductConstructorParams {
    match overrides.form_descriptor {
        Some(form) => CapsuleProductConstructorParams {
            form_descriptor: form,
            view: overrides
                .view
                .unwrap_or_else(|| default_capsule_view_for_form(form)),
        },
        None => match overrides.view {
            Some(explicit_view) => CapsuleProductConstructorParams {
                form_descriptor: explicit_view.form_descriptor(),
                view: explicit_view,
            },
            None => {
                let default_form = CapsuleFormDescriptor::BonehBoyenBls12_381Asset;
                CapsuleProductConstructorParams {
                    form_descriptor: default_form,
                    view: default_capsule_view_for_form(default_form),
                }
            }
        },
    }
}

/// Builds a real [`CapsuleProduct`] via [`CapsuleProduct::try_new`].
pub fn build_capsule_product(
    overrides: CapsuleProductConstructorParamsOverrides,
) -> CapsuleProduct {
    CapsuleProduct::try_new(build_capsule_product_constructor_params(overrides))
        .expect("built CapsuleProductConstructorParams satisfy CapsuleProduct invariants")
}

/// Optional field overrides for [`build_capsule_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CapsuleProductReceiptParamsOverrides {
    pub accepted_form: Option<CapsuleFormDescriptor>,
}

/// Builds [`CapsuleProductReceiptParams`].
pub fn build_capsule_product_receipt_params(
    overrides: CapsuleProductReceiptParamsOverrides,
) -> CapsuleProductReceiptParams {
    CapsuleProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
    }
}

/// Optional field overrides for [`build_encapsulated_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncapsulatedKeyViewOverrides {
    pub form_descriptor: Option<EncapsulatedKeyFormDescriptor>,
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub key_material: Option<SecretWrapper>,
}

/// Builds a valid [`EncapsulatedKeyView`] matching `form_descriptor`'s required key byte width.
pub fn build_encapsulated_key_view(overrides: EncapsulatedKeyViewOverrides) -> EncapsulatedKeyView {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset);
    let key_len = form_descriptor.key_byte_length();
    EncapsulatedKeyView {
        form_descriptor,
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        key_material: overrides.key_material.unwrap_or_else(|| {
            wrap_derived_key_bytes(vec![DEFAULT_ENCAPSULATED_KEY_BYTE; key_len])
        }),
    }
}

/// Optional field overrides for [`build_encapsulated_key_product_constructor_params`] and [`build_encapsulated_key_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncapsulatedKeyProductConstructorParamsOverrides {
    pub form_descriptor: Option<EncapsulatedKeyFormDescriptor>,
    pub view: Option<EncapsulatedKeyView>,
}

/// Builds valid [`EncapsulatedKeyProductConstructorParams`].
pub fn build_encapsulated_key_product_constructor_params(
    overrides: EncapsulatedKeyProductConstructorParamsOverrides,
) -> EncapsulatedKeyProductConstructorParams {
    match overrides.form_descriptor {
        Some(form) => EncapsulatedKeyProductConstructorParams {
            form_descriptor: form,
            view: overrides.view.unwrap_or_else(|| {
                build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(form),
                    ..EncapsulatedKeyViewOverrides::default()
                })
            }),
        },
        None => match overrides.view {
            Some(explicit_view) => EncapsulatedKeyProductConstructorParams {
                form_descriptor: explicit_view.form_descriptor,
                view: explicit_view,
            },
            None => {
                let default_form = EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset;
                EncapsulatedKeyProductConstructorParams {
                    form_descriptor: default_form,
                    view: build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                        form_descriptor: Some(default_form),
                        ..EncapsulatedKeyViewOverrides::default()
                    }),
                }
            }
        },
    }
}

/// Builds a real [`EncapsulatedKeyProduct`] via [`EncapsulatedKeyProduct::try_new`].
pub fn build_encapsulated_key_product(
    overrides: EncapsulatedKeyProductConstructorParamsOverrides,
) -> EncapsulatedKeyProduct {
    EncapsulatedKeyProduct::try_new(build_encapsulated_key_product_constructor_params(overrides))
        .expect(
            "built EncapsulatedKeyProductConstructorParams satisfy EncapsulatedKeyProduct invariants",
        )
}

/// Optional field overrides for [`build_encapsulated_key_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncapsulatedKeyProductReceiptParamsOverrides {
    pub accepted_form: Option<EncapsulatedKeyFormDescriptor>,
}

/// Builds [`EncapsulatedKeyProductReceiptParams`].
pub fn build_encapsulated_key_product_receipt_params(
    overrides: EncapsulatedKeyProductReceiptParamsOverrides,
) -> EncapsulatedKeyProductReceiptParams {
    EncapsulatedKeyProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
    }
}

/// Optional field overrides for [`build_single_use_encapsulated_key_product_constructor_params`] and [`build_single_use_encapsulated_key_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
    pub form_descriptor: Option<EncapsulatedKeyFormDescriptor>,
    pub view: Option<EncapsulatedKeyView>,
}

/// Builds valid [`SingleUseEncapsulatedKeyProductConstructorParams`].
pub fn build_single_use_encapsulated_key_product_constructor_params(
    overrides: SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
) -> SingleUseEncapsulatedKeyProductConstructorParams {
    let built = build_encapsulated_key_product_constructor_params(
        EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: overrides.form_descriptor,
            view: overrides.view,
        },
    );
    SingleUseEncapsulatedKeyProductConstructorParams {
        form_descriptor: built.form_descriptor,
        view: built.view,
    }
}

/// Builds a real move-only [`SingleUseEncapsulatedKeyProduct`] via [`SingleUseEncapsulatedKeyProduct::try_new`].
pub fn build_single_use_encapsulated_key_product(
    overrides: SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
) -> SingleUseEncapsulatedKeyProduct {
    SingleUseEncapsulatedKeyProduct::try_new(
        build_single_use_encapsulated_key_product_constructor_params(overrides),
    )
    .expect("built SingleUseEncapsulatedKeyProductConstructorParams satisfy SingleUseEncapsulatedKeyProduct invariants")
}

/// Optional field overrides for [`build_single_use_encapsulated_key_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
    pub accepted_form: Option<EncapsulatedKeyFormDescriptor>,
}

/// Builds [`SingleUseEncapsulatedKeyProductReceiptParams`].
pub fn build_single_use_encapsulated_key_product_receipt_params(
    overrides: SingleUseEncapsulatedKeyProductReceiptParamsOverrides,
) -> SingleUseEncapsulatedKeyProductReceiptParams {
    SingleUseEncapsulatedKeyProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
    }
}

/// Optional field overrides for [`build_single_use_encapsulated_key_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseEncapsulatedKeyCommitErrorOverrides {
    pub reason: Option<CapsuleAndKeyFormsError>,
    pub unconsumed: Option<SingleUseEncapsulatedKeyProduct>,
}

/// Builds a valid move-only [`SingleUseEncapsulatedKeyCommitError`].
pub fn build_single_use_encapsulated_key_commit_error(
    overrides: SingleUseEncapsulatedKeyCommitErrorOverrides,
) -> SingleUseEncapsulatedKeyCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(
                    EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                ),
                view: None,
            },
        )
    });
    let reason = overrides
        .reason
        .unwrap_or(CapsuleAndKeyFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::DerivedKeyMaterial,
                },
            ),
        ));
    SingleUseEncapsulatedKeyCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

/// Unit overrides struct for [`build_capsule_public_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CapsulePublicKeyedDigestParamsOverrides;

/// Builds [`CapsulePublicKeyedDigestParams`] over handed `secret`, `digest_key`, and `context` borrows.
pub fn build_capsule_public_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: CapsulePublicKeyedDigestParamsOverrides,
) -> CapsulePublicKeyedDigestParams<'a> {
    CapsulePublicKeyedDigestParams {
        secret,
        digest_key,
        context,
    }
}

/// Unit overrides struct for [`build_capsule_secret_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CapsuleSecretKeyedDigestParamsOverrides;

/// Builds [`CapsuleSecretKeyedDigestParams`] over handed `digest_key` and `context` borrows.
pub fn build_capsule_secret_keyed_digest_params<'a>(
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: CapsuleSecretKeyedDigestParamsOverrides,
) -> CapsuleSecretKeyedDigestParams<'a> {
    CapsuleSecretKeyedDigestParams {
        digest_key,
        context,
    }
}
