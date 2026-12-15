//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for credential views/products and keyed-digest parameters.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, build_parameter_set_digest,
};

use super::interface::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialProductFormDescriptor,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
};
use super::interface_products::{
    AlternativeDCredentialMaterialView, BonehBoyenBls12_381CredentialMaterialView,
    BonehBoyenBn254CredentialMaterialView, C12MpCredentialMaterialView, CredentialProduct,
    CredentialProductConstructorParams, CredentialProductReceiptParams,
    CredentialPublicKeyedDigestParams, CredentialSecretKeyedDigestParams, CredentialView,
    SingleUseCredentialCommitError, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParams, SingleUseCredentialProductReceiptParams,
};
use super::interface_witness_and_error::CredentialFormsError;
use super::mock::{
    DEFAULT_BLS_G1_BYTE, DEFAULT_BLS_G2_BYTE, DEFAULT_BN_G1_BYTE, DEFAULT_BN_G2_BYTE,
    DEFAULT_CREDENTIAL_E_REST_BYTE, canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes,
    wrap_decrypted_credential_bytes,
};

/// Optional field overrides for [`build_c12_mp_credential_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpCredentialMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub e_rest: Option<SecretWrapper>,
}

/// Builds a valid [`C12MpCredentialMaterialView`].
pub fn build_c12_mp_credential_material_view(
    overrides: C12MpCredentialMaterialViewOverrides,
) -> C12MpCredentialMaterialView {
    C12MpCredentialMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        e_rest: overrides.e_rest.unwrap_or_else(|| {
            wrap_decrypted_credential_bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_boneh_boyen_bls12_381_credential_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BonehBoyenBls12_381CredentialMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub point_a_g1: Option<SecretWrapper>,
    pub point_b_g2: Option<SecretWrapper>,
}

/// Builds a valid [`BonehBoyenBls12_381CredentialMaterialView`] with canonical `EIP-2537` top-`16`-byte zero-padding.
pub fn build_boneh_boyen_bls12_381_credential_material_view(
    overrides: BonehBoyenBls12_381CredentialMaterialViewOverrides,
) -> BonehBoyenBls12_381CredentialMaterialView {
    BonehBoyenBls12_381CredentialMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        point_a_g1: overrides.point_a_g1.unwrap_or_else(|| {
            wrap_decrypted_credential_bytes(
                canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec(),
            )
        }),
        point_b_g2: overrides.point_b_g2.unwrap_or_else(|| {
            wrap_decrypted_credential_bytes(
                canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec(),
            )
        }),
    }
}

/// Optional field overrides for [`build_boneh_boyen_bn254_credential_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BonehBoyenBn254CredentialMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub point_a_g1: Option<SecretWrapper>,
    pub point_b_g2: Option<SecretWrapper>,
}

/// Builds a valid [`BonehBoyenBn254CredentialMaterialView`].
pub fn build_boneh_boyen_bn254_credential_material_view(
    overrides: BonehBoyenBn254CredentialMaterialViewOverrides,
) -> BonehBoyenBn254CredentialMaterialView {
    BonehBoyenBn254CredentialMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        point_a_g1: overrides.point_a_g1.unwrap_or_else(|| {
            wrap_decrypted_credential_bytes(vec![DEFAULT_BN_G1_BYTE; BN254_EIP196_G1_BYTES])
        }),
        point_b_g2: overrides.point_b_g2.unwrap_or_else(|| {
            wrap_decrypted_credential_bytes(vec![DEFAULT_BN_G2_BYTE; BN254_EIP197_G2_BYTES])
        }),
    }
}

/// Optional field overrides for [`build_alternative_d_credential_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlternativeDCredentialMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub e_rest: Option<SecretWrapper>,
    pub point_a_g1: Option<SecretWrapper>,
    pub point_b_g2: Option<SecretWrapper>,
}

/// Builds a valid [`AlternativeDCredentialMaterialView`].
pub fn build_alternative_d_credential_material_view(
    overrides: AlternativeDCredentialMaterialViewOverrides,
) -> AlternativeDCredentialMaterialView {
    AlternativeDCredentialMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        e_rest: overrides.e_rest.unwrap_or_else(|| {
            wrap_decrypted_credential_bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])
        }),
        point_a_g1: overrides.point_a_g1.unwrap_or_else(|| {
            wrap_decrypted_credential_bytes(
                canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec(),
            )
        }),
        point_b_g2: overrides.point_b_g2.unwrap_or_else(|| {
            wrap_decrypted_credential_bytes(
                canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec(),
            )
        }),
    }
}

pub(super) fn default_credential_view_for_form(
    form: CredentialProductFormDescriptor,
) -> CredentialView {
    match form {
        CredentialProductFormDescriptor::C12MpCat5Asset => CredentialView::C12MpCat5Asset(
            build_c12_mp_credential_material_view(C12MpCredentialMaterialViewOverrides::default()),
        ),
        CredentialProductFormDescriptor::C12MpCat3Asset => CredentialView::C12MpCat3Asset(
            build_c12_mp_credential_material_view(C12MpCredentialMaterialViewOverrides::default()),
        ),
        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset => {
            CredentialView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_bls12_381_credential_material_view(
                    BonehBoyenBls12_381CredentialMaterialViewOverrides::default(),
                ),
            )
        }
        CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement => {
            CredentialView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_bls12_381_credential_material_view(
                    BonehBoyenBls12_381CredentialMaterialViewOverrides::default(),
                ),
            )
        }
        CredentialProductFormDescriptor::BonehBoyenBn254Asset => {
            CredentialView::BonehBoyenBn254Asset(build_boneh_boyen_bn254_credential_material_view(
                BonehBoyenBn254CredentialMaterialViewOverrides::default(),
            ))
        }
        CredentialProductFormDescriptor::BonehBoyenBn254Entitlement => {
            CredentialView::BonehBoyenBn254Entitlement(
                build_boneh_boyen_bn254_credential_material_view(
                    BonehBoyenBn254CredentialMaterialViewOverrides::default(),
                ),
            )
        }
        CredentialProductFormDescriptor::AlternativeDDualEntitlement => {
            CredentialView::AlternativeDDualEntitlement(
                build_alternative_d_credential_material_view(
                    AlternativeDCredentialMaterialViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_credential_product_constructor_params`] and [`build_credential_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredentialProductConstructorParamsOverrides {
    pub form_descriptor: Option<CredentialProductFormDescriptor>,
    pub view: Option<CredentialView>,
}

/// Builds valid [`CredentialProductConstructorParams`].
pub fn build_credential_product_constructor_params(
    overrides: CredentialProductConstructorParamsOverrides,
) -> CredentialProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (form, default_credential_view_for_form(form)),
        (None, None) => {
            let default_form = CredentialProductFormDescriptor::BonehBoyenBls12_381Asset;
            (default_form, default_credential_view_for_form(default_form))
        }
    };
    CredentialProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`CredentialProduct`] via [`CredentialProduct::try_new`].
pub fn build_credential_product(
    overrides: CredentialProductConstructorParamsOverrides,
) -> CredentialProduct {
    CredentialProduct::try_new(build_credential_product_constructor_params(overrides))
        .expect("built CredentialProductConstructorParams satisfy CredentialProduct invariants")
}

/// Optional field overrides for [`build_credential_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CredentialProductReceiptParamsOverrides {
    pub accepted_form: Option<CredentialProductFormDescriptor>,
}

/// Builds [`CredentialProductReceiptParams`].
pub fn build_credential_product_receipt_params(
    overrides: CredentialProductReceiptParamsOverrides,
) -> CredentialProductReceiptParams {
    CredentialProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
    }
}

/// Optional field overrides for [`build_single_use_credential_product_constructor_params`] and [`build_single_use_credential_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SingleUseCredentialProductConstructorParamsOverrides {
    pub form_descriptor: Option<CredentialProductFormDescriptor>,
    pub view: Option<CredentialView>,
}

/// Builds valid [`SingleUseCredentialProductConstructorParams`].
pub fn build_single_use_credential_product_constructor_params(
    overrides: SingleUseCredentialProductConstructorParamsOverrides,
) -> SingleUseCredentialProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (form, default_credential_view_for_form(form)),
        (None, None) => {
            let default_form = CredentialProductFormDescriptor::BonehBoyenBls12_381Asset;
            (default_form, default_credential_view_for_form(default_form))
        }
    };
    SingleUseCredentialProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real move-only [`SingleUseCredentialProduct`] via [`SingleUseCredentialProduct::try_new`].
pub fn build_single_use_credential_product(
    overrides: SingleUseCredentialProductConstructorParamsOverrides,
) -> SingleUseCredentialProduct {
    SingleUseCredentialProduct::try_new(build_single_use_credential_product_constructor_params(
        overrides,
    ))
    .expect(
        "built SingleUseCredentialProductConstructorParams satisfy SingleUseCredentialProduct invariants",
    )
}

/// Optional field overrides for [`build_single_use_credential_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseCredentialProductReceiptParamsOverrides {
    pub accepted_form: Option<CredentialProductFormDescriptor>,
}

/// Builds [`SingleUseCredentialProductReceiptParams`].
pub fn build_single_use_credential_product_receipt_params(
    overrides: SingleUseCredentialProductReceiptParamsOverrides,
) -> SingleUseCredentialProductReceiptParams {
    SingleUseCredentialProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
    }
}

/// Optional field overrides for [`build_single_use_credential_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseCredentialCommitErrorOverrides {
    pub reason: Option<CredentialFormsError>,
    pub unconsumed: Option<SingleUseCredentialProduct>,
}

/// Builds a valid move-only [`SingleUseCredentialCommitError`].
pub fn build_single_use_credential_commit_error(
    overrides: SingleUseCredentialCommitErrorOverrides,
) -> SingleUseCredentialCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement),
            view: None,
        })
    });
    let reason = overrides.reason.unwrap_or_else(|| {
        let scope = unconsumed
            .form_descriptor()
            .identity_scope()
            .to_single_use_scope();
        CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope { scope },
        )
    });
    SingleUseCredentialCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

/// Unit overrides struct for [`build_credential_public_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CredentialPublicKeyedDigestParamsOverrides;

/// Builds [`CredentialPublicKeyedDigestParams`], taking handed borrows `secret`, `digest_key`, and `context` ahead of `overrides`.
pub fn build_credential_public_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: CredentialPublicKeyedDigestParamsOverrides,
) -> CredentialPublicKeyedDigestParams<'a> {
    CredentialPublicKeyedDigestParams {
        secret,
        digest_key,
        context,
    }
}

/// Unit overrides struct for [`build_credential_secret_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CredentialSecretKeyedDigestParamsOverrides;

/// Builds [`CredentialSecretKeyedDigestParams`], taking handed borrows `digest_key` and `context` ahead of `overrides`.
pub fn build_credential_secret_keyed_digest_params<'a>(
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: CredentialSecretKeyedDigestParamsOverrides,
) -> CredentialSecretKeyedDigestParams<'a> {
    CredentialSecretKeyedDigestParams {
        digest_key,
        context,
    }
}
