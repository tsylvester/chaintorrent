//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for public parameter-set and single-use issuance-secret views, constructor/receipt parameters, commit errors, and products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, build_parameter_set_digest,
};

use super::interface::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
    IssuanceSecretFormDescriptor, MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES,
    MIN_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES, PAIRING_SCALAR_BYTES,
    ParameterSetFormDescriptor,
};
use super::interface_products::{
    AlternativeDIssuanceSecretMaterialView, AlternativeDParameterSetMaterialView,
    BonehBoyenBls12_381ParameterSetMaterialView, BonehBoyenBn254ParameterSetMaterialView,
    BonehBoyenIssuanceSecretMaterialView, C12MpIssuanceSecretMaterialView,
    C12MpParameterSetMaterialView, IssuanceSecretCommitError, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParams, IssuanceSecretProductReceiptParams, IssuanceSecretView,
    ParameterSetProduct, ParameterSetProductConstructorParams, ParameterSetProductReceiptParams,
    ParameterSetView,
};
use super::interface_witness_and_error::CredentialFormsError;

pub(super) const DEFAULT_MATRIX_A_BYTE: u8 = 0x21;
pub(super) const DEFAULT_SYNDROME_U_BYTE: u8 = 0x32;
pub(super) const DEFAULT_HINT_Z_PUB_BYTE: u8 = 0x43;
pub(super) const DEFAULT_BLS_G1_BYTE: u8 = 0x54;
pub(super) const DEFAULT_BLS_U0_BYTE: u8 = 0x55;
pub(super) const DEFAULT_BLS_U1_BYTE: u8 = 0x56;
pub(super) const DEFAULT_BLS_G2_BYTE: u8 = 0x67;
pub(super) const DEFAULT_BLS_HPUB_BYTE: u8 = 0x68;
pub(super) const DEFAULT_BN_G1_BYTE: u8 = 0x71;
pub(super) const DEFAULT_BN_U0_BYTE: u8 = 0x72;
pub(super) const DEFAULT_BN_U1_BYTE: u8 = 0x73;
pub(super) const DEFAULT_BN_G2_BYTE: u8 = 0x84;
pub(super) const DEFAULT_BN_HPUB_BYTE: u8 = 0x85;
pub(super) const DEFAULT_TRAPDOOR_T0_BYTE: u8 = 0x96;
pub(super) const DEFAULT_SCALAR_ALPHA_BYTE: u8 = 0xA7;
pub(super) const DEFAULT_CREDENTIAL_E_REST_BYTE: u8 = 0xB8;
pub(super) const DEFAULT_COSET_R_BYTE: u8 = 0xC9;
pub(super) const DEFAULT_ISSUANCE_SCALAR_R_BYTE: u8 = 0xDA;
pub(super) const DEFAULT_RERANDOM_SCALAR_S_BYTE: u8 = 0xEB;

pub(super) fn canonical_eip2537_g1_bytes(fill_byte: u8) -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(fill_byte);
    }
    out
}

pub(super) fn canonical_eip2537_g2_bytes(fill_byte: u8) -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(fill_byte);
    }
    out
}

pub(super) fn wrap_issuance_secret_bytes(secret_bytes: Vec<u8>) -> SecretWrapper {
    let declared_byte_length = secret_bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        }),
        secret_bytes: Some(secret_bytes),
    })
}

pub(super) fn wrap_decrypted_credential_bytes(secret_bytes: Vec<u8>) -> SecretWrapper {
    let declared_byte_length = secret_bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        }),
        secret_bytes: Some(secret_bytes),
    })
}

pub(super) fn wrap_protocol_witness_bytes(secret_bytes: Vec<u8>) -> SecretWrapper {
    let declared_byte_length = secret_bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        }),
        secret_bytes: Some(secret_bytes),
    })
}

/// Optional field overrides for [`build_c12_mp_parameter_set_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct C12MpParameterSetMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub matrix_a_bytes: Option<Vec<u8>>,
    pub target_syndrome_u_bytes: Option<Vec<u8>>,
    pub public_hint_z_pub_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`C12MpParameterSetMaterialView`].
pub fn build_c12_mp_parameter_set_material_view(
    overrides: C12MpParameterSetMaterialViewOverrides,
) -> C12MpParameterSetMaterialView {
    C12MpParameterSetMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        matrix_a_bytes: overrides
            .matrix_a_bytes
            .unwrap_or_else(|| vec![DEFAULT_MATRIX_A_BYTE; MIN_C12_MP_MATRIX_A_BYTES]),
        target_syndrome_u_bytes: overrides
            .target_syndrome_u_bytes
            .unwrap_or_else(|| vec![DEFAULT_SYNDROME_U_BYTE; MIN_C12_MP_SYNDROME_U_BYTES]),
        public_hint_z_pub_bytes: overrides
            .public_hint_z_pub_bytes
            .unwrap_or_else(|| vec![DEFAULT_HINT_Z_PUB_BYTE; MIN_C12_MP_HINT_Z_PUB_BYTES]),
    }
}

/// Optional field overrides for [`build_boneh_boyen_bls12_381_parameter_set_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BonehBoyenBls12_381ParameterSetMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    pub u0: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    pub u1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    pub g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
    pub hpub: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
}

/// Builds a valid [`BonehBoyenBls12_381ParameterSetMaterialView`] with canonical `EIP-2537` top-`16`-byte zero-padding.
pub fn build_boneh_boyen_bls12_381_parameter_set_material_view(
    overrides: BonehBoyenBls12_381ParameterSetMaterialViewOverrides,
) -> BonehBoyenBls12_381ParameterSetMaterialView {
    BonehBoyenBls12_381ParameterSetMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        g1: overrides
            .g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE)),
        u0: overrides
            .u0
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_U0_BYTE)),
        u1: overrides
            .u1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_U1_BYTE)),
        g2: overrides
            .g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE)),
        hpub: overrides
            .hpub
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_BLS_HPUB_BYTE)),
    }
}

/// Optional field overrides for [`build_boneh_boyen_bn254_parameter_set_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BonehBoyenBn254ParameterSetMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub g1: Option<[u8; BN254_EIP196_G1_BYTES]>,
    pub u0: Option<[u8; BN254_EIP196_G1_BYTES]>,
    pub u1: Option<[u8; BN254_EIP196_G1_BYTES]>,
    pub g2: Option<[u8; BN254_EIP197_G2_BYTES]>,
    pub hpub: Option<[u8; BN254_EIP197_G2_BYTES]>,
}

/// Builds a valid [`BonehBoyenBn254ParameterSetMaterialView`].
pub fn build_boneh_boyen_bn254_parameter_set_material_view(
    overrides: BonehBoyenBn254ParameterSetMaterialViewOverrides,
) -> BonehBoyenBn254ParameterSetMaterialView {
    BonehBoyenBn254ParameterSetMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        g1: overrides
            .g1
            .unwrap_or([DEFAULT_BN_G1_BYTE; BN254_EIP196_G1_BYTES]),
        u0: overrides
            .u0
            .unwrap_or([DEFAULT_BN_U0_BYTE; BN254_EIP196_G1_BYTES]),
        u1: overrides
            .u1
            .unwrap_or([DEFAULT_BN_U1_BYTE; BN254_EIP196_G1_BYTES]),
        g2: overrides
            .g2
            .unwrap_or([DEFAULT_BN_G2_BYTE; BN254_EIP197_G2_BYTES]),
        hpub: overrides
            .hpub
            .unwrap_or([DEFAULT_BN_HPUB_BYTE; BN254_EIP197_G2_BYTES]),
    }
}

/// Optional field overrides for [`build_alternative_d_parameter_set_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDParameterSetMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub matrix_a_bytes: Option<Vec<u8>>,
    pub target_syndrome_u_bytes: Option<Vec<u8>>,
    pub public_hint_z_pub_bytes: Option<Vec<u8>>,
    pub g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    pub u0: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    pub u1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    pub g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
    pub hpub: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
}

/// Builds a valid [`AlternativeDParameterSetMaterialView`].
pub fn build_alternative_d_parameter_set_material_view(
    overrides: AlternativeDParameterSetMaterialViewOverrides,
) -> AlternativeDParameterSetMaterialView {
    AlternativeDParameterSetMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        matrix_a_bytes: overrides
            .matrix_a_bytes
            .unwrap_or_else(|| vec![DEFAULT_MATRIX_A_BYTE; MIN_C12_MP_MATRIX_A_BYTES]),
        target_syndrome_u_bytes: overrides
            .target_syndrome_u_bytes
            .unwrap_or_else(|| vec![DEFAULT_SYNDROME_U_BYTE; MIN_C12_MP_SYNDROME_U_BYTES]),
        public_hint_z_pub_bytes: overrides
            .public_hint_z_pub_bytes
            .unwrap_or_else(|| vec![DEFAULT_HINT_Z_PUB_BYTE; MIN_C12_MP_HINT_Z_PUB_BYTES]),
        g1: overrides
            .g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE)),
        u0: overrides
            .u0
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_U0_BYTE)),
        u1: overrides
            .u1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_U1_BYTE)),
        g2: overrides
            .g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE)),
        hpub: overrides
            .hpub
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_BLS_HPUB_BYTE)),
    }
}

pub(super) fn default_parameter_set_view_for_form(
    form: ParameterSetFormDescriptor,
) -> ParameterSetView {
    match form {
        ParameterSetFormDescriptor::C12MpCat5Asset => {
            ParameterSetView::C12MpCat5Asset(build_c12_mp_parameter_set_material_view(
                C12MpParameterSetMaterialViewOverrides::default(),
            ))
        }
        ParameterSetFormDescriptor::C12MpCat3Asset => {
            ParameterSetView::C12MpCat3Asset(build_c12_mp_parameter_set_material_view(
                C12MpParameterSetMaterialViewOverrides::default(),
            ))
        }
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset => {
            ParameterSetView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_bls12_381_parameter_set_material_view(
                    BonehBoyenBls12_381ParameterSetMaterialViewOverrides::default(),
                ),
            )
        }
        ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => {
            ParameterSetView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_bls12_381_parameter_set_material_view(
                    BonehBoyenBls12_381ParameterSetMaterialViewOverrides::default(),
                ),
            )
        }
        ParameterSetFormDescriptor::BonehBoyenBn254Asset => ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides::default(),
            ),
        ),
        ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => {
            ParameterSetView::BonehBoyenBn254Entitlement(
                build_boneh_boyen_bn254_parameter_set_material_view(
                    BonehBoyenBn254ParameterSetMaterialViewOverrides::default(),
                ),
            )
        }
        ParameterSetFormDescriptor::AlternativeDDualEntitlement => {
            ParameterSetView::AlternativeDDualEntitlement(
                build_alternative_d_parameter_set_material_view(
                    AlternativeDParameterSetMaterialViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_parameter_set_product_constructor_params`] and [`build_parameter_set_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ParameterSetProductConstructorParamsOverrides {
    pub form_descriptor: Option<ParameterSetFormDescriptor>,
    pub view: Option<ParameterSetView>,
}

/// Builds valid [`ParameterSetProductConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_parameter_set_product_constructor_params(
    overrides: ParameterSetProductConstructorParamsOverrides,
) -> ParameterSetProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (form, default_parameter_set_view_for_form(form)),
        (None, None) => {
            let default_form = ParameterSetFormDescriptor::BonehBoyenBls12_381Asset;
            (
                default_form,
                default_parameter_set_view_for_form(default_form),
            )
        }
    };
    ParameterSetProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`ParameterSetProduct`] via [`ParameterSetProduct::try_new`].
pub fn build_parameter_set_product(
    overrides: ParameterSetProductConstructorParamsOverrides,
) -> ParameterSetProduct {
    ParameterSetProduct::try_new(build_parameter_set_product_constructor_params(overrides))
        .expect("built ParameterSetProductConstructorParams satisfy ParameterSetProduct invariants")
}

/// Optional field overrides for [`build_parameter_set_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ParameterSetProductReceiptParamsOverrides {
    pub accepted_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`ParameterSetProductReceiptParams`].
pub fn build_parameter_set_product_receipt_params(
    overrides: ParameterSetProductReceiptParamsOverrides,
) -> ParameterSetProductReceiptParams {
    ParameterSetProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
    }
}

/// Optional field overrides for [`build_c12_mp_issuance_secret_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpIssuanceSecretMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub trapdoor_t0: Option<SecretWrapper>,
}

/// Builds a valid [`C12MpIssuanceSecretMaterialView`].
pub fn build_c12_mp_issuance_secret_material_view(
    overrides: C12MpIssuanceSecretMaterialViewOverrides,
) -> C12MpIssuanceSecretMaterialView {
    C12MpIssuanceSecretMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        trapdoor_t0: overrides.trapdoor_t0.unwrap_or_else(|| {
            wrap_issuance_secret_bytes(vec![DEFAULT_TRAPDOOR_T0_BYTE; MIN_C12_MP_TRAPDOOR_T0_BYTES])
        }),
    }
}

/// Optional field overrides for [`build_boneh_boyen_issuance_secret_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BonehBoyenIssuanceSecretMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub master_scalar_alpha: Option<SecretWrapper>,
}

/// Builds a valid [`BonehBoyenIssuanceSecretMaterialView`].
pub fn build_boneh_boyen_issuance_secret_material_view(
    overrides: BonehBoyenIssuanceSecretMaterialViewOverrides,
) -> BonehBoyenIssuanceSecretMaterialView {
    BonehBoyenIssuanceSecretMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        master_scalar_alpha: overrides.master_scalar_alpha.unwrap_or_else(|| {
            wrap_issuance_secret_bytes(vec![DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES])
        }),
    }
}

/// Optional field overrides for [`build_alternative_d_issuance_secret_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlternativeDIssuanceSecretMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub trapdoor_t0: Option<SecretWrapper>,
    pub master_scalar_alpha: Option<SecretWrapper>,
}

/// Builds a valid [`AlternativeDIssuanceSecretMaterialView`].
pub fn build_alternative_d_issuance_secret_material_view(
    overrides: AlternativeDIssuanceSecretMaterialViewOverrides,
) -> AlternativeDIssuanceSecretMaterialView {
    AlternativeDIssuanceSecretMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        trapdoor_t0: overrides.trapdoor_t0.unwrap_or_else(|| {
            wrap_issuance_secret_bytes(vec![DEFAULT_TRAPDOOR_T0_BYTE; MIN_C12_MP_TRAPDOOR_T0_BYTES])
        }),
        master_scalar_alpha: overrides.master_scalar_alpha.unwrap_or_else(|| {
            wrap_issuance_secret_bytes(vec![DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES])
        }),
    }
}

pub(super) fn default_issuance_secret_view_for_form(
    form: IssuanceSecretFormDescriptor,
) -> IssuanceSecretView {
    match form {
        IssuanceSecretFormDescriptor::C12MpCat5Asset => {
            IssuanceSecretView::C12MpCat5Asset(build_c12_mp_issuance_secret_material_view(
                C12MpIssuanceSecretMaterialViewOverrides::default(),
            ))
        }
        IssuanceSecretFormDescriptor::C12MpCat3Asset => {
            IssuanceSecretView::C12MpCat3Asset(build_c12_mp_issuance_secret_material_view(
                C12MpIssuanceSecretMaterialViewOverrides::default(),
            ))
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset => {
            IssuanceSecretView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides::default(),
                ),
            )
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement => {
            IssuanceSecretView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides::default(),
                ),
            )
        }
        IssuanceSecretFormDescriptor::BonehBoyenBn254Asset => {
            IssuanceSecretView::BonehBoyenBn254Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides::default(),
                ),
            )
        }
        IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
            IssuanceSecretView::BonehBoyenBn254Entitlement(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides::default(),
                ),
            )
        }
        IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
            IssuanceSecretView::AlternativeDDualEntitlement(
                build_alternative_d_issuance_secret_material_view(
                    AlternativeDIssuanceSecretMaterialViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_issuance_secret_product_constructor_params`] and [`build_issuance_secret_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssuanceSecretProductConstructorParamsOverrides {
    pub form_descriptor: Option<IssuanceSecretFormDescriptor>,
    pub view: Option<IssuanceSecretView>,
}

/// Builds valid [`IssuanceSecretProductConstructorParams`].
pub fn build_issuance_secret_product_constructor_params(
    overrides: IssuanceSecretProductConstructorParamsOverrides,
) -> IssuanceSecretProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (form, default_issuance_secret_view_for_form(form)),
        (None, None) => {
            let default_form = IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset;
            (
                default_form,
                default_issuance_secret_view_for_form(default_form),
            )
        }
    };
    IssuanceSecretProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real move-only [`IssuanceSecretProduct`] via [`IssuanceSecretProduct::try_new`].
pub fn build_issuance_secret_product(
    overrides: IssuanceSecretProductConstructorParamsOverrides,
) -> IssuanceSecretProduct {
    IssuanceSecretProduct::try_new(build_issuance_secret_product_constructor_params(overrides))
        .expect(
            "built IssuanceSecretProductConstructorParams satisfy IssuanceSecretProduct invariants",
        )
}

/// Optional field overrides for [`build_issuance_secret_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IssuanceSecretProductReceiptParamsOverrides {
    pub accepted_form: Option<IssuanceSecretFormDescriptor>,
}

/// Builds [`IssuanceSecretProductReceiptParams`].
pub fn build_issuance_secret_product_receipt_params(
    overrides: IssuanceSecretProductReceiptParamsOverrides,
) -> IssuanceSecretProductReceiptParams {
    IssuanceSecretProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
    }
}

/// Optional field overrides for [`build_issuance_secret_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IssuanceSecretCommitErrorOverrides {
    pub reason: Option<CredentialFormsError>,
    pub unconsumed: Option<IssuanceSecretProduct>,
}

/// Builds a valid move-only [`IssuanceSecretCommitError`].
pub fn build_issuance_secret_commit_error(
    overrides: IssuanceSecretCommitErrorOverrides,
) -> IssuanceSecretCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement),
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
    IssuanceSecretCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}
