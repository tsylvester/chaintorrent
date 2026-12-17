//! Reusable `test-support` builders for geometry parameters, [`MerkleRoot`], [`CtMerkle512Root`],
//! [`PlaintextRootCommitment`], [`MerkleRootProduct`], and [`MerkleVerificationSecretProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use canonical_codec::field_frame::FieldValue;

use super::interface::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams, LeafGeometryParams,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootFromFieldValueParams, PlaintextRootCommitment,
    PlaintextRootCommitmentConstructorParams, PlaintextRootDisclosureMode, SliceGeometryParams,
    VERIFICATION_SECRET_BYTE_LENGTH,
};
use super::interface_products::{
    DecodeMerkleRootParams, DecodeMerkleRootSuccessReturn, DecodeMerkleVerificationSecretParams,
    DecodeMerkleVerificationSecretSuccessReturn, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerificationSecretView,
};

const DEFAULT_ROOT_FILL_BYTE: u8 = 0x5A;
const DEFAULT_SECRET_KEY_FILL_BYTE: u8 = 0x3C;

pub(super) fn canonical_root_bytes_for_scheme(
    scheme_id: CommitmentSchemeId,
    fill_byte: u8,
) -> [u8; MERKLE_ROOT_BYTE_LENGTH] {
    let non_zero = if fill_byte == 0 {
        DEFAULT_ROOT_FILL_BYTE
    } else {
        fill_byte
    };
    match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [non_zero; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            bytes[..32].fill(non_zero);
            bytes
        }
    }
}

pub(super) fn canonical_root_for_scheme(
    scheme_id: CommitmentSchemeId,
    fill_byte: u8,
) -> MerkleRoot {
    MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id,
        bytes: canonical_root_bytes_for_scheme(scheme_id, fill_byte),
    })
    .expect("canonical non-zero scheme root bytes satisfy MerkleRoot invariants")
}

/// Optional field overrides for [`build_leaf_geometry_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LeafGeometryParamsOverrides {
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `leaf_index`.
    pub leaf_index: Option<u64>,
}

/// Builds a valid [`LeafGeometryParams`] instance with documented defaults.
pub fn build_leaf_geometry_params(overrides: LeafGeometryParamsOverrides) -> LeafGeometryParams {
    LeafGeometryParams {
        total_byte_length: overrides.total_byte_length.unwrap_or(16_384),
        leaf_index: overrides.leaf_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_slice_geometry_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SliceGeometryParamsOverrides {
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `first_leaf_index`.
    pub first_leaf_index: Option<u64>,
    /// Optional replacement `last_leaf_index`.
    pub last_leaf_index: Option<u64>,
}

/// Builds a valid [`SliceGeometryParams`] instance with documented defaults.
pub fn build_slice_geometry_params(overrides: SliceGeometryParamsOverrides) -> SliceGeometryParams {
    let first_leaf_index = overrides.first_leaf_index.unwrap_or(0);
    SliceGeometryParams {
        total_byte_length: overrides.total_byte_length.unwrap_or(16_384),
        first_leaf_index,
        last_leaf_index: overrides.last_leaf_index.unwrap_or(first_leaf_index),
    }
}

/// Optional field overrides for [`build_merkle_root_constructor_params`] and [`build_merkle_root`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleRootConstructorParamsOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `64`-byte root buffer.
    pub bytes: Option<[u8; MERKLE_ROOT_BYTE_LENGTH]>,
}

/// Builds a valid [`MerkleRootConstructorParams`] with scheme-consistent canonical non-zero root defaults.
pub fn build_merkle_root_constructor_params(
    overrides: MerkleRootConstructorParamsOverrides,
) -> MerkleRootConstructorParams {
    let scheme_id = overrides
        .scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let bytes = overrides
        .bytes
        .unwrap_or_else(|| canonical_root_bytes_for_scheme(scheme_id, DEFAULT_ROOT_FILL_BYTE));
    MerkleRootConstructorParams { scheme_id, bytes }
}

/// Builds a valid real [`MerkleRoot`] instance via [`MerkleRoot::try_new`].
pub fn build_merkle_root(overrides: MerkleRootConstructorParamsOverrides) -> MerkleRoot {
    MerkleRoot::try_new(build_merkle_root_constructor_params(overrides))
        .expect("built MerkleRootConstructorParams satisfy MerkleRoot invariants")
}

/// Optional field overrides for [`build_ct_merkle_512_root_constructor_params`] and [`build_ct_merkle_512_root`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CtMerkle512RootConstructorParamsOverrides {
    /// Optional replacement `64`-byte `CT-MERKLE-512-4K-V1` root buffer.
    pub bytes: Option<[u8; MERKLE_ROOT_BYTE_LENGTH]>,
}

/// Builds a valid [`CtMerkle512RootConstructorParams`] with canonical non-zero `CT-MERKLE-512-4K-V1` root defaults.
pub fn build_ct_merkle_512_root_constructor_params(
    overrides: CtMerkle512RootConstructorParamsOverrides,
) -> CtMerkle512RootConstructorParams {
    let bytes = overrides.bytes.unwrap_or_else(|| {
        canonical_root_bytes_for_scheme(
            CommitmentSchemeId::CtMerkle512_4kV1,
            DEFAULT_ROOT_FILL_BYTE,
        )
    });
    CtMerkle512RootConstructorParams { bytes }
}

/// Builds a valid real [`CtMerkle512Root`] instance via [`CtMerkle512Root::try_new`].
pub fn build_ct_merkle_512_root(
    overrides: CtMerkle512RootConstructorParamsOverrides,
) -> CtMerkle512Root {
    CtMerkle512Root::try_new(build_ct_merkle_512_root_constructor_params(overrides))
        .expect("built CtMerkle512RootConstructorParams satisfy CtMerkle512Root invariants")
}

/// Optional field overrides for [`build_merkle_root_from_field_value_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleRootFromFieldValueParamsOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
}

/// Builds [`MerkleRootFromFieldValueParams`] taking borrowed `field_value` ahead of `overrides`.
pub fn build_merkle_root_from_field_value_params<'a>(
    field_value: &'a FieldValue,
    overrides: MerkleRootFromFieldValueParamsOverrides,
) -> MerkleRootFromFieldValueParams<'a> {
    MerkleRootFromFieldValueParams {
        scheme_id: overrides
            .scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        field_value,
    }
}

/// Optional field overrides for [`build_plaintext_root_commitment_constructor_params`] and
/// [`build_plaintext_root_commitment`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlaintextRootCommitmentConstructorParamsOverrides {
    /// Optional replacement [`PlaintextRootDisclosureMode`].
    pub disclosure_mode: Option<PlaintextRootDisclosureMode>,
    /// Optional replacement deployment [`CommitmentSchemeId`].
    pub deployment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `64`-byte root buffer.
    pub root_bytes: Option<[u8; MERKLE_ROOT_BYTE_LENGTH]>,
}

/// Builds a valid [`PlaintextRootCommitmentConstructorParams`] with disclosure-mode-aware defaults.
pub fn build_plaintext_root_commitment_constructor_params(
    overrides: PlaintextRootCommitmentConstructorParamsOverrides,
) -> PlaintextRootCommitmentConstructorParams {
    let disclosure_mode = overrides
        .disclosure_mode
        .unwrap_or(PlaintextRootDisclosureMode::Public);
    let deployment_scheme_id = overrides
        .deployment_scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let root_bytes = overrides
        .root_bytes
        .unwrap_or_else(|| match disclosure_mode {
            PlaintextRootDisclosureMode::Public => canonical_root_bytes_for_scheme(
                CommitmentSchemeId::CtMerkle512_4kV1,
                DEFAULT_ROOT_FILL_BYTE,
            ),
            PlaintextRootDisclosureMode::Keyed => {
                canonical_root_bytes_for_scheme(deployment_scheme_id, DEFAULT_ROOT_FILL_BYTE)
            }
            PlaintextRootDisclosureMode::Absent => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
        });
    PlaintextRootCommitmentConstructorParams {
        disclosure_mode,
        deployment_scheme_id,
        root_bytes,
    }
}

/// Builds a valid real [`PlaintextRootCommitment`] instance via [`PlaintextRootCommitment::try_new`].
pub fn build_plaintext_root_commitment(
    overrides: PlaintextRootCommitmentConstructorParamsOverrides,
) -> PlaintextRootCommitment {
    PlaintextRootCommitment::try_new(build_plaintext_root_commitment_constructor_params(
        overrides,
    ))
    .expect("built PlaintextRootCommitmentConstructorParams satisfy Option C1 invariants")
}

pub(super) fn default_root_view_for_form(form: MerkleRootForm, fill_byte: u8) -> MerkleRootView {
    match form {
        MerkleRootForm::PlaintextPublic { .. } => MerkleRootView::PlaintextPublic {
            root: canonical_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, fill_byte),
        },
        MerkleRootForm::PlaintextKeyed { scheme_id, .. } => MerkleRootView::PlaintextKeyed {
            scheme_id,
            root: canonical_root_for_scheme(scheme_id, fill_byte),
        },
        MerkleRootForm::PlaintextAbsent { .. } => MerkleRootView::PlaintextAbsent,
        MerkleRootForm::Ciphertext { scheme_id, .. } => MerkleRootView::Ciphertext {
            scheme_id,
            root: canonical_root_for_scheme(scheme_id, fill_byte),
        },
        MerkleRootForm::Sidecar { scheme_id, .. } => MerkleRootView::Sidecar {
            scheme_id,
            root: canonical_root_for_scheme(scheme_id, fill_byte),
        },
        MerkleRootForm::ClaimSet { .. } => MerkleRootView::ClaimSet {
            root: canonical_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, fill_byte),
        },
    }
}

/// Optional field overrides for [`build_merkle_root_product_constructor_params`] and [`build_merkle_root_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleRootProductConstructorParamsOverrides {
    /// Optional replacement [`MerkleRootForm`].
    pub form: Option<MerkleRootForm>,
    /// Optional replacement [`MerkleRootView`].
    pub view: Option<MerkleRootView>,
}

/// Builds a valid [`MerkleRootProductConstructorParams`] matching `form`.
pub fn build_merkle_root_product_constructor_params(
    overrides: MerkleRootProductConstructorParamsOverrides,
) -> MerkleRootProductConstructorParams {
    let form = overrides.form.unwrap_or(MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    });
    let view = overrides
        .view
        .unwrap_or_else(|| default_root_view_for_form(form, DEFAULT_ROOT_FILL_BYTE));
    MerkleRootProductConstructorParams { form, view }
}

/// Builds a valid real [`MerkleRootProduct`] instance via [`MerkleRootProduct::try_new`].
pub fn build_merkle_root_product(
    overrides: MerkleRootProductConstructorParamsOverrides,
) -> MerkleRootProduct {
    MerkleRootProduct::try_new(build_merkle_root_product_constructor_params(overrides))
        .expect("built MerkleRootProductConstructorParams satisfy MerkleRootProduct invariants")
}

/// Optional field overrides for [`build_decode_merkle_root_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMerkleRootParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<MerkleRootForm>,
}

/// Builds [`DecodeMerkleRootParams`] with documented defaults.
pub fn build_decode_merkle_root_params(
    overrides: DecodeMerkleRootParamsOverrides,
) -> DecodeMerkleRootParams {
    DecodeMerkleRootParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
    }
}

/// Optional field overrides for [`build_decode_merkle_root_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMerkleRootSuccessReturnOverrides {
    /// Optional replacement [`MerkleRootView`].
    pub view: Option<MerkleRootView>,
}

/// Builds [`DecodeMerkleRootSuccessReturn`] with documented defaults.
pub fn build_decode_merkle_root_success_return(
    overrides: DecodeMerkleRootSuccessReturnOverrides,
) -> DecodeMerkleRootSuccessReturn {
    DecodeMerkleRootSuccessReturn {
        view: overrides.view.unwrap_or_else(|| {
            default_root_view_for_form(
                MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                DEFAULT_ROOT_FILL_BYTE,
            )
        }),
    }
}

pub(super) fn build_verification_secret_wrapper_with_bytes(
    key_bytes: [u8; VERIFICATION_SECRET_BYTE_LENGTH],
) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
        }),
        secret_bytes: Some(key_bytes.to_vec()),
    })
}

/// Optional field overrides for [`build_merkle_verification_secret_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleVerificationSecretFormOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement [`MerkleCodecKind`].
    pub codec_kind: Option<MerkleCodecKind>,
}

/// Builds a valid [`MerkleVerificationSecretForm`] with documented defaults.
pub fn build_merkle_verification_secret_form(
    overrides: MerkleVerificationSecretFormOverrides,
) -> MerkleVerificationSecretForm {
    MerkleVerificationSecretForm {
        scheme_id: overrides
            .scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        codec_kind: overrides.codec_kind.unwrap_or(MerkleCodecKind::FieldFrame),
    }
}

/// Optional field overrides for [`build_merkle_verification_secret_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleVerificationSecretViewOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `32`-byte `VerificationSecret` [`SecretWrapper`].
    pub verification_secret: Option<SecretWrapper>,
}

/// Builds a valid [`MerkleVerificationSecretView`] carrying a non-zero `32`-byte `VerificationSecret` wrapper.
pub fn build_merkle_verification_secret_view(
    overrides: MerkleVerificationSecretViewOverrides,
) -> MerkleVerificationSecretView {
    MerkleVerificationSecretView {
        scheme_id: overrides
            .scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        verification_secret: overrides.verification_secret.unwrap_or_else(|| {
            build_verification_secret_wrapper_with_bytes(
                [DEFAULT_SECRET_KEY_FILL_BYTE; VERIFICATION_SECRET_BYTE_LENGTH],
            )
        }),
    }
}

/// Optional field overrides for [`build_merkle_verification_secret_product_constructor_params`] and
/// [`build_merkle_verification_secret_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleVerificationSecretProductConstructorParamsOverrides {
    /// Optional replacement [`MerkleVerificationSecretForm`].
    pub form: Option<MerkleVerificationSecretForm>,
    /// Optional replacement [`MerkleVerificationSecretView`].
    pub view: Option<MerkleVerificationSecretView>,
}

/// Builds a valid [`MerkleVerificationSecretProductConstructorParams`] matching `form`.
pub fn build_merkle_verification_secret_product_constructor_params(
    overrides: MerkleVerificationSecretProductConstructorParamsOverrides,
) -> MerkleVerificationSecretProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_merkle_verification_secret_form(Default::default()));
    let view = overrides.view.unwrap_or_else(|| {
        build_merkle_verification_secret_view(MerkleVerificationSecretViewOverrides {
            scheme_id: Some(form.scheme_id),
            verification_secret: None,
        })
    });
    MerkleVerificationSecretProductConstructorParams { form, view }
}

/// Builds a valid real [`MerkleVerificationSecretProduct`] via [`MerkleVerificationSecretProduct::try_new`].
pub fn build_merkle_verification_secret_product(
    overrides: MerkleVerificationSecretProductConstructorParamsOverrides,
) -> MerkleVerificationSecretProduct {
    MerkleVerificationSecretProduct::try_new(
        build_merkle_verification_secret_product_constructor_params(overrides),
    )
    .expect(
        "built MerkleVerificationSecretProductConstructorParams satisfy secret product invariants",
    )
}

/// Optional field overrides for [`build_decode_merkle_verification_secret_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMerkleVerificationSecretParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<MerkleVerificationSecretForm>,
}

/// Builds [`DecodeMerkleVerificationSecretParams`] with documented defaults.
pub fn build_decode_merkle_verification_secret_params(
    overrides: DecodeMerkleVerificationSecretParamsOverrides,
) -> DecodeMerkleVerificationSecretParams {
    DecodeMerkleVerificationSecretParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_merkle_verification_secret_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_merkle_verification_secret_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeMerkleVerificationSecretSuccessReturnOverrides {
    /// Optional replacement [`MerkleVerificationSecretView`].
    pub view: Option<MerkleVerificationSecretView>,
}

/// Builds [`DecodeMerkleVerificationSecretSuccessReturn`] with documented defaults.
pub fn build_decode_merkle_verification_secret_success_return(
    overrides: DecodeMerkleVerificationSecretSuccessReturnOverrides,
) -> DecodeMerkleVerificationSecretSuccessReturn {
    DecodeMerkleVerificationSecretSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_merkle_verification_secret_view(Default::default())),
    }
}
