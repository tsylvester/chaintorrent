//! Reusable `test-support` builders for output single-family boundary products (`HashingVerifiedBytesProduct`,
//! `HashingCustodyAuditOutcomeProduct`, `HashingBytes64DigestProduct`, `HashingXofOutputProduct`, and
//! `HashingSecretXofOutputProduct`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, LeafGeometryParams, MerkleRoot,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    DecodeHashingCustodyAuditOutcomeParams, DecodeHashingCustodyAuditOutcomeSuccessReturn,
    DecodeHashingVerifiedBytesParams, DecodeHashingVerifiedBytesSuccessReturn,
    HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingCustodyAuditOutcomeProductConstructorParams, HashingCustodyAuditOutcomeView,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesView,
};
pub use super::mock_digest_and_xof::{
    DecodeHashingBytes64DigestParamsOverrides, DecodeHashingBytes64DigestSuccessReturnOverrides,
    DecodeHashingSecretXofOutputParamsOverrides,
    DecodeHashingSecretXofOutputSuccessReturnOverrides, DecodeHashingXofOutputParamsOverrides,
    DecodeHashingXofOutputSuccessReturnOverrides, HashingBytes64DigestFormOverrides,
    HashingBytes64DigestProductConstructorParamsOverrides, HashingBytes64DigestViewOverrides,
    HashingSecretXofOutputFormOverrides, HashingSecretXofOutputProductConstructorParamsOverrides,
    HashingSecretXofOutputViewOverrides, HashingXofOutputFormOverrides,
    HashingXofOutputProductConstructorParamsOverrides, HashingXofOutputViewOverrides,
    build_decode_hashing_bytes64_digest_params, build_decode_hashing_bytes64_digest_success_return,
    build_decode_hashing_secret_xof_output_params,
    build_decode_hashing_secret_xof_output_success_return, build_decode_hashing_xof_output_params,
    build_decode_hashing_xof_output_success_return, build_hashing_bytes64_digest_form,
    build_hashing_bytes64_digest_product, build_hashing_bytes64_digest_product_constructor_params,
    build_hashing_bytes64_digest_view, build_hashing_secret_xof_output_form,
    build_hashing_secret_xof_output_product,
    build_hashing_secret_xof_output_product_constructor_params,
    build_hashing_secret_xof_output_view, build_hashing_xof_output_form,
    build_hashing_xof_output_product, build_hashing_xof_output_product_constructor_params,
    build_hashing_xof_output_view,
};

const DEFAULT_VERIFIED_MAX_BYTES: u32 = 4_096;
const DEFAULT_VERIFIED_PAYLOAD: &[u8] = b"chaintorrent-verified-slice-bytes";
const DEFAULT_NONCE_FILL: u8 = 0x9E;

pub(super) fn canonical_root_for_scheme(scheme_id: CommitmentSchemeId) -> MerkleRoot {
    build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(scheme_id),
        bytes: None,
    })
}

pub(super) fn default_verified_view_for_form(
    form: HashingVerifiedBytesForm,
) -> HashingVerifiedBytesView {
    let max_len = usize::try_from(form.max_slice_bytes()).unwrap_or(0);
    let (total_byte_length, verified_bytes) = if max_len == 0 {
        (0_u64, Vec::new())
    } else {
        let len = DEFAULT_VERIFIED_PAYLOAD.len().min(max_len).max(1);
        let bytes = vec![0x42_u8; len];
        let total = u64::try_from(len).unwrap_or(1).max(4_096);
        (total, bytes)
    };
    match form {
        HashingVerifiedBytesForm::PlaintextPublic { .. } => {
            HashingVerifiedBytesView::PlaintextPublic {
                root: canonical_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1),
                total_byte_length,
                slice_start: 0,
                verified_bytes,
            }
        }
        HashingVerifiedBytesForm::PlaintextKeyed { scheme_id, .. } => {
            HashingVerifiedBytesView::PlaintextKeyed {
                scheme_id,
                root: canonical_root_for_scheme(scheme_id),
                total_byte_length,
                slice_start: 0,
                verified_bytes,
            }
        }
        HashingVerifiedBytesForm::Ciphertext { scheme_id, .. } => {
            HashingVerifiedBytesView::Ciphertext {
                scheme_id,
                root: canonical_root_for_scheme(scheme_id),
                total_byte_length,
                slice_start: 0,
                verified_bytes,
            }
        }
        HashingVerifiedBytesForm::Sidecar { scheme_id, .. } => HashingVerifiedBytesView::Sidecar {
            scheme_id,
            root: canonical_root_for_scheme(scheme_id),
            total_byte_length,
            slice_start: 0,
            verified_bytes,
        },
    }
}

/// Optional replacement override for [`build_hashing_verified_bytes_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingVerifiedBytesFormOverrides {
    /// Optional replacement [`HashingVerifiedBytesForm`].
    pub value: Option<HashingVerifiedBytesForm>,
}

/// Builds a valid [`HashingVerifiedBytesForm`] defaulting to `PlaintextPublic { max_slice_bytes: 4_096 }`.
pub fn build_hashing_verified_bytes_form(
    overrides: HashingVerifiedBytesFormOverrides,
) -> HashingVerifiedBytesForm {
    overrides
        .value
        .unwrap_or(HashingVerifiedBytesForm::PlaintextPublic {
            max_slice_bytes: DEFAULT_VERIFIED_MAX_BYTES,
        })
}

/// Optional replacement override for [`build_hashing_verified_bytes_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingVerifiedBytesViewOverrides {
    /// Optional replacement [`HashingVerifiedBytesView`].
    pub value: Option<HashingVerifiedBytesView>,
}

/// Builds a valid [`HashingVerifiedBytesView`] aligned with [`build_hashing_verified_bytes_form`].
pub fn build_hashing_verified_bytes_view(
    overrides: HashingVerifiedBytesViewOverrides,
) -> HashingVerifiedBytesView {
    overrides.value.unwrap_or_else(|| {
        default_verified_view_for_form(build_hashing_verified_bytes_form(Default::default()))
    })
}

/// Optional field overrides for [`build_hashing_verified_bytes_product_constructor_params`] and
/// [`build_hashing_verified_bytes_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingVerifiedBytesProductConstructorParamsOverrides {
    /// Optional replacement [`HashingVerifiedBytesForm`].
    pub form: Option<HashingVerifiedBytesForm>,
    /// Optional replacement [`HashingVerifiedBytesView`].
    pub view: Option<HashingVerifiedBytesView>,
}

/// Builds a valid [`HashingVerifiedBytesProductConstructorParams`] matching `form`.
pub fn build_hashing_verified_bytes_product_constructor_params(
    overrides: HashingVerifiedBytesProductConstructorParamsOverrides,
) -> HashingVerifiedBytesProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_hashing_verified_bytes_form(Default::default()));
    let view = overrides
        .view
        .unwrap_or_else(|| default_verified_view_for_form(form));
    HashingVerifiedBytesProductConstructorParams { form, view }
}

/// Builds a valid real [`HashingVerifiedBytesProduct`] via [`HashingVerifiedBytesProduct::try_new`].
pub fn build_hashing_verified_bytes_product(
    overrides: HashingVerifiedBytesProductConstructorParamsOverrides,
) -> HashingVerifiedBytesProduct {
    HashingVerifiedBytesProduct::try_new(build_hashing_verified_bytes_product_constructor_params(
        overrides,
    ))
    .expect(
        "built HashingVerifiedBytesProductConstructorParams satisfy verified-bytes product invariants",
    )
}

/// Optional field overrides for [`build_decode_hashing_verified_bytes_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingVerifiedBytesParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingVerifiedBytesForm>,
}

/// Builds [`DecodeHashingVerifiedBytesParams`] with documented defaults.
pub fn build_decode_hashing_verified_bytes_params(
    overrides: DecodeHashingVerifiedBytesParamsOverrides,
) -> DecodeHashingVerifiedBytesParams {
    DecodeHashingVerifiedBytesParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_verified_bytes_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_verified_bytes_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeHashingVerifiedBytesSuccessReturnOverrides {
    /// Optional replacement [`HashingVerifiedBytesView`].
    pub view: Option<HashingVerifiedBytesView>,
}

/// Builds [`DecodeHashingVerifiedBytesSuccessReturn`] with documented defaults.
pub fn build_decode_hashing_verified_bytes_success_return(
    overrides: DecodeHashingVerifiedBytesSuccessReturnOverrides,
) -> DecodeHashingVerifiedBytesSuccessReturn {
    DecodeHashingVerifiedBytesSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_hashing_verified_bytes_view(Default::default())),
    }
}

/// Optional field overrides for [`build_hashing_custody_audit_outcome_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingCustodyAuditOutcomeFormOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
}

/// Builds a valid [`HashingCustodyAuditOutcomeForm`] with documented defaults.
pub fn build_hashing_custody_audit_outcome_form(
    overrides: HashingCustodyAuditOutcomeFormOverrides,
) -> HashingCustodyAuditOutcomeForm {
    HashingCustodyAuditOutcomeForm {
        scheme_id: overrides
            .scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
    }
}

/// Optional field overrides for [`build_hashing_custody_audit_outcome_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingCustodyAuditOutcomeViewOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `32`-byte `challenge_nonce`.
    pub challenge_nonce: Option<[u8; CUSTODY_CHALLENGE_NONCE_BYTES]>,
    /// Optional replacement `target_root`.
    pub target_root: Option<MerkleRoot>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
    /// Optional replacement `challenged_leaf_index`.
    pub challenged_leaf_index: Option<u64>,
    /// Optional replacement `verified_leaf_byte_length`.
    pub verified_leaf_byte_length: Option<u32>,
}

/// Builds a valid [`HashingCustodyAuditOutcomeView`] with scheme-consistent leaf geometry defaults.
pub fn build_hashing_custody_audit_outcome_view(
    overrides: HashingCustodyAuditOutcomeViewOverrides,
) -> HashingCustodyAuditOutcomeView {
    let scheme_id = overrides
        .scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let challenge_nonce = overrides
        .challenge_nonce
        .unwrap_or([DEFAULT_NONCE_FILL; CUSTODY_CHALLENGE_NONCE_BYTES]);
    let target_root = overrides
        .target_root
        .unwrap_or_else(|| canonical_root_for_scheme(scheme_id));
    let total_byte_length = overrides.total_byte_length.unwrap_or(16_384);
    let challenged_leaf_index = overrides.challenged_leaf_index.unwrap_or(0);
    let verified_leaf_byte_length = overrides.verified_leaf_byte_length.unwrap_or_else(|| {
        scheme_id
            .expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length,
                leaf_index: challenged_leaf_index,
            })
            .unwrap_or(0)
    });
    HashingCustodyAuditOutcomeView {
        scheme_id,
        challenge_nonce,
        target_root,
        total_byte_length,
        challenged_leaf_index,
        verified_leaf_byte_length,
    }
}

/// Optional field overrides for [`build_hashing_custody_audit_outcome_product_constructor_params`] and
/// [`build_hashing_custody_audit_outcome_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingCustodyAuditOutcomeProductConstructorParamsOverrides {
    /// Optional replacement [`HashingCustodyAuditOutcomeForm`].
    pub form: Option<HashingCustodyAuditOutcomeForm>,
    /// Optional replacement [`HashingCustodyAuditOutcomeView`].
    pub view: Option<HashingCustodyAuditOutcomeView>,
}

/// Builds a valid [`HashingCustodyAuditOutcomeProductConstructorParams`] aligned with `form`.
pub fn build_hashing_custody_audit_outcome_product_constructor_params(
    overrides: HashingCustodyAuditOutcomeProductConstructorParamsOverrides,
) -> HashingCustodyAuditOutcomeProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_hashing_custody_audit_outcome_form(Default::default()));
    let view = overrides.view.unwrap_or_else(|| {
        build_hashing_custody_audit_outcome_view(HashingCustodyAuditOutcomeViewOverrides {
            scheme_id: Some(form.scheme_id),
            ..Default::default()
        })
    });
    HashingCustodyAuditOutcomeProductConstructorParams { form, view }
}

/// Builds a valid real [`HashingCustodyAuditOutcomeProduct`] via [`HashingCustodyAuditOutcomeProduct::try_new`].
pub fn build_hashing_custody_audit_outcome_product(
    overrides: HashingCustodyAuditOutcomeProductConstructorParamsOverrides,
) -> HashingCustodyAuditOutcomeProduct {
    HashingCustodyAuditOutcomeProduct::try_new(
        build_hashing_custody_audit_outcome_product_constructor_params(overrides),
    )
    .expect(
        "built HashingCustodyAuditOutcomeProductConstructorParams satisfy custody-outcome invariants",
    )
}

/// Optional field overrides for [`build_decode_hashing_custody_audit_outcome_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingCustodyAuditOutcomeParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingCustodyAuditOutcomeForm>,
}

/// Builds [`DecodeHashingCustodyAuditOutcomeParams`] with documented defaults.
pub fn build_decode_hashing_custody_audit_outcome_params(
    overrides: DecodeHashingCustodyAuditOutcomeParamsOverrides,
) -> DecodeHashingCustodyAuditOutcomeParams {
    DecodeHashingCustodyAuditOutcomeParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_custody_audit_outcome_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_custody_audit_outcome_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingCustodyAuditOutcomeSuccessReturnOverrides {
    /// Optional replacement [`HashingCustodyAuditOutcomeView`].
    pub view: Option<HashingCustodyAuditOutcomeView>,
}

/// Builds [`DecodeHashingCustodyAuditOutcomeSuccessReturn`] with documented defaults.
pub fn build_decode_hashing_custody_audit_outcome_success_return(
    overrides: DecodeHashingCustodyAuditOutcomeSuccessReturnOverrides,
) -> DecodeHashingCustodyAuditOutcomeSuccessReturn {
    DecodeHashingCustodyAuditOutcomeSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_hashing_custody_audit_outcome_view(Default::default())),
    }
}
