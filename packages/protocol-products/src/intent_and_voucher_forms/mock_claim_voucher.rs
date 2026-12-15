//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for `CT-CLAIM-VOUCHER-V1` claim-voucher views, products, receipt parameters, and commit errors.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseScope, SingleUseWrapper, SingleUseWrapperError,
};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};
use crate::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::identifiers::signature_byte_bounds_for_scheme;
use super::interface::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, ED25519_SIGNATURE_BYTES, VoucherNonce,
};
use super::interface_error::IntentAndVoucherFormsError;
use super::interface_products::{
    BaseDualSignedClaimVoucherView, ClaimVoucherCommitError, ClaimVoucherConstructorParams,
    ClaimVoucherProduct, ClaimVoucherReceiptParams, ClaimVoucherView, PqClaimVoucherView,
};
use super::mock::{
    DEFAULT_CHAIN_ID, DEFAULT_EXPIRES_AT_UNIX_SECONDS, VoucherNonceConstructorParamsOverrides,
    build_voucher_nonce,
};

const DEFAULT_ISSUED_AT_UNIX_SECONDS: u64 = 1_900_000_000;

/// Optional field overrides for [`build_base_dual_signed_claim_voucher_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseDualSignedClaimVoucherViewOverrides {
    /// Optional replacement `chain_id`.
    pub chain_id: Option<u64>,
    /// Optional replacement `20`-byte `registry_contract`.
    pub registry_contract: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement [`VoucherNonce`].
    pub voucher_nonce: Option<VoucherNonce>,
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `20`-byte `claimant_identity`.
    pub claimant_identity: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `64`-byte `claimant_pq_commitment`.
    pub claimant_pq_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `claimant_param_set_digest`.
    pub claimant_param_set_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`ClaimProofClassIdentifier`].
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement `CtMerkle512_4kV1` [`MerkleRoot`].
    pub claim_set_root: Option<MerkleRoot>,
    /// Optional replacement `issued_at_unix_seconds`.
    pub issued_at_unix_seconds: Option<u64>,
    /// Optional replacement `expires_at_unix_seconds`.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement `pq_verifier_scheme`.
    pub pq_verifier_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte `pq_verifier_key_commitment`.
    pub pq_verifier_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `mldsa87_signature`.
    pub mldsa87_signature: Option<Vec<u8>>,
    /// Optional replacement `64`-byte `classical_verifier_key_id`.
    pub classical_verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `classical_verifier_scheme`.
    pub classical_verifier_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte `classical_verifier_key_commitment`.
    pub classical_verifier_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `classical_signature`.
    pub classical_signature: Option<Vec<u8>>,
}

/// Builds a valid [`BaseDualSignedClaimVoucherView`] with distinct PQ `ML-DSA-87` and classical `Ed25519` verifier commitments.
pub fn build_base_dual_signed_claim_voucher_view(
    overrides: BaseDualSignedClaimVoucherViewOverrides,
) -> BaseDualSignedClaimVoucherView {
    let classical_verifier_scheme = overrides
        .classical_verifier_scheme
        .unwrap_or(SignatureSchemeId::Ed25519);
    let classical_sig_len = if classical_verifier_scheme == SignatureSchemeId::Ed25519 {
        ED25519_SIGNATURE_BYTES
    } else {
        signature_byte_bounds_for_scheme(classical_verifier_scheme).min_bytes
    };
    BaseDualSignedClaimVoucherView {
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_CHAIN_ID),
        registry_contract: overrides
            .registry_contract
            .unwrap_or([0x71_u8; EVM_PRINCIPAL_ID_BYTES]),
        voucher_nonce: overrides.voucher_nonce.unwrap_or_else(|| {
            build_voucher_nonce(VoucherNonceConstructorParamsOverrides::default())
        }),
        verifier_key_id: overrides
            .verifier_key_id
            .unwrap_or([0x72_u8; BYTES64_IDENTIFIER_BYTES]),
        claimant_identity: overrides
            .claimant_identity
            .unwrap_or([0x73_u8; EVM_PRINCIPAL_ID_BYTES]),
        claimant_pq_commitment: overrides
            .claimant_pq_commitment
            .unwrap_or([0x74_u8; BYTES64_IDENTIFIER_BYTES]),
        claimant_param_set_digest: overrides
            .claimant_param_set_digest
            .unwrap_or([0x75_u8; BYTES64_IDENTIFIER_BYTES]),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: None,
            })
        }),
        issued_at_unix_seconds: overrides
            .issued_at_unix_seconds
            .unwrap_or(DEFAULT_ISSUED_AT_UNIX_SECONDS),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        pq_verifier_scheme: overrides
            .pq_verifier_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        pq_verifier_key_commitment: overrides
            .pq_verifier_key_commitment
            .unwrap_or([0x76_u8; BYTES64_IDENTIFIER_BYTES]),
        mldsa87_signature: overrides
            .mldsa87_signature
            .unwrap_or_else(|| vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES]),
        classical_verifier_key_id: overrides
            .classical_verifier_key_id
            .unwrap_or([0x78_u8; BYTES64_IDENTIFIER_BYTES]),
        classical_verifier_scheme,
        classical_verifier_key_commitment: overrides
            .classical_verifier_key_commitment
            .unwrap_or([0x79_u8; BYTES64_IDENTIFIER_BYTES]),
        classical_signature: overrides
            .classical_signature
            .unwrap_or_else(|| vec![0x7A_u8; classical_sig_len]),
    }
}

/// Optional field overrides for [`build_pq_claim_voucher_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqClaimVoucherViewOverrides {
    /// Optional replacement `chain_id`.
    pub chain_id: Option<u64>,
    /// Optional replacement `64`-byte `registry_contract`.
    pub registry_contract: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`VoucherNonce`].
    pub voucher_nonce: Option<VoucherNonce>,
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `claimant_identity`.
    pub claimant_identity: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `claimant_pq_commitment`.
    pub claimant_pq_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `claimant_param_set_digest`.
    pub claimant_param_set_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`ClaimProofClassIdentifier`].
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement `CtMerkle512_4kV1` [`MerkleRoot`].
    pub claim_set_root: Option<MerkleRoot>,
    /// Optional replacement `issued_at_unix_seconds`.
    pub issued_at_unix_seconds: Option<u64>,
    /// Optional replacement `expires_at_unix_seconds`.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement `pq_verifier_scheme`.
    pub pq_verifier_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte `pq_verifier_key_commitment`.
    pub pq_verifier_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `mldsa87_signature`.
    pub mldsa87_signature: Option<Vec<u8>>,
}

/// Builds a valid [`PqClaimVoucherView`] with pure `ML-DSA-87` attestation defaults.
pub fn build_pq_claim_voucher_view(overrides: PqClaimVoucherViewOverrides) -> PqClaimVoucherView {
    PqClaimVoucherView {
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_CHAIN_ID),
        registry_contract: overrides
            .registry_contract
            .unwrap_or([0x81_u8; BYTES64_IDENTIFIER_BYTES]),
        voucher_nonce: overrides.voucher_nonce.unwrap_or_else(|| {
            build_voucher_nonce(VoucherNonceConstructorParamsOverrides::default())
        }),
        verifier_key_id: overrides
            .verifier_key_id
            .unwrap_or([0x82_u8; BYTES64_IDENTIFIER_BYTES]),
        claimant_identity: overrides
            .claimant_identity
            .unwrap_or([0x83_u8; BYTES64_IDENTIFIER_BYTES]),
        claimant_pq_commitment: overrides
            .claimant_pq_commitment
            .unwrap_or([0x84_u8; BYTES64_IDENTIFIER_BYTES]),
        claimant_param_set_digest: overrides
            .claimant_param_set_digest
            .unwrap_or([0x85_u8; BYTES64_IDENTIFIER_BYTES]),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: None,
            })
        }),
        issued_at_unix_seconds: overrides
            .issued_at_unix_seconds
            .unwrap_or(DEFAULT_ISSUED_AT_UNIX_SECONDS),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        pq_verifier_scheme: overrides
            .pq_verifier_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        pq_verifier_key_commitment: overrides
            .pq_verifier_key_commitment
            .unwrap_or([0x86_u8; BYTES64_IDENTIFIER_BYTES]),
        mldsa87_signature: overrides
            .mldsa87_signature
            .unwrap_or_else(|| vec![0x87_u8; ML_DSA_87_SIGNATURE_BYTES]),
    }
}

/// Optional field overrides for [`build_claim_voucher_constructor_params`] and [`build_claim_voucher_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimVoucherConstructorParamsOverrides {
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub form_descriptor: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement [`ClaimVoucherView`].
    pub view: Option<ClaimVoucherView>,
}

/// Builds a valid [`ClaimVoucherConstructorParams`] aligning the default view with `form_descriptor`.
pub fn build_claim_voucher_constructor_params(
    overrides: ClaimVoucherConstructorParamsOverrides,
) -> ClaimVoucherConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .or_else(|| {
            overrides
                .view
                .as_ref()
                .map(ClaimVoucherView::form_descriptor)
        })
        .unwrap_or(ClaimVoucherFormDescriptor::BaseDualSigned);
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        ClaimVoucherFormDescriptor::BaseDualSigned => {
            ClaimVoucherView::BaseDualSigned(build_base_dual_signed_claim_voucher_view(
                BaseDualSignedClaimVoucherViewOverrides::default(),
            ))
        }
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => ClaimVoucherView::PqPureMlDsa87(
            build_pq_claim_voucher_view(PqClaimVoucherViewOverrides::default()),
        ),
    });
    ClaimVoucherConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid real move-only [`ClaimVoucherProduct`] via [`ClaimVoucherProduct::try_new`].
pub fn build_claim_voucher_product(
    overrides: ClaimVoucherConstructorParamsOverrides,
) -> ClaimVoucherProduct {
    ClaimVoucherProduct::try_new(build_claim_voucher_constructor_params(overrides))
        .expect("built ClaimVoucherConstructorParams satisfy ClaimVoucherProduct::try_new")
}

/// Optional field overrides for [`build_claim_voucher_product_from_custody`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVoucherProductOverrides {
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub form_descriptor: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement move-only [`SingleUseWrapper`] custody.
    pub custody: Option<SingleUseWrapper>,
}

/// Builds a [`ClaimVoucherProduct`] directly from `form_descriptor` and `custody` overrides (defaulting to a valid built `BaseDualSigned` product when `custody` is omitted).
pub fn build_claim_voucher_product_from_custody(
    overrides: ClaimVoucherProductOverrides,
) -> ClaimVoucherProduct {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(ClaimVoucherFormDescriptor::BaseDualSigned);
    match overrides.custody {
        Some(custody) => ClaimVoucherProduct {
            form_descriptor,
            custody,
        },
        None => build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        }),
    }
}

/// Optional field overrides for [`build_claim_voucher_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVoucherReceiptParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<ClaimVoucherFormDescriptor>,
}

/// Builds [`ClaimVoucherReceiptParams`] defaulting to [`ClaimVoucherFormDescriptor::BaseDualSigned`].
pub fn build_claim_voucher_receipt_params(
    overrides: ClaimVoucherReceiptParamsOverrides,
) -> ClaimVoucherReceiptParams {
    ClaimVoucherReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ClaimVoucherFormDescriptor::BaseDualSigned),
    }
}

/// Optional field overrides for [`build_claim_voucher_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVoucherCommitErrorOverrides {
    /// Optional replacement [`IntentAndVoucherFormsError`] reason.
    pub reason: Option<IntentAndVoucherFormsError>,
    /// Optional replacement unconsumed move-only [`ClaimVoucherProduct`].
    pub unconsumed: Option<ClaimVoucherProduct>,
}

/// Builds a valid move-only [`ClaimVoucherCommitError`] pairing an unscoped grant-emission refusal with an unconsumed [`ClaimVoucherProduct`].
pub fn build_claim_voucher_commit_error(
    overrides: ClaimVoucherCommitErrorOverrides,
) -> ClaimVoucherCommitError {
    ClaimVoucherCommitError {
        reason: overrides
            .reason
            .unwrap_or(IntentAndVoucherFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                },
            )),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default())
        })),
    }
}
