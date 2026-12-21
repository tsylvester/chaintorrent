//! `KMAC256` fingerprinting, custody-byte derivation, deterministic emitted swarm-locator synthesis, and `MerkleRootProduct` encoding helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestParams, SecretWrapper};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind, MerkleRoot, MerkleRootForm,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MAGNET_BTIH_PREFIX, MerkleStreamLocatorView,
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorScope, SwarmLocatorTargetView,
    SwarmLocatorView,
};

use crate::declaration::{SeedHostObjectRole, SeedHostOperationKind};
use crate::error::SeedHostBoundaryError;

use super::interface::{
    SUBSTITUTE_FINGERPRINT_KEY_CUSTOMIZATION, SUBSTITUTE_NONCE_CUSTODY_CUSTOMIZATION,
    SUBSTITUTE_OUTCOME_SLOT_CUSTOMIZATION,
};

pub(super) fn encode_lowercase_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F_u8);
        out.push(char::from(HEX[hi]));
        out.push(char::from(HEX[lo]));
    }
    out
}

pub(super) fn format_stage_id(stage_key: &StageIdempotencyKey) -> String {
    format!(
        "{}:{}",
        stage_key.scope_kind().name(),
        encode_lowercase_hex(stage_key.stage_identity_digest())
    )
}

pub(super) fn decode_merkle_root_product(
    product: &MerkleRootProduct,
) -> Result<MerkleRoot, SeedHostBoundaryError> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: product.form(),
        })
        .map_err(SeedHostBoundaryError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::ClaimSet { root } => Ok(root),
        MerkleRootView::PlaintextAbsent => Err(SeedHostBoundaryError::Declaration(
            crate::declaration::SeedHostDeclarationError::ForbiddenMerkleObjectRole {
                role: product.form().role(),
            },
        )),
    }
}

pub(super) fn derive_fingerprint_key(
    digest_secret: &SecretWrapper,
) -> Result<KeyedDigest, SeedHostBoundaryError> {
    digest_secret
        .keyed_digest(KeyedDigestParams {
            digest_key: SUBSTITUTE_FINGERPRINT_KEY_CUSTOMIZATION,
            customization: SUBSTITUTE_FINGERPRINT_KEY_CUSTOMIZATION,
            context: b"seed-host-substitute-fingerprint-key",
        })
        .map_err(SeedHostBoundaryError::SecretWrapper)
}

pub(super) fn derive_deterministic_bytes(
    digest_secret: &SecretWrapper,
    customization: &[u8],
    context: &[u8],
    target_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_len);
    let mut counter = 0_u64;
    while out.len() < target_len {
        let mut block_ctx = Vec::with_capacity(context.len().saturating_add(8_usize));
        block_ctx.extend_from_slice(context);
        block_ctx.extend_from_slice(&counter.to_le_bytes());
        let block = digest_secret
            .keyed_digest(KeyedDigestParams {
                digest_key: customization,
                customization,
                context: &block_ctx,
            })
            .map(|d| d.bytes)
            .unwrap_or([0x5A_u8; 64]);
        let remaining = target_len.saturating_sub(out.len());
        let take = remaining.min(block.len());
        out.extend_from_slice(&block[..take]);
        counter = counter.saturating_add(1_u64);
    }
    out
}

pub(super) fn derive_custody_bytes_for_ticket(
    digest_secret: &SecretWrapper,
    stage_key: &StageIdempotencyKey,
    ticket_digest: &KeyedDigest,
    target_len: usize,
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(128_usize);
    ctx.extend_from_slice(stage_key.correlation_id());
    ctx.extend_from_slice(stage_key.stage_identity_digest());
    ctx.extend_from_slice(&ticket_digest.bytes);
    let mut bytes = derive_deterministic_bytes(
        digest_secret,
        SUBSTITUTE_NONCE_CUSTODY_CUSTOMIZATION,
        &ctx,
        target_len,
    );
    if !bytes.is_empty() && bytes.iter().all(|&b| b == 0_u8) {
        bytes[0] = 1_u8;
    }
    bytes
}

pub(super) fn synthesize_emitted_locator(
    digest_secret: &SecretWrapper,
    form: SwarmLocatorForm,
    object_role: SeedHostObjectRole,
    root: MerkleRoot,
    deployment_id: Option<&DeploymentId>,
    parameter_set_digest: Option<&ParameterSetDigest>,
) -> Result<SwarmLocatorProduct, SeedHostBoundaryError> {
    let target = match form.scope() {
        SwarmLocatorScope::RootOnly => SwarmLocatorTargetView::RootOnly { object_root: root },
        SwarmLocatorScope::DeploymentCiphertext => match deployment_id {
            Some(dep) => SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: dep.clone(),
                object_root: root,
            },
            None => SwarmLocatorTargetView::RootOnly { object_root: root },
        },
        SwarmLocatorScope::DeploymentSidecar => match (deployment_id, parameter_set_digest) {
            (Some(dep), Some(psd)) => SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: dep.clone(),
                parameter_set_digest: psd.clone(),
                object_root: root,
            },
            (Some(_), None) | (None, Some(_)) | (None, None) => {
                SwarmLocatorTargetView::RootOnly { object_root: root }
            }
        },
    };

    let addressing = match form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => {
            let mut ctx = Vec::with_capacity(72_usize);
            ctx.push(object_role.wire_code());
            ctx.push(form.scheme_id().wire_code());
            ctx.extend_from_slice(root.as_bytes());
            let mut raw = derive_deterministic_bytes(
                digest_secret,
                SUBSTITUTE_FINGERPRINT_KEY_CUSTOMIZATION,
                &ctx,
                BTIH_V1_BYTE_LENGTH,
            );
            if raw.iter().all(|&b| b == 0_u8) {
                raw[0] = 1_u8;
            }
            let mut btih = [0_u8; BTIH_V1_BYTE_LENGTH];
            btih.copy_from_slice(&raw[..BTIH_V1_BYTE_LENGTH]);
            let magnet_uri = format!("{MAGNET_BTIH_PREFIX}{}", encode_lowercase_hex(&btih));
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView { btih, magnet_uri })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            })
        }
    };

    let aligned_form = match (form.locator_kind(), target.scope()) {
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::RootOnly) => {
            SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id: form.scheme_id(),
                codec_kind: form.codec_kind(),
            }
        }
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentCiphertext) => {
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: form.scheme_id(),
                codec_kind: form.codec_kind(),
            }
        }
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentSidecar) => {
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: form.scheme_id(),
                codec_kind: form.codec_kind(),
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::RootOnly) => {
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: form.scheme_id(),
                codec_kind: form.codec_kind(),
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentCiphertext) => {
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: form.scheme_id(),
                codec_kind: form.codec_kind(),
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentSidecar) => {
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: form.scheme_id(),
                codec_kind: form.codec_kind(),
            }
        }
    };

    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: aligned_form,
        view: SwarmLocatorView { target, addressing },
    })
    .map_err(SeedHostBoundaryError::SwarmLocators)
}

pub(super) fn encode_root_product(
    object_role: SeedHostObjectRole,
    scheme_id: CommitmentSchemeId,
    codec_kind: MerkleCodecKind,
    root: MerkleRoot,
) -> Result<MerkleRootProduct, SeedHostBoundaryError> {
    let (form, view) = match object_role {
        SeedHostObjectRole::Ciphertext => (
            MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
            MerkleRootView::Ciphertext { scheme_id, root },
        ),
        SeedHostObjectRole::Sidecar => (
            MerkleRootForm::Sidecar {
                scheme_id,
                codec_kind,
            },
            MerkleRootView::Sidecar { scheme_id, root },
        ),
    };
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams { form, view })
        .map_err(SeedHostBoundaryError::MerkleCommitment)
}

pub(super) fn compute_settled_output_digest(
    digest_secret: &SecretWrapper,
    stage_key: &StageIdempotencyKey,
    operation: SeedHostOperationKind,
    total_held_bytes: u64,
) -> Result<KeyedDigest, SeedHostBoundaryError> {
    let mut ctx = Vec::with_capacity(112_usize);
    ctx.push(operation.wire_code());
    ctx.extend_from_slice(&total_held_bytes.to_le_bytes());
    ctx.extend_from_slice(stage_key.correlation_id());
    ctx.extend_from_slice(stage_key.stage_identity_digest());
    let fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
        digest_key: digest_secret.expose_secret_bytes(),
        customization: SUBSTITUTE_OUTCOME_SLOT_CUSTOMIZATION,
        public_input_bytes: &ctx,
        secret_digests: &[],
    })
    .map_err(SeedHostBoundaryError::IdempotencyPrimitive)?;
    Ok(KeyedDigest {
        bytes: *fp.as_bytes(),
    })
}
