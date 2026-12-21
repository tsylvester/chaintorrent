//! Domain-separated `NIST SP 800-185` `KMAC256` runtime payload fingerprinting for [`super::CasInput`] using bounded sponge chunking over variable-length commitment buffers.

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, SecretWrapper,
};
use protocol_products::deployment_identity::ProductKeyedDigestParams;
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParams, DecodeMerkleRootParams, DecodeMerkleVerifiedSliceParams,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError, MerkleRootProduct, MerkleRootView,
};

use crate::declaration::{
    CasCommitProvenanceKind, CasPlanFingerprintParams, CasRootFormDescriptor,
};

use super::interface::{
    CAS_PORT_FINGERPRINT_FRAME_VERSION_V1, CAS_PORT_PAYLOAD_DIGEST_CUSTOMIZATION,
    CAS_PORT_SLICE_CHAIN_DIGEST_CUSTOMIZATION, CasCommitArtifactInput, CasCommitProvenanceInput,
    CasInput, CasInputFingerprintParams, CasInputFingerprintReturn, CasOperationInput,
    CasPortValidationError, CasProjectPinSlot, MAX_CAS_COMMIT_SLICE_COUNT,
    MAX_CAS_PORT_DIGEST_CHUNK_BYTES, MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES,
};

const STREAM_TAG_OUTBOARD_BYTES: u8 = 1;
const STREAM_TAG_SLICE_PROOF_BYTES: u8 = 2;
const STREAM_TAG_SLICE_PAYLOAD_BYTES: u8 = 3;
const STREAM_TAG_SLICE_LEADING_PREFIX: u8 = 4;
const STREAM_TAG_SLICE_TRAILING_SUFFIX: u8 = 5;
const STREAM_TAG_SLICE_RECORD_FOLD: u8 = 6;
const CHUNK_HEADER_BYTES: usize = 75;
const SLICE_FOLD_FRAME_BYTES: usize = 422;

struct DecodedPlaintextRoot {
    root_form: CasRootFormDescriptor,
    root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
}

fn checked_append_bytes(frame: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CasPortValidationError> {
    let _new_len = frame
        .len()
        .checked_add(bytes.len())
        .ok_or(CasPortValidationError::TranscriptLengthOverflow)?;
    frame.extend_from_slice(bytes);
    Ok(())
}

fn decode_plaintext_root(
    product: &MerkleRootProduct,
) -> Result<DecodedPlaintextRoot, CasPortValidationError> {
    let root_form = CasRootFormDescriptor::try_from_merkle_root_form(product.form())
        .map_err(CasPortValidationError::Declaration)?;
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: root_form.into_merkle_root_form(),
        })
        .map_err(CasPortValidationError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => Ok(DecodedPlaintextRoot {
            root_form,
            root_bytes: root.to_bytes(),
        }),
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => Err(CasPortValidationError::MerkleCommitment(
            MerkleCommitmentError::ViewDoesNotMatchForm,
        )),
    }
}

fn chain_variable_bytes(
    secret_key: &SecretWrapper,
    digest_key: &[u8],
    stream_tag: u8,
    bytes: &[u8],
) -> Result<KeyedDigest, CasPortValidationError> {
    let mut chain = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    if bytes.is_empty() {
        let mut frame = Vec::with_capacity(CHUNK_HEADER_BYTES);
        frame.push(CAS_PORT_FINGERPRINT_FRAME_VERSION_V1);
        frame.push(stream_tag);
        frame.extend_from_slice(&chain);
        frame.extend_from_slice(&0_u32.to_le_bytes());
        frame.extend_from_slice(&0_u32.to_le_bytes());
        frame.push(1_u8);
        return secret_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: CAS_PORT_SLICE_CHAIN_DIGEST_CUSTOMIZATION,
                context: &frame,
            })
            .map_err(CasPortValidationError::SecretWrapper);
    }

    let chunks = bytes.chunks(MAX_CAS_PORT_DIGEST_CHUNK_BYTES);
    let total_chunks = chunks.len();
    let mut chunk_index: u32 = 0;

    for (idx, chunk) in chunks.enumerate() {
        let next_idx = idx
            .checked_add(1)
            .ok_or(CasPortValidationError::TranscriptLengthOverflow)?;
        let is_final = u8::from(next_idx == total_chunks);
        let chunk_len_u32 = u32::try_from(chunk.len())
            .map_err(|_| CasPortValidationError::TranscriptLengthOverflow)?;
        let frame_cap = CHUNK_HEADER_BYTES
            .checked_add(chunk.len())
            .ok_or(CasPortValidationError::TranscriptLengthOverflow)?;
        let mut frame = Vec::with_capacity(frame_cap);
        frame.push(CAS_PORT_FINGERPRINT_FRAME_VERSION_V1);
        frame.push(stream_tag);
        frame.extend_from_slice(&chain);
        frame.extend_from_slice(&chunk_index.to_le_bytes());
        frame.extend_from_slice(&chunk_len_u32.to_le_bytes());
        frame.push(is_final);
        frame.extend_from_slice(chunk);

        let digest = secret_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: CAS_PORT_SLICE_CHAIN_DIGEST_CUSTOMIZATION,
                context: &frame,
            })
            .map_err(CasPortValidationError::SecretWrapper)?;
        chain = digest.bytes;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(CasPortValidationError::TranscriptLengthOverflow)?;
    }
    Ok(KeyedDigest { bytes: chain })
}

fn append_pin_slot(
    frame: &mut Vec<u8>,
    pin_slot: CasProjectPinSlot,
) -> Result<(), CasPortValidationError> {
    checked_append_bytes(frame, &[pin_slot.pin_form.wire_code()])?;
    match pin_slot.project_pin_id {
        None => checked_append_bytes(frame, &[0_u8]),
        Some(pin_id) => {
            checked_append_bytes(frame, &[1_u8])?;
            checked_append_bytes(frame, pin_id.as_bytes())
        }
    }
}

fn append_commit_artifact_fields(
    frame: &mut Vec<u8>,
    commit: &CasCommitArtifactInput,
    params: CasInputFingerprintParams<'_>,
) -> Result<(), CasPortValidationError> {
    if commit.tarball_slices.len() > MAX_CAS_COMMIT_SLICE_COUNT {
        return Err(CasPortValidationError::SliceCountExceedsMaximum {
            actual_count: commit.tarball_slices.len(),
            max_count: MAX_CAS_COMMIT_SLICE_COUNT,
        });
    }
    let decoded_root = decode_plaintext_root(&commit.target_root)?;
    let decoded_outboard = commit
        .tarball_outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: decoded_root.root_form.into_merkle_outboard_form(),
        })
        .map_err(CasPortValidationError::MerkleCommitment)?;
    let outboard_digest = chain_variable_bytes(
        params.secret_key,
        params.digest_key,
        STREAM_TAG_OUTBOARD_BYTES,
        &decoded_outboard.view.outboard_bytes,
    )?;

    let accepted_slice_form = decoded_root.root_form.into_merkle_verified_slice_form();
    let mut slices_chain = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (slice_index, slice) in commit.tarball_slices.iter().enumerate() {
        let decoded_slice = slice
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: accepted_slice_form,
            })
            .map_err(CasPortValidationError::MerkleCommitment)?;
        let proof_digest = chain_variable_bytes(
            params.secret_key,
            params.digest_key,
            STREAM_TAG_SLICE_PROOF_BYTES,
            &decoded_slice.view.proof_bytes,
        )?;
        let payload_digest = chain_variable_bytes(
            params.secret_key,
            params.digest_key,
            STREAM_TAG_SLICE_PAYLOAD_BYTES,
            &decoded_slice.view.slice_bytes,
        )?;
        let leading_digest = chain_variable_bytes(
            params.secret_key,
            params.digest_key,
            STREAM_TAG_SLICE_LEADING_PREFIX,
            &decoded_slice.view.leading_leaf_prefix_bytes,
        )?;
        let trailing_digest = chain_variable_bytes(
            params.secret_key,
            params.digest_key,
            STREAM_TAG_SLICE_TRAILING_SUFFIX,
            &decoded_slice.view.trailing_leaf_suffix_bytes,
        )?;
        let slice_index_u64 = u64::try_from(slice_index)
            .map_err(|_| CasPortValidationError::TranscriptLengthOverflow)?;
        let mut fold_frame = Vec::with_capacity(SLICE_FOLD_FRAME_BYTES);
        fold_frame.push(CAS_PORT_FINGERPRINT_FRAME_VERSION_V1);
        fold_frame.push(STREAM_TAG_SLICE_RECORD_FOLD);
        fold_frame.extend_from_slice(&slices_chain);
        fold_frame.extend_from_slice(&slice_index_u64.to_le_bytes());
        fold_frame.extend_from_slice(decoded_slice.view.root.as_bytes());
        fold_frame.extend_from_slice(&decoded_slice.view.total_byte_length.to_le_bytes());
        fold_frame.extend_from_slice(&decoded_slice.view.slice_start.to_le_bytes());
        fold_frame.extend_from_slice(&decoded_slice.view.first_leaf_index.to_le_bytes());
        fold_frame.extend_from_slice(&decoded_slice.view.spanned_leaf_count.to_le_bytes());
        fold_frame.extend_from_slice(&decoded_slice.view.final_leaf_byte_length.to_le_bytes());
        fold_frame.extend_from_slice(&proof_digest.bytes);
        fold_frame.extend_from_slice(&payload_digest.bytes);
        fold_frame.extend_from_slice(&leading_digest.bytes);
        fold_frame.extend_from_slice(&trailing_digest.bytes);

        let next_chain = params
            .secret_key
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: CAS_PORT_SLICE_CHAIN_DIGEST_CUSTOMIZATION,
                context: &fold_frame,
            })
            .map_err(CasPortValidationError::SecretWrapper)?;
        slices_chain = next_chain.bytes;
    }

    let slice_count_u64 = u64::try_from(commit.tarball_slices.len())
        .map_err(|_| CasPortValidationError::TranscriptLengthOverflow)?;
    checked_append_bytes(frame, &decoded_root.root_bytes)?;
    checked_append_bytes(frame, decoded_outboard.view.root.as_bytes())?;
    checked_append_bytes(
        frame,
        &decoded_outboard.view.total_byte_length.to_le_bytes(),
    )?;
    checked_append_bytes(frame, &outboard_digest.bytes)?;
    checked_append_bytes(frame, &slice_count_u64.to_le_bytes())?;
    checked_append_bytes(frame, &slices_chain)?;
    match &commit.commit_provenance {
        CasCommitProvenanceInput::PublicUpstreamIngest => {
            checked_append_bytes(
                frame,
                &[CasCommitProvenanceKind::PublicUpstreamIngest.wire_code()],
            )?;
        }
        CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
            deployment_id,
            reauthorizable_after_eviction,
        } => {
            let deployment_digest = deployment_id
                .keyed_digest(ProductKeyedDigestParams {
                    secret: params.secret_key,
                    digest_key: params.digest_key,
                    context: params.caller_context,
                })
                .map_err(CasPortValidationError::DeploymentIdentity)?;
            checked_append_bytes(
                frame,
                &[
                    CasCommitProvenanceKind::AuthorizedCiphertextDecryption.wire_code(),
                    u8::from(*reauthorizable_after_eviction),
                ],
            )?;
            checked_append_bytes(frame, &deployment_digest.bytes)?;
        }
    }
    append_pin_slot(frame, commit.pin_slot)
}

impl CasInput {
    /// Computes a deterministic `64`-byte domain-separated `NIST SP 800-185` `KMAC256` [`InputFingerprint`] over `params.plan_params`, decoded `PlaintextPublic` commitment views, chained variable-length buffers, optional `DeploymentId`, optional `PublicUnscoped` `SingleUseWrapper`, and `params.caller_context`.
    pub fn input_fingerprint(
        &self,
        params: CasInputFingerprintParams<'_>,
    ) -> CasInputFingerprintReturn {
        if params.caller_context.len() > MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES {
            return Err(CasPortValidationError::FingerprintContextExceedsMaximum {
                actual_byte_length: params.caller_context.len(),
                max_byte_length: MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES,
            });
        }
        if self.operation_kind() != params.plan_params.operation {
            return Err(CasPortValidationError::OperationKindMismatch {
                expected_operation: params.plan_params.operation,
                actual_operation: self.operation_kind(),
            });
        }
        let input_forms = self.input_slot_forms();
        let plan_fingerprint = params
            .plan_params
            .input_fingerprint(CasPlanFingerprintParams {
                secret_key: params.secret_key,
                digest_key: params.digest_key,
                input_forms: &input_forms,
                caller_context: params.caller_context,
            })
            .map_err(CasPortValidationError::Declaration)?;

        let mut frame = Vec::new();
        checked_append_bytes(&mut frame, &[CAS_PORT_FINGERPRINT_FRAME_VERSION_V1])?;
        checked_append_bytes(&mut frame, plan_fingerprint.as_bytes())?;
        checked_append_bytes(&mut frame, &[self.operation_kind().wire_code()])?;

        match &self.operation_input {
            CasOperationInput::CommitArtifact(commit) => {
                append_commit_artifact_fields(&mut frame, commit, params)?;
            }
            CasOperationInput::FinalizeCommit(finalize) => {
                let decoded = decode_plaintext_root(&finalize.target_root)?;
                checked_append_bytes(&mut frame, &decoded.root_bytes)?;
            }
            CasOperationInput::CompensateCommit(compensate) => {
                let decoded = decode_plaintext_root(&compensate.target_root)?;
                checked_append_bytes(&mut frame, &decoded.root_bytes)?;
            }
            CasOperationInput::ServeHit(serve) => {
                let decoded = decode_plaintext_root(&serve.target_root)?;
                checked_append_bytes(&mut frame, &decoded.root_bytes)?;
            }
            CasOperationInput::PinProject(pin) => {
                let decoded = decode_plaintext_root(&pin.target_root)?;
                checked_append_bytes(&mut frame, &decoded.root_bytes)?;
                append_pin_slot(&mut frame, pin.pin_slot)?;
            }
            CasOperationInput::UnpinProject(unpin) => {
                let decoded = decode_plaintext_root(&unpin.target_root)?;
                checked_append_bytes(&mut frame, &decoded.root_bytes)?;
                append_pin_slot(&mut frame, unpin.pin_slot)?;
            }
            CasOperationInput::EnforceQuotaEviction(evict) => {
                checked_append_bytes(&mut frame, &evict.required_headroom_bytes.to_le_bytes())?;
            }
            CasOperationInput::InspectCachePolicy(_) => {}
        }

        match &self.single_use_ticket {
            None => checked_append_bytes(&mut frame, &[0_u8])?,
            Some(ticket) => {
                let ticket_digest = ticket
                    .keyed_digest(KeyedDigestParams {
                        digest_key: params.digest_key,
                        customization: CAS_PORT_PAYLOAD_DIGEST_CUSTOMIZATION,
                        context: params.caller_context,
                    })
                    .map_err(CasPortValidationError::SingleUseWrapper)?;
                checked_append_bytes(&mut frame, &[1_u8])?;
                checked_append_bytes(&mut frame, &ticket_digest.bytes)?;
            }
        }

        let caller_context_len_u32 = u32::try_from(params.caller_context.len())
            .map_err(|_| CasPortValidationError::TranscriptLengthOverflow)?;
        checked_append_bytes(&mut frame, &caller_context_len_u32.to_le_bytes())?;
        checked_append_bytes(&mut frame, params.caller_context)?;

        let final_digest = params
            .secret_key
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: CAS_PORT_PAYLOAD_DIGEST_CUSTOMIZATION,
                context: &frame,
            })
            .map_err(CasPortValidationError::SecretWrapper)?;
        InputFingerprint::try_new(InputFingerprintConstructorParams {
            digest: final_digest,
        })
        .map_err(CasPortValidationError::IdempotencyPrimitive)
    }
}
