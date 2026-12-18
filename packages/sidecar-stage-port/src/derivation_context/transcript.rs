//! Canonical `1`-byte-versioned (`DerivationTranscriptVersion::V1`) derivation transcript encoding and tier projections for [`DerivationScopeParams`] and [`DerivationScopeView`].

use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{
    DERIVATION_TRANSCRIPT_VERSION_TAG_BYTES, DerivationContextError, DerivationContextForm,
    DerivationScopeParams, DerivationScopeTier, DerivationScopeView, DerivationTranscriptVersion,
    MAX_DERIVATION_TRANSCRIPT_BYTES,
};
use super::interface_error::{
    InternalTranscriptBytesReturn, InternalUnitCheckReturn, ValidatedGroupScopeParts,
};

const TRANSCRIPT_COMMON_HEADER_BYTES: usize = 6;

impl DerivationScopeParams {
    /// Projects the [`DerivationScopeTier`] variant of this scope parameter bundle.
    #[must_use]
    pub const fn scope_tier(&self) -> DerivationScopeTier {
        match self {
            Self::PublisherHierarchyRoot { .. } => DerivationScopeTier::PublisherHierarchyRoot,
            Self::AssetSetup { .. } => DerivationScopeTier::AssetSetup,
            Self::DeploymentGroupKey { .. } => DerivationScopeTier::DeploymentGroupKey,
            Self::ParameterSetGroup { .. } => DerivationScopeTier::ParameterSetGroup,
        }
    }
}

impl DerivationScopeView {
    /// Projects the [`DerivationScopeTier`] variant of this receipt-decoded scope view.
    #[must_use]
    pub const fn scope_tier(&self) -> DerivationScopeTier {
        match self {
            Self::PublisherHierarchyRoot { .. } => DerivationScopeTier::PublisherHierarchyRoot,
            Self::AssetSetup { .. } => DerivationScopeTier::AssetSetup,
            Self::DeploymentGroupKey { .. } => DerivationScopeTier::DeploymentGroupKey,
            Self::ParameterSetGroup { .. } => DerivationScopeTier::ParameterSetGroup,
        }
    }
}

fn push_checked_bytes(transcript: &mut Vec<u8>, slice: &[u8]) -> InternalUnitCheckReturn {
    let next_len = transcript
        .len()
        .checked_add(slice.len())
        .ok_or(DerivationContextError::TranscriptLengthOverflow)?;
    if next_len > MAX_DERIVATION_TRANSCRIPT_BYTES {
        return Err(DerivationContextError::TranscriptLengthOverflow);
    }
    transcript.extend_from_slice(slice);
    Ok(())
}

fn encode_common_header(form: DerivationContextForm) -> [u8; TRANSCRIPT_COMMON_HEADER_BYTES] {
    [
        DerivationTranscriptVersion::V1.wire_tag(),
        form.scope_tier().wire_code(),
        form.role().wire_code(),
        form.authority_posture().wire_code(),
        form.credential_form().wire_code(),
        form.suite_kdf().wire_code(),
    ]
}

fn append_optional_asset_root(
    transcript: &mut Vec<u8>,
    asset_root: Option<MerkleRoot>,
) -> InternalUnitCheckReturn {
    match asset_root {
        None => push_checked_bytes(transcript, &[0_u8]),
        Some(root) => {
            push_checked_bytes(transcript, &[1_u8])?;
            push_checked_bytes(transcript, root.as_bytes())
        }
    }
}

fn append_group_tail(
    transcript: &mut Vec<u8>,
    parts: &ValidatedGroupScopeParts,
) -> InternalUnitCheckReturn {
    push_checked_bytes(transcript, &parts.deployment_id.bytes)?;
    push_checked_bytes(transcript, parts.ciphertext_root.as_bytes())?;
    push_checked_bytes(transcript, &parts.plaintext_commitment.wire_root_bytes())?;
    let iv_bytes = parts.initialization_vector.as_bytes();
    let iv_len_u8 = u8::try_from(iv_bytes.len())
        .map_err(|_| DerivationContextError::TranscriptLengthOverflow)?;
    push_checked_bytes(transcript, &[iv_len_u8])?;
    push_checked_bytes(transcript, iv_bytes)?;
    push_checked_bytes(
        transcript,
        &parts.piece_geometry.piece_size().bytes().to_be_bytes(),
    )?;
    push_checked_bytes(
        transcript,
        &parts
            .piece_geometry
            .piece_group_size()
            .bytes()
            .to_be_bytes(),
    )?;
    push_checked_bytes(
        transcript,
        &parts
            .piece_geometry
            .addressable_extent()
            .total_bytes()
            .to_be_bytes(),
    )?;
    push_checked_bytes(transcript, &parts.group_index.index().to_be_bytes())?;
    push_checked_bytes(transcript, &parts.group_span.byte_length.to_be_bytes())?;
    push_checked_bytes(transcript, parts.initial_counter_block.as_bytes())?;
    push_checked_bytes(transcript, parts.terminal_counter_block.as_bytes())
}

pub(super) fn encode_canonical_transcript(
    form: DerivationContextForm,
    scope_view: &DerivationScopeView,
) -> InternalTranscriptBytesReturn {
    let mut transcript = Vec::with_capacity(MAX_DERIVATION_TRANSCRIPT_BYTES);
    let header = encode_common_header(form);
    push_checked_bytes(&mut transcript, &header)?;
    match (form, scope_view) {
        (
            DerivationContextForm::PublisherHierarchyRoot { .. },
            DerivationScopeView::PublisherHierarchyRoot {
                compatibility_suite_id,
            },
        ) => {
            push_checked_bytes(&mut transcript, &compatibility_suite_id.bytes)?;
        }
        (
            DerivationContextForm::AssetSetup { .. },
            DerivationScopeView::AssetSetup {
                compatibility_suite_id,
                asset_root,
            },
        ) => {
            push_checked_bytes(&mut transcript, &compatibility_suite_id.bytes)?;
            push_checked_bytes(&mut transcript, asset_root.as_bytes())?;
        }
        (
            DerivationContextForm::DeploymentGroupKey {
                counter_layout,
                deployment_commitment_scheme,
                plaintext_disclosure_mode,
                ..
            },
            DerivationScopeView::DeploymentGroupKey {
                compatibility_suite_id,
                asset_root,
                deployment_id,
                ciphertext_root,
                plaintext_commitment,
                initialization_vector,
                piece_geometry,
                group_index,
                group_span,
                initial_counter_block,
                terminal_counter_block,
            },
        ) => {
            push_checked_bytes(
                &mut transcript,
                &[
                    counter_layout.wire_code(),
                    deployment_commitment_scheme.wire_code(),
                    plaintext_disclosure_mode.wire_code(),
                ],
            )?;
            push_checked_bytes(&mut transcript, &compatibility_suite_id.bytes)?;
            append_optional_asset_root(&mut transcript, Some(*asset_root))?;
            let parts = ValidatedGroupScopeParts {
                compatibility_suite_id: *compatibility_suite_id,
                deployment_id: *deployment_id,
                ciphertext_root: *ciphertext_root,
                plaintext_commitment: *plaintext_commitment,
                initialization_vector: *initialization_vector,
                piece_geometry: *piece_geometry,
                group_index: *group_index,
                group_span: *group_span,
                initial_counter_block: *initial_counter_block,
                terminal_counter_block: *terminal_counter_block,
            };
            append_group_tail(&mut transcript, &parts)?;
        }
        (
            DerivationContextForm::ParameterSetGroup {
                wrap_suite,
                counter_layout,
                deployment_commitment_scheme,
                plaintext_disclosure_mode,
                ..
            },
            DerivationScopeView::ParameterSetGroup {
                compatibility_suite_id,
                parameter_set_digest,
                publisher_asset_root,
                deployment_id,
                ciphertext_root,
                plaintext_commitment,
                initialization_vector,
                piece_geometry,
                group_index,
                group_span,
                initial_counter_block,
                terminal_counter_block,
            },
        ) => {
            push_checked_bytes(
                &mut transcript,
                &[
                    wrap_suite.wire_code(),
                    counter_layout.wire_code(),
                    deployment_commitment_scheme.wire_code(),
                    plaintext_disclosure_mode.wire_code(),
                ],
            )?;
            push_checked_bytes(&mut transcript, &compatibility_suite_id.bytes)?;
            push_checked_bytes(&mut transcript, &parameter_set_digest.bytes)?;
            append_optional_asset_root(&mut transcript, *publisher_asset_root)?;
            let parts = ValidatedGroupScopeParts {
                compatibility_suite_id: *compatibility_suite_id,
                deployment_id: *deployment_id,
                ciphertext_root: *ciphertext_root,
                plaintext_commitment: *plaintext_commitment,
                initialization_vector: *initialization_vector,
                piece_geometry: *piece_geometry,
                group_index: *group_index,
                group_span: *group_span,
                initial_counter_block: *initial_counter_block,
                terminal_counter_block: *terminal_counter_block,
            };
            append_group_tail(&mut transcript, &parts)?;
        }
        (
            DerivationContextForm::PublisherHierarchyRoot { .. }
            | DerivationContextForm::AssetSetup { .. }
            | DerivationContextForm::DeploymentGroupKey { .. }
            | DerivationContextForm::ParameterSetGroup { .. },
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. }
            | DerivationScopeView::DeploymentGroupKey { .. }
            | DerivationScopeView::ParameterSetGroup { .. },
        ) => {
            return Err(DerivationContextError::FormScopeMismatch {
                expected_tier: form.scope_tier(),
                actual_tier: scope_view.scope_tier(),
            });
        }
    }
    if transcript.len() < DERIVATION_TRANSCRIPT_VERSION_TAG_BYTES
        || transcript.len() > MAX_DERIVATION_TRANSCRIPT_BYTES
    {
        return Err(DerivationContextError::TranscriptLengthOverflow);
    }
    Ok(transcript)
}
