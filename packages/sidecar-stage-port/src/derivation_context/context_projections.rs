//! Read-only projections, `KMAC256` `keyed_digest`, and `input_fingerprint` delegation on [`DerivationContext`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, PayloadCipherIv};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdView, DeploymentIdView, ParameterSetDigestView,
};
use protocol_products::piece_geometry::{GroupIndex, GroupSpan, PieceGeometry};

use super::interface::{
    AesCtrCounterBlock128, ContextInputFingerprintParams, ContextInputFingerprintReturn,
    ContextKeyedDigestParams, ContextKeyedDigestReturn,
    DERIVATION_CONTEXT_KEYED_DIGEST_CUSTOMIZATION, DerivationContext, DerivationContextError,
    DerivationContextForm, DerivationRole, DerivationScopeTier, DerivationScopeView,
    DerivationTranscriptVersion, MAX_CONTEXT_DIGEST_CALLER_BYTES,
};

const KEYED_DIGEST_HEADER_BYTES: usize = 3;
const U32_LENGTH_PREFIX_BYTES: usize = 4;

impl DerivationContext {
    /// Projects the validated [`DerivationContextForm`].
    #[must_use]
    pub const fn form(&self) -> DerivationContextForm {
        self.form
    }

    /// Projects the [`DerivationRole`].
    #[must_use]
    pub const fn role(&self) -> DerivationRole {
        self.form.role()
    }

    /// Projects the [`DerivationScopeTier`].
    #[must_use]
    pub const fn scope_tier(&self) -> DerivationScopeTier {
        self.form.scope_tier()
    }

    /// Projects the [`DeploymentAuthorityPosture`].
    #[must_use]
    pub const fn authority_posture(&self) -> DeploymentAuthorityPosture {
        self.form.authority_posture()
    }

    /// Borrows the validated [`DerivationScopeView`].
    #[must_use]
    pub const fn scope_view(&self) -> &DerivationScopeView {
        &self.scope_view
    }

    /// Projects the decoded `64`-byte [`CompatibilitySuiteIdView`].
    #[must_use]
    pub const fn compatibility_suite_id(&self) -> CompatibilitySuiteIdView {
        match &self.scope_view {
            DerivationScopeView::PublisherHierarchyRoot {
                compatibility_suite_id,
            }
            | DerivationScopeView::AssetSetup {
                compatibility_suite_id,
                ..
            }
            | DerivationScopeView::DeploymentGroupKey {
                compatibility_suite_id,
                ..
            }
            | DerivationScopeView::ParameterSetGroup {
                compatibility_suite_id,
                ..
            } => *compatibility_suite_id,
        }
    }

    /// Projects the decoded `64`-byte [`DeploymentIdView`] on deployment-scoped tiers.
    #[must_use]
    pub const fn deployment_id(&self) -> Option<DeploymentIdView> {
        match &self.scope_view {
            DerivationScopeView::DeploymentGroupKey { deployment_id, .. }
            | DerivationScopeView::ParameterSetGroup { deployment_id, .. } => Some(*deployment_id),
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. } => None,
        }
    }

    /// Projects the decoded `64`-byte [`ParameterSetDigestView`] on `ParameterSetGroup`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> Option<ParameterSetDigestView> {
        match &self.scope_view {
            DerivationScopeView::ParameterSetGroup {
                parameter_set_digest,
                ..
            } => Some(*parameter_set_digest),
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. }
            | DerivationScopeView::DeploymentGroupKey { .. } => None,
        }
    }

    /// Projects the validated [`PieceGeometry`] on group-scoped tiers.
    #[must_use]
    pub const fn piece_geometry(&self) -> Option<PieceGeometry> {
        match &self.scope_view {
            DerivationScopeView::DeploymentGroupKey { piece_geometry, .. }
            | DerivationScopeView::ParameterSetGroup { piece_geometry, .. } => {
                Some(*piece_geometry)
            }
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. } => None,
        }
    }

    /// Projects the validated [`GroupIndex`] on group-scoped tiers.
    #[must_use]
    pub const fn group_index(&self) -> Option<GroupIndex> {
        match &self.scope_view {
            DerivationScopeView::DeploymentGroupKey { group_index, .. }
            | DerivationScopeView::ParameterSetGroup { group_index, .. } => Some(*group_index),
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. } => None,
        }
    }

    /// Projects the resolved [`GroupSpan`] on group-scoped tiers.
    #[must_use]
    pub const fn group_span(&self) -> Option<GroupSpan> {
        match &self.scope_view {
            DerivationScopeView::DeploymentGroupKey { group_span, .. }
            | DerivationScopeView::ParameterSetGroup { group_span, .. } => Some(*group_span),
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. } => None,
        }
    }

    /// Projects the validated [`PayloadCipherIv`] on group-scoped tiers.
    #[must_use]
    pub const fn initialization_vector(&self) -> Option<PayloadCipherIv> {
        match &self.scope_view {
            DerivationScopeView::DeploymentGroupKey {
                initialization_vector,
                ..
            }
            | DerivationScopeView::ParameterSetGroup {
                initialization_vector,
                ..
            } => Some(*initialization_vector),
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. } => None,
        }
    }

    /// Projects the initial `128`-bit [`AesCtrCounterBlock128`] on group-scoped tiers.
    #[must_use]
    pub const fn initial_counter_block(&self) -> Option<AesCtrCounterBlock128> {
        match &self.scope_view {
            DerivationScopeView::DeploymentGroupKey {
                initial_counter_block,
                ..
            }
            | DerivationScopeView::ParameterSetGroup {
                initial_counter_block,
                ..
            } => Some(*initial_counter_block),
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. } => None,
        }
    }

    /// Projects the terminal `128`-bit [`AesCtrCounterBlock128`] on group-scoped tiers.
    #[must_use]
    pub const fn terminal_counter_block(&self) -> Option<AesCtrCounterBlock128> {
        match &self.scope_view {
            DerivationScopeView::DeploymentGroupKey {
                terminal_counter_block,
                ..
            }
            | DerivationScopeView::ParameterSetGroup {
                terminal_counter_block,
                ..
            } => Some(*terminal_counter_block),
            DerivationScopeView::PublisherHierarchyRoot { .. }
            | DerivationScopeView::AssetSetup { .. } => None,
        }
    }

    /// Borrows the non-empty `1`-byte-versioned canonical derivation transcript slice in place.
    #[must_use]
    pub fn canonical_transcript_bytes(&self) -> &[u8] {
        &self.canonical_transcript
    }

    /// Computes a `64`-byte domain-separated `NIST SP 800-185` `KMAC256` digest over `params.secret` bound to `self` and `params.caller_context`.
    pub fn keyed_digest(&self, params: ContextKeyedDigestParams<'_>) -> ContextKeyedDigestReturn {
        if params.caller_context.len() > MAX_CONTEXT_DIGEST_CALLER_BYTES {
            return Err(DerivationContextError::CallerContextExceedsMaximum {
                actual_bytes: params.caller_context.len(),
                max_bytes: MAX_CONTEXT_DIGEST_CALLER_BYTES,
            });
        }
        let caller_len_u32 = u32::try_from(params.caller_context.len())
            .map_err(|_| DerivationContextError::TranscriptLengthOverflow)?;
        let transcript_len_u32 = u32::try_from(self.canonical_transcript.len())
            .map_err(|_| DerivationContextError::TranscriptLengthOverflow)?;
        let capacity = KEYED_DIGEST_HEADER_BYTES
            .checked_add(U32_LENGTH_PREFIX_BYTES)
            .and_then(|n| n.checked_add(params.caller_context.len()))
            .and_then(|n| n.checked_add(U32_LENGTH_PREFIX_BYTES))
            .and_then(|n| n.checked_add(self.canonical_transcript.len()))
            .ok_or(DerivationContextError::TranscriptLengthOverflow)?;
        let mut framed = Vec::with_capacity(capacity);
        framed.extend_from_slice(&[
            DerivationTranscriptVersion::V1.wire_tag(),
            self.scope_tier().wire_code(),
            self.role().wire_code(),
        ]);
        framed.extend_from_slice(&caller_len_u32.to_le_bytes());
        framed.extend_from_slice(params.caller_context);
        framed.extend_from_slice(&transcript_len_u32.to_le_bytes());
        framed.extend_from_slice(&self.canonical_transcript);
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: DERIVATION_CONTEXT_KEYED_DIGEST_CUSTOMIZATION,
                context: &framed,
            })
            .map_err(DerivationContextError::SecretWrapper)
    }

    /// Computes a secret-safe `64`-byte [`InputFingerprint`] over `self.canonical_transcript_bytes()` and pre-computed `params.secret_digests`.
    pub fn input_fingerprint(
        &self,
        params: ContextInputFingerprintParams<'_>,
    ) -> ContextInputFingerprintReturn {
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: DERIVATION_CONTEXT_KEYED_DIGEST_CUSTOMIZATION,
            public_input_bytes: &self.canonical_transcript,
            secret_digests: params.secret_digests,
        })
        .map_err(DerivationContextError::IdempotencyPrimitives)
    }
}
