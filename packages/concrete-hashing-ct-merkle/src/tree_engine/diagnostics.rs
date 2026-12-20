//! Closed engine operation metadata projections and secret-free `std::fmt::Debug` implementations for [`super`].

use std::fmt;

#[cfg(test)]
use super::interface::CtMerkleVerifyOutboardPayload;
use super::interface::{
    CtMerkleAnswerChallengePayload, CtMerkleAuditChallengePayload, CtMerkleBuildOutboardPayload,
    CtMerkleDigestBytes64Output, CtMerkleDigestBytes64Payload, CtMerkleExpandXofOutput,
    CtMerkleExpandXofPayload, CtMerkleExtractSlicePayload, CtMerkleTreeEngineOperation,
    CtMerkleVerifySlicePayload, ExecuteCtMerkleTreeEnginePayload,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};

impl CtMerkleTreeEngineOperation {
    /// Complete ordered list of all closed [`CtMerkleTreeEngineOperation`] variants in strictly ascending `Ord`
    /// declaration order.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 8] = [
        Self::BuildOutboard,
        Self::VerifyOutboard,
        Self::ExtractSlice,
        Self::VerifySlice,
        Self::AnswerChallenge,
        Self::AuditChallenge,
        Self::DigestBytes64,
        Self::ExpandXof,
    ];

    /// Returns the total canonical snake-case spelling for this tree-engine operation.
    #[must_use]
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::BuildOutboard => "build_outboard",
            #[cfg(test)]
            Self::VerifyOutboard => "verify_outboard",
            Self::ExtractSlice => "extract_slice",
            Self::VerifySlice => "verify_slice",
            Self::AnswerChallenge => "answer_challenge",
            Self::AuditChallenge => "audit_challenge",
            Self::DigestBytes64 => "digest_bytes64",
            Self::ExpandXof => "expand_xof",
        }
    }
}

impl ExecuteCtMerkleTreeEnginePayload<'_> {
    /// Returns the closed [`CtMerkleTreeEngineOperation`] identifying this typed dispatch payload arm.
    #[must_use]
    pub(crate) const fn operation(&self) -> CtMerkleTreeEngineOperation {
        match self {
            Self::BuildOutboard(_) => CtMerkleTreeEngineOperation::BuildOutboard,
            #[cfg(test)]
            Self::VerifyOutboard(_) => CtMerkleTreeEngineOperation::VerifyOutboard,
            Self::ExtractSlice(_) => CtMerkleTreeEngineOperation::ExtractSlice,
            Self::VerifySlice(_) => CtMerkleTreeEngineOperation::VerifySlice,
            Self::AnswerChallenge(_) => CtMerkleTreeEngineOperation::AnswerChallenge,
            Self::AuditChallenge(_) => CtMerkleTreeEngineOperation::AuditChallenge,
            Self::DigestBytes64(_) => CtMerkleTreeEngineOperation::DigestBytes64,
            Self::ExpandXof(_) => CtMerkleTreeEngineOperation::ExpandXof,
        }
    }
}

impl fmt::Debug for CtMerkleBuildOutboardPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtMerkleBuildOutboardPayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("declared_total_bytes", &self.declared_total_bytes)
            .field("object_byte_length", &self.object_bytes.len())
            .finish()
    }
}

#[cfg(test)]
impl fmt::Debug for CtMerkleVerifyOutboardPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtMerkleVerifyOutboardPayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("expected_root", &self.expected_root)
            .field("total_byte_length", &self.total_byte_length)
            .field("object_byte_length", &self.object_bytes.len())
            .field("outboard_byte_length", &self.outboard_bytes.len())
            .finish()
    }
}

impl fmt::Debug for CtMerkleExtractSlicePayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtMerkleExtractSlicePayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("expected_root", &self.expected_root)
            .field("total_byte_length", &self.total_byte_length)
            .field("slice_start", &self.slice_start)
            .field("slice_byte_length", &self.slice_byte_length)
            .field("object_byte_length", &self.object_bytes.len())
            .field("outboard_byte_length", &self.outboard_bytes.len())
            .finish()
    }
}

impl fmt::Debug for CtMerkleVerifySlicePayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtMerkleVerifySlicePayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("expected_root", &self.expected_root)
            .field("expected_total_bytes", &self.expected_total_bytes)
            .field("expected_slice_start", &self.expected_slice_start)
            .field(
                "expected_slice_byte_length",
                &self.expected_slice_byte_length,
            )
            .field("candidate_scheme_id", &self.slice_view.scheme_id)
            .field("candidate_root", &self.slice_view.root)
            .field(
                "candidate_total_byte_length",
                &self.slice_view.total_byte_length,
            )
            .field("candidate_slice_start", &self.slice_view.slice_start)
            .field(
                "candidate_first_leaf_index",
                &self.slice_view.first_leaf_index,
            )
            .field(
                "candidate_spanned_leaf_count",
                &self.slice_view.spanned_leaf_count,
            )
            .field(
                "candidate_final_leaf_byte_length",
                &self.slice_view.final_leaf_byte_length,
            )
            .field(
                "candidate_proof_byte_length",
                &self.slice_view.proof_bytes.len(),
            )
            .field(
                "candidate_slice_byte_length",
                &self.slice_view.slice_bytes.len(),
            )
            .field(
                "candidate_leading_prefix_byte_length",
                &self.slice_view.leading_leaf_prefix_bytes.len(),
            )
            .field(
                "candidate_trailing_suffix_byte_length",
                &self.slice_view.trailing_leaf_suffix_bytes.len(),
            )
            .finish()
    }
}

impl fmt::Debug for CtMerkleAnswerChallengePayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtMerkleAnswerChallengePayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("request", &self.request)
            .field("object_byte_length", &self.object_bytes.len())
            .field("outboard_byte_length", &self.outboard_bytes.len())
            .finish()
    }
}

impl fmt::Debug for CtMerkleAuditChallengePayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtMerkleAuditChallengePayload")
            .field("compression_mode", &self.compression_mode)
            .field("verification_secret", &self.verification_secret)
            .field("request", &self.request)
            .field("packet_scheme_id", &self.audit_packet.scheme_id)
            .field("packet_target_root", &self.audit_packet.target_root)
            .field(
                "packet_total_byte_length",
                &self.audit_packet.total_byte_length,
            )
            .field(
                "packet_challenged_leaf_index",
                &self.audit_packet.challenged_leaf_index,
            )
            .field(
                "packet_leaf_byte_length",
                &self.audit_packet.leaf_bytes.len(),
            )
            .field(
                "packet_merkle_path_byte_length",
                &self.audit_packet.merkle_path_bytes.len(),
            )
            .finish()
    }
}

impl fmt::Debug for CtMerkleDigestBytes64Payload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtMerkleDigestBytes64Payload")
            .field("sponge_mode", &self.sponge_mode)
            .field("domain_tag_byte_length", &self.domain_tag.len())
            .field("input_byte_length", &self.input_bytes.len())
            .field("output_target", &self.output_target)
            .finish()
    }
}

impl fmt::Debug for CtMerkleExpandXofPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtMerkleExpandXofPayload")
            .field("sponge_mode", &self.sponge_mode)
            .field("domain_tag_byte_length", &self.domain_tag.len())
            .field("input_byte_length", &self.input_bytes.len())
            .field("output_target", &self.output_target)
            .finish()
    }
}

impl fmt::Debug for ExecuteCtMerkleTreeEnginePayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuildOutboard(payload) => f.debug_tuple("BuildOutboard").field(payload).finish(),
            #[cfg(test)]
            Self::VerifyOutboard(payload) => {
                f.debug_tuple("VerifyOutboard").field(payload).finish()
            }
            Self::ExtractSlice(payload) => f.debug_tuple("ExtractSlice").field(payload).finish(),
            Self::VerifySlice(payload) => f.debug_tuple("VerifySlice").field(payload).finish(),
            Self::AnswerChallenge(payload) => {
                f.debug_tuple("AnswerChallenge").field(payload).finish()
            }
            Self::AuditChallenge(payload) => {
                f.debug_tuple("AuditChallenge").field(payload).finish()
            }
            Self::DigestBytes64(payload) => f.debug_tuple("DigestBytes64").field(payload).finish(),
            Self::ExpandXof(payload) => f.debug_tuple("ExpandXof").field(payload).finish(),
        }
    }
}

impl fmt::Debug for CtMerkleDigestBytes64Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicFixed(bytes) => f
                .debug_struct("PublicFixed")
                .field("byte_length", &bytes.len())
                .finish(),
            Self::SecretWrapped(wrapper) => f.debug_tuple("SecretWrapped").field(wrapper).finish(),
        }
    }
}

impl fmt::Debug for CtMerkleExpandXofOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicStream(bytes) => f
                .debug_struct("PublicStream")
                .field("byte_length", &bytes.len())
                .finish(),
            Self::SecretWrapped(wrapper) => f.debug_tuple("SecretWrapped").field(wrapper).finish(),
        }
    }
}

impl fmt::Debug for ExecuteCtMerkleTreeEngineSuccessReturn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuiltOutboard(built) => f
                .debug_struct("BuiltOutboard")
                .field("root", &built.root)
                .field("total_byte_length", &built.total_byte_length)
                .field("total_leaf_count", &built.total_leaf_count)
                .field("outboard_byte_length", &built.outboard_bytes.len())
                .finish(),
            #[cfg(test)]
            Self::VerifiedOutboard(summary) => {
                f.debug_tuple("VerifiedOutboard").field(summary).finish()
            }
            Self::ExtractedSlice(slice) => f
                .debug_struct("ExtractedSlice")
                .field("root", &slice.root)
                .field("total_byte_length", &slice.total_byte_length)
                .field("slice_start", &slice.slice_start)
                .field("first_leaf_index", &slice.first_leaf_index)
                .field("spanned_leaf_count", &slice.spanned_leaf_count)
                .field("final_leaf_byte_length", &slice.final_leaf_byte_length)
                .field("proof_byte_length", &slice.proof_bytes.len())
                .field("slice_byte_length", &slice.slice_bytes.len())
                .field(
                    "leading_leaf_prefix_byte_length",
                    &slice.leading_leaf_prefix_bytes.len(),
                )
                .field(
                    "trailing_leaf_suffix_byte_length",
                    &slice.trailing_leaf_suffix_bytes.len(),
                )
                .finish(),
            Self::VerifiedSlice(summary) => f.debug_tuple("VerifiedSlice").field(summary).finish(),
            Self::AnsweredChallenge(packet) => f
                .debug_struct("AnsweredChallenge")
                .field("scheme_id", &packet.scheme_id)
                .field("target_root", &packet.target_root)
                .field("total_byte_length", &packet.total_byte_length)
                .field("challenged_leaf_index", &packet.challenged_leaf_index)
                .field("leaf_byte_length", &packet.leaf_bytes.len())
                .field("merkle_path_byte_length", &packet.merkle_path_bytes.len())
                .finish(),
            Self::AuditedChallenge(summary) => {
                f.debug_tuple("AuditedChallenge").field(summary).finish()
            }
            Self::DigestedBytes64(output) => {
                f.debug_tuple("DigestedBytes64").field(output).finish()
            }
            Self::ExpandedXof(output) => f.debug_tuple("ExpandedXof").field(output).finish(),
        }
    }
}
