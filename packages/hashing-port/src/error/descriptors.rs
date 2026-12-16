//! Closed failure-disposition projections, receipt-slot and 21-variant slot-form metadata and secret-free `Display`
//! rendering, and recoverable refusal-detail lifting for [`super`].

use std::fmt::{Display, Formatter};

use protocol_products::merkle_commitment::{
    MerkleCustodyChallengeForm, MerkleOutboardForm, MerkleRootForm, MerkleVerificationSecretForm,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    HashingByteInputForm, HashingBytes64DigestForm, HashingCustodyAuditOutcomeForm,
    HashingDigestOutputForm, HashingDigestSourceForm, HashingInputForm, HashingOutputForm,
    HashingSecretInputForm, HashingSecretXofOutputForm, HashingSingleUseInputForm,
    HashingSliceRangeForm, HashingVerifiedBytesForm, HashingXofOutputEnvelopeForm,
    HashingXofOutputForm,
};

use super::interface::{
    HashingDisposition, HashingPostCustodyDisposition, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingRefusalDetail,
    HashingSlotForm,
};

impl HashingDisposition {
    /// Complete ordered list of all closed [`HashingDisposition`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`, reserving `0_u8`) for this failure disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Returns `true` when this disposition admits move-only [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] recovery.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl HashingRecoverableDisposition {
    /// Complete ordered list of all closed [`HashingRecoverableDisposition`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the total canonical snake-case spelling for this pre-effect recoverable disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`, reserving `0_u8`) for this recoverable disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
        }
    }

    /// Projects this pre-effect recoverable disposition onto [`HashingDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> HashingDisposition {
        match self {
            Self::ValueRefusal => HashingDisposition::ValueRefusal,
            Self::PreEffectFailure => HashingDisposition::PreEffectFailure,
        }
    }
}

impl HashingPostCustodyDisposition {
    /// Complete ordered list of all closed [`HashingPostCustodyDisposition`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Returns the total canonical snake-case spelling for this post-custody disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect",
            Self::AmbiguousInFlight => "ambiguous_in_flight",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`, reserving `0_u8`) for this post-custody disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettledPostEffect => 1_u8,
            Self::AmbiguousInFlight => 2_u8,
        }
    }

    /// Projects this post-custody disposition onto [`HashingDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> HashingDisposition {
        match self {
            Self::SettledPostEffect => HashingDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => HashingDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl HashingReceiptSlot {
    /// Returns the canonical snake-case classification of this receipt slot target.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::InputSlot(_) => "input_slot",
            Self::StageInputEnvelope(_) => "stage_input_envelope",
            Self::StageOutputEnvelope(_) => "stage_output_envelope",
        }
    }

    /// Returns the canonical snake-case target slot or operation name via [`crate::declaration::HashingInputSlot::name`] or [`crate::declaration::HashingOperationKind::name`].
    #[must_use]
    pub const fn target_name(&self) -> &'static str {
        match self {
            Self::InputSlot(slot) => slot.name(),
            Self::StageInputEnvelope(operation) | Self::StageOutputEnvelope(operation) => {
                operation.name()
            }
        }
    }
}

impl Display for HashingReceiptSlot {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.kind_name(), self.target_name())
    }
}

impl HashingSlotForm {
    /// Returns the distinct canonical snake-case kind spelling for each of the `21` closed [`HashingSlotForm`] variants.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::StageInput(_) => "stage_input",
            Self::StageOutput(_) => "stage_output",
            Self::ByteInput(_) => "byte_input",
            Self::SecretInput(_) => "secret_input",
            Self::SingleUseInput(_) => "single_use_input",
            Self::SliceRange(_) => "slice_range",
            Self::DigestSource(_) => "digest_source",
            Self::VerifiedBytes(_) => "verified_bytes",
            Self::CustodyAuditOutcome(_) => "custody_audit_outcome",
            Self::Bytes64Digest(_) => "bytes64_digest",
            Self::XofOutput(_) => "xof_output",
            Self::SecretXofOutput(_) => "secret_xof_output",
            Self::DigestOutput(_) => "digest_output",
            Self::XofEnvelope(_) => "xof_envelope",
            Self::MerkleRoot(_) => "merkle_root",
            Self::VerificationSecret(_) => "verification_secret",
            Self::MerkleOutboard(_) => "merkle_outboard",
            Self::MerkleVerifiedSlice(_) => "merkle_verified_slice",
            Self::MerkleCustodyChallenge(_) => "merkle_custody_challenge",
            Self::SecretWrapperDescriptor(_) => "secret_wrapper_descriptor",
            Self::SingleUseWrapperDescriptor(_) => "single_use_wrapper_descriptor",
        }
    }
}

const fn optional_disclosure_name(mode: Option<PlaintextRootDisclosureMode>) -> &'static str {
    match mode {
        Some(value) => value.name(),
        None => "none",
    }
}

fn fmt_byte_input_form(form: HashingByteInputForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(
        f,
        "role={}, max_payload_bytes={}B",
        form.input_role.name(),
        form.max_payload_bytes
    )
}

fn fmt_secret_input_form(form: HashingSecretInputForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", form.secret_form)
}

fn fmt_single_use_input_form(
    form: HashingSingleUseInputForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    write!(f, "{}", form.single_use_form)
}

fn fmt_slice_range_form(form: HashingSliceRangeForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "max_slice_bytes={}B", form.max_slice_bytes)
}

fn fmt_digest_source_form(
    form: HashingDigestSourceForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match form {
        HashingDigestSourceForm::PublicBytes(inner) => {
            write!(f, "public_bytes(")?;
            fmt_byte_input_form(inner, f)?;
            write!(f, ")")
        }
        HashingDigestSourceForm::SecretMaterial(inner) => {
            write!(f, "secret_material(")?;
            fmt_secret_input_form(inner, f)?;
            write!(f, ")")
        }
        HashingDigestSourceForm::SingleUseMaterial(inner) => {
            write!(f, "single_use_material(")?;
            fmt_single_use_input_form(inner, f)?;
            write!(f, ")")
        }
    }
}

fn fmt_verified_bytes_form(
    form: HashingVerifiedBytesForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "role={}, scheme={}, disclosure={}, max_slice_bytes={}B",
        form.role().name(),
        form.scheme_id().name(),
        optional_disclosure_name(form.disclosure_mode()),
        form.max_slice_bytes()
    )
}

fn fmt_custody_outcome_form(
    form: HashingCustodyAuditOutcomeForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    write!(f, "scheme={}", form.scheme_id.name())
}

fn fmt_bytes64_digest_form(
    form: HashingBytes64DigestForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "tier={}, mode={}",
        form.security_tier.name(),
        form.customization_mode.name()
    )
}

fn fmt_xof_output_form(form: HashingXofOutputForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(
        f,
        "tier={}, mode={}, output_bytes={}B",
        form.security_tier.name(),
        form.customization_mode.name(),
        form.output_byte_length
    )
}

fn fmt_secret_xof_output_form(
    form: HashingSecretXofOutputForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "tier={}, mode={}, secret_form={}",
        form.security_tier.name(),
        form.customization_mode.name(),
        form.output_secret_form
    )
}

fn fmt_digest_output_form(
    form: HashingDigestOutputForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match form {
        HashingDigestOutputForm::PublicDigest(inner) => {
            write!(f, "public_digest(")?;
            fmt_bytes64_digest_form(inner, f)?;
            write!(f, ")")
        }
        HashingDigestOutputForm::SecretDigest(inner) => {
            write!(f, "secret_digest(")?;
            fmt_secret_xof_output_form(inner, f)?;
            write!(f, ")")
        }
    }
}

fn fmt_xof_envelope_form(
    form: HashingXofOutputEnvelopeForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match form {
        HashingXofOutputEnvelopeForm::PublicStream(inner) => {
            write!(f, "public_stream(")?;
            fmt_xof_output_form(inner, f)?;
            write!(f, ")")
        }
        HashingXofOutputEnvelopeForm::SecretStream(inner) => {
            write!(f, "secret_stream(")?;
            fmt_secret_xof_output_form(inner, f)?;
            write!(f, ")")
        }
    }
}

fn fmt_merkle_root_form(form: MerkleRootForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    let scheme_name = match form.scheme_id() {
        Some(scheme_id) => scheme_id.name(),
        None => "none",
    };
    write!(
        f,
        "role={}, scheme={}, disclosure={}, codec={}",
        form.role().name(),
        scheme_name,
        optional_disclosure_name(form.disclosure_mode()),
        form.codec_kind().name()
    )
}

fn fmt_verification_secret_form(
    form: MerkleVerificationSecretForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "scheme={}, codec={}",
        form.scheme_id.name(),
        form.codec_kind.name()
    )
}

fn fmt_merkle_outboard_form(form: MerkleOutboardForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(
        f,
        "role={}, scheme={}, disclosure={}, codec={}",
        form.role().name(),
        form.scheme_id().name(),
        optional_disclosure_name(form.disclosure_mode()),
        form.codec_kind().name()
    )
}

fn fmt_merkle_verified_slice_form(
    form: MerkleVerifiedSliceForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "role={}, scheme={}, disclosure={}, codec={}",
        form.role().name(),
        form.scheme_id().name(),
        optional_disclosure_name(form.disclosure_mode()),
        form.codec_kind().name()
    )
}

fn fmt_merkle_custody_challenge_form(
    form: MerkleCustodyChallengeForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    let phase = match form {
        MerkleCustodyChallengeForm::Request { .. } => "request",
        MerkleCustodyChallengeForm::AuditPacket { .. } => "audit_packet",
    };
    write!(
        f,
        "phase={}, scheme={}, codec={}",
        phase,
        form.scheme_id().name(),
        form.codec_kind().name()
    )
}

fn fmt_stage_input_form(form: HashingInputForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    let op = form.operation_kind().name();
    match form {
        HashingInputForm::CommitMerkle {
            payload_bytes,
            verification_secret,
        } => write!(
            f,
            "operation={op}, payload_role={}, keyed_secret={}",
            payload_bytes.input_role.name(),
            verification_secret.is_some()
        ),
        HashingInputForm::ExtractVerifiedSlice {
            object_bytes,
            outboard,
            slice_range,
            verification_secret,
        } => write!(
            f,
            "operation={op}, object_role={}, scheme={}, max_slice_bytes={}B, keyed_secret={}",
            object_bytes.input_role.name(),
            outboard.scheme_id().name(),
            slice_range.max_slice_bytes,
            verification_secret.is_some()
        ),
        HashingInputForm::VerifySliceProof {
            expected_root,
            candidate_slice,
            verification_secret,
        } => write!(
            f,
            "operation={op}, root_role={}, slice_scheme={}, keyed_secret={}",
            expected_root.role().name(),
            candidate_slice.scheme_id().name(),
            verification_secret.is_some()
        ),
        HashingInputForm::AnswerCustodyChallenge {
            object_bytes,
            outboard,
            challenge_request,
            verification_secret,
        } => write!(
            f,
            "operation={op}, object_role={}, has_outboard={}, scheme={}, keyed_secret={}",
            object_bytes.input_role.name(),
            outboard.is_some(),
            challenge_request.scheme_id().name(),
            verification_secret.is_some()
        ),
        HashingInputForm::AuditCustodyResponse {
            challenge_request,
            audit_packet,
            verification_secret,
        } => write!(
            f,
            "operation={op}, request_scheme={}, packet_scheme={}, keyed_secret={}",
            challenge_request.scheme_id().name(),
            audit_packet.scheme_id().name(),
            verification_secret.is_some()
        ),
        HashingInputForm::DigestBytes64 {
            public_prefix,
            source,
        }
        | HashingInputForm::ExpandXof {
            public_prefix,
            source,
        } => {
            write!(
                f,
                "operation={op}, has_prefix={}, source=",
                public_prefix.is_some()
            )?;
            fmt_digest_source_form(source, f)
        }
    }
}

fn fmt_stage_output_form(form: HashingOutputForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    let op = form.operation_kind().name();
    match form {
        HashingOutputForm::CommitMerkle { root, outboard } => {
            write!(
                f,
                "operation={op}, has_outboard={}, root=",
                outboard.is_some()
            )?;
            fmt_merkle_root_form(root, f)
        }
        HashingOutputForm::ExtractVerifiedSlice { verified_slice } => {
            write!(f, "operation={op}, verified_slice=")?;
            fmt_merkle_verified_slice_form(verified_slice, f)
        }
        HashingOutputForm::VerifySliceProof { verified_bytes } => {
            write!(f, "operation={op}, verified_bytes=")?;
            fmt_verified_bytes_form(verified_bytes, f)
        }
        HashingOutputForm::AnswerCustodyChallenge { audit_packet } => {
            write!(f, "operation={op}, audit_packet=")?;
            fmt_merkle_custody_challenge_form(audit_packet, f)
        }
        HashingOutputForm::AuditCustodyResponse { outcome } => {
            write!(f, "operation={op}, outcome=")?;
            fmt_custody_outcome_form(outcome, f)
        }
        HashingOutputForm::DigestBytes64 { digest } => {
            write!(f, "operation={op}, digest=")?;
            fmt_digest_output_form(digest, f)
        }
        HashingOutputForm::ExpandXof { xof_output } => {
            write!(f, "operation={op}, xof_output=")?;
            fmt_xof_envelope_form(xof_output, f)
        }
    }
}

impl Display for HashingSlotForm {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}(", self.kind_name())?;
        match *self {
            Self::StageInput(form) => fmt_stage_input_form(form, f)?,
            Self::StageOutput(form) => fmt_stage_output_form(form, f)?,
            Self::ByteInput(form) => fmt_byte_input_form(form, f)?,
            Self::SecretInput(form) => fmt_secret_input_form(form, f)?,
            Self::SingleUseInput(form) => fmt_single_use_input_form(form, f)?,
            Self::SliceRange(form) => fmt_slice_range_form(form, f)?,
            Self::DigestSource(form) => fmt_digest_source_form(form, f)?,
            Self::VerifiedBytes(form) => fmt_verified_bytes_form(form, f)?,
            Self::CustodyAuditOutcome(form) => fmt_custody_outcome_form(form, f)?,
            Self::Bytes64Digest(form) => fmt_bytes64_digest_form(form, f)?,
            Self::XofOutput(form) => fmt_xof_output_form(form, f)?,
            Self::SecretXofOutput(form) => fmt_secret_xof_output_form(form, f)?,
            Self::DigestOutput(form) => fmt_digest_output_form(form, f)?,
            Self::XofEnvelope(form) => fmt_xof_envelope_form(form, f)?,
            Self::MerkleRoot(form) => fmt_merkle_root_form(form, f)?,
            Self::VerificationSecret(form) => fmt_verification_secret_form(form, f)?,
            Self::MerkleOutboard(form) => fmt_merkle_outboard_form(form, f)?,
            Self::MerkleVerifiedSlice(form) => fmt_merkle_verified_slice_form(form, f)?,
            Self::MerkleCustodyChallenge(form) => fmt_merkle_custody_challenge_form(form, f)?,
            Self::SecretWrapperDescriptor(descriptor) => write!(f, "{descriptor}")?,
            Self::SingleUseWrapperDescriptor(descriptor) => write!(f, "{descriptor}")?,
        }
        write!(f, ")")
    }
}

impl HashingRecoverableRefusalDetail {
    /// Lifts this pre-effect recoverable refusal detail into [`HashingRefusalDetail`] without altering carried descriptors.
    #[must_use]
    pub const fn into_refusal_detail(self) -> HashingRefusalDetail {
        match self {
            Self::ReceiptForm {
                slot,
                expected_form,
                received_form,
            } => HashingRefusalDetail::ReceiptFormRefusal {
                slot,
                expected_form,
                received_form,
            },
            Self::UnselectedIdentifier { identifier } => {
                HashingRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => HashingRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => HashingRefusalDetail::KeyPayloadMismatch,
        }
    }
}

impl Display for HashingRecoverableRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptForm {
                slot,
                expected_form: Some(expected),
                received_form,
            } => write!(
                f,
                "receipt_form(slot={slot}, expected={expected}, received={received_form})"
            ),
            Self::ReceiptForm {
                slot,
                expected_form: None,
                received_form,
            } => write!(
                f,
                "receipt_form(slot={slot}, expected=none, received={received_form})"
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            Self::LiveLeaseConflict => write!(f, "live_lease_conflict"),
            Self::KeyPayloadMismatch => write!(f, "key_payload_mismatch"),
        }
    }
}
