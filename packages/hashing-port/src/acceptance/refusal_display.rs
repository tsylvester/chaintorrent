//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::HashingCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::merkle_commitment::{
    MerkleCustodyChallengeForm, MerkleRootForm, MerkleVerifiedSliceForm,
};

use super::interface::HashingCompositionRefusal;

fn format_root_form(root_form: MerkleRootForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    let role = root_form.role().name();
    let codec = root_form.codec_kind().name();
    match (root_form.disclosure_mode(), root_form.scheme_id()) {
        (Some(disclosure), Some(scheme)) => {
            write!(f, "{role}:{}:{}:{codec}", disclosure.name(), scheme.name())
        }
        (Some(disclosure), None) => {
            write!(f, "{role}:{}:{codec}", disclosure.name())
        }
        (None, Some(scheme)) => {
            write!(f, "{role}:{}:{codec}", scheme.name())
        }
        (None, None) => {
            write!(f, "{role}:{codec}")
        }
    }
}

fn format_verified_slice_form(
    slice_form: MerkleVerifiedSliceForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    let role = slice_form.role().name();
    let scheme = slice_form.scheme_id().name();
    let codec = slice_form.codec_kind().name();
    match slice_form.disclosure_mode() {
        Some(disclosure) => write!(f, "{role}:{}:{scheme}:{codec}", disclosure.name()),
        None => write!(f, "{role}:{scheme}:{codec}"),
    }
}

fn format_challenge_form(
    challenge_form: MerkleCustodyChallengeForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    let phase = if challenge_form.is_audit_packet() {
        "audit_packet"
    } else {
        "request"
    };
    write!(
        f,
        "{phase}:{}:{}",
        challenge_form.scheme_id().name(),
        challenge_form.codec_kind().name()
    )
}

impl Display for HashingCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::OperationKindMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "hashing stage operation '{}' does not match input form operation '{}'",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::OptionC1RequiresCtMerkle512 {
                role,
                disclosure_mode,
                member_scheme_id,
            } => match disclosure_mode {
                Some(mode) => write!(
                    f,
                    "Option C1 universal ct_merkle_512_4k_v1 required for role '{}' (disclosure '{}'), got member scheme '{}'",
                    role.name(),
                    mode.name(),
                    member_scheme_id.name()
                ),
                None => write!(
                    f,
                    "Option C1 universal ct_merkle_512_4k_v1 required for role '{}', got member scheme '{}'",
                    role.name(),
                    member_scheme_id.name()
                ),
            },
            Self::CommitmentSchemeMismatch {
                slot,
                expected_scheme_id,
                actual_scheme_id,
            } => match slot {
                Some(input_slot) => write!(
                    f,
                    "commitment scheme mismatch on slot '{}': expected '{}', got '{}'",
                    input_slot.name(),
                    expected_scheme_id.name(),
                    actual_scheme_id.name()
                ),
                None => write!(
                    f,
                    "commitment scheme mismatch on stage target: expected '{}', got '{}'",
                    expected_scheme_id.name(),
                    actual_scheme_id.name()
                ),
            },
            Self::SecurityTierMismatch {
                expected_security_tier,
                member_security_tier,
            } => write!(
                f,
                "hashing security tier mismatch: stage expects '{}', member declares '{}'",
                expected_security_tier.name(),
                member_security_tier.name()
            ),
            Self::UnacceptedObjectRole { role } => write!(
                f,
                "merkle object role '{}' is not accepted by member declaration",
                role.name()
            ),
            Self::UnacceptedDisclosureMode { disclosure_mode } => write!(
                f,
                "plaintext root disclosure mode '{}' is not accepted by member declaration",
                disclosure_mode.name()
            ),
            Self::UnacceptedCodecKind { slot, codec_kind } => match slot {
                Some(input_slot) => write!(
                    f,
                    "merkle codec kind '{}' on slot '{}' is not accepted by member declaration",
                    codec_kind.name(),
                    input_slot.name()
                ),
                None => write!(
                    f,
                    "merkle codec kind '{}' on stage target is not accepted by member declaration",
                    codec_kind.name()
                ),
            },
            Self::UnacceptedByteInputRole { slot, input_role } => write!(
                f,
                "byte input role '{}' on slot '{}' is not accepted by member declaration",
                input_role.name(),
                slot.name()
            ),
            Self::ByteInputRoleMismatch {
                slot,
                expected_object_role,
                actual_input_role,
            } => match expected_object_role {
                Some(expected_role) => write!(
                    f,
                    "byte input role '{}' on slot '{}' does not match expected merkle object role '{}'",
                    actual_input_role.name(),
                    slot.name(),
                    expected_role.name()
                ),
                None => write!(
                    f,
                    "byte input role '{}' on slot '{}' is not a streamable custody-challenge object role",
                    actual_input_role.name(),
                    slot.name()
                ),
            },
            Self::UnacceptedCustomizationMode { customization_mode } => write!(
                f,
                "hashing customization mode '{}' is not accepted by member declaration",
                customization_mode.name()
            ),
            Self::MissingRequiredCrossSlotRelation { required_relation } => write!(
                f,
                "member declaration omits required cross-slot relation '{}'",
                required_relation.name()
            ),
            Self::FormBoundOutOfRange {
                slot,
                field,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => match slot {
                Some(input_slot) => write!(
                    f,
                    "form bound '{}' on slot '{}' out of range [{min_bytes}, {max_bytes}]: got {actual_bytes}",
                    field.name(),
                    input_slot.name()
                ),
                None => write!(
                    f,
                    "form bound '{}' on stage parameters out of range [{min_bytes}, {max_bytes}]: got {actual_bytes}",
                    field.name()
                ),
            },
            Self::SliceRangeExceedsStageLimit {
                stage_max_slice_bytes,
                range_max_slice_bytes,
            } => write!(
                f,
                "slice range max_slice_bytes ({range_max_slice_bytes}) exceeds stage max_slice_bytes ({stage_max_slice_bytes})"
            ),
            Self::OutboardUnsupportedForRootForm { target_root_form } => {
                write!(
                    f,
                    "merkle outboard emission is unsupported for target root form '"
                )?;
                format_root_form(target_root_form, f)?;
                write!(f, "'")
            }
            Self::UnsupportedRootFormForSliceVerification { expected_root_form } => {
                write!(f, "expected merkle root form '")?;
                format_root_form(expected_root_form, f)?;
                write!(f, "' does not support verified-slice proof verification")
            }
            Self::MissingVerificationSecretForKeyedPlaintext { scheme_id } => write!(
                f,
                "missing verification_secret input slot for keyed plaintext under scheme '{}'",
                scheme_id.name()
            ),
            Self::UnexpectedVerificationSecret { actual_secret_form } => write!(
                f,
                "unexpected verification_secret (scheme '{}', codec '{}') supplied to non-keyed operation",
                actual_secret_form.scheme_id.name(),
                actual_secret_form.codec_kind.name()
            ),
            Self::ExpectedRootSliceMismatch {
                expected_root_form,
                candidate_slice_form,
            } => {
                write!(f, "expected merkle root form '")?;
                format_root_form(expected_root_form, f)?;
                write!(f, "' does not match candidate verified slice form '")?;
                format_verified_slice_form(candidate_slice_form, f)?;
                write!(f, "'")
            }
            Self::InvalidCustodyChallengeSlotPhase { slot, actual_form } => {
                write!(
                    f,
                    "invalid custody-challenge phase on slot '{}': got '",
                    slot.name()
                )?;
                format_challenge_form(actual_form, f)?;
                write!(f, "'")
            }
            Self::NoUnkeyedCustodyAuditRoleDeclared { scheme_id } => write!(
                f,
                "member declaration for scheme '{}' admits no unkeyed streamable custody-audit object role",
                scheme_id.name()
            ),
            Self::ConfidentialSourceRequiresSecretOutput { operation } => write!(
                f,
                "confidential input source on operation '{}' requires a secret-wrapped output target",
                operation.name()
            ),
            Self::PublicSourceCannotEmitSecretOutput { operation } => write!(
                f,
                "non-confidential input source on operation '{}' cannot emit a secret-wrapped output",
                operation.name()
            ),
            Self::SecretDigestWidthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "secret digest output declared byte length {actual_bytes} does not equal required {expected_bytes} bytes"
            ),
        }
    }
}

impl Error for HashingCompositionRefusal {}
