//! `#[cfg(any(test, feature = "test-support"))]` `Debug`, canonical `ALL` / `name` / `Display`, and `std::error::Error` implementations for producer and consumer contract-runner types (`CR-01`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::error::CipherRefusalKind;

use super::interface::{
    CipherConsumerContractCheck, CipherConsumerContractDeps, CipherConsumerContractError,
    CipherProducerContractCheck, CipherProducerContractDeps, CipherProducerContractError,
    RelatedCipherCallSampleSpec,
};

impl Debug for CipherProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherProducerContractDeps")
            .field("member", &"Arc<dyn ICipherPort>")
            .finish()
    }
}

impl Debug for CipherConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherConsumerContractDeps")
            .field("member", &"Arc<dyn ICipherPort>")
            .finish()
    }
}

impl CipherProducerContractCheck {
    /// Complete ordered array of all eight closed [`CipherProducerContractCheck`] variants.
    pub const ALL: [Self; 8] = [
        Self::MultiUseEncryptOutputConformance,
        Self::SingleUseKeyEncryptCommit,
        Self::SingleUseIvEncryptCommitAndSuccessor,
        Self::SingleUseBothEncryptCommit,
        Self::MultiUseDecryptOutputConformance,
        Self::SingleUseKeyDecryptCommit,
        Self::EncryptDecryptRoundTrip,
        Self::SeekableSubSliceConsistency,
    ];

    /// Total canonical lowercase snake-case spelling for this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MultiUseEncryptOutputConformance => "multi_use_encrypt_output_conformance",
            Self::SingleUseKeyEncryptCommit => "single_use_key_encrypt_commit",
            Self::SingleUseIvEncryptCommitAndSuccessor => {
                "single_use_iv_encrypt_commit_and_successor"
            }
            Self::SingleUseBothEncryptCommit => "single_use_both_encrypt_commit",
            Self::MultiUseDecryptOutputConformance => "multi_use_decrypt_output_conformance",
            Self::SingleUseKeyDecryptCommit => "single_use_key_decrypt_commit",
            Self::EncryptDecryptRoundTrip => "encrypt_decrypt_round_trip",
            Self::SeekableSubSliceConsistency => "seekable_sub_slice_consistency",
        }
    }
}

impl Display for CipherProducerContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl CipherConsumerContractCheck {
    /// Complete ordered array of all eight closed [`CipherConsumerContractCheck`] variants.
    pub const ALL: [Self; 8] = [
        Self::AcceptedFormsAndExactBounds,
        Self::UnselectedMemberRefusal,
        Self::ResumeByKeyEnvelopeRefusal,
        Self::UnacceptedDescriptorAndCustodyRefusal,
        Self::CrossSlotIdentityAndGroupMismatch,
        Self::OutOfBoundsAlignmentAndCounterOverflow,
        Self::MalformedProductValueRefusal,
        Self::SingleUsePreEffectMoveRecovery,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsAndExactBounds => "accepted_forms_and_exact_bounds",
            Self::UnselectedMemberRefusal => "unselected_member_refusal",
            Self::ResumeByKeyEnvelopeRefusal => "resume_by_key_envelope_refusal",
            Self::UnacceptedDescriptorAndCustodyRefusal => {
                "unaccepted_descriptor_and_custody_refusal"
            }
            Self::CrossSlotIdentityAndGroupMismatch => "cross_slot_identity_and_group_mismatch",
            Self::OutOfBoundsAlignmentAndCounterOverflow => {
                "out_of_bounds_alignment_and_counter_overflow"
            }
            Self::MalformedProductValueRefusal => "malformed_product_value_refusal",
            Self::SingleUsePreEffectMoveRecovery => "single_use_pre_effect_move_recovery",
        }
    }
}

impl Display for CipherConsumerContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

fn fmt_secret_free_spec_summary(
    f: &mut Formatter<'_>,
    spec: &RelatedCipherCallSampleSpec,
) -> std::fmt::Result {
    write!(
        f,
        "member={}, operation={}, layout={}, iv_custody={}, key_custody={}, geometry_form={}, group={}, offset={}, start_block={}, len={}, final={}",
        spec.identifier.name(),
        spec.plan_params.operation.name(),
        spec.plan_params.counter_layout.name(),
        spec.plan_params.iv_custody_mode.name(),
        spec.plan_params.key_custody_mode.name(),
        spec.piece_geometry_form.name(),
        spec.group_index.index(),
        spec.group_byte_offset,
        spec.starting_block_index,
        spec.slice_byte_length,
        spec.is_final_deployment_slice,
    )
}

impl Display for CipherProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedCallRefusal {
                check,
                minimized_regression,
                error,
            } => {
                write!(
                    f,
                    "cipher producer contract check `{}` refused accepted sample (",
                    check.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                write!(f, "): {error}")
            }
            Self::EmittedFormMismatch {
                check,
                minimized_regression,
                expected_form,
                actual_form,
            } => {
                write!(
                    f,
                    "cipher producer contract check `{}` emitted form `{}` instead of `{}` (",
                    check.name(),
                    actual_form.name(),
                    expected_form.name(),
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                f.write_str(")")
            }
            Self::OutputReceiptDecodeFailed {
                check,
                minimized_regression,
                error,
            } => {
                write!(
                    f,
                    "cipher producer contract check `{}` failed output receipt decode (",
                    check.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                write!(f, "): {error}")
            }
            Self::InheritedMetadataOrLengthViolation {
                check,
                minimized_regression,
                expected_byte_length,
                actual_byte_length,
            } => {
                write!(
                    f,
                    "cipher producer contract check `{}` violated inherited metadata or slice byte length (expected {expected_byte_length}B, got {actual_byte_length}B; ",
                    check.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                f.write_str(")")
            }
            Self::SingleUseCommitOrCommittedIvViolation {
                check,
                minimized_regression,
                expected_key_commit,
                actual_key_commit,
                expected_iv_commit,
                actual_iv_commit,
            } => {
                write!(
                    f,
                    "cipher producer contract check `{}` violated single-use commit or committed IV contract (key_commit expected={expected_key_commit}/actual={actual_key_commit}, iv_commit expected={expected_iv_commit}/actual={actual_iv_commit}; ",
                    check.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                f.write_str(")")
            }
            Self::RoundTripOrSeekableMismatch {
                check,
                minimized_regression,
                starting_block_index,
                slice_byte_length,
            } => {
                write!(
                    f,
                    "cipher producer contract check `{}` failed round-trip or seekable sub-slice consistency at block {starting_block_index} ({slice_byte_length}B; ",
                    check.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                f.write_str(")")
            }
        }
    }
}

impl Error for CipherProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnexpectedCallRefusal { error, .. } => Some(error),
            Self::OutputReceiptDecodeFailed { error, .. } => Some(error),
            Self::EmittedFormMismatch { .. }
            | Self::InheritedMetadataOrLengthViolation { .. }
            | Self::SingleUseCommitOrCommittedIvViolation { .. }
            | Self::RoundTripOrSeekableMismatch { .. } => None,
        }
    }
}

impl Display for CipherConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AcceptedSampleRefused {
                check,
                minimized_regression,
                error,
            } => {
                write!(
                    f,
                    "cipher consumer contract check `{}` refused accepted sample (",
                    check.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                write!(f, "): {error}")
            }
            Self::InvalidSampleAccepted {
                check,
                minimized_regression,
                emitted_form,
            } => {
                write!(
                    f,
                    "cipher consumer contract check `{}` accepted invalid input and emitted `{}` (",
                    check.name(),
                    emitted_form.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                f.write_str(")")
            }
            Self::UnexpectedDisposition {
                check,
                minimized_regression,
                expected_disposition,
                actual_disposition,
            } => {
                write!(
                    f,
                    "cipher consumer contract check `{}` returned disposition `{}` instead of `{}` (",
                    check.name(),
                    actual_disposition.name(),
                    expected_disposition.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                f.write_str(")")
            }
            Self::UnexpectedRefusalKind {
                check,
                minimized_regression,
                expected_refusal_kind,
                actual_refusal_kind,
            } => {
                let actual_name = actual_refusal_kind.map_or("none", CipherRefusalKind::name);
                write!(
                    f,
                    "cipher consumer contract check `{}` returned refusal kind `{actual_name}` instead of `{}` (",
                    check.name(),
                    expected_refusal_kind.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                f.write_str(")")
            }
            Self::SingleUseRecoveryMismatch {
                check,
                minimized_regression,
                expected_key_form,
                actual_key_form,
                expected_iv_form,
                actual_iv_form,
            } => {
                let exp_key = expected_key_form.map_or("none", |d| d.name());
                let act_key = actual_key_form.map_or("none", |d| d.name());
                let exp_iv = expected_iv_form.map_or("none", |d| d.name());
                let act_iv = actual_iv_form.map_or("none", |d| d.name());
                write!(
                    f,
                    "cipher consumer contract check `{}` single-use recovery mismatch (key expected={exp_key}/actual={act_key}, iv expected={exp_iv}/actual={act_iv}; ",
                    check.name()
                )?;
                fmt_secret_free_spec_summary(f, &minimized_regression.spec)?;
                f.write_str(")")
            }
        }
    }
}

impl Error for CipherConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AcceptedSampleRefused { error, .. } => Some(error),
            Self::InvalidSampleAccepted { .. }
            | Self::UnexpectedDisposition { .. }
            | Self::UnexpectedRefusalKind { .. }
            | Self::SingleUseRecoveryMismatch { .. } => None,
        }
    }
}
