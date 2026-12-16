//! `KdfReceiptFormMismatch`, `KdfRefusalDetail`, and `KdfErrorCause` projections, reference downcasting, and secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{
    KdfContextFormDescriptor, KdfContextKind, KdfKeyInputFormDescriptor, KdfOutputFormDescriptor,
    KdfOutputWidthDescriptor,
};

use super::interface::{
    KdfCauseKind, KdfError, KdfErrorCause, KdfErrorInvariantError, KdfErrorTryNewError,
    KdfReceiptFormMismatch, KdfReceiptMismatchKind, KdfRefusalDetail, KdfRefusalKind,
};

fn write_key_input_form(
    form: KdfKeyInputFormDescriptor,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    let kind_name = form.kind().name();
    match form {
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form } => {
            write!(f, "{kind_name}({secret_form})")
        }
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form } => {
            write!(f, "{kind_name}({single_use_form})")
        }
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        }
        | KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => write!(f, "{kind_name}({})", encapsulated_key_form.name()),
    }
}

fn write_context_form(form: KdfContextFormDescriptor, f: &mut Formatter<'_>) -> std::fmt::Result {
    match form {
        KdfContextFormDescriptor::BoundedPublicTranscript => {
            f.write_str(KdfContextKind::BoundedPublicTranscript.name())
        }
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form,
            group_index_form,
            counter_layout,
        } => write!(
            f,
            "{}(deployment_id={}, group_index={}, counter_layout={})",
            KdfContextKind::DeploymentPieceGroup.name(),
            deployment_id_form.name(),
            group_index_form.name(),
            counter_layout.name()
        ),
        KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form,
            parameter_set_digest_form,
            group_index_form,
            counter_layout,
            credential_form,
            wrap_suite,
        } => write!(
            f,
            "{}(deployment_id={}, parameter_set_digest={}, group_index={}, counter_layout={}, credential_form={}, wrap_suite={})",
            KdfContextKind::SidecarParameterSetGroup.name(),
            deployment_id_form.name(),
            parameter_set_digest_form.name(),
            group_index_form.name(),
            counter_layout.name(),
            credential_form.name(),
            wrap_suite.name()
        ),
        KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form,
            parameter_set_digest_form,
            group_index_form,
            capsule_form,
        } => write!(
            f,
            "{}(deployment_id={}, parameter_set_digest={}, group_index={}, capsule_form={})",
            KdfContextKind::DualKemCapsuleTranscript.name(),
            deployment_id_form.name(),
            parameter_set_digest_form.name(),
            group_index_form.name(),
            capsule_form.name()
        ),
        KdfContextFormDescriptor::PairwiseSessionTranscript => {
            f.write_str(KdfContextKind::PairwiseSessionTranscript.name())
        }
    }
}

fn write_output_form(form: KdfOutputFormDescriptor, f: &mut Formatter<'_>) -> std::fmt::Result {
    let kind_name = form.kind().name();
    match form {
        KdfOutputFormDescriptor::MultiUseSecret { secret_form } => {
            write!(f, "{kind_name}({secret_form})")
        }
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
            write!(f, "{kind_name}({single_use_form})")
        }
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form,
        }
        | KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form,
        } => write!(f, "{kind_name}({})", piece_group_key_form.name()),
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        }
        | KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => write!(f, "{kind_name}({})", encapsulated_key_form.name()),
    }
}

fn write_output_width(width: KdfOutputWidthDescriptor, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}({}B)", width.kind().name(), width.byte_length())
}

impl KdfReceiptFormMismatch {
    /// Classifies this structured receipt-form mismatch onto [`KdfReceiptMismatchKind`].
    #[must_use]
    pub const fn kind(self) -> KdfReceiptMismatchKind {
        match self {
            Self::UnacceptedKeyInputForm { .. } => KdfReceiptMismatchKind::UnacceptedKeyInputForm,
            Self::MissingSecondaryKey { .. } => KdfReceiptMismatchKind::MissingSecondaryKey,
            Self::UnexpectedSecondaryKey { .. } => KdfReceiptMismatchKind::UnexpectedSecondaryKey,
            Self::UnacceptedContextForm { .. } => KdfReceiptMismatchKind::UnacceptedContextForm,
            Self::DeploymentOrParameterSetIdentityMismatch { .. } => {
                KdfReceiptMismatchKind::DeploymentOrParameterSetIdentityMismatch
            }
            Self::PieceGroupGeometryMismatch { .. } => {
                KdfReceiptMismatchKind::PieceGroupGeometryMismatch
            }
            Self::SidecarOrCapsuleSuiteMismatch { .. } => {
                KdfReceiptMismatchKind::SidecarOrCapsuleSuiteMismatch
            }
            Self::OutputFormOrPieceGroupTargetMismatch { .. } => {
                KdfReceiptMismatchKind::OutputFormOrPieceGroupTargetMismatch
            }
            Self::CrossSlotRelationViolation { .. } => {
                KdfReceiptMismatchKind::CrossSlotRelationViolation
            }
        }
    }
}

impl Display for KdfReceiptFormMismatch {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match *self {
            Self::UnacceptedKeyInputForm { received_form } => {
                write!(f, "{kind_name}(received_form=")?;
                write_key_input_form(received_form, f)?;
                f.write_str(")")
            }
            Self::MissingSecondaryKey { operation_mode } => {
                write!(f, "{kind_name}(operation_mode={})", operation_mode.name())
            }
            Self::UnexpectedSecondaryKey {
                operation_mode,
                received_form,
            } => {
                write!(
                    f,
                    "{kind_name}(operation_mode={}, received_form=",
                    operation_mode.name()
                )?;
                write_key_input_form(received_form, f)?;
                f.write_str(")")
            }
            Self::UnacceptedContextForm { received_form } => {
                write!(f, "{kind_name}(received_form=")?;
                write_context_form(received_form, f)?;
                f.write_str(")")
            }
            Self::DeploymentOrParameterSetIdentityMismatch {
                deployment_id_form,
                parameter_set_digest_form,
            } => {
                let digest_name = match parameter_set_digest_form {
                    Some(form) => form.name(),
                    None => "none",
                };
                write!(
                    f,
                    "{kind_name}(deployment_id_form={}, parameter_set_digest_form={digest_name})",
                    deployment_id_form.name()
                )
            }
            Self::PieceGroupGeometryMismatch {
                group_index_form,
                counter_layout,
            } => write!(
                f,
                "{kind_name}(group_index_form={}, counter_layout={})",
                group_index_form.name(),
                counter_layout.name()
            ),
            Self::SidecarOrCapsuleSuiteMismatch {
                credential_form,
                wrap_suite,
                capsule_form,
            } => {
                let wrap_name = match wrap_suite {
                    Some(suite) => suite.name(),
                    None => "none",
                };
                let capsule_name = match capsule_form {
                    Some(form) => form.name(),
                    None => "none",
                };
                write!(
                    f,
                    "{kind_name}(credential_form={}, wrap_suite={wrap_name}, capsule_form={capsule_name})",
                    credential_form.name()
                )
            }
            Self::OutputFormOrPieceGroupTargetMismatch {
                target_output_form,
                piece_group_key_form,
                requested_width,
            } => {
                let pgk_name = match piece_group_key_form {
                    Some(form) => form.name(),
                    None => "none",
                };
                write!(f, "{kind_name}(target_output_form=")?;
                write_output_form(target_output_form, f)?;
                write!(f, ", piece_group_key_form={pgk_name}, requested_width=")?;
                write_output_width(requested_width, f)?;
                f.write_str(")")
            }
            Self::CrossSlotRelationViolation {
                relation,
                suite_kdf,
                capability_choice,
                identity_scope,
            } => {
                let capability_name = match capability_choice {
                    Some(choice) => choice.name(),
                    None => "none",
                };
                let scope_name = match identity_scope {
                    Some(scope) => scope.name(),
                    None => "none",
                };
                write!(
                    f,
                    "{kind_name}(relation={}, suite_kdf={}, capability_choice={capability_name}, identity_scope={scope_name})",
                    relation.name(),
                    suite_kdf.name()
                )
            }
        }
    }
}

impl KdfRefusalDetail {
    /// Classifies this family-level refusal detail onto [`KdfRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> KdfRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => KdfRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => KdfRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => KdfRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => KdfRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => KdfRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => KdfRefusalKind::AlreadyClaimedSingleUseOutput,
        }
    }
}

impl Display for KdfRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::ReceiptFormRefusal {
                expected_slot,
                mismatch,
            } => write!(
                f,
                "{kind_name}(expected_slot={}, mismatch={mismatch})",
                expected_slot.name()
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{kind_name}(identifier={})", identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{kind_name}(record_version={}, fencing_token={}, settled_at_unix_millis={}, outcome_kind={})",
                outcome.record_version().name(),
                outcome.fencing_token().sequence(),
                outcome.settled_at_unix_millis(),
                outcome.outcome_kind().name()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(kind_name),
        }
    }
}

impl KdfErrorCause {
    /// Classifies this cause onto [`KdfCauseKind`].
    #[must_use]
    pub const fn kind(&self) -> KdfCauseKind {
        match self {
            Self::OpaqueMemberSource(_) => KdfCauseKind::OpaqueMemberSource,
            Self::FamilyRefusal(_) => KdfCauseKind::FamilyRefusal,
        }
    }

    /// Borrows the [`KdfRefusalDetail`] when this cause is [`Self::FamilyRefusal`], or `None` on [`Self::OpaqueMemberSource`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&KdfRefusalDetail> {
        match self {
            Self::OpaqueMemberSource(_) => None,
            Self::FamilyRefusal(detail) => Some(detail),
        }
    }

    /// Borrows the opaque thread-safe concrete member error trait object when this cause is [`Self::OpaqueMemberSource`].
    #[must_use]
    pub fn opaque_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match self {
            Self::OpaqueMemberSource(source) => Some(source.as_ref()),
            Self::FamilyRefusal(_) => None,
        }
    }

    /// Downcasts the opaque concrete member error by shared reference to `E` when `E` matches the dynamic member error type.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::OpaqueMemberSource(source) => source.downcast_ref::<E>(),
            Self::FamilyRefusal(_) => None,
        }
    }
}

impl Debug for KdfError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdfError")
            .field("disposition", &self.disposition)
            .field("member", &self.member)
            .field("domain_profile", &self.domain_profile)
            .field("stage_key", &self.stage_key())
            .field("cause", self.cause())
            .field("unconsumed_inputs", self.unconsumed_inputs())
            .finish()
    }
}

impl Display for KdfError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_name = match self.member {
            Some(member) => member.name(),
            None => "none",
        };
        let profile_name = match self.domain_profile {
            Some(profile) => profile.name(),
            None => "none",
        };
        write!(
            f,
            "kdf-port error (disposition={}, member={member_name}, domain_profile={profile_name}, stage_key=",
            self.disposition.name()
        )?;
        match self.stage_key() {
            Some(key) => write!(
                f,
                "{}:{}",
                key.scope_kind().name(),
                key.issued_at_unix_millis()
            )?,
            None => f.write_str("none")?,
        }
        write!(f, ", cause=")?;
        match self.cause() {
            KdfErrorCause::OpaqueMemberSource(source) => write!(f, "{source}")?,
            KdfErrorCause::FamilyRefusal(detail) => write!(f, "{detail}")?,
        }
        write!(f, ", {})", self.unconsumed_inputs())
    }
}

impl Error for KdfError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self.cause() {
            KdfErrorCause::OpaqueMemberSource(err) => Some(err.as_ref()),
            KdfErrorCause::FamilyRefusal(_) => None,
        }
    }
}

impl Display for KdfErrorInvariantError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::MissingMemberForOpaqueSource => write!(
                f,
                "KdfError with opaque_member_source cause requires an active KdfIdentifier member"
            ),
            Self::MemberPresentOnUnselectedIdentifier { member, unselected } => write!(
                f,
                "KdfError unselected_identifier refusal ({}) cannot carry active member {}",
                unselected.name(),
                member.name()
            ),
            Self::ReplayedFailureCarriesOutputProducts => write!(
                f,
                "KdfError replayed_failure refusal cannot wrap an output_products settlement record"
            ),
            Self::UnconsumedInputsForbiddenForDisposition { disposition } => write!(
                f,
                "KdfError post-custody disposition {} cannot carry unconsumed single-use inputs",
                disposition.name()
            ),
            Self::UnconsumedInputsForbiddenOnReplayedFailure => write!(
                f,
                "KdfError replayed_failure refusal cannot carry unconsumed single-use inputs"
            ),
        }
    }
}

impl Error for KdfErrorInvariantError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for KdfErrorTryNewError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdfErrorTryNewError")
            .field("reason", &self.reason)
            .field("unconsumed_inputs", self.unconsumed_inputs())
            .finish()
    }
}

impl Display for KdfErrorTryNewError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "KdfError construction refused ({}): {}",
            self.unconsumed_inputs(),
            self.reason
        )
    }
}

impl Error for KdfErrorTryNewError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}
