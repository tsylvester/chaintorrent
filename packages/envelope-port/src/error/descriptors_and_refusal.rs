//! Projections, input-slot domain compatibility predicates, and secret-free `std::fmt::Display` implementations for [`EnvelopeSlotFormDescriptor`], [`EnvelopeReceiptRefusalReason`], and [`EnvelopeRefusalDetail`].

use crate::declaration::{EnvelopeCrossSlotRelation, EnvelopeInputSlot};

use super::interface::{
    EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail, EnvelopeRefusalKind,
    EnvelopeSlotFormDescriptor, EnvelopeSlotFormKind,
};

impl EnvelopeSlotFormDescriptor {
    /// Projects the closed [`EnvelopeSlotFormKind`] classifying this descriptor's domain.
    #[must_use]
    pub const fn kind(self) -> EnvelopeSlotFormKind {
        match self {
            Self::Secret(_) => EnvelopeSlotFormKind::Secret,
            Self::SingleUse(_) => EnvelopeSlotFormKind::SingleUse,
            Self::CommitMode(_) => EnvelopeSlotFormKind::CommitMode,
            Self::CompatibilitySuiteId(_) => EnvelopeSlotFormKind::CompatibilitySuiteId,
            Self::PrincipalId(_) => EnvelopeSlotFormKind::PrincipalId,
            Self::ParameterSetDigest(_) => EnvelopeSlotFormKind::ParameterSetDigest,
            Self::HandshakeKeyCommitment(_) => EnvelopeSlotFormKind::HandshakeKeyCommitment,
            Self::PqKeyCommitment(_) => EnvelopeSlotFormKind::PqKeyCommitment,
            Self::CredentialProduct(_) => EnvelopeSlotFormKind::CredentialProduct,
            Self::EnvelopePublicKey(_) => EnvelopeSlotFormKind::EnvelopePublicKey,
            Self::EnvelopeSecretKey(_) => EnvelopeSlotFormKind::EnvelopeSecretKey,
            Self::PopStatement(_) => EnvelopeSlotFormKind::PopStatement,
            Self::EnvelopeProduct(_) => EnvelopeSlotFormKind::EnvelopeProduct,
            Self::WrapCoins(_) => EnvelopeSlotFormKind::WrapCoins,
        }
    }

    /// Returns `true` when this descriptor belongs to `slot`'s declared wrapper or product domain.
    #[must_use]
    pub const fn admits_input_slot(self, slot: EnvelopeInputSlot) -> bool {
        let kind_code = self.kind().wire_code();
        match slot {
            EnvelopeInputSlot::KeyGenerationSeed | EnvelopeInputSlot::PairwiseSecretsPayload => {
                kind_code == EnvelopeSlotFormKind::Secret.wire_code()
            }
            EnvelopeInputSlot::CompatibilitySuite => {
                kind_code == EnvelopeSlotFormKind::CompatibilitySuiteId.wire_code()
            }
            EnvelopeInputSlot::RecipientPrincipal => {
                kind_code == EnvelopeSlotFormKind::PrincipalId.wire_code()
            }
            EnvelopeInputSlot::SignerKeyCommitment => {
                kind_code == EnvelopeSlotFormKind::HandshakeKeyCommitment.wire_code()
            }
            EnvelopeInputSlot::RootPqAnchor | EnvelopeInputSlot::ReaderPqAnchor => {
                kind_code == EnvelopeSlotFormKind::PqKeyCommitment.wire_code()
            }
            EnvelopeInputSlot::RecipientPublicKey => {
                kind_code == EnvelopeSlotFormKind::EnvelopePublicKey.wire_code()
            }
            EnvelopeInputSlot::RecipientSecretKey => {
                kind_code == EnvelopeSlotFormKind::EnvelopeSecretKey.wire_code()
            }
            EnvelopeInputSlot::PopStatement => {
                kind_code == EnvelopeSlotFormKind::PopStatement.wire_code()
            }
            EnvelopeInputSlot::ParameterSetDigest => {
                kind_code == EnvelopeSlotFormKind::ParameterSetDigest.wire_code()
            }
            EnvelopeInputSlot::CredentialPayload => {
                kind_code == EnvelopeSlotFormKind::CredentialProduct.wire_code()
            }
            EnvelopeInputSlot::WrapCoins => {
                kind_code == EnvelopeSlotFormKind::WrapCoins.wire_code()
                    || kind_code == EnvelopeSlotFormKind::SingleUse.wire_code()
                    || kind_code == EnvelopeSlotFormKind::CommitMode.wire_code()
            }
            EnvelopeInputSlot::WrappedEnvelope => {
                kind_code == EnvelopeSlotFormKind::EnvelopeProduct.wire_code()
            }
        }
    }
}

impl std::fmt::Display for EnvelopeSlotFormDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::Secret(desc) => write!(f, "{kind_name}={desc}"),
            Self::SingleUse(desc) => write!(f, "{kind_name}={desc}"),
            Self::CommitMode(mode) => write!(f, "{kind_name}={}", mode.name()),
            Self::CompatibilitySuiteId(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::PrincipalId(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::ParameterSetDigest(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::HandshakeKeyCommitment(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::PqKeyCommitment(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::CredentialProduct(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::EnvelopePublicKey(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::EnvelopeSecretKey(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::PopStatement(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::EnvelopeProduct(desc) => write!(f, "{kind_name}={}", desc.name()),
            Self::WrapCoins(desc) => write!(f, "{kind_name}={}", desc.name()),
        }
    }
}

impl EnvelopeReceiptRefusalReason {
    /// Projects `Some(expected_slot)` on [`Self::SlotFormMismatch`] and `None` on plan or channel refusal variants.
    #[must_use]
    pub const fn expected_slot(self) -> Option<EnvelopeInputSlot> {
        match self {
            Self::SlotFormMismatch { expected_slot, .. } => Some(expected_slot),
            Self::ChannelRoleMismatch { .. }
            | Self::OperationMismatch { .. }
            | Self::DisallowedCredentialForm { .. }
            | Self::DisallowedPairwiseKemId { .. }
            | Self::DisallowedWrapCommitMode { .. }
            | Self::UnsupportedKeyOnlyResume { .. } => None,
        }
    }

    /// Projects `Some(received_form)` on [`Self::SlotFormMismatch`] and `None` on plan or channel refusal variants.
    #[must_use]
    pub const fn received_form(self) -> Option<EnvelopeSlotFormDescriptor> {
        match self {
            Self::SlotFormMismatch { received_form, .. } => Some(received_form),
            Self::ChannelRoleMismatch { .. }
            | Self::OperationMismatch { .. }
            | Self::DisallowedCredentialForm { .. }
            | Self::DisallowedPairwiseKemId { .. }
            | Self::DisallowedWrapCommitMode { .. }
            | Self::UnsupportedKeyOnlyResume { .. } => None,
        }
    }

    /// Projects `violated_relation` on [`Self::SlotFormMismatch`] and `None` on plan or channel refusal variants.
    #[must_use]
    pub const fn violated_relation(self) -> Option<EnvelopeCrossSlotRelation> {
        match self {
            Self::SlotFormMismatch {
                violated_relation, ..
            } => violated_relation,
            Self::ChannelRoleMismatch { .. }
            | Self::OperationMismatch { .. }
            | Self::DisallowedCredentialForm { .. }
            | Self::DisallowedPairwiseKemId { .. }
            | Self::DisallowedWrapCommitMode { .. }
            | Self::UnsupportedKeyOnlyResume { .. } => None,
        }
    }
}

impl std::fmt::Display for EnvelopeReceiptRefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SlotFormMismatch {
                expected_slot,
                received_form,
                violated_relation,
            } => match violated_relation {
                Some(relation) => write!(
                    f,
                    "slot `{}` rejected received form `{received_form}` (violated relation `{}`)",
                    expected_slot.name(),
                    relation.name()
                ),
                None => write!(
                    f,
                    "slot `{}` rejected received form `{received_form}`",
                    expected_slot.name()
                ),
            },
            Self::ChannelRoleMismatch {
                member,
                expected_role,
                received_role,
            } => write!(
                f,
                "envelope member `{}` expects channel role `{}`, received `{}`",
                member.name(),
                expected_role.name(),
                received_role.name()
            ),
            Self::OperationMismatch {
                expected_operation,
                received_operation,
            } => write!(
                f,
                "expected envelope operation `{}`, received `{}`",
                expected_operation.name(),
                received_operation.name()
            ),
            Self::DisallowedCredentialForm {
                member,
                credential_form,
            } => write!(
                f,
                "envelope member `{}` refuses credential form `{}`",
                member.name(),
                credential_form.name()
            ),
            Self::DisallowedPairwiseKemId {
                member,
                hpke_kem_id,
            } => write!(
                f,
                "envelope member `{}` refuses pairwise HPKE KEM `{}`",
                member.name(),
                hpke_kem_id.name()
            ),
            Self::DisallowedWrapCommitMode {
                member,
                commit_mode,
                wrap_coins_scope,
            } => write!(
                f,
                "envelope member `{}` refuses wrap commit mode `{}` for scope `{}`",
                member.name(),
                commit_mode.name(),
                wrap_coins_scope.name()
            ),
            Self::UnsupportedKeyOnlyResume { operation } => write!(
                f,
                "stateless envelope operation `{}` refuses key-only idempotency resume",
                operation.name()
            ),
        }
    }
}

impl EnvelopeRefusalDetail {
    /// Classifies this family-level refusal detail as a closed [`EnvelopeRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> EnvelopeRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => EnvelopeRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => EnvelopeRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => EnvelopeRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => EnvelopeRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => EnvelopeRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                EnvelopeRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl std::fmt::Display for EnvelopeRefusalDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::ReceiptFormRefusal { reason } => write!(f, "{kind_name}: {reason}"),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{kind_name}: `{}`", identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{kind_name}: version={} kind={} fencing_sequence={} settled_at_unix_millis={}",
                outcome.record_version().name(),
                outcome.outcome_kind().name(),
                outcome.fencing_token().sequence(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => write!(f, "{kind_name}"),
        }
    }
}
