//! Projections, input-slot domain compatibility predicates, and secret-free `std::fmt::Display` implementations for [`EnvelopeSlotFormDescriptor`], [`EnvelopeSlotFormMismatch`], [`EnvelopeReceiptRefusalReason`], and [`EnvelopeRefusalDetail`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeKind;

use crate::declaration::{EnvelopeCrossSlotRelation, EnvelopeInputSlot};

use super::interface::{
    EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail, EnvelopeRefusalKind,
    EnvelopeSlotFormDescriptor, EnvelopeSlotFormKind, EnvelopeSlotFormMismatch,
    EnvelopeWrapCoinsSlotForm,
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

impl EnvelopeSlotFormMismatch {
    /// Projects the [`EnvelopeInputSlot`] whose form expectation rejected this received descriptor.
    #[must_use]
    pub const fn expected_slot(self) -> EnvelopeInputSlot {
        match self {
            Self::KeyGenerationSeed(_) => EnvelopeInputSlot::KeyGenerationSeed,
            Self::CompatibilitySuite(_) => EnvelopeInputSlot::CompatibilitySuite,
            Self::RecipientPrincipal(_) => EnvelopeInputSlot::RecipientPrincipal,
            Self::SignerKeyCommitment(_) => EnvelopeInputSlot::SignerKeyCommitment,
            Self::RootPqAnchor(_) => EnvelopeInputSlot::RootPqAnchor,
            Self::ReaderPqAnchor(_) => EnvelopeInputSlot::ReaderPqAnchor,
            Self::RecipientPublicKey(_) => EnvelopeInputSlot::RecipientPublicKey,
            Self::RecipientSecretKey(_) => EnvelopeInputSlot::RecipientSecretKey,
            Self::PopStatement(_) => EnvelopeInputSlot::PopStatement,
            Self::ParameterSetDigest(_) => EnvelopeInputSlot::ParameterSetDigest,
            Self::CredentialPayload(_) => EnvelopeInputSlot::CredentialPayload,
            Self::PairwiseSecretsPayload(_) => EnvelopeInputSlot::PairwiseSecretsPayload,
            Self::WrapCoins(_) => EnvelopeInputSlot::WrapCoins,
            Self::WrappedEnvelope(_) => EnvelopeInputSlot::WrappedEnvelope,
        }
    }

    /// Projects the closed [`EnvelopeSlotFormDescriptor`] observed on the rejected slot input.
    #[must_use]
    pub const fn received_form(self) -> EnvelopeSlotFormDescriptor {
        match self {
            Self::KeyGenerationSeed(desc) | Self::PairwiseSecretsPayload(desc) => {
                EnvelopeSlotFormDescriptor::Secret(desc)
            }
            Self::CompatibilitySuite(desc) => {
                EnvelopeSlotFormDescriptor::CompatibilitySuiteId(desc)
            }
            Self::RecipientPrincipal(desc) => EnvelopeSlotFormDescriptor::PrincipalId(desc),
            Self::SignerKeyCommitment(desc) => {
                EnvelopeSlotFormDescriptor::HandshakeKeyCommitment(desc)
            }
            Self::RootPqAnchor(desc) | Self::ReaderPqAnchor(desc) => {
                EnvelopeSlotFormDescriptor::PqKeyCommitment(desc)
            }
            Self::RecipientPublicKey(desc) => EnvelopeSlotFormDescriptor::EnvelopePublicKey(desc),
            Self::RecipientSecretKey(desc) => EnvelopeSlotFormDescriptor::EnvelopeSecretKey(desc),
            Self::PopStatement(desc) => EnvelopeSlotFormDescriptor::PopStatement(desc),
            Self::ParameterSetDigest(desc) => EnvelopeSlotFormDescriptor::ParameterSetDigest(desc),
            Self::CredentialPayload(desc) => EnvelopeSlotFormDescriptor::CredentialProduct(desc),
            Self::WrapCoins(wrap_form) => match wrap_form {
                EnvelopeWrapCoinsSlotForm::WrapCoins(desc) => {
                    EnvelopeSlotFormDescriptor::WrapCoins(desc)
                }
                EnvelopeWrapCoinsSlotForm::SingleUse(desc) => {
                    EnvelopeSlotFormDescriptor::SingleUse(desc)
                }
                EnvelopeWrapCoinsSlotForm::CommitMode(mode) => {
                    EnvelopeSlotFormDescriptor::CommitMode(mode)
                }
            },
            Self::WrappedEnvelope(desc) => EnvelopeSlotFormDescriptor::EnvelopeProduct(desc),
        }
    }
}

impl EnvelopeReceiptRefusalReason {
    /// Projects `Some(mismatch.expected_slot())` on [`Self::SlotFormMismatch`] and `None` on plan or channel refusal variants.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-04@v3, IW-05@v2, BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2
    /// // Contract: plan and chain-forms EnvelopeReceiptRefusalReason variants project None across expected_slot, received_form, and violated_relation, and format Display exclusively via canonical closed identifier spellings.
    /// // Arrange: construct DisallowedChainForms for ElgamalBn254Arkworks on ChainPq and ClassicalSignerCommitmentOnPostQuantumChain for MlweCat5 on ChainPq with LaunchStageHandshake.
    /// // Act: inspect expected_slot(), received_form(), violated_relation(), and Display text on both refusal reasons.
    /// // Assert: all three slot projections return None on both reasons, and Display renders canonical member, chain-forms, and handshake key-commitment names.
    /// use envelope_port::declaration::EnvelopeIdentifier;
    /// use envelope_port::error::EnvelopeReceiptRefusalReason;
    /// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
    /// use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
    ///
    /// // Arrange
    /// let disallowed_chain = EnvelopeReceiptRefusalReason::DisallowedChainForms {
    ///     member: EnvelopeIdentifier::ElgamalBn254Arkworks,
    ///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
    /// };
    /// let classical_on_pq =
    ///     EnvelopeReceiptRefusalReason::ClassicalSignerCommitmentOnPostQuantumChain {
    ///         member: EnvelopeIdentifier::MlweCat5,
    ///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
    ///         signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
    ///     };
    ///
    /// // Act
    /// let disallowed_chain_text = disallowed_chain.to_string();
    /// let classical_on_pq_text = classical_on_pq.to_string();
    ///
    /// // Assert
    /// assert_eq!(disallowed_chain.expected_slot(), None);
    /// assert_eq!(disallowed_chain.received_form(), None);
    /// assert_eq!(disallowed_chain.violated_relation(), None);
    /// assert_eq!(
    ///     disallowed_chain_text,
    ///     "envelope member `elgamal_bn254_arkworks` refuses chain-forms profile `pq`"
    /// );
    /// assert_eq!(classical_on_pq.expected_slot(), None);
    /// assert_eq!(classical_on_pq.received_form(), None);
    /// assert_eq!(classical_on_pq.violated_relation(), None);
    /// assert_eq!(
    ///     classical_on_pq_text,
    ///     "envelope member `mlwe_cat5` refuses signer commitment form `handshake_key_commitment_launch_stage` on chain-forms profile `pq`"
    /// );
    /// ```
    #[must_use]
    pub const fn expected_slot(self) -> Option<EnvelopeInputSlot> {
        match self {
            Self::SlotFormMismatch { mismatch, .. } => Some(mismatch.expected_slot()),
            Self::ChannelRoleMismatch { .. }
            | Self::OperationMismatch { .. }
            | Self::DisallowedCredentialForm { .. }
            | Self::DisallowedPairwiseKemId { .. }
            | Self::DisallowedWrapCommitMode { .. }
            | Self::DisallowedChainForms { .. }
            | Self::ClassicalSignerCommitmentOnPostQuantumChain { .. }
            | Self::UnsupportedKeyOnlyResume { .. } => None,
        }
    }

    /// Projects `Some(mismatch.received_form())` on [`Self::SlotFormMismatch`] and `None` on plan or channel refusal variants.
    #[must_use]
    pub const fn received_form(self) -> Option<EnvelopeSlotFormDescriptor> {
        match self {
            Self::SlotFormMismatch { mismatch, .. } => Some(mismatch.received_form()),
            Self::ChannelRoleMismatch { .. }
            | Self::OperationMismatch { .. }
            | Self::DisallowedCredentialForm { .. }
            | Self::DisallowedPairwiseKemId { .. }
            | Self::DisallowedWrapCommitMode { .. }
            | Self::DisallowedChainForms { .. }
            | Self::ClassicalSignerCommitmentOnPostQuantumChain { .. }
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
            | Self::DisallowedChainForms { .. }
            | Self::ClassicalSignerCommitmentOnPostQuantumChain { .. }
            | Self::UnsupportedKeyOnlyResume { .. } => None,
        }
    }
}

impl std::fmt::Display for EnvelopeReceiptRefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SlotFormMismatch {
                mismatch,
                violated_relation,
            } => {
                let expected_slot = mismatch.expected_slot();
                let received_form = mismatch.received_form();
                match violated_relation {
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
                }
            }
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
            Self::DisallowedChainForms {
                member,
                chain_forms,
            } => write!(
                f,
                "envelope member `{}` refuses chain-forms profile `{}`",
                member.name(),
                chain_forms.name()
            ),
            Self::ClassicalSignerCommitmentOnPostQuantumChain {
                member,
                chain_forms,
                signer_commitment_form,
            } => write!(
                f,
                "envelope member `{}` refuses signer commitment form `{}` on chain-forms profile `{}`",
                member.name(),
                signer_commitment_form.name(),
                chain_forms.name()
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
                SettlementOutcomeKind::ObservedServiceSettlement.name(),
                outcome.fencing_token().sequence(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => write!(f, "{kind_name}"),
        }
    }
}
