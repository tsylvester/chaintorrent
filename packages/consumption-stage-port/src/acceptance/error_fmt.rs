//! Closed freshness-window spellings, input-form operation projection, and secret-free `Display` and `std::error::Error` implementations for [`ConsumptionStageCompositionRefusal`] in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use crate::declaration::ConsumptionOperationKind;

use super::interface::{
    ConsumptionFreshnessWindowKind, ConsumptionStageCompositionRefusal, ConsumptionStageInputForms,
};

impl ConsumptionFreshnessWindowKind {
    /// Complete ordered array of all closed [`ConsumptionFreshnessWindowKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::StateViewTauSoft, Self::WalletAssertionTauWallet];

    /// Returns the distinct canonical lowercase snake-case spelling of this freshness-window discriminator.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StateViewTauSoft => "state_view_tau_soft",
            Self::WalletAssertionTauWallet => "wallet_assertion_tau_wallet",
        }
    }
}

impl ConsumptionStageInputForms {
    /// Projects this closed input-form sum variant onto its matching [`ConsumptionOperationKind`].
    #[must_use]
    pub const fn operation(&self) -> ConsumptionOperationKind {
        match self {
            Self::AuthorizeAttempt(_) => ConsumptionOperationKind::AuthorizeAttempt,
            Self::UnwrapCredentialAndDecryptGroup(_) => {
                ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
            }
            Self::EvaluateIntervalZeroization(_) => {
                ConsumptionOperationKind::EvaluateIntervalZeroization
            }
        }
    }
}

impl Display for ConsumptionStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationNotAccepted { operation } => write!(
                f,
                "consumption operation {} is not accepted by member declaration",
                operation.name()
            ),
            Self::OperationInputFormMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "input forms for operation {} disagree with planned operation {}",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::RequiredInnerFamilyMissing {
                operation,
                inner_family,
            } => write!(
                f,
                "member declaration for operation {} is missing required inner family {}",
                operation.name(),
                inner_family.name()
            ),
            Self::RequiredCrossSlotRelationMissing {
                operation,
                relation,
            } => write!(
                f,
                "member declaration for operation {} is missing required cross-slot relation {}",
                operation.name(),
                relation.name()
            ),
            Self::QuorumConfiguredNodesBelowDeclarationMinimum {
                configured_nodes,
                declaration_min_nodes,
            } => write!(
                f,
                "planned quorum configured_nodes {} is below declaration minimum {}",
                configured_nodes, declaration_min_nodes
            ),
            Self::QuorumRequiredAgreementsBelowDeclarationMinimum {
                required_agreements,
                declaration_min_agreements,
            } => write!(
                f,
                "planned quorum required_agreements {} is below declaration minimum {}",
                required_agreements, declaration_min_agreements
            ),
            Self::FreshnessWindowExceedsDeclarationMaximum {
                window_kind,
                actual_seconds,
                declaration_max_seconds,
            } => write!(
                f,
                "planned freshness window {} ({}s) exceeds declaration maximum {}s",
                window_kind.name(),
                actual_seconds,
                declaration_max_seconds
            ),
            Self::PendingSettlementAttemptsExceedDeclarationMaximum {
                actual_attempts,
                declaration_max_attempts,
            } => write!(
                f,
                "planned pending-settlement max_attempts {} exceeds declaration maximum {}",
                actual_attempts, declaration_max_attempts
            ),
            Self::BatchSizeExceedsDeclarationMaximum {
                actual_batch_size,
                declaration_max_batch_size,
            } => write!(
                f,
                "planned max_batch_size {} exceeds declaration maximum {}",
                actual_batch_size, declaration_max_batch_size
            ),
            Self::HashCardFormNotAccepted { form } => write!(
                f,
                "hash_card form {} is not accepted by member declaration",
                form.name()
            ),
            Self::CompatibilityStatementFormNotAccepted { form } => write!(
                f,
                "compatibility_statement form {} is not accepted by member declaration",
                form.name()
            ),
            Self::ReleaseSetFormNotAccepted { form } => write!(
                f,
                "release_set form {} is not accepted by member declaration",
                form.name()
            ),
            Self::PieceGeometryFormNotAccepted { form } => write!(
                f,
                "piece_geometry form {:?} is not accepted by member declaration",
                form
            ),
            Self::GroupIndexFormNotAccepted { form } => write!(
                f,
                "group_index form {} is not accepted by member declaration",
                form.name()
            ),
            Self::CommitmentSchemeNotAccepted { scheme_id } => write!(
                f,
                "commitment_scheme {} is not accepted by member declaration",
                scheme_id.name()
            ),
            Self::DisclosureModeNotAccepted { disclosure_mode } => write!(
                f,
                "disclosure_mode {} is not accepted by member declaration",
                disclosure_mode.name()
            ),
            Self::PlaintextOutboardFormNotAccepted { form } => write!(
                f,
                "plaintext_outboard form {:?} is not accepted by member declaration",
                form
            ),
            Self::SwarmLocatorFormNotAccepted { slot, form } => write!(
                f,
                "slot {} swarm_locator form {:?} is not accepted by member declaration",
                slot.name(),
                form
            ),
            Self::CredentialFormNotAccepted { credential_form } => write!(
                f,
                "credential_form {} is not accepted by member declaration",
                credential_form.name()
            ),
            Self::EnvelopeAlgebraNotAccepted { algebra } => write!(
                f,
                "envelope_algebra {} is not accepted by member declaration",
                algebra.name()
            ),
            Self::WrapSuiteNotAccepted { wrap_suite } => write!(
                f,
                "wrap_suite {} is not accepted by member declaration",
                wrap_suite.name()
            ),
            Self::ChainFormsNotAccepted { chain_forms } => write!(
                f,
                "chain_forms {} is not accepted by member declaration",
                chain_forms.name()
            ),
            Self::HandshakeKeyFormNotAccepted { form } => write!(
                f,
                "handshake_key form {} is not accepted by member declaration",
                form.name()
            ),
            Self::SingleUseDecryptFormNotAccepted { actual_form } => write!(
                f,
                "single_use decrypt form {} is not accepted by member declaration",
                actual_form
            ),
            Self::EmptyAttemptContextFormSet => {
                f.write_str("attempt_context form set must be non-empty")
            }
            Self::AttemptContextAssetRootSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id,
            } => write!(
                f,
                "attempt_context asset_root scheme mismatch: expected {}, got {}",
                expected_scheme_id.name(),
                actual_scheme_id.name()
            ),
            Self::AttemptContextDeploymentIdFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "attempt_context deployment_id form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AttemptContextParameterSetDigestFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "attempt_context parameter_set_digest form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AttemptContextPrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "attempt_context principal form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AttemptContextEntitlementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "attempt_context entitlement form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AttemptContextHandshakeKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "attempt_context handshake_key form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AttemptContextDeviceKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "attempt_context device_key form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AttemptContextIntervalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "attempt_context interval form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AttemptContextTierBelowMinimum {
                declared_tier,
                min_tier,
            } => write!(
                f,
                "attempt_context declared settlement tier {} is below plan minimum tier {}",
                declared_tier.name(),
                min_tier.name()
            ),
            Self::PairwiseEnvelopeAlgebraRefused { slot, algebra } => write!(
                f,
                "slot {} refuses pairwise device-pairing envelope algebra {} on read path",
                slot.name(),
                algebra.name()
            ),
            Self::NonMemoryOnlySingleUseDecryptFormRefused { actual_form } => write!(
                f,
                "non-memory_only or non-decrypt single-use form refused: {}",
                actual_form
            ),
            Self::InputSlotFormMismatch { slot } => write!(
                f,
                "received input slot {} form disagrees with admitted stage plan",
                slot.name()
            ),
        }
    }
}

impl Error for ConsumptionStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
