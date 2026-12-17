//! Stage, output, identity, chain, posture, constraint, inheritance, and companion projections on [`DeliveryProofAcceptedForms`], plus secret-free `Display` and `Error` implementations on [`DeliveryProofCompositionRefusal`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::compatibility_suite::{
    SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, DeliveryStatementVersion,
    VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::declaration::{
    DeliveryProofCollaboratorExpectation, DeliveryProofCrashRepetitionPolicy,
    DeliveryProofCrossSlotConstraint, DeliveryProofIdentifier, DeliveryProofIntervalSlotForms,
    DeliveryProofOutputForm, DeliveryProofOutputInheritance, DeliveryProofSlotProfile,
    DeliveryProofStagePlanParams,
};

use super::interface::{
    DeliveryProofAcceptedForms, DeliveryProofCompanionForms, DeliveryProofCompositionRefusal,
};

impl DeliveryProofAcceptedForms {
    /// Projects the admitted [`DeliveryProofIdentifier`].
    #[must_use]
    pub const fn member_identifier(&self) -> DeliveryProofIdentifier {
        self.slot_profile.member_identifier
    }

    /// Projects the admitted [`DeliveryProofStagePlanParams`].
    #[must_use]
    pub const fn plan_params(&self) -> DeliveryProofStagePlanParams {
        self.slot_profile.plan_params
    }

    /// Borrows the resolved [`DeliveryProofSlotProfile`].
    #[must_use]
    pub const fn slot_profile(&self) -> &DeliveryProofSlotProfile {
        &self.slot_profile
    }

    /// Projects the computed stage [`DeliveryProofOutputForm`].
    #[must_use]
    pub const fn output_form(&self) -> DeliveryProofOutputForm {
        self.slot_profile.output_form
    }

    /// Projects the admitted [`DeliveryStatementFormDescriptor`].
    #[must_use]
    pub const fn statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.slot_profile.statement_form
    }

    /// Projects the emitted or verified [`DeliveryProofFormDescriptor`].
    #[must_use]
    pub const fn proof_form(&self) -> DeliveryProofFormDescriptor {
        self.slot_profile.output_form.proof_form()
    }

    /// Projects the admitted [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.slot_profile.output_form.verifier_form()
    }

    /// Projects the admitted [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.statement_version
    }

    /// Projects the admitted [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.slot_profile.output_form.credential_form()
    }

    /// Projects the admitted [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.identity_scope
    }

    /// Projects the admitted [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.capability_choice
    }

    /// Projects the admitted recipient [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_algebra
    }

    /// Projects the admitted [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.slot_profile.output_form.chain_forms()
    }

    /// Projects the required [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        self.slot_profile.principal_form
    }

    /// Projects the required [`EntitlementIdFormDescriptor`].
    #[must_use]
    pub const fn entitlement_form(&self) -> EntitlementIdFormDescriptor {
        self.slot_profile.entitlement_form
    }

    /// Projects the required `(old_interval_form, new_interval_form)` descriptors.
    #[must_use]
    pub const fn interval_forms(&self) -> DeliveryProofIntervalSlotForms {
        self.slot_profile.interval_forms
    }

    /// Reports whether this stage chains previous envelope `E_o`.
    #[must_use]
    pub const fn chains_previous_envelope(&self) -> bool {
        self.slot_profile.chains_previous_envelope
    }

    /// Reports whether this stage carries `Bytes64(shared_t3_context_digest)` (`S32`).
    #[must_use]
    pub const fn carries_shared_t3_context_digest(&self) -> bool {
        self.slot_profile.carries_shared_t3_context_digest
    }

    /// Reports whether this stage consumes move-only single-use witness and wrap-coins wrappers.
    #[must_use]
    pub const fn consumes_single_use_inputs(&self) -> bool {
        self.slot_profile
            .plan_params
            .operation
            .consumes_single_use_inputs()
    }

    /// Projects the stage [`DeliveryProofCrashRepetitionPolicy`].
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> DeliveryProofCrashRepetitionPolicy {
        self.slot_profile.crash_repetition_policy
    }

    /// Borrows the ordered set of cross-slot consistency constraints enforced for this stage.
    #[must_use]
    pub const fn cross_slot_constraints(&self) -> &BTreeSet<DeliveryProofCrossSlotConstraint> {
        &self.slot_profile.cross_slot_constraints
    }

    /// Borrows the ordered set of collaborator expectations for this stage.
    #[must_use]
    pub const fn collaborator_expectations(
        &self,
    ) -> &BTreeSet<DeliveryProofCollaboratorExpectation> {
        &self.slot_profile.collaborator_expectations
    }

    /// Borrows the ordered set of output inheritance provenance mappings.
    #[must_use]
    pub const fn output_inheritance(&self) -> &BTreeSet<DeliveryProofOutputInheritance> {
        &self.slot_profile.output_inheritance
    }

    /// Projects the expected cross-family [`DeliveryProofCompanionForms`] bundle for this admitted stage.
    #[must_use]
    pub const fn expected_companion_forms(&self) -> DeliveryProofCompanionForms {
        DeliveryProofCompanionForms {
            compatibility_statement_form: self.compatibility_statement_form,
            kem_construction: self.kem_construction,
            kem_credential_form: self.slot_profile.plan_params.credential_form,
            kem_identity_scope: self.identity_scope,
            kem_capability_choice: self.capability_choice,
            envelope_construction: self.envelope_construction,
            envelope_algebra: self.envelope_algebra,
            recipient_public_key_form: self.slot_profile.recipient_public_key_form,
            envelope_form: self.slot_profile.envelope_form,
            proof_construction: self.proof_construction,
            chain_forms: self.slot_profile.plan_params.chain_forms,
            chain_principal_form: self.slot_profile.principal_form,
            chain_entitlement_form: self.slot_profile.entitlement_form,
            ledger_statement_version: self.statement_version,
            ledger_verifier_form: self.slot_profile.plan_params.verifier_form,
            hash_to_scalar: self.hash_to_scalar,
            target_group_encoding: self.target_group_encoding,
        }
    }
}

const fn optional_hash_to_scalar_name(
    collaborator: Option<SuiteHashToScalarIdentifier>,
) -> &'static str {
    match collaborator {
        Some(value) => value.name(),
        None => "none",
    }
}

const fn optional_target_group_encoding_name(
    collaborator: Option<SuiteTargetGroupEncodingIdentifier>,
) -> &'static str {
    match collaborator {
        Some(value) => value.name(),
        None => "none",
    }
}

impl Display for DeliveryProofCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StageDeclaration(error) => error.fmt(f),
            Self::ParameterSetFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "parameter_set form mismatch: expected {}, received {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::DeliveryStatementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "delivery_statement form mismatch: expected {}, received {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PrincipalFormMismatch {
                chain_forms,
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form mismatch for chain_forms {}: expected {}, received {}",
                chain_forms.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::EntitlementFormMismatch {
                chain_forms,
                expected_form,
                actual_form,
            } => write!(
                f,
                "entitlement form mismatch for chain_forms {}: expected {}, received {}",
                chain_forms.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::IntervalSlotFormsMismatch {
                purpose,
                expected_forms,
                actual_forms,
            } => write!(
                f,
                "interval slot forms mismatch for purpose {}: expected ({}, {}), received ({}, {})",
                purpose.name(),
                expected_forms.old_interval_form.name(),
                expected_forms.new_interval_form.name(),
                actual_forms.old_interval_form.name(),
                actual_forms.new_interval_form.name()
            ),
            Self::MissingRequiredInputSlot { operation, slot } => write!(
                f,
                "missing required input slot {} for operation {}",
                slot.name(),
                operation.name()
            ),
            Self::UnexpectedInputSlot { operation, slot } => write!(
                f,
                "unexpected forbidden input slot {} for operation {}",
                slot.name(),
                operation.name()
            ),
            Self::NonRecipientEnvelopeAlgebra {
                slot,
                actual_algebra,
            } => write!(
                f,
                "non-recipient envelope algebra {} refused on slot {}",
                actual_algebra.name(),
                slot.name()
            ),
            Self::WitnessFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "single_use_witness form mismatch: expected {}, received {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::WrapCoinsFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "single_use_wrap_coins form mismatch: expected {}, received {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::AuthorSecretKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "author_envelope_secret_key form mismatch: expected {}, received {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::DeliveryProofFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "delivery_proof form mismatch: expected {}, received {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::WrapperByteLengthOutOfBounds {
                slot,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "wrapper declared byte length {actual_bytes} on slot {} lies outside [{min_bytes}, {max_bytes}]",
                slot.name()
            ),
            Self::SingleUseWrapperDescriptorMismatch {
                slot,
                expected_descriptor,
                actual_descriptor,
            } => write!(
                f,
                "single-use wrapper descriptor mismatch on slot {}: expected {expected_descriptor}, received {actual_descriptor}",
                slot.name()
            ),
            Self::AuthorSecretDescriptorMismatch {
                expected_descriptor,
                actual_descriptor,
            } => write!(
                f,
                "author secret wrapper descriptor mismatch: expected {expected_descriptor}, received {actual_descriptor}"
            ),
            Self::CompanionKemMismatch {
                expected_construction,
                actual_construction,
                expected_credential_form,
                actual_credential_form,
                expected_identity_scope,
                actual_identity_scope,
                expected_capability_choice,
                actual_capability_choice,
            } => write!(
                f,
                "companion KEM mismatch: expected ({}, {}, {}, {}), received ({}, {}, {}, {})",
                expected_construction.name(),
                expected_credential_form.name(),
                expected_identity_scope.name(),
                expected_capability_choice.name(),
                actual_construction.name(),
                actual_credential_form.name(),
                actual_identity_scope.name(),
                actual_capability_choice.name()
            ),
            Self::CompanionEnvelopeMismatch {
                expected_construction,
                actual_construction,
                expected_algebra,
                actual_algebra,
                expected_public_key_form,
                actual_public_key_form,
                expected_envelope_form,
                actual_envelope_form,
            } => write!(
                f,
                "companion recipient-envelope mismatch: expected ({}, {}, {}, {}), received ({}, {}, {}, {})",
                expected_construction.name(),
                expected_algebra.name(),
                expected_public_key_form.name(),
                expected_envelope_form.name(),
                actual_construction.name(),
                actual_algebra.name(),
                actual_public_key_form.name(),
                actual_envelope_form.name()
            ),
            Self::CompanionChainOrVerifierMismatch {
                expected_chain_forms,
                actual_chain_forms,
                expected_principal_form,
                actual_principal_form,
                expected_entitlement_form,
                actual_entitlement_form,
                expected_statement_version,
                actual_statement_version,
                expected_verifier_form,
                actual_verifier_form,
            } => write!(
                f,
                "companion chain/verifier mismatch: expected ({}, {}, {}, {}, {}), received ({}, {}, {}, {}, {})",
                expected_chain_forms.name(),
                expected_principal_form.name(),
                expected_entitlement_form.name(),
                expected_statement_version.name(),
                expected_verifier_form.name(),
                actual_chain_forms.name(),
                actual_principal_form.name(),
                actual_entitlement_form.name(),
                actual_statement_version.name(),
                actual_verifier_form.name()
            ),
            Self::CompanionSuiteCollaboratorMismatch {
                expected_statement_form,
                actual_statement_form,
                expected_proof_construction,
                actual_proof_construction,
                expected_hash_to_scalar,
                actual_hash_to_scalar,
                expected_target_group_encoding,
                actual_target_group_encoding,
            } => write!(
                f,
                "companion compatibility-suite collaborator mismatch: expected ({}, {}, {}, {}), received ({}, {}, {}, {})",
                expected_statement_form.name(),
                expected_proof_construction.name(),
                optional_hash_to_scalar_name(*expected_hash_to_scalar),
                optional_target_group_encoding_name(*expected_target_group_encoding),
                actual_statement_form.name(),
                actual_proof_construction.name(),
                optional_hash_to_scalar_name(*actual_hash_to_scalar),
                optional_target_group_encoding_name(*actual_target_group_encoding)
            ),
        }
    }
}

impl Error for DeliveryProofCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StageDeclaration(error) => Some(error),
            Self::ParameterSetFormMismatch { .. }
            | Self::DeliveryStatementFormMismatch { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::EntitlementFormMismatch { .. }
            | Self::IntervalSlotFormsMismatch { .. }
            | Self::MissingRequiredInputSlot { .. }
            | Self::UnexpectedInputSlot { .. }
            | Self::NonRecipientEnvelopeAlgebra { .. }
            | Self::WitnessFormMismatch { .. }
            | Self::WrapCoinsFormMismatch { .. }
            | Self::AuthorSecretKeyFormMismatch { .. }
            | Self::DeliveryProofFormMismatch { .. }
            | Self::WrapperByteLengthOutOfBounds { .. }
            | Self::SingleUseWrapperDescriptorMismatch { .. }
            | Self::AuthorSecretDescriptorMismatch { .. }
            | Self::CompanionKemMismatch { .. }
            | Self::CompanionEnvelopeMismatch { .. }
            | Self::CompanionChainOrVerifierMismatch { .. }
            | Self::CompanionSuiteCollaboratorMismatch { .. } => None,
        }
    }
}
