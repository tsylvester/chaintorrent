//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`IdentityStageCompositionRefusal`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::IdentityStageCompositionRefusal;

impl Display for IdentityStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationInputFormMismatch {
                plan_operation,
                input_operation,
            } => write!(
                f,
                "identity-stage input forms operation {} does not match planned operation {}",
                input_operation.name(),
                plan_operation.name()
            ),
            Self::OperationNotAccepted { operation } => write!(
                f,
                "identity-stage member declaration does not accept operation {}",
                operation.name()
            ),
            Self::ChainFormsNotAccepted { chain_forms } => write!(
                f,
                "identity-stage member declaration does not accept chain forms {}",
                chain_forms.name()
            ),
            Self::SigningOriginNotAccepted { signing_origin } => write!(
                f,
                "identity-stage member declaration does not accept signing origin {}",
                signing_origin.name()
            ),
            Self::DeviceRoleNotAccepted { role } => write!(
                f,
                "identity-stage member declaration does not accept device role {}",
                role.name()
            ),
            Self::RequiredCustodyCapabilityOmitted {
                operation,
                capability,
            } => write!(
                f,
                "identity-stage plan for {} omits required custody capability {}",
                operation.name(),
                capability.name()
            ),
            Self::CustodyCapabilityNotAccepted { capability } => write!(
                f,
                "identity-stage member declaration does not accept custody capability {}",
                capability.name()
            ),
            Self::IrreversibleSideEffectRequired { operation } => write!(
                f,
                "identity-stage operation {} requires an irreversible side-effect declaration",
                operation.name()
            ),
            Self::CompensableFinalityRequired {
                operation,
                actual_finality_mode,
            } => write!(
                f,
                "identity-stage operation {} requires compensable finality, got {}",
                operation.name(),
                actual_finality_mode.name()
            ),
            Self::CrashRepetitionNotAdmitted { operation } => write!(
                f,
                "identity-stage operation {} declares may_repeat_after_crash without plan admission",
                operation.name()
            ),
            Self::MissingInnerFamilySelection {
                operation,
                inner_family,
            } => write!(
                f,
                "identity-stage member declaration for {} omits required inner family {}",
                operation.name(),
                inner_family.name()
            ),
            Self::MissingCrossSlotRelation {
                operation,
                relation,
            } => write!(
                f,
                "identity-stage member declaration for {} omits required cross-slot relation {}",
                operation.name(),
                relation.name()
            ),
            Self::SubmissionModeNotAccepted { submission_mode } => write!(
                f,
                "identity-stage member declaration does not accept submission mode {}",
                submission_mode.name()
            ),
            Self::PrincipalFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage slot {} expects principal form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::SignedIntentFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage signed-intent slot expects {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SignedIntentFormNotAccepted { form } => write!(
                f,
                "identity-stage member declaration does not accept signed-intent form {}",
                form.name()
            ),
            Self::HandshakeFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage slot {} expects handshake form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::HandshakeFormDisallowedForChainForms {
                slot,
                chain_forms,
                form,
            } => write!(
                f,
                "identity-stage slot {} disallows handshake form {} on chain forms {}",
                slot.name(),
                form.name(),
                chain_forms.name()
            ),
            Self::DeviceKeyFormDisallowsTargetScheme {
                form,
                target_scheme,
            } => write!(
                f,
                "device key-commitment form {} does not admit target scheme {}",
                form.name(),
                target_scheme.name()
            ),
            Self::HandshakeFormNotAccepted { slot, form } => write!(
                f,
                "identity-stage member declaration does not accept handshake form {} on slot {}",
                form.name(),
                slot.name()
            ),
            Self::PqKeyCommitmentFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage post-quantum key-commitment slot expects {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PqKeyCommitmentFormNotAccepted { form } => write!(
                f,
                "identity-stage member declaration does not accept post-quantum key-commitment form {}",
                form.name()
            ),
            Self::DidDocumentAnchorFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage DID document anchor slot expects {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::DidDocumentAnchorFormNotAccepted { form } => write!(
                f,
                "identity-stage member declaration does not accept DID document anchor form {}",
                form.name()
            ),
            Self::EnvelopePublicKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage envelope public-key slot expects {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::EnvelopePublicKeyFormNotAccepted { form } => write!(
                f,
                "identity-stage member declaration does not accept envelope public-key form {}",
                form.name()
            ),
            Self::PopStatementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage proof-of-possession slot expects {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PopStatementFormNotAccepted { form } => write!(
                f,
                "identity-stage member declaration does not accept proof-of-possession form {}",
                form.name()
            ),
            Self::CompatibilityStatementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage compatibility-statement slot expects {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::RecipientEnvelopeSecretFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage recipient envelope-secret slot expects {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PairwiseWrapCoinsFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "identity-stage Q17g pairwise wrap-coins slot expects {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PairwiseWrapCoinsFormNotAccepted { form } => write!(
                f,
                "identity-stage member declaration does not accept pairwise wrap-coins form {}",
                form.name()
            ),
            Self::PresenceConfirmationFormInvalid { actual_form } => write!(
                f,
                "identity-stage Q17g presence-confirmation slot requires bounded presence_confirmation_nonce, got {actual_form}"
            ),
            Self::RevocationStateViewTierInsufficient {
                minimum_tier,
                actual_tier,
            } => write!(
                f,
                "identity-stage revocation state view tier {} falls below required minimum {}",
                actual_tier.name(),
                minimum_tier.name()
            ),
            Self::MemoryOnlySecretForbiddenInCustodyUpgrade { material_kind } => write!(
                f,
                "memory-only secret material kind {} is forbidden in custody upgrade",
                material_kind.name()
            ),
            Self::CustodySecretKindNotDeclaredForUpgrade { material_kind } => write!(
                f,
                "custody-protected secret material kind {} is not declared in protected_secret_kinds",
                material_kind.name()
            ),
            Self::Declaration(err) => {
                write!(f, "identity-stage output bundle declaration error: {err}")
            }
        }
    }
}

impl Error for IdentityStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::OperationInputFormMismatch { .. }
            | Self::OperationNotAccepted { .. }
            | Self::ChainFormsNotAccepted { .. }
            | Self::SigningOriginNotAccepted { .. }
            | Self::DeviceRoleNotAccepted { .. }
            | Self::RequiredCustodyCapabilityOmitted { .. }
            | Self::CustodyCapabilityNotAccepted { .. }
            | Self::IrreversibleSideEffectRequired { .. }
            | Self::CompensableFinalityRequired { .. }
            | Self::CrashRepetitionNotAdmitted { .. }
            | Self::MissingInnerFamilySelection { .. }
            | Self::MissingCrossSlotRelation { .. }
            | Self::SubmissionModeNotAccepted { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::SignedIntentFormMismatch { .. }
            | Self::SignedIntentFormNotAccepted { .. }
            | Self::HandshakeFormMismatch { .. }
            | Self::HandshakeFormDisallowedForChainForms { .. }
            | Self::DeviceKeyFormDisallowsTargetScheme { .. }
            | Self::HandshakeFormNotAccepted { .. }
            | Self::PqKeyCommitmentFormMismatch { .. }
            | Self::PqKeyCommitmentFormNotAccepted { .. }
            | Self::DidDocumentAnchorFormMismatch { .. }
            | Self::DidDocumentAnchorFormNotAccepted { .. }
            | Self::EnvelopePublicKeyFormMismatch { .. }
            | Self::EnvelopePublicKeyFormNotAccepted { .. }
            | Self::PopStatementFormMismatch { .. }
            | Self::PopStatementFormNotAccepted { .. }
            | Self::CompatibilityStatementFormMismatch { .. }
            | Self::RecipientEnvelopeSecretFormMismatch { .. }
            | Self::PairwiseWrapCoinsFormMismatch { .. }
            | Self::PairwiseWrapCoinsFormNotAccepted { .. }
            | Self::PresenceConfirmationFormInvalid { .. }
            | Self::RevocationStateViewTierInsufficient { .. }
            | Self::MemoryOnlySecretForbiddenInCustodyUpgrade { .. }
            | Self::CustodySecretKindNotDeclaredForUpgrade { .. } => None,
            Self::Declaration(err) => Some(err),
        }
    }
}
