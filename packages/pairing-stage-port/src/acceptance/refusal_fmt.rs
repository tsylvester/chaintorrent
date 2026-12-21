//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`PairingStageCompositionRefusal`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use super::interface::PairingStageCompositionRefusal;

fn fmt_secret_key_form_set(
    f: &mut Formatter<'_>,
    forms: &BTreeSet<EnvelopeSecretKeyFormDescriptor>,
) -> std::fmt::Result {
    f.write_str("[")?;
    for (index, form) in forms.iter().enumerate() {
        if index > 0 {
            f.write_str(", ")?;
        }
        f.write_str(form.name())?;
    }
    f.write_str("]")
}

impl Display for PairingStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingWiredInnerCollaborator {
                missing_collaborator,
            } => write!(
                f,
                "pairing stage composition omits required wired inner collaborator {}",
                missing_collaborator.name()
            ),
            Self::NonMlDsa87DeviceSignerScheme {
                required_scheme,
                actual_scheme,
            } => write!(
                f,
                "pairing stage requires device signer scheme {}, got {}",
                required_scheme.name(),
                actual_scheme.name()
            ),
            Self::NonPostQuantumSessionKdf {
                required_kdf,
                actual_kdf,
            } => write!(
                f,
                "pairing stage requires post-quantum session KDF {}, got {}",
                required_kdf.name(),
                actual_kdf.name()
            ),
            Self::UnsupportedReplayKeyingMode {
                required_mode,
                actual_mode,
            } => write!(
                f,
                "pairing stage requires replay keying mode {}, got {}",
                required_mode.name(),
                actual_mode.name()
            ),
            Self::KemSuiteNotAcceptedByDeclaration { requested_suite } => write!(
                f,
                "pairing stage declaration does not accept KEM suite {}",
                requested_suite.name()
            ),
            Self::CommitRevealFormNotAcceptedByDeclaration { requested_form } => write!(
                f,
                "pairing stage declaration does not accept commit-reveal form {}",
                requested_form.name()
            ),
            Self::SasConfirmationFormNotAcceptedByDeclaration { requested_form } => write!(
                f,
                "pairing stage declaration does not accept SAS confirmation form {}",
                requested_form.name()
            ),
            Self::SessionFormNotAcceptedByDeclaration { requested_form } => write!(
                f,
                "pairing stage declaration does not accept session form {}",
                requested_form.name()
            ),
            Self::ChainFormsNotAcceptedByDeclaration {
                requested_chain_forms,
            } => write!(
                f,
                "pairing stage declaration does not accept chain forms {}",
                requested_chain_forms.name()
            ),
            Self::PqAnchorFormNotAcceptedByDeclaration { requested_form } => write!(
                f,
                "pairing stage declaration does not accept post-quantum anchor form {}",
                requested_form.name()
            ),
            Self::RecipientSecretFormNotAcceptedByDeclaration { requested_form } => write!(
                f,
                "pairing stage declaration does not accept recipient secret form {}",
                requested_form.name()
            ),
            Self::ChainFormsExcludedByReleaseSet {
                release_compatibility_form,
                requested_chain_forms,
            } => write!(
                f,
                "release compatibility set {} excludes chain forms {}",
                release_compatibility_form.name(),
                requested_chain_forms.name()
            ),
            Self::RecipientSecretFormExcludedByReleaseSet {
                release_compatibility_form,
                secret_form,
                statement_form,
            } => write!(
                f,
                "release compatibility set {} excludes recipient secret form {} (statement {})",
                release_compatibility_form.name(),
                secret_form.name(),
                statement_form.name()
            ),
            Self::UncoveredCredentialForm { credential_form } => write!(
                f,
                "required deployment credential form {} is not admitted and covered by synced recipient secrets",
                credential_form.name()
            ),
            Self::PlanAdmissionTierBelowDeclarationMinimum {
                declaration_minimum,
                plan_minimum,
            } => write!(
                f,
                "plan minimum admission tier {} lies below declaration minimum {}",
                plan_minimum.name(),
                declaration_minimum.name()
            ),
            Self::SagaRunScopeForbiddenOnStageExecution => {
                f.write_str("idempotency scope saga_run is forbidden on pairing stage execution")
            }
            Self::CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage { actual_scope } => {
                write!(
                    f,
                    "irreversible-only idempotency scope {} is forbidden on non-irreversible pairing stage",
                    actual_scope.name()
                )
            }
            Self::ForbiddenSingleUseCommitMode { actual_mode } => write!(
                f,
                "single-use commit mode {} is forbidden on pairing stage; output_emission is required",
                actual_mode.name()
            ),
            Self::UnverifiedIncludedAdmissionTierRefused => f.write_str(
                "unconfirmed admission settlement tier included is refused for pairing secret sync",
            ),
            Self::AdmissionTierBelowPlanMinimum {
                required_minimum,
                actual_tier,
            } => write!(
                f,
                "observed admission settlement tier {} lies below plan minimum {}",
                actual_tier.name(),
                required_minimum.name()
            ),
            Self::InputFormsSessionArmMismatch {
                expected_session_form,
                actual_session_form,
            } => write!(
                f,
                "input forms session arm {} does not match expected plan session arm {}",
                actual_session_form.name(),
                expected_session_form.name()
            ),
            Self::WrapBootstrapArmMismatch {
                expected_commit_reveal_form,
                actual_commit_reveal_form,
            } => write!(
                f,
                "confirm-and-wrap bootstrap arm {} does not match expected commit-reveal form {}",
                actual_commit_reveal_form.name(),
                expected_commit_reveal_form.name()
            ),
            Self::PrincipalSlotFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects principal form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::PqAnchorSlotFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects post-quantum anchor form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::DeviceCommitmentFormRefused {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} refuses device commitment form {}; expected {}",
                slot.name(),
                actual_form.name(),
                expected_form.name()
            ),
            Self::EphemeralPublicKeySlotFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects ephemeral public-key form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::DeviceBindingPopSlotFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects device-binding PoP form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::HedgedWrapCoinsSlotFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects hedged wrap-coins form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::EphemeralDecapsulationKeySlotFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects ephemeral decapsulation-key form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::PairwiseEnvelopeSlotFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects pairwise sync envelope form {}, got {}",
                slot.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::HolderSeedExportForbidden { slot, actual_form } => write!(
                f,
                "slot {} forbids raw holder_seed export with secret form {actual_form}",
                slot.name()
            ),
            Self::SecretSlotFormRefused {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects secret form {expected_form}, got {actual_form}",
                slot.name()
            ),
            Self::SingleUseSlotFormRefused {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "slot {} expects single-use form {expected_form}, got {actual_form}",
                slot.name()
            ),
            Self::PairwiseKeyForbiddenInRecipientSecretsBundle { offending_form } => write!(
                f,
                "memory-only pairwise decapsulation key form {} is forbidden inside recipient_secrets_bundle",
                offending_form.name()
            ),
            Self::RecipientSecretsBundleMismatch {
                expected_forms,
                actual_forms,
            } => {
                f.write_str("recipient_secrets_bundle expects ")?;
                fmt_secret_key_form_set(f, expected_forms)?;
                f.write_str(", got ")?;
                fmt_secret_key_form_set(f, actual_forms)
            }
        }
    }
}

impl Error for PairingStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MissingWiredInnerCollaborator { .. }
            | Self::NonMlDsa87DeviceSignerScheme { .. }
            | Self::NonPostQuantumSessionKdf { .. }
            | Self::UnsupportedReplayKeyingMode { .. }
            | Self::KemSuiteNotAcceptedByDeclaration { .. }
            | Self::CommitRevealFormNotAcceptedByDeclaration { .. }
            | Self::SasConfirmationFormNotAcceptedByDeclaration { .. }
            | Self::SessionFormNotAcceptedByDeclaration { .. }
            | Self::ChainFormsNotAcceptedByDeclaration { .. }
            | Self::PqAnchorFormNotAcceptedByDeclaration { .. }
            | Self::RecipientSecretFormNotAcceptedByDeclaration { .. }
            | Self::ChainFormsExcludedByReleaseSet { .. }
            | Self::RecipientSecretFormExcludedByReleaseSet { .. }
            | Self::UncoveredCredentialForm { .. }
            | Self::PlanAdmissionTierBelowDeclarationMinimum { .. }
            | Self::SagaRunScopeForbiddenOnStageExecution
            | Self::CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage { .. }
            | Self::ForbiddenSingleUseCommitMode { .. }
            | Self::UnverifiedIncludedAdmissionTierRefused
            | Self::AdmissionTierBelowPlanMinimum { .. }
            | Self::InputFormsSessionArmMismatch { .. }
            | Self::WrapBootstrapArmMismatch { .. }
            | Self::PrincipalSlotFormMismatch { .. }
            | Self::PqAnchorSlotFormMismatch { .. }
            | Self::DeviceCommitmentFormRefused { .. }
            | Self::EphemeralPublicKeySlotFormMismatch { .. }
            | Self::DeviceBindingPopSlotFormMismatch { .. }
            | Self::HedgedWrapCoinsSlotFormMismatch { .. }
            | Self::EphemeralDecapsulationKeySlotFormMismatch { .. }
            | Self::PairwiseEnvelopeSlotFormMismatch { .. }
            | Self::HolderSeedExportForbidden { .. }
            | Self::SecretSlotFormRefused { .. }
            | Self::SingleUseSlotFormRefused { .. }
            | Self::PairwiseKeyForbiddenInRecipientSecretsBundle { .. }
            | Self::RecipientSecretsBundleMismatch { .. } => None,
        }
    }
}
