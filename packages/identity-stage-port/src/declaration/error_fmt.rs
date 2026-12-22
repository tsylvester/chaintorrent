//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`IdentityStageDeclarationError`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{IdentityStageDeclarationError, MIN_CUSTODY_ADAPTER_VERSION};

impl Display for IdentityStageDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown identity-stage {} spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::EmptyDeclarationSet { set_kind } => write!(
                f,
                "identity-stage member declaration set {} must not be empty",
                set_kind.name()
            ),
            Self::NonRecipientEnvelopeFormInRecipientSet { envelope_algebra } => write!(
                f,
                "non-recipient envelope algebra {} is disallowed in recipient declaration set",
                envelope_algebra.name()
            ),
            Self::NonPairwiseEnvelopeFormInPairwiseSet { envelope_algebra } => write!(
                f,
                "non-pairwise envelope algebra {} is disallowed in pairwise Q17g declaration set",
                envelope_algebra.name()
            ),
            Self::OperationSideEffectKeySetMismatch { operation } => write!(
                f,
                "operation_side_effects key set does not match accepted_operations for {}",
                operation.name()
            ),
            Self::Caip2NamespaceMismatchForChainForms {
                chain_forms,
                actual_namespace,
            } => write!(
                f,
                "CAIP-2 namespace {} does not match chain-forms profile {}",
                actual_namespace.name(),
                chain_forms.name()
            ),
            Self::SigningOriginDisallowsIntentForm {
                signing_origin,
                intent_form,
            } => write!(
                f,
                "signing origin {} disallows signed-intent form {}",
                signing_origin.name(),
                intent_form.name()
            ),
            Self::EmptyRequiredCustodyCapabilities => {
                f.write_str("required_custody_capabilities must not be empty")
            }
            Self::RootDeviceRoleRequired { operation } => write!(
                f,
                "identity-stage operation {} requires root device role",
                operation.name()
            ),
            Self::HandshakeFormDisallowedForBinding {
                chain_forms,
                handshake_form,
            } => write!(
                f,
                "handshake key-commitment form {} is disallowed for binding on chain forms {}",
                handshake_form.name(),
                chain_forms.name()
            ),
            Self::NonRecipientEnvelopeAlgebra { envelope_algebra } => write!(
                f,
                "envelope algebra {} is not a recipient-delivery algebra",
                envelope_algebra.name()
            ),
            Self::IncompatibleCredentialFormForEnvelopeAlgebra {
                envelope_algebra,
                credential_form,
            } => write!(
                f,
                "credential form {} is incompatible with recipient envelope algebra {}",
                credential_form.name(),
                envelope_algebra.name()
            ),
            Self::CapabilityChoiceDisallowedForChainForms {
                chain_forms,
                capability_choice,
            } => write!(
                f,
                "algebraic capability choice {} is disallowed on chain forms {}",
                capability_choice.name(),
                chain_forms.name()
            ),
            Self::NonPairwisePairingAlgebra { envelope_algebra } => write!(
                f,
                "envelope algebra {} is not a Q17g pairwise pairing algebra",
                envelope_algebra.name()
            ),
            Self::PairingTargetMustBeReader { target_device_role } => write!(
                f,
                "Q17g reader pairing target device role must be reader, got {}",
                target_device_role.name()
            ),
            Self::DeviceSchemeDisallowed {
                chain_forms,
                scheme_id,
            } => write!(
                f,
                "device signature scheme {} is disallowed on chain forms {}",
                scheme_id.name(),
                chain_forms.name()
            ),
            Self::EmptyDevicePermissionSet => {
                f.write_str("device permission set must not be empty")
            }
            Self::PermissionDisallowedForDeviceRole { role, permission } => write!(
                f,
                "device permission {} is disallowed for device role {}",
                permission.name(),
                role.name()
            ),
            Self::InvalidRevocationViewAgeBound {
                actual_seconds,
                max_seconds,
            } => write!(
                f,
                "revocation state-view age {}s violates bound (max {}s)",
                actual_seconds, max_seconds
            ),
            Self::IncompleteRevokedDevicePurgeTargets => f.write_str(
                "revoked-device local purge must include both persisted_envelopes and recipient_envelope_secrets",
            ),
            Self::ZeroCustodyAdapterVersion => write!(
                f,
                "custody adapter version must be at least {}",
                MIN_CUSTODY_ADAPTER_VERSION
            ),
            Self::EmptyProtectedSecretKinds => {
                f.write_str("protected_secret_kinds must not be empty for custody upgrade")
            }
            Self::MemoryOnlySecretKindForbiddenInCustody { material_kind } => write!(
                f,
                "memory-only secret material kind {} is forbidden in at-rest custody",
                material_kind.name()
            ),
            Self::AuthorityRotationRequiresExplicitPublisher { actual_posture } => write!(
                f,
                "authority rotation requires explicit_publisher posture, got {}",
                actual_posture.name()
            ),
            Self::OutputFormOperationMismatch {
                expected_operation,
                actual_output_form,
            } => write!(
                f,
                "output form {} does not match expected operation {}",
                actual_output_form.name(),
                expected_operation.name()
            ),
            Self::EmptyOutputFieldInheritance => {
                f.write_str("output form bundle inherited_fields must not be empty")
            }
            Self::InvalidPresenceConfirmationForm { actual_form } => write!(
                f,
                "Q17g presence confirmation requires PresenceConfirmationNonce form, got {}",
                actual_form
            ),
            Self::InvalidPairwiseWrapCoinsForm { actual_form } => write!(
                f,
                "Q17g pairwise wrap coins require pairwise algebra form, got {}",
                actual_form.name()
            ),
            Self::ZeroCustodyWrappingKeyId => {
                f.write_str("custody wrapping_key_id must not be all zeros")
            }
            Self::ZeroCustodyDerivationParamsDigest => {
                f.write_str("custody derivation_params_digest must not be all zeros")
            }
            Self::UnchangedAuthorityPrincipal => {
                f.write_str("authority rotation requires distinct current and successor principals")
            }
            Self::NonPairwiseSyncEnvelopeForm { actual_form } => write!(
                f,
                "Q17g sync output requires pairwise envelope form, got {}",
                actual_form.name()
            ),
            Self::CustodyUpgradeVersionDidNotAdvance {
                previous_version,
                active_version,
            } => write!(
                f,
                "custody upgrade active version {} must exceed retired previous version {}",
                active_version, previous_version
            ),
        }
    }
}

impl Error for IdentityStageDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
