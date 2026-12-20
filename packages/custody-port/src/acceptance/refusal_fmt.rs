//! Secret-free `Display` and `std::error::Error` implementations for [`CustodyCompositionRefusal`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::CustodyCompositionRefusal;

impl Display for CustodyCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => write!(f, "{err}"),
            Self::UnsupportedOperation {
                identifier,
                operation,
            } => write!(
                f,
                "custody member '{}' does not support operation '{}'",
                identifier.name(),
                operation.name()
            ),
            Self::OperationKindMismatch {
                planned_operation,
                input_operation,
            } => write!(
                f,
                "planned custody operation '{}' disagrees with input form operation '{}'",
                planned_operation.name(),
                input_operation.name()
            ),
            Self::UnsupportedDeviceRole {
                identifier,
                device_role,
            } => write!(
                f,
                "custody member '{}' does not support device role '{}'",
                identifier.name(),
                device_role.name()
            ),
            Self::DeviceRoleMismatch {
                planned_role,
                input_role,
            } => write!(
                f,
                "planned device role '{}' disagrees with input form role '{}'",
                planned_role.name(),
                input_role.name()
            ),
            Self::UnsupportedWrappingProtection {
                identifier,
                wrapping_key_protection,
            } => write!(
                f,
                "custody member '{}' does not support wrapping protection '{}'",
                identifier.name(),
                wrapping_key_protection.name()
            ),
            Self::WrappingProtectionMismatch {
                planned_protection,
                input_protection,
            } => write!(
                f,
                "planned wrapping protection '{}' disagrees with input form protection '{}'",
                planned_protection.name(),
                input_protection.name()
            ),
            Self::UnsupportedKdfProfile {
                identifier,
                kdf_profile,
            } => write!(
                f,
                "custody member '{}' does not support KDF profile '{}'",
                identifier.name(),
                kdf_profile.name()
            ),
            Self::KdfProfileMismatch {
                planned_kdf_profile,
                input_kdf_profile,
            } => write!(
                f,
                "planned KDF profile '{}' disagrees with input form KDF profile '{}'",
                planned_kdf_profile.name(),
                input_kdf_profile.name()
            ),
            Self::UnsupportedUserPresenceMode {
                identifier,
                user_presence_mode,
            } => write!(
                f,
                "custody member '{}' does not support user-presence mode '{}'",
                identifier.name(),
                user_presence_mode.name()
            ),
            Self::ReadOnlyForbidsCrashRepetitionAdmission { operation } => write!(
                f,
                "read-only custody operation '{}' forbids crash-repetition admission",
                operation.name()
            ),
            Self::UnadmittedCrashRepetition {
                identifier,
                operation,
                behavior,
            } => write!(
                f,
                "custody member '{}' operation '{}' with behavior '{}' requires explicit plan crash-repetition admission",
                identifier.name(),
                operation.name(),
                behavior.name()
            ),
            Self::IdempotencyScopeMismatch {
                expected_scope,
                actual_scope,
            } => {
                let expected_name = match expected_scope {
                    Some(scope) => scope.name(),
                    None => "none",
                };
                write!(
                    f,
                    "observed idempotency scope '{}' disagrees with planned execution scope '{}'",
                    actual_scope.name(),
                    expected_name
                )
            }
            Self::UnexpectedSlotDescriptor { operation, slot } => write!(
                f,
                "custody operation '{}' does not accept input slot '{}'",
                operation.name(),
                slot.name()
            ),
            Self::SecretByteLengthOutOfBounds {
                secret_form,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "secret form '{secret_form}' declared byte length lies outside {min_bytes}..={max_bytes}B"
            ),
            Self::SingleUseByteLengthOutOfBounds {
                single_use_form,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "single-use form '{single_use_form}' declared byte length lies outside {min_bytes}..={max_bytes}B"
            ),
            Self::UnsupportedPrincipalIdForm {
                identifier,
                principal_id_form,
            } => write!(
                f,
                "custody member '{}' does not support principal ID form '{}'",
                identifier.name(),
                principal_id_form.name()
            ),
            Self::UnsupportedSigningScheme {
                identifier,
                signing_scheme,
            } => write!(
                f,
                "custody member '{}' does not support signing scheme '{}'",
                identifier.name(),
                signing_scheme.name()
            ),
            Self::UnsupportedHandshakeCommitmentForm {
                identifier,
                handshake_commitment_form,
            } => write!(
                f,
                "custody member '{}' does not support handshake commitment form '{}'",
                identifier.name(),
                handshake_commitment_form.name()
            ),
            Self::UnsupportedPqAnchorForm {
                identifier,
                pq_anchor_form,
            } => write!(
                f,
                "custody member '{}' does not support PQ anchor commitment form '{}'",
                identifier.name(),
                pq_anchor_form.name()
            ),
            Self::UnsupportedRecipientEnvelopeAlgebra {
                identifier,
                recipient_algebra,
            } => write!(
                f,
                "custody member '{}' does not support recipient envelope algebra '{}'",
                identifier.name(),
                recipient_algebra.name()
            ),
            Self::UnsupportedRecoveryMode {
                identifier,
                recovery_mode,
            } => write!(
                f,
                "custody member '{}' does not support recovery mode '{}'",
                identifier.name(),
                recovery_mode.name()
            ),
            Self::PublisherSeedUnsupported { identifier } => write!(
                f,
                "custody member '{}' does not support root publisher derivation seed custody",
                identifier.name()
            ),
            Self::UnsupportedIssuanceSecretForm {
                identifier,
                issuance_secret_form,
            } => write!(
                f,
                "custody member '{}' does not support issuance secret form '{}'",
                identifier.name(),
                issuance_secret_form.name()
            ),
            Self::UnsupportedUpgradeVerificationSuite {
                identifier,
                credential_form,
            } => write!(
                f,
                "custody member '{}' does not support upgrade verification suite '{}'",
                identifier.name(),
                credential_form.name()
            ),
        }
    }
}

impl Error for CustodyCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::UnsupportedOperation { .. }
            | Self::OperationKindMismatch { .. }
            | Self::UnsupportedDeviceRole { .. }
            | Self::DeviceRoleMismatch { .. }
            | Self::UnsupportedWrappingProtection { .. }
            | Self::WrappingProtectionMismatch { .. }
            | Self::UnsupportedKdfProfile { .. }
            | Self::KdfProfileMismatch { .. }
            | Self::UnsupportedUserPresenceMode { .. }
            | Self::ReadOnlyForbidsCrashRepetitionAdmission { .. }
            | Self::UnadmittedCrashRepetition { .. }
            | Self::IdempotencyScopeMismatch { .. }
            | Self::UnexpectedSlotDescriptor { .. }
            | Self::SecretByteLengthOutOfBounds { .. }
            | Self::SingleUseByteLengthOutOfBounds { .. }
            | Self::UnsupportedPrincipalIdForm { .. }
            | Self::UnsupportedSigningScheme { .. }
            | Self::UnsupportedHandshakeCommitmentForm { .. }
            | Self::UnsupportedPqAnchorForm { .. }
            | Self::UnsupportedRecipientEnvelopeAlgebra { .. }
            | Self::UnsupportedRecoveryMode { .. }
            | Self::PublisherSeedUnsupported { .. }
            | Self::UnsupportedIssuanceSecretForm { .. }
            | Self::UnsupportedUpgradeVerificationSuite { .. } => None,
        }
    }
}
