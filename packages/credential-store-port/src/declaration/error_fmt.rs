//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`CredentialStoreDeclarationError`].

use std::fmt::{self, Display, Formatter};

use super::interface::{
    CredentialStoreDeclarationError, WRAPPING_KEY_256_BYTE_LENGTH, WRAPPING_KEY_512_BYTE_LENGTH,
};

impl Display for CredentialStoreDeclarationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ZeroWrappingKeySlotId => {
                write!(
                    formatter,
                    "wrapping-key slot identifier must not be all-zero"
                )
            }
            Self::CoincidentTransitionSlotIds { slot_id } => {
                write!(
                    formatter,
                    "transition origin and target slot identifiers are coincident: 0x"
                )?;
                for byte in slot_id.as_bytes() {
                    write!(formatter, "{byte:02x}")?;
                }
                Ok(())
            }
            Self::EmptyKeystoreNamespace => {
                write!(formatter, "keystore namespace label must not be empty")
            }
            Self::KeystoreNamespaceExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                formatter,
                "keystore namespace label length {actual_byte_length} exceeds maximum {max_byte_length} bytes"
            ),
            Self::InvalidKeystoreNamespaceByte {
                byte_offset,
                offending_byte,
            } => write!(
                formatter,
                "keystore namespace label contains non-visible-ASCII byte 0x{offending_byte:02X} at offset {byte_offset}"
            ),
            Self::EmptyAuthorizedPrincipals => {
                write!(
                    formatter,
                    "holder scope must declare at least one authorized principal"
                )
            }
            Self::AuthorizedPrincipalsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                formatter,
                "holder scope authorized principal count {actual_count} exceeds maximum {max_count}"
            ),
            Self::MemoryOnlySecretMaterialForbidden { material_kind } => write!(
                formatter,
                "memory-only secret material kind '{}' is forbidden in operating-system keystore persistence",
                material_kind.name()
            ),
            Self::NonWrappingKeyMaterial { material_kind } => write!(
                formatter,
                "custody-protected secret material kind '{}' is not a wrapping_key",
                material_kind.name()
            ),
            Self::UnsupportedWrappingKeyByteLength {
                declared_byte_length,
            } => write!(
                formatter,
                "wrapping-key byte length {declared_byte_length} is unsupported (expected {WRAPPING_KEY_256_BYTE_LENGTH} or {WRAPPING_KEY_512_BYTE_LENGTH})"
            ),
            Self::PublicSingleUseMaterial => write!(
                formatter,
                "public non-secret single-use material is not admitted in the wrapping-key input slot"
            ),
            Self::ScopedSingleUseMaterial { scope } => write!(
                formatter,
                "credential-KEM scoped single-use material ('{}') is not admitted in the wrapping-key slot",
                scope.name()
            ),
            Self::EmptyAcceptedWrappingKeyWidths => write!(
                formatter,
                "credential-store declaration must accept at least one wrapping-key width"
            ),
            Self::EmptySupportedOperations => write!(
                formatter,
                "credential-store declaration must support at least one operation"
            ),
            Self::CompensableOperationMissingSagaCounterparts { operation } => write!(
                formatter,
                "compensable operation '{}' requires both finalize_wrapping_key and compensate_wrapping_key counterparts",
                operation.name()
            ),
            Self::EmptyRequiredSlotRelations => write!(
                formatter,
                "credential-store declaration must declare at least one required slot relation"
            ),
            Self::EmptySupportedOutcomeRecordVersions => write!(
                formatter,
                "credential-store declaration must support at least one settlement outcome-record version"
            ),
            Self::IrreversibleEffectFlagMismatch { declared, expected } => write!(
                formatter,
                "declared performs_irreversible_effect={declared} contradicts supported operations (expected {expected})"
            ),
            Self::SupportedFinalityModesMismatch => write!(
                formatter,
                "declared supported_finality_modes disagrees with finality modes projected from supported operations"
            ),
            Self::PostAdmissionRefusalCapabilityRequired => write!(
                formatter,
                "operating-system keystore adapter declaration must declare post-admission refusal or failure capability"
            ),
            Self::PostEffectRefusalRequiresCompensableFinality => write!(
                formatter,
                "post-effect refusal capability requires compensable finality mode support"
            ),
        }
    }
}

impl std::error::Error for CredentialStoreDeclarationError {}
