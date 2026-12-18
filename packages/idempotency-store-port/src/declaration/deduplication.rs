//! Signature-byte-independent external-service deduplication form and identity implementations for [`super`].

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    DeduplicationFormValidationReturn, IdempotencyStoreDeclarationError,
    MAX_LOCAL_DEDUPLICATION_LABEL_BYTES, MIN_LOCAL_DEDUPLICATION_LABEL_BYTES,
    ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, ServiceDeduplicationIdentityReturn,
    ValidatedDeduplicationIdentityParams, ValidatedDeduplicationProduct,
};

impl ServiceDeduplicationForm {
    /// Refuses `KeyRotationCounter` unless `signer_scheme.has_pq_rotation_and_migration_authority()` holds.
    pub const fn validate_authority(self) -> DeduplicationFormValidationReturn {
        match self {
            Self::KeyRotationCounter { signer_scheme, .. } => {
                if !signer_scheme.has_pq_rotation_and_migration_authority() {
                    return Err(
                        IdempotencyStoreDeclarationError::NonAuthoritativeRotationScheme {
                            signer_scheme,
                        },
                    );
                }
                Ok(self)
            }
            Self::ChainIntentNonce { .. }
            | Self::ClaimVoucherIdentifier
            | Self::RegistryDeploymentAllocation { .. }
            | Self::MerkleArtifactRoot { .. }
            | Self::HostScopedLabel => Ok(self),
        }
    }
}

fn validate_host_resource_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if !(MIN_LOCAL_DEDUPLICATION_LABEL_BYTES..=MAX_LOCAL_DEDUPLICATION_LABEL_BYTES)
        .contains(&bytes.len())
    {
        return false;
    }
    if bytes.first().is_some_and(u8::is_ascii_whitespace)
        || bytes.last().is_some_and(u8::is_ascii_whitespace)
    {
        return false;
    }
    !bytes.iter().any(u8::is_ascii_control)
}

impl ServiceDeduplicationIdentity {
    /// Maps a [`ValidatedDeduplicationProduct`] infallibly into [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub fn from_validated_product(params: ValidatedDeduplicationIdentityParams) -> Self {
        match params.product {
            ValidatedDeduplicationProduct::RegistryDeployment {
                deployment_id,
                entitlement_id,
                interval_index,
                minimum_tier,
            } => Self::RegistryDeployment {
                deployment_id,
                entitlement_id,
                interval_index,
                minimum_tier,
            },
            ValidatedDeduplicationProduct::MerkleArtifact { artifact_root } => {
                Self::MerkleArtifact { artifact_root }
            }
            ValidatedDeduplicationProduct::MlDsa87KeyRotation {
                acting_principal,
                pq_commitment_form,
                rotation_counter,
            } => Self::KeyRotation {
                acting_principal,
                pq_commitment_form,
                signer_scheme: SignatureSchemeId::MlDsa87,
                replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
                rotation_counter: rotation_counter.get(),
            },
        }
    }

    /// Validates `CAIP-2` principal width alignment, non-zero verifier keys, `ML-DSA-87` rotation authority, `RotationCounter` mode, non-zero counters, and printable host labels.
    pub fn try_new(
        params: ServiceDeduplicationIdentityConstructorParams,
    ) -> ServiceDeduplicationIdentityReturn {
        match params {
            ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                chain_id,
                acting_principal,
                action_kind,
                intent_nonce,
            } => {
                let namespace = chain_id.namespace();
                let principal_form = acting_principal.form_descriptor();
                match (namespace, principal_form) {
                    (Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::EvmBytes20)
                    | (Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::ProtocolBytes64) => {
                        Ok(Self::ChainIntent {
                            chain_id,
                            acting_principal,
                            action_kind,
                            intent_nonce,
                        })
                    }
                    (Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::ProtocolBytes64)
                    | (Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::EvmBytes20) => Err(
                        IdempotencyStoreDeclarationError::Caip2PrincipalFormMismatch {
                            namespace,
                            principal_form,
                        },
                    ),
                }
            }
            ServiceDeduplicationIdentityConstructorParams::ClaimVoucher {
                chain_id,
                verifier_key_id,
                voucher_nonce,
            } => {
                if verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(IdempotencyStoreDeclarationError::ZeroVerifierKeyIdentifier);
                }
                Ok(Self::ClaimVoucher {
                    chain_id,
                    verifier_key_id,
                    voucher_nonce,
                })
            }
            ServiceDeduplicationIdentityConstructorParams::KeyRotation {
                acting_principal,
                pq_commitment_form,
                signer_scheme,
                replay_mode,
                rotation_counter,
            } => {
                if !signer_scheme.has_pq_rotation_and_migration_authority() {
                    return Err(
                        IdempotencyStoreDeclarationError::NonAuthoritativeRotationScheme {
                            signer_scheme,
                        },
                    );
                }
                if replay_mode != ReplayKeyingModeIdentifier::RotationCounter {
                    return Err(IdempotencyStoreDeclarationError::InvalidReplayKeyingMode {
                        expected_mode: ReplayKeyingModeIdentifier::RotationCounter,
                        actual_mode: replay_mode,
                    });
                }
                if rotation_counter == 0 {
                    return Err(IdempotencyStoreDeclarationError::ZeroRotationCounter);
                }
                Ok(Self::KeyRotation {
                    acting_principal,
                    pq_commitment_form,
                    signer_scheme,
                    replay_mode,
                    rotation_counter,
                })
            }
            ServiceDeduplicationIdentityConstructorParams::RegistryDeployment {
                deployment_id,
                entitlement_id,
                interval_index,
                minimum_tier,
            } => Ok(Self::RegistryDeployment {
                deployment_id,
                entitlement_id,
                interval_index,
                minimum_tier,
            }),
            ServiceDeduplicationIdentityConstructorParams::MerkleArtifact { artifact_root } => {
                Ok(Self::MerkleArtifact { artifact_root })
            }
            ServiceDeduplicationIdentityConstructorParams::HostResource { resource_label } => {
                if !validate_host_resource_label(&resource_label) {
                    return Err(IdempotencyStoreDeclarationError::InvalidHostDeduplicationLabel);
                }
                Ok(Self::HostResource { resource_label })
            }
        }
    }

    /// Projects this identity's closed [`ServiceDeduplicationForm`].
    #[must_use]
    pub const fn form_descriptor(&self) -> ServiceDeduplicationForm {
        match self {
            Self::ChainIntent {
                acting_principal, ..
            } => ServiceDeduplicationForm::ChainIntentNonce {
                principal_form: acting_principal.form_descriptor(),
            },
            Self::ClaimVoucher { .. } => ServiceDeduplicationForm::ClaimVoucherIdentifier,
            Self::KeyRotation {
                acting_principal,
                pq_commitment_form,
                signer_scheme,
                ..
            } => ServiceDeduplicationForm::KeyRotationCounter {
                principal_form: acting_principal.form_descriptor(),
                pq_commitment_form: *pq_commitment_form,
                signer_scheme: *signer_scheme,
            },
            Self::RegistryDeployment {
                deployment_id,
                minimum_tier,
                ..
            } => ServiceDeduplicationForm::RegistryDeploymentAllocation {
                deployment_id_form: deployment_id.form_descriptor(),
                minimum_tier: *minimum_tier,
            },
            Self::MerkleArtifact { artifact_root } => {
                ServiceDeduplicationForm::MerkleArtifactRoot {
                    commitment_scheme: artifact_root.scheme_id(),
                }
            }
            Self::HostResource { .. } => ServiceDeduplicationForm::HostScopedLabel,
        }
    }

    /// Projects the explicit [`ReplayKeyingModeIdentifier`] governing this deduplication identity, if nonce/counter-backed.
    #[must_use]
    pub const fn replay_keying_mode(&self) -> Option<ReplayKeyingModeIdentifier> {
        match self {
            Self::ChainIntent { intent_nonce, .. } => Some(intent_nonce.replay_mode()),
            Self::ClaimVoucher { voucher_nonce, .. } => Some(voucher_nonce.replay_mode()),
            Self::KeyRotation { replay_mode, .. } => Some(*replay_mode),
            Self::RegistryDeployment { .. }
            | Self::MerkleArtifact { .. }
            | Self::HostResource { .. } => None,
        }
    }
}
