//! Implementations of refusal-subset widening, 21-arm `CasRefusalDetail::into_narrowing`, `CasRefusalDetail::recovery_action`, and secret-free `Display` formatting for [`super`].

use std::fmt::{Display, Formatter};

use super::interface::CasRecoveryAction;
use super::interface_refusal::{
    CasPostCustodyEligibleRefusalDetail, CasRefusalDetail, CasRefusalDetailNarrowing,
    CasTicketEligibleRefusalDetail, CasTicketlessIrreversibleRefusalDetail,
};

fn write_hex(formatter: &mut Formatter<'_>, bytes: &[u8]) -> std::fmt::Result {
    for &byte in bytes {
        write!(formatter, "{byte:02x}")?;
    }
    Ok(())
}

impl CasTicketEligibleRefusalDetail {
    /// Widens this ticket-eligible refusal subset infallibly into [`CasRefusalDetail`] preserving all carried fields.
    #[must_use]
    pub const fn into_refusal_detail(self) -> CasRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                CasRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::KeyPayloadMismatch => CasRefusalDetail::KeyPayloadMismatch,
            Self::InvalidIdempotencyScope { actual_scope } => {
                CasRefusalDetail::InvalidIdempotencyScope { actual_scope }
            }
            Self::MerkleRootMismatch {
                expected_root,
                computed_root,
            } => CasRefusalDetail::MerkleRootMismatch {
                expected_root,
                computed_root,
            },
            Self::NonPlaintextPublicRootRejected { actual_form } => {
                CasRefusalDetail::NonPlaintextPublicRootRejected { actual_form }
            }
            Self::IncompleteArtifactStream {
                declared_total_bytes,
                received_bytes,
            } => CasRefusalDetail::IncompleteArtifactStream {
                declared_total_bytes,
                received_bytes,
            },
            Self::TarballByteLengthExceedsLimit {
                actual_bytes,
                max_tarball_bytes,
            } => CasRefusalDetail::TarballByteLengthExceedsLimit {
                actual_bytes,
                max_tarball_bytes,
            },
            Self::SymlinkEntryRejected => CasRefusalDetail::SymlinkEntryRejected,
            Self::SecretMaterialForbiddenInPlaintextCas { secret_form } => {
                CasRefusalDetail::SecretMaterialForbiddenInPlaintextCas { secret_form }
            }
            Self::DeploymentProvenanceRefusal { deployment_id_form } => {
                CasRefusalDetail::DeploymentProvenanceRefusal { deployment_id_form }
            }
            Self::QuotaExceeded {
                quota_ceiling,
                pinned_bytes,
                required_bytes,
                available_evictable_bytes,
            } => CasRefusalDetail::QuotaExceeded {
                quota_ceiling,
                pinned_bytes,
                required_bytes,
                available_evictable_bytes,
            },
            Self::NonReauthorizableEvictionRefused {
                candidate_root,
                warning_kind,
            } => CasRefusalDetail::NonReauthorizableEvictionRefused {
                candidate_root,
                warning_kind,
            },
            Self::LiveProjectPinConflict {
                target_root,
                project_pin_id,
                pin_form,
            } => CasRefusalDetail::LiveProjectPinConflict {
                target_root,
                project_pin_id,
                pin_form,
            },
            Self::PolicyViolation {
                symlink_policy,
                ciphertext_isolation,
                hit_access_boundary,
            } => CasRefusalDetail::PolicyViolation {
                symlink_policy,
                ciphertext_isolation,
                hit_access_boundary,
            },
            Self::ArtifactNotFound { target_root } => {
                CasRefusalDetail::ArtifactNotFound { target_root }
            }
        }
    }
}

impl CasTicketlessIrreversibleRefusalDetail {
    /// Widens this ticketless irreversible refusal subset infallibly into [`CasRefusalDetail`] preserving all carried fields.
    #[must_use]
    pub fn into_refusal_detail(self) -> CasRefusalDetail {
        match self {
            Self::ReplayedFailure { outcome } => CasRefusalDetail::ReplayedFailure { outcome },
            Self::AlreadyClaimedSingleUseOutput => CasRefusalDetail::AlreadyClaimedSingleUseOutput,
            Self::UnknownResumeKey { idempotency_key } => {
                CasRefusalDetail::UnknownResumeKey { idempotency_key }
            }
        }
    }
}

impl CasPostCustodyEligibleRefusalDetail {
    /// Widens this post-custody-eligible refusal subset infallibly into [`CasRefusalDetail`] preserving all carried fields.
    #[must_use]
    pub const fn into_refusal_detail(self) -> CasRefusalDetail {
        match self {
            Self::TicketEligible(detail) => detail.into_refusal_detail(),
            Self::LiveLeaseConflict => CasRefusalDetail::LiveLeaseConflict,
        }
    }
}

impl CasRefusalDetail {
    /// Consumes this refusal detail and partitions all twenty-one variants into [`CasRefusalDetailNarrowing`] without re-validating fields.
    #[must_use]
    pub fn into_narrowing(self) -> CasRefusalDetailNarrowing {
        match self {
            Self::UnselectedIdentifier { identifier } => {
                CasRefusalDetailNarrowing::UnselectedIdentifier { identifier }
            }
            Self::ResumeByKeyRefusedOnReadOnlyOperation => {
                CasRefusalDetailNarrowing::ResumeByKeyRefusedOnReadOnlyOperation
            }
            Self::LiveLeaseConflict => CasRefusalDetailNarrowing::LiveLeaseConflict,
            Self::ReplayedFailure { outcome } => CasRefusalDetailNarrowing::TicketlessIrreversible(
                CasTicketlessIrreversibleRefusalDetail::ReplayedFailure { outcome },
            ),
            Self::AlreadyClaimedSingleUseOutput => {
                CasRefusalDetailNarrowing::TicketlessIrreversible(
                    CasTicketlessIrreversibleRefusalDetail::AlreadyClaimedSingleUseOutput,
                )
            }
            Self::UnknownResumeKey { idempotency_key } => {
                CasRefusalDetailNarrowing::TicketlessIrreversible(
                    CasTicketlessIrreversibleRefusalDetail::UnknownResumeKey { idempotency_key },
                )
            }
            Self::ReceiptFormRefusal { expected_slot } => {
                CasRefusalDetailNarrowing::TicketEligible(
                    CasTicketEligibleRefusalDetail::ReceiptFormRefusal { expected_slot },
                )
            }
            Self::KeyPayloadMismatch => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
            ),
            Self::InvalidIdempotencyScope { actual_scope } => {
                CasRefusalDetailNarrowing::TicketEligible(
                    CasTicketEligibleRefusalDetail::InvalidIdempotencyScope { actual_scope },
                )
            }
            Self::MerkleRootMismatch {
                expected_root,
                computed_root,
            } => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::MerkleRootMismatch {
                    expected_root,
                    computed_root,
                },
            ),
            Self::NonPlaintextPublicRootRejected { actual_form } => {
                CasRefusalDetailNarrowing::TicketEligible(
                    CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected { actual_form },
                )
            }
            Self::IncompleteArtifactStream {
                declared_total_bytes,
                received_bytes,
            } => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                    declared_total_bytes,
                    received_bytes,
                },
            ),
            Self::TarballByteLengthExceedsLimit {
                actual_bytes,
                max_tarball_bytes,
            } => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                    actual_bytes,
                    max_tarball_bytes,
                },
            ),
            Self::SymlinkEntryRejected => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
            ),
            Self::SecretMaterialForbiddenInPlaintextCas { secret_form } => {
                CasRefusalDetailNarrowing::TicketEligible(
                    CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
                        secret_form,
                    },
                )
            }
            Self::DeploymentProvenanceRefusal { deployment_id_form } => {
                CasRefusalDetailNarrowing::TicketEligible(
                    CasTicketEligibleRefusalDetail::DeploymentProvenanceRefusal {
                        deployment_id_form,
                    },
                )
            }
            Self::QuotaExceeded {
                quota_ceiling,
                pinned_bytes,
                required_bytes,
                available_evictable_bytes,
            } => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::QuotaExceeded {
                    quota_ceiling,
                    pinned_bytes,
                    required_bytes,
                    available_evictable_bytes,
                },
            ),
            Self::NonReauthorizableEvictionRefused {
                candidate_root,
                warning_kind,
            } => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::NonReauthorizableEvictionRefused {
                    candidate_root,
                    warning_kind,
                },
            ),
            Self::LiveProjectPinConflict {
                target_root,
                project_pin_id,
                pin_form,
            } => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::LiveProjectPinConflict {
                    target_root,
                    project_pin_id,
                    pin_form,
                },
            ),
            Self::PolicyViolation {
                symlink_policy,
                ciphertext_isolation,
                hit_access_boundary,
            } => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::PolicyViolation {
                    symlink_policy,
                    ciphertext_isolation,
                    hit_access_boundary,
                },
            ),
            Self::ArtifactNotFound { target_root } => CasRefusalDetailNarrowing::TicketEligible(
                CasTicketEligibleRefusalDetail::ArtifactNotFound { target_root },
            ),
        }
    }

    /// Maps every closed refusal detail deterministically to its safe [`CasRecoveryAction`] (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> CasRecoveryAction {
        match self {
            Self::UnselectedIdentifier { .. }
            | Self::ReceiptFormRefusal { .. }
            | Self::InvalidIdempotencyScope { .. }
            | Self::ResumeByKeyRefusedOnReadOnlyOperation
            | Self::PolicyViolation { .. }
            | Self::SecretMaterialForbiddenInPlaintextCas { .. }
            | Self::NonPlaintextPublicRootRejected { .. }
            | Self::DeploymentProvenanceRefusal { .. } => {
                CasRecoveryAction::VerifyPlanAndMemberWiring
            }
            Self::MerkleRootMismatch { .. }
            | Self::IncompleteArtifactStream { .. }
            | Self::TarballByteLengthExceedsLimit { .. }
            | Self::SymlinkEntryRejected => {
                CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource
            }
            Self::ArtifactNotFound { .. } => CasRecoveryAction::AdvanceToNextResolutionSource,
            Self::QuotaExceeded { .. }
            | Self::NonReauthorizableEvictionRefused { .. }
            | Self::LiveProjectPinConflict { .. } => {
                CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects
            }
            Self::LiveLeaseConflict | Self::UnknownResumeKey { .. } => {
                CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey
            }
            Self::KeyPayloadMismatch | Self::AlreadyClaimedSingleUseOutput => {
                CasRecoveryAction::IssueFreshIdempotencyKeyForDistinctPayload
            }
            Self::ReplayedFailure { .. } => {
                CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate
            }
        }
    }
}

impl Display for CasRefusalDetail {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    formatter,
                    "CAS member {} is not selected",
                    identifier.name()
                )
            }
            Self::ResumeByKeyRefusedOnReadOnlyOperation => {
                write!(
                    formatter,
                    "resume_by_key envelope is refused on read-only CAS operation"
                )
            }
            Self::LiveLeaseConflict => {
                write!(formatter, "active CAS lease conflict on idempotency key")
            }
            Self::ReplayedFailure { outcome } => write!(
                formatter,
                "replayed settled failure (version={}, fencing_token={}, settled_at_unix_millis={}, fact_kind={}, observed_at_unix_millis={}, fact_bytes={})",
                outcome.record_version().name(),
                outcome.fencing_token().sequence(),
                outcome.settled_at_unix_millis(),
                outcome.observation().fact_kind().name(),
                outcome.observation().observed_at_unix_millis(),
                outcome.observation().observed_fact_bytes().len()
            ),
            Self::AlreadyClaimedSingleUseOutput => {
                write!(
                    formatter,
                    "settled single-use CAS output was already claimed"
                )
            }
            Self::UnknownResumeKey { idempotency_key } => {
                write!(
                    formatter,
                    "unknown resume execution key (scope={}, issued_at_unix_millis={}, correlation_id=",
                    idempotency_key.execution_scope_kind().name(),
                    idempotency_key.issued_at_unix_millis()
                )?;
                write_hex(formatter, idempotency_key.correlation_id())?;
                write!(formatter, ")")
            }
            Self::ReceiptFormRefusal { expected_slot } => write!(
                formatter,
                "CAS input receipt form refusal for slot {}",
                expected_slot.name()
            ),
            Self::KeyPayloadMismatch => {
                write!(
                    formatter,
                    "idempotency key payload fingerprint mismatch on CAS request"
                )
            }
            Self::InvalidIdempotencyScope { actual_scope } => write!(
                formatter,
                "invalid idempotency scope {} for CAS operation",
                actual_scope.name()
            ),
            Self::MerkleRootMismatch {
                expected_root,
                computed_root,
            } => {
                write!(formatter, "CT-MERKLE-512-4K-V1 root mismatch (expected=")?;
                write_hex(formatter, expected_root.as_bytes())?;
                write!(formatter, ", computed=")?;
                write_hex(formatter, computed_root.as_bytes())?;
                write!(formatter, ")")
            }
            Self::NonPlaintextPublicRootRejected { actual_form } => write!(
                formatter,
                "non-plaintext-public Merkle root rejected (role={}, codec={})",
                actual_form.role().name(),
                actual_form.codec_kind().name()
            ),
            Self::IncompleteArtifactStream {
                declared_total_bytes,
                received_bytes,
            } => write!(
                formatter,
                "incomplete artifact tarball stream (declared_total_bytes={declared_total_bytes}, received_bytes={received_bytes})"
            ),
            Self::TarballByteLengthExceedsLimit {
                actual_bytes,
                max_tarball_bytes,
            } => write!(
                formatter,
                "tarball byte length {actual_bytes} exceeds limit {}",
                max_tarball_bytes.get()
            ),
            Self::SymlinkEntryRejected => {
                write!(
                    formatter,
                    "symlink entry rejected under zero-symlink plaintext CAS policy"
                )
            }
            Self::SecretMaterialForbiddenInPlaintextCas { secret_form } => write!(
                formatter,
                "secret material ({secret_form}) is forbidden in plaintext CAS"
            ),
            Self::DeploymentProvenanceRefusal { deployment_id_form } => write!(
                formatter,
                "deployment provenance refusal for form {}",
                deployment_id_form.name()
            ),
            Self::QuotaExceeded {
                quota_ceiling,
                pinned_bytes,
                required_bytes,
                available_evictable_bytes,
            } => write!(
                formatter,
                "plaintext CAS quota exceeded (quota_ceiling={}, pinned_bytes={pinned_bytes}, required_bytes={required_bytes}, available_evictable_bytes={available_evictable_bytes})",
                quota_ceiling.get()
            ),
            Self::NonReauthorizableEvictionRefused {
                candidate_root,
                warning_kind,
            } => {
                write!(
                    formatter,
                    "non-re-authorizable plaintext eviction refused (warning={}, candidate_root=",
                    warning_kind.name()
                )?;
                write_hex(formatter, candidate_root.as_bytes())?;
                write!(formatter, ")")
            }
            Self::LiveProjectPinConflict {
                target_root,
                project_pin_id,
                pin_form,
            } => {
                write!(
                    formatter,
                    "live-project pin conflict (pin_form={}, target_root=",
                    pin_form.name()
                )?;
                write_hex(formatter, target_root.as_bytes())?;
                write!(formatter, ", project_pin_id=")?;
                write_hex(formatter, project_pin_id.as_bytes())?;
                write!(formatter, ")")
            }
            Self::PolicyViolation {
                symlink_policy,
                ciphertext_isolation,
                hit_access_boundary,
            } => write!(
                formatter,
                "CAS policy violation (symlink_policy={}, ciphertext_isolation={}, hit_access_boundary={})",
                symlink_policy.name(),
                ciphertext_isolation.name(),
                hit_access_boundary.name()
            ),
            Self::ArtifactNotFound { target_root } => {
                write!(
                    formatter,
                    "plaintext artifact not found in local CAS (root="
                )?;
                write_hex(formatter, target_root.as_bytes())?;
                write!(formatter, ")")
            }
        }
    }
}
