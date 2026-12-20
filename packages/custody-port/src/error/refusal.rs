//! Projections and narrowing/widening for [`CustodyRefusalDetail`], [`PreCustodyRefusalDetail`], and [`ReplayOrClaimRefusalDetail`].

use crate::declaration::CustodyRecordKind;

use super::interface::{
    CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetail, CustodyRefusalDetailKind,
    CustodyRefusalDetailNarrowing, PreCustodyRefusalDetail, ReplayOrClaimRefusalDetail,
};

impl CustodyRefusalDetail {
    /// Projects the `Copy` closed-set [`CustodyRefusalDetailKind`] discriminant for structured instrumentation.
    #[must_use]
    pub const fn kind(&self) -> CustodyRefusalDetailKind {
        match self {
            Self::ReceiptFormRefusal { .. } => CustodyRefusalDetailKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => CustodyRefusalDetailKind::UnselectedIdentifier,
            Self::Declaration(_) => CustodyRefusalDetailKind::Declaration,
            Self::ReplayedFailure { .. } => CustodyRefusalDetailKind::ReplayedFailure,
            Self::LiveLeaseConflict { .. } => CustodyRefusalDetailKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch { .. } => CustodyRefusalDetailKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput { .. } => {
                CustodyRefusalDetailKind::AlreadyClaimedSingleUseOutput
            }
            Self::InvalidExecutionIdempotencyKey { .. } => {
                CustodyRefusalDetailKind::InvalidExecutionIdempotencyKey
            }
            Self::MissingInFlightResumeRecord { .. } => {
                CustodyRefusalDetailKind::MissingInFlightResumeRecord
            }
            Self::MemoryOnlySecretPersistenceForbidden { .. } => {
                CustodyRefusalDetailKind::MemoryOnlySecretPersistenceForbidden
            }
            Self::RoleConfinementViolation { .. } => {
                CustodyRefusalDetailKind::RoleConfinementViolation
            }
            Self::PairwisePairingMaterialForbidden { .. } => {
                CustodyRefusalDetailKind::PairwisePairingMaterialForbidden
            }
            Self::IssuanceParameterSetDigestMismatch { .. } => {
                CustodyRefusalDetailKind::IssuanceParameterSetDigestMismatch
            }
            Self::UpgradeIdentityBindingMismatch { .. } => {
                CustodyRefusalDetailKind::UpgradeIdentityBindingMismatch
            }
            Self::HeldEnvelopeUpgradeVerificationFailed { .. } => {
                CustodyRefusalDetailKind::HeldEnvelopeUpgradeVerificationFailed
            }
            Self::RootRecoveryBindingMismatch { .. } => {
                CustodyRefusalDetailKind::RootRecoveryBindingMismatch
            }
            Self::MissingCustodiedEntitlementEnvelope { .. } => {
                CustodyRefusalDetailKind::MissingCustodiedEntitlementEnvelope
            }
        }
    }

    /// Projects the closed [`CustodyFailedCapability`] for diagnostics and structured instrumentation (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-04`).
    #[must_use]
    pub const fn failed_capability(&self) -> CustodyFailedCapability {
        match self {
            Self::UnselectedIdentifier { .. } => CustodyFailedCapability::MemberSelection,
            Self::ReceiptFormRefusal { .. } | Self::Declaration(_) => {
                CustodyFailedCapability::SlotFormAcceptance
            }
            Self::MemoryOnlySecretPersistenceForbidden { .. }
            | Self::PairwisePairingMaterialForbidden { .. } => {
                CustodyFailedCapability::RoleAndSecretConfinement
            }
            Self::RoleConfinementViolation { record_kind, .. } => match record_kind {
                Some(CustodyRecordKind::PublisherDerivationSeed) => {
                    CustodyFailedCapability::PublisherSeedDerivation
                }
                Some(CustodyRecordKind::ErasedRzIssuanceSecret) => {
                    CustodyFailedCapability::SingleUseIssuanceStorage
                }
                Some(
                    CustodyRecordKind::HolderSeed
                    | CustodyRecordKind::RootIdentitySigningKey
                    | CustodyRecordKind::RootPqAnchorKey
                    | CustodyRecordKind::DeviceMlDsa87SignerKey
                    | CustodyRecordKind::RecipientEnvelopeSecret
                    | CustodyRecordKind::EntitlementEnvelopeRecord,
                )
                | None => CustodyFailedCapability::RoleAndSecretConfinement,
            },
            Self::IssuanceParameterSetDigestMismatch { .. } => {
                CustodyFailedCapability::SingleUseIssuanceStorage
            }
            Self::UpgradeIdentityBindingMismatch { .. }
            | Self::HeldEnvelopeUpgradeVerificationFailed { .. } => {
                CustodyFailedCapability::InPlaceUpgradeVerification
            }
            Self::RootRecoveryBindingMismatch { .. } => {
                CustodyFailedCapability::RootSeedAndEnvelopeRecovery
            }
            Self::MissingCustodiedEntitlementEnvelope { .. } => {
                CustodyFailedCapability::RecipientEnvelopeStorage
            }
            Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::AlreadyClaimedSingleUseOutput { .. }
            | Self::InvalidExecutionIdempotencyKey { .. }
            | Self::MissingInFlightResumeRecord { .. } => {
                CustodyFailedCapability::IdempotencyLeaseAndOutcome
            }
        }
    }

    /// Projects the safe, bypass-free [`CustodyRecoveryAction`] for callers and operators (`IW-02`, `IW-04`, `IW-05`, `XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> CustodyRecoveryAction {
        match self {
            Self::UnselectedIdentifier { .. }
            | Self::ReceiptFormRefusal { .. }
            | Self::Declaration(_)
            | Self::MemoryOnlySecretPersistenceForbidden { .. }
            | Self::RoleConfinementViolation { .. }
            | Self::PairwisePairingMaterialForbidden { .. }
            | Self::IssuanceParameterSetDigestMismatch { .. }
            | Self::InvalidExecutionIdempotencyKey { .. } => {
                CustodyRecoveryAction::CorrectInputFormOrSelection
            }
            Self::UpgradeIdentityBindingMismatch { .. }
            | Self::HeldEnvelopeUpgradeVerificationFailed { .. } => {
                CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade
            }
            Self::RootRecoveryBindingMismatch { .. }
            | Self::MissingCustodiedEntitlementEnvelope { .. } => {
                CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory
            }
            Self::LiveLeaseConflict { .. } => {
                CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey
            }
            Self::ReplayedFailure { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::AlreadyClaimedSingleUseOutput { .. }
            | Self::MissingInFlightResumeRecord { .. } => {
                CustodyRecoveryAction::InspectSettledOutcomeOrIssueFreshKey
            }
        }
    }

    /// Consumes this refusal detail into [`CustodyRefusalDetailNarrowing`] partitioning live refusals from replay/claim-once refusals.
    #[must_use]
    pub fn into_narrowing(self) -> CustodyRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal {
                refused_slot,
                operation_kind,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::ReceiptFormRefusal {
                    refused_slot,
                    operation_kind,
                },
            ),
            Self::UnselectedIdentifier { identifier } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::UnselectedIdentifier { identifier },
            ),
            Self::Declaration(declaration_error) => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::Declaration(declaration_error),
            ),
            Self::ReplayedFailure { key, outcome } => CustodyRefusalDetailNarrowing::ReplayOrClaim(
                ReplayOrClaimRefusalDetail::ReplayedFailure { key, outcome },
            ),
            Self::LiveLeaseConflict {
                key,
                active_fencing_token,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::LiveLeaseConflict {
                    key,
                    active_fencing_token,
                },
            ),
            Self::KeyPayloadMismatch {
                key,
                recorded_fingerprint,
                presented_fingerprint,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::KeyPayloadMismatch {
                    key,
                    recorded_fingerprint,
                    presented_fingerprint,
                },
            ),
            Self::AlreadyClaimedSingleUseOutput {
                key,
                output_slot,
                single_use_form,
            } => CustodyRefusalDetailNarrowing::ReplayOrClaim(
                ReplayOrClaimRefusalDetail::AlreadyClaimedSingleUseOutput {
                    key,
                    output_slot,
                    single_use_form,
                },
            ),
            Self::InvalidExecutionIdempotencyKey { key } => {
                CustodyRefusalDetailNarrowing::PreCustody(
                    PreCustodyRefusalDetail::InvalidExecutionIdempotencyKey { key },
                )
            }
            Self::MissingInFlightResumeRecord { key } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
            ),
            Self::MemoryOnlySecretPersistenceForbidden {
                input_slot,
                secret_form,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                    input_slot,
                    secret_form,
                },
            ),
            Self::RoleConfinementViolation {
                actual_role,
                operation_kind,
                record_kind,
                derivation_branch,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::RoleConfinementViolation {
                    actual_role,
                    operation_kind,
                    record_kind,
                    derivation_branch,
                },
            ),
            Self::PairwisePairingMaterialForbidden { algebra } => {
                CustodyRefusalDetailNarrowing::PreCustody(
                    PreCustodyRefusalDetail::PairwisePairingMaterialForbidden { algebra },
                )
            }
            Self::IssuanceParameterSetDigestMismatch {
                credential_form,
                issuance_form,
                expected_digest,
                actual_digest,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::IssuanceParameterSetDigestMismatch {
                    credential_form,
                    issuance_form,
                    expected_digest,
                    actual_digest,
                },
            ),
            Self::UpgradeIdentityBindingMismatch {
                source_blob_version,
                target_blob_version,
                mismatch,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                    source_blob_version,
                    target_blob_version,
                    mismatch,
                },
            ),
            Self::HeldEnvelopeUpgradeVerificationFailed {
                source_blob_version,
                target_blob_version,
                entitlement_id,
                interval_index,
                credential_form,
                envelope_form,
                transient_credential_form,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed {
                    source_blob_version,
                    target_blob_version,
                    entitlement_id,
                    interval_index,
                    credential_form,
                    envelope_form,
                    transient_credential_form,
                },
            ),
            Self::RootRecoveryBindingMismatch {
                recovery_mode,
                expected_principal,
                recovered_principal,
                signing_scheme,
                pq_anchor_form,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::RootRecoveryBindingMismatch {
                    recovery_mode,
                    expected_principal,
                    recovered_principal,
                    signing_scheme,
                    pq_anchor_form,
                },
            ),
            Self::MissingCustodiedEntitlementEnvelope {
                device_role,
                entitlement_id,
                expected_interval,
            } => CustodyRefusalDetailNarrowing::PreCustody(
                PreCustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
                    device_role,
                    entitlement_id,
                    expected_interval,
                },
            ),
        }
    }
}

impl PreCustodyRefusalDetail {
    /// Infallibly widens this live refusal detail into [`CustodyRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> CustodyRefusalDetail {
        match self {
            Self::ReceiptFormRefusal {
                refused_slot,
                operation_kind,
            } => CustodyRefusalDetail::ReceiptFormRefusal {
                refused_slot,
                operation_kind,
            },
            Self::UnselectedIdentifier { identifier } => {
                CustodyRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::Declaration(declaration_error) => {
                CustodyRefusalDetail::Declaration(declaration_error)
            }
            Self::LiveLeaseConflict {
                key,
                active_fencing_token,
            } => CustodyRefusalDetail::LiveLeaseConflict {
                key,
                active_fencing_token,
            },
            Self::KeyPayloadMismatch {
                key,
                recorded_fingerprint,
                presented_fingerprint,
            } => CustodyRefusalDetail::KeyPayloadMismatch {
                key,
                recorded_fingerprint,
                presented_fingerprint,
            },
            Self::InvalidExecutionIdempotencyKey { key } => {
                CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key }
            }
            Self::MissingInFlightResumeRecord { key } => {
                CustodyRefusalDetail::MissingInFlightResumeRecord { key }
            }
            Self::MemoryOnlySecretPersistenceForbidden {
                input_slot,
                secret_form,
            } => CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
                input_slot,
                secret_form,
            },
            Self::RoleConfinementViolation {
                actual_role,
                operation_kind,
                record_kind,
                derivation_branch,
            } => CustodyRefusalDetail::RoleConfinementViolation {
                actual_role,
                operation_kind,
                record_kind,
                derivation_branch,
            },
            Self::PairwisePairingMaterialForbidden { algebra } => {
                CustodyRefusalDetail::PairwisePairingMaterialForbidden { algebra }
            }
            Self::IssuanceParameterSetDigestMismatch {
                credential_form,
                issuance_form,
                expected_digest,
                actual_digest,
            } => CustodyRefusalDetail::IssuanceParameterSetDigestMismatch {
                credential_form,
                issuance_form,
                expected_digest,
                actual_digest,
            },
            Self::UpgradeIdentityBindingMismatch {
                source_blob_version,
                target_blob_version,
                mismatch,
            } => CustodyRefusalDetail::UpgradeIdentityBindingMismatch {
                source_blob_version,
                target_blob_version,
                mismatch,
            },
            Self::HeldEnvelopeUpgradeVerificationFailed {
                source_blob_version,
                target_blob_version,
                entitlement_id,
                interval_index,
                credential_form,
                envelope_form,
                transient_credential_form,
            } => CustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed {
                source_blob_version,
                target_blob_version,
                entitlement_id,
                interval_index,
                credential_form,
                envelope_form,
                transient_credential_form,
            },
            Self::RootRecoveryBindingMismatch {
                recovery_mode,
                expected_principal,
                recovered_principal,
                signing_scheme,
                pq_anchor_form,
            } => CustodyRefusalDetail::RootRecoveryBindingMismatch {
                recovery_mode,
                expected_principal,
                recovered_principal,
                signing_scheme,
                pq_anchor_form,
            },
            Self::MissingCustodiedEntitlementEnvelope {
                device_role,
                entitlement_id,
                expected_interval,
            } => CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
                device_role,
                entitlement_id,
                expected_interval,
            },
        }
    }
}

impl ReplayOrClaimRefusalDetail {
    /// Infallibly widens this replay or claim-once refusal detail into [`CustodyRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> CustodyRefusalDetail {
        match self {
            Self::ReplayedFailure { key, outcome } => {
                CustodyRefusalDetail::ReplayedFailure { key, outcome }
            }
            Self::AlreadyClaimedSingleUseOutput {
                key,
                output_slot,
                single_use_form,
            } => CustodyRefusalDetail::AlreadyClaimedSingleUseOutput {
                key,
                output_slot,
                single_use_form,
            },
        }
    }
}
