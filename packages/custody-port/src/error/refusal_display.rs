//! Secret-free `Display` formatting for [`CustodyRefusalDetail`] and [`UpgradeIdentityComparison`], plus capability/recovery projections and equality for [`CustodyCause`].

use std::fmt::{Display, Formatter};

use crate::declaration::CustodyRecordKind;

use super::interface::{
    CustodyCause, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetail,
    CustodyRefusedSlot, UpgradeIdentityComparison,
};

fn fmt_upgrade_identity_comparison(
    comparison: &UpgradeIdentityComparison,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match comparison {
        UpgradeIdentityComparison::Principal {
            expected_principal,
            derived_principal,
        } => write!(
            f,
            "principal(expected_form={}, derived_form={})",
            expected_principal.form_descriptor().name(),
            derived_principal.form_descriptor().name()
        ),
        UpgradeIdentityComparison::HandshakeCommitment {
            expected_commitment,
            derived_commitment,
        } => write!(
            f,
            "handshake_commitment(expected_form={}, derived_form={})",
            expected_commitment.form_descriptor().name(),
            derived_commitment.form_descriptor().name()
        ),
        UpgradeIdentityComparison::PqAnchorCommitment {
            expected_commitment,
            derived_commitment,
        } => write!(
            f,
            "pq_anchor_commitment(expected_form={}, derived_form={})",
            expected_commitment.form_descriptor().name(),
            derived_commitment.form_descriptor().name()
        ),
        UpgradeIdentityComparison::RecipientEnvelopePublicKey {
            recipient_algebra,
            expected_public_key,
            derived_public_key,
        } => write!(
            f,
            "recipient_envelope_public_key(algebra={}, expected_form={}, derived_form={})",
            recipient_algebra.name(),
            expected_public_key.form_descriptor().name(),
            derived_public_key.form_descriptor().name()
        ),
    }
}

impl Display for CustodyRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal {
                refused_slot,
                operation_kind,
            } => match refused_slot {
                CustodyRefusedSlot::Input(slot) => write!(
                    f,
                    "{}(operation={}, input_slot={})",
                    self.kind().name(),
                    operation_kind.name(),
                    slot.name()
                ),
                CustodyRefusedSlot::Output(slot) => write!(
                    f,
                    "{}(operation={}, output_slot={})",
                    self.kind().name(),
                    operation_kind.name(),
                    slot.name()
                ),
            },
            Self::UnselectedIdentifier { identifier } => {
                write!(
                    f,
                    "{}(identifier={})",
                    self.kind().name(),
                    identifier.name()
                )
            }
            Self::Declaration(declaration_error) => {
                write!(f, "{}: {declaration_error}", self.kind().name())
            }
            Self::ReplayedFailure { key, outcome } => write!(
                f,
                "{}(scope={}, record_version={}, fact={})",
                self.kind().name(),
                key.scope_kind().name(),
                outcome.record_version().name(),
                outcome.observation().fact_kind().name()
            ),
            Self::LiveLeaseConflict {
                key,
                active_fencing_token,
            } => write!(
                f,
                "{}(scope={}, active_fencing_token={})",
                self.kind().name(),
                key.scope_kind().name(),
                active_fencing_token
            ),
            Self::KeyPayloadMismatch { key, .. } => write!(
                f,
                "{}(scope={})",
                self.kind().name(),
                key.scope_kind().name()
            ),
            Self::AlreadyClaimedSingleUseOutput {
                key,
                output_slot,
                single_use_form,
            } => write!(
                f,
                "{}(scope={}, output_slot={}, form={single_use_form})",
                self.kind().name(),
                key.scope_kind().name(),
                output_slot.name()
            ),
            Self::InvalidExecutionIdempotencyKey { key }
            | Self::MissingInFlightResumeRecord { key } => write!(
                f,
                "{}(scope={})",
                self.kind().name(),
                key.scope_kind().name()
            ),
            Self::MemoryOnlySecretPersistenceForbidden {
                input_slot,
                secret_form,
            } => write!(
                f,
                "{}(input_slot={}, secret_form={secret_form})",
                self.kind().name(),
                input_slot.name()
            ),
            Self::RoleConfinementViolation {
                actual_role,
                operation_kind,
                record_kind,
                derivation_branch,
            } => write!(
                f,
                "{}(role={}, operation={}, record_kind={}, branch={})",
                self.kind().name(),
                actual_role.name(),
                operation_kind.name(),
                record_kind.map_or("none", CustodyRecordKind::name),
                derivation_branch.map_or("none", |branch| branch.name())
            ),
            Self::PairwisePairingMaterialForbidden { algebra } => {
                write!(f, "{}(algebra={})", self.kind().name(), algebra.name())
            }
            Self::IssuanceParameterSetDigestMismatch {
                credential_form,
                issuance_form,
                expected_digest,
                actual_digest,
            } => write!(
                f,
                "{}(credential_form={}, issuance_form={}, expected_digest_form={}, actual_digest_form={})",
                self.kind().name(),
                credential_form.name(),
                issuance_form.name(),
                expected_digest.form_descriptor().name(),
                actual_digest.form_descriptor().name()
            ),
            Self::UpgradeIdentityBindingMismatch {
                source_blob_version,
                target_blob_version,
                mismatch,
            } => {
                write!(
                    f,
                    "{}(source={}, target={}, mismatch=",
                    self.kind().name(),
                    source_blob_version.name(),
                    target_blob_version.name()
                )?;
                fmt_upgrade_identity_comparison(mismatch, f)?;
                f.write_str(")")
            }
            Self::HeldEnvelopeUpgradeVerificationFailed {
                source_blob_version,
                target_blob_version,
                entitlement_id,
                interval_index,
                credential_form,
                envelope_form,
                transient_credential_form,
            } => write!(
                f,
                "{}(source={}, target={}, entitlement_form={}, interval_form={}, credential_form={}, envelope_form={}, transient_credential_form={})",
                self.kind().name(),
                source_blob_version.name(),
                target_blob_version.name(),
                entitlement_id.form_descriptor().name(),
                interval_index.form_descriptor().name(),
                credential_form.name(),
                envelope_form.name(),
                transient_credential_form.name()
            ),
            Self::RootRecoveryBindingMismatch {
                recovery_mode,
                expected_principal,
                recovered_principal,
                signing_scheme,
                pq_anchor_form,
            } => write!(
                f,
                "{}(recovery_mode={}, expected_principal_form={}, recovered_principal_form={}, signing_scheme={}, pq_anchor_form={})",
                self.kind().name(),
                recovery_mode.name(),
                expected_principal.form_descriptor().name(),
                recovered_principal.form_descriptor().name(),
                signing_scheme.name(),
                pq_anchor_form.name()
            ),
            Self::MissingCustodiedEntitlementEnvelope {
                device_role,
                entitlement_id,
                expected_interval,
            } => write!(
                f,
                "{}(device_role={}, entitlement_form={}, expected_interval_form={})",
                self.kind().name(),
                device_role.name(),
                entitlement_id.form_descriptor().name(),
                expected_interval
                    .as_ref()
                    .map_or("none", |interval| interval.form_descriptor().name())
            ),
        }
    }
}

impl CustodyCause {
    /// Projects the closed [`CustodyFailedCapability`] across both member-source and refusal-detail arms.
    #[must_use]
    pub const fn failed_capability(&self) -> CustodyFailedCapability {
        match self {
            Self::MemberSource {
                failed_capability, ..
            } => *failed_capability,
            Self::RefusalDetail(detail) => detail.failed_capability(),
        }
    }

    /// Projects the safe, bypass-free [`CustodyRecoveryAction`] across both member-source and refusal-detail arms.
    #[must_use]
    pub const fn recovery_action(&self) -> CustodyRecoveryAction {
        match self {
            Self::MemberSource {
                recovery_action, ..
            } => *recovery_action,
            Self::RefusalDetail(detail) => detail.recovery_action(),
        }
    }
}

impl PartialEq for CustodyCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::MemberSource {
                    failed_capability: left_cap,
                    recovery_action: left_action,
                    ..
                },
                Self::MemberSource {
                    failed_capability: right_cap,
                    recovery_action: right_action,
                    ..
                },
            ) => left_cap == right_cap && left_action == right_action,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource { .. }, Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource { .. }) => false,
        }
    }
}

impl Eq for CustodyCause {}
