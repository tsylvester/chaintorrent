//! Secret-free `XA-04` `Debug` and `Display` diagnostics, `std::error::Error::source`, unconditional outer `PartialEq`/`Eq`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use super::interface::{
    PairingRecoverableInputsKind, PairingStageCause, PairingStageCauseRef, PairingStageError,
    PairingStageErrorParts, PairingStageRefusalDetail,
};

fn fmt_refusal_detail(detail: &PairingStageRefusalDetail, f: &mut Formatter<'_>) -> fmt::Result {
    match detail {
        PairingStageRefusalDetail::ReceiptFormRefusal { slot } => {
            write!(f, "receipt_form_refusal(slot={})", slot.name())
        }
        PairingStageRefusalDetail::UnselectedIdentifier { identifier } => {
            write!(f, "unselected_identifier(identifier={})", identifier.name())
        }
        PairingStageRefusalDetail::ReplayedFailure { outcome } => write!(
            f,
            "replayed_failure(record_version={}, fact_kind={}, fencing_token={}, settled_at_unix_millis={})",
            outcome.record_version().name(),
            outcome.observation().fact_kind().name(),
            outcome.fencing_token().sequence(),
            outcome.settled_at_unix_millis(),
        ),
        PairingStageRefusalDetail::LiveLeaseConflict {
            execution_key,
            active_fencing_token,
        } => write!(
            f,
            "live_lease_conflict(scope={}, issued_at_unix_millis={}, active_fencing_token={})",
            execution_key.execution_scope_kind().name(),
            execution_key.issued_at_unix_millis(),
            active_fencing_token.sequence(),
        ),
        PairingStageRefusalDetail::KeyPayloadMismatch {
            execution_key,
            expected_fingerprint,
            observed_fingerprint,
        } => write!(
            f,
            "key_payload_mismatch(scope={}, expected_fingerprint_bytes={}, observed_fingerprint_bytes={})",
            execution_key.execution_scope_kind().name(),
            expected_fingerprint.as_bytes().len(),
            observed_fingerprint.as_bytes().len(),
        ),
        PairingStageRefusalDetail::AlreadyClaimedSingleUseOutput {
            execution_key,
            output_slot,
        } => write!(
            f,
            "already_claimed_single_use_output(scope={}, output_slot={})",
            execution_key.execution_scope_kind().name(),
            output_slot.name(),
        ),
        PairingStageRefusalDetail::CommitRevealBindingMismatch {
            commit_reveal_form,
            session_form,
            ephemeral_public_key_form,
        } => write!(
            f,
            "commit_reveal_binding_mismatch(commit_reveal_form={}, session_form={}, ephemeral_public_key_form={})",
            commit_reveal_form.name(),
            session_form.name(),
            ephemeral_public_key_form.name(),
        ),
        PairingStageRefusalDetail::SasTranscriptMismatch {
            sas_form,
            commit_reveal_form,
            kem_suite,
        } => write!(
            f,
            "sas_transcript_mismatch(sas_form={}, commit_reveal_form={}, kem_suite={})",
            sas_form.name(),
            commit_reveal_form.name(),
            kem_suite.name(),
        ),
        PairingStageRefusalDetail::InteractivePresenceConfirmationMissing {
            sas_form,
            expected_nonce_form,
            required_material,
        } => write!(
            f,
            "interactive_presence_confirmation_missing(sas_form={}, expected_nonce_form={}, required_material={})",
            sas_form.name(),
            expected_nonce_form,
            required_material.name(),
        ),
        PairingStageRefusalDetail::RootCustodyConfinementViolation {
            slot,
            forbidden_material,
            actual_custody_class,
            expected_form,
        } => write!(
            f,
            "root_custody_confinement_violation(slot={}, forbidden_material={}, actual_custody_class={}, expected_form={})",
            slot.name(),
            forbidden_material.name(),
            actual_custody_class.name(),
            expected_form,
        ),
        PairingStageRefusalDetail::ForbiddenSyncedSecretKeyForm { actual_form } => write!(
            f,
            "forbidden_synced_secret_key_form(actual_form={})",
            actual_form.name(),
        ),
        PairingStageRefusalDetail::SingleUseCommitModeViolation {
            slot,
            attempted_mode,
            wrapper_form,
        } => write!(
            f,
            "single_use_commit_mode_violation(slot={}, attempted_mode={}, wrapper_form={})",
            slot.name(),
            attempted_mode.name(),
            wrapper_form,
        ),
        PairingStageRefusalDetail::UnconfirmedDeviceAdmissionTier {
            observed_tier,
            minimum_required_tier,
        } => write!(
            f,
            "unconfirmed_device_admission_tier(observed_tier={}, minimum_required_tier={})",
            observed_tier.name(),
            minimum_required_tier.name(),
        ),
        PairingStageRefusalDetail::PrincipalBindingDisagreement {
            expected_principal_form,
            actual_principal_form,
        } => write!(
            f,
            "principal_binding_disagreement(expected_principal_form={}, actual_principal_form={})",
            expected_principal_form.name(),
            actual_principal_form.name(),
        ),
        PairingStageRefusalDetail::DeviceIdentityBindingInvalid {
            commitment_form,
            anchor_form,
            actual_scheme,
        } => write!(
            f,
            "device_identity_binding_invalid(commitment_form={}, anchor_form={}, actual_scheme={})",
            commitment_form.name(),
            anchor_form.name(),
            actual_scheme.name(),
        ),
        PairingStageRefusalDetail::SessionNonceReplayOrFloor {
            keying_mode,
            presented_session_nonce,
            minimum_unspent_nonce,
        } => write!(
            f,
            "session_nonce_replay_or_floor(keying_mode={}, presented_session_nonce={presented_session_nonce}, minimum_unspent_nonce={minimum_unspent_nonce})",
            keying_mode.name(),
        ),
        PairingStageRefusalDetail::CredentialScopeSecretIncompatible {
            secret_form,
            capability_choice,
            credential_form,
            identity_scope,
        } => write!(
            f,
            "credential_scope_secret_incompatible(secret_form={}, capability_choice={}, credential_form={}, identity_scope={})",
            secret_form.name(),
            capability_choice.name(),
            credential_form.name(),
            identity_scope.name(),
        ),
        PairingStageRefusalDetail::PairwiseKeyOrCipherAuthenticationFailed {
            kem_suite,
            algebra,
            public_key_form,
            pop_form,
            envelope_form,
        } => write!(
            f,
            "pairwise_key_or_cipher_authentication_failed(kem_suite={}, algebra={}, public_key_form={}, pop_form={}, envelope_form={})",
            kem_suite.name(),
            algebra.name(),
            public_key_form.name(),
            pop_form.name(),
            envelope_form.name(),
        ),
        PairingStageRefusalDetail::UnhedgedOrMismatchedWrapCoins {
            kem_suite,
            expected_coins_form,
            actual_coins_form,
        } => write!(
            f,
            "unhedged_or_mismatched_wrap_coins(kem_suite={}, expected_coins_form={}, actual_coins_form={})",
            kem_suite.name(),
            expected_coins_form.name(),
            actual_coins_form.name(),
        ),
        PairingStageRefusalDetail::ChainOrSessionKdfIncompatible {
            expected_chain_forms,
            actual_chain_forms,
            attempted_kdf,
        } => write!(
            f,
            "chain_or_session_kdf_incompatible(expected_chain_forms={}, actual_chain_forms={}, attempted_kdf={})",
            expected_chain_forms.name(),
            actual_chain_forms.name(),
            attempted_kdf.name(),
        ),
    }
}

impl Debug for PairingStageCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberSource(source) => f
                .debug_struct("PairingStageCause::MemberSource")
                .field("classification", &"opaque_member_source")
                .field("member_source", source)
                .finish(),
            Self::RefusalDetail(detail) => f
                .debug_tuple("PairingStageCause::RefusalDetail")
                .field(detail)
                .finish(),
        }
    }
}

impl PartialEq for PairingStageCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for PairingStageCause {}

impl Debug for PairingStageCauseRef<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberSource(source) => f
                .debug_struct("PairingStageCauseRef::MemberSource")
                .field("classification", &"opaque_member_source")
                .field("member_source", source)
                .finish(),
            Self::RefusalDetail(detail) => f
                .debug_tuple("PairingStageCauseRef::RefusalDetail")
                .field(detail)
                .finish(),
        }
    }
}

impl PartialEq for PairingStageCauseRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for PairingStageCauseRef<'_> {}

impl Debug for PairingStageErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingStageErrorParts")
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("cause", &self.cause)
            .field(
                "recoverable_inputs_kind",
                &PairingRecoverableInputsKind::from_recoverable_inputs(&self.recoverable_inputs)
                    .name(),
            )
            .field("recoverable_inputs", &self.recoverable_inputs)
            .finish()
    }
}

impl PartialEq for PairingStageErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && self.cause == other.cause
            && PairingRecoverableInputsKind::from_recoverable_inputs(&self.recoverable_inputs)
                == PairingRecoverableInputsKind::from_recoverable_inputs(&other.recoverable_inputs)
    }
}

impl Eq for PairingStageErrorParts {}

impl Debug for PairingStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.cause {
            PairingStageCause::MemberSource(source) => f
                .debug_struct("PairingStageError")
                .field("disposition", &self.disposition.name())
                .field("failed_capability", &self.failed_capability.name())
                .field("cause_classification", &"opaque_member_source")
                .field("member_source", source)
                .field(
                    "recoverable_inputs_kind",
                    &self.recoverable_inputs_kind().name(),
                )
                .field("recoverable_inputs", &self.recoverable_inputs)
                .field("recovery_action", &self.recovery_action.name())
                .finish(),
            PairingStageCause::RefusalDetail(detail) => f
                .debug_struct("PairingStageError")
                .field("disposition", &self.disposition.name())
                .field("failed_capability", &self.failed_capability.name())
                .field("cause", detail)
                .field(
                    "recoverable_inputs_kind",
                    &self.recoverable_inputs_kind().name(),
                )
                .field("recoverable_inputs", &self.recoverable_inputs)
                .field("recovery_action", &self.recovery_action.name())
                .finish(),
        }
    }
}

impl Display for PairingStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pairing_stage_error(disposition={}, failed_capability={}, cause=",
            self.disposition.name(),
            self.failed_capability.name(),
        )?;
        match &self.cause {
            PairingStageCause::MemberSource(_) => f.write_str("opaque_member_source")?,
            PairingStageCause::RefusalDetail(detail) => fmt_refusal_detail(detail, f)?,
        }
        write!(
            f,
            ", recoverable_inputs_kind={}, recoverable_inputs={}, recovery_action={})",
            self.recoverable_inputs_kind().name(),
            self.recoverable_inputs,
            self.recovery_action.name(),
        )
    }
}

impl Error for PairingStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            PairingStageCause::MemberSource(source) => Some(&**source),
            PairingStageCause::RefusalDetail(_) => None,
        }
    }
}

impl PartialEq for PairingStageError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && self.cause == other.cause
            && self.recoverable_inputs_kind() == other.recoverable_inputs_kind()
    }
}

impl Eq for PairingStageError {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for PairingStageError {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self == other))
            & self.recoverable_inputs.ct_eq(&other.recoverable_inputs)
    }
}
