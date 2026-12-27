//! Secret-free `Debug`/`Display`, lossless `std::error::Error::source`, and `PartialEq`/`Eq` implementations for [`KeyringCustodyError`] and its companion structs and enums.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use credential_store_port::error::CredentialStoreError;
use custody_port::error::CustodyUnconsumedInputs;

use super::interface::{
    KeyringCustodyCause, KeyringCustodyError, KeyringCustodyErrorOutcome,
    KeyringCustodyErrorParams, KeyringCustodyErrorRecoverySplit,
};

#[cfg(any(test, feature = "test-support"))]
fn credential_store_errors_eq(lhs: &CredentialStoreError, rhs: &CredentialStoreError) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
fn credential_store_errors_eq(lhs: &CredentialStoreError, rhs: &CredentialStoreError) -> bool {
    lhs.disposition() == rhs.disposition()
        && lhs.operation_kind() == rhs.operation_kind()
        && lhs.member_identifier() == rhs.member_identifier()
        && lhs.refusal_detail() == rhs.refusal_detail()
        && lhs.unconsumed_single_use_form() == rhs.unconsumed_single_use_form()
        && lhs.unconsumed_secret_form() == rhs.unconsumed_secret_form()
}

#[cfg(any(test, feature = "test-support"))]
fn unconsumed_inputs_eq(lhs: &CustodyUnconsumedInputs, rhs: &CustodyUnconsumedInputs) -> bool {
    lhs == rhs
}

#[cfg(not(any(test, feature = "test-support")))]
fn unconsumed_inputs_eq(lhs: &CustodyUnconsumedInputs, rhs: &CustodyUnconsumedInputs) -> bool {
    let lhs_secrets_match = lhs.secrets().len() == rhs.secrets().len()
        && lhs
            .secrets()
            .iter()
            .zip(rhs.secrets().iter())
            .all(|(a, b)| a.form_descriptor() == b.form_descriptor());
    let lhs_envelopes_match = lhs.recipient_envelope_secrets().len()
        == rhs.recipient_envelope_secrets().len()
        && lhs
            .recipient_envelope_secrets()
            .iter()
            .zip(rhs.recipient_envelope_secrets().iter())
            .all(|(a, b)| a.form_descriptor() == b.form_descriptor());
    let lhs_issuance_match = lhs
        .erased_rz_issuance_secret()
        .map(protocol_products::credential_forms::IssuanceSecretProduct::form_descriptor)
        == rhs
            .erased_rz_issuance_secret()
            .map(protocol_products::credential_forms::IssuanceSecretProduct::form_descriptor);
    let lhs_single_use_match = lhs.single_use_wrappers().len() == rhs.single_use_wrappers().len()
        && lhs
            .single_use_wrappers()
            .iter()
            .zip(rhs.single_use_wrappers().iter())
            .all(|(a, b)| a.form_descriptor() == b.form_descriptor());
    lhs_secrets_match && lhs_envelopes_match && lhs_issuance_match && lhs_single_use_match
}

impl PartialEq for KeyringCustodyCause {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::Declaration(lhs) => matches!(other, Self::Declaration(rhs) if lhs == rhs),
            Self::BlobFraming {
                reason,
                blob_version,
                record_kind,
            } => matches!(
                other,
                Self::BlobFraming {
                    reason: rhs_reason,
                    blob_version: rhs_version,
                    record_kind: rhs_record,
                } if reason == rhs_reason
                    && blob_version == rhs_version
                    && record_kind == rhs_record
            ),
            Self::UpgradeVerification {
                reason,
                source_blob_version,
                target_blob_version,
                credential_form,
            } => matches!(
                other,
                Self::UpgradeVerification {
                    reason: rhs_reason,
                    source_blob_version: rhs_source,
                    target_blob_version: rhs_target,
                    credential_form: rhs_form,
                } if reason == rhs_reason
                    && source_blob_version == rhs_source
                    && target_blob_version == rhs_target
                    && credential_form == rhs_form
            ),
            Self::BackupExportPresence {
                device_role,
                user_presence_mode,
                reason,
            } => matches!(
                other,
                Self::BackupExportPresence {
                    device_role: rhs_role,
                    user_presence_mode: rhs_mode,
                    reason: rhs_reason,
                } if device_role == rhs_role
                    && user_presence_mode == rhs_mode
                    && reason == rhs_reason
            ),
            Self::RecoveryVerification {
                recovery_mode,
                principal_id_form,
                signing_scheme,
                pq_anchor_form,
                reason,
            } => matches!(
                other,
                Self::RecoveryVerification {
                    recovery_mode: rhs_mode,
                    principal_id_form: rhs_principal,
                    signing_scheme: rhs_scheme,
                    pq_anchor_form: rhs_pq,
                    reason: rhs_reason,
                } if recovery_mode == rhs_mode
                    && principal_id_form == rhs_principal
                    && signing_scheme == rhs_scheme
                    && pq_anchor_form == rhs_pq
                    && reason == rhs_reason
            ),
            Self::CallDeadlineExpired {
                target,
                deadline_millis,
            } => matches!(
                other,
                Self::CallDeadlineExpired {
                    target: rhs_target,
                    deadline_millis: rhs_millis,
                } if target == rhs_target && deadline_millis == rhs_millis
            ),
            Self::CredentialStore(lhs) => {
                matches!(other, Self::CredentialStore(rhs) if credential_store_errors_eq(lhs, rhs))
            }
            Self::Filesystem(lhs) => matches!(other, Self::Filesystem(rhs) if lhs == rhs),
            Self::IdempotencyStore(lhs) => {
                matches!(other, Self::IdempotencyStore(rhs) if lhs == rhs)
            }
            Self::AtRestCipher(lhs) => matches!(other, Self::AtRestCipher(rhs) if lhs == rhs),
            Self::Entropy(lhs) => matches!(other, Self::Entropy(rhs) if lhs == rhs),
            Self::Kdf(lhs) => matches!(other, Self::Kdf(rhs) if lhs == rhs),
            Self::Signature(lhs) => matches!(other, Self::Signature(rhs) if lhs == rhs),
            Self::Chain(lhs) => matches!(other, Self::Chain(rhs) if lhs == rhs),
        }
    }
}

impl Eq for KeyringCustodyCause {}

impl PartialEq for KeyringCustodyErrorOutcome {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::Recoverable {
                disposition,
                unconsumed_inputs,
            } => matches!(
                other,
                Self::Recoverable {
                    disposition: rhs_disp,
                    unconsumed_inputs: rhs_inputs,
                } if disposition == rhs_disp && unconsumed_inputs_eq(unconsumed_inputs, rhs_inputs)
            ),
            Self::SettledOrAmbiguous { disposition } => matches!(
                other,
                Self::SettledOrAmbiguous {
                    disposition: rhs_disp,
                } if disposition == rhs_disp
            ),
        }
    }
}

impl Eq for KeyringCustodyErrorOutcome {}

impl PartialEq for KeyringCustodyErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation_kind == other.operation_kind
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && self.stage_idempotency_key == other.stage_idempotency_key
            && self.cause == other.cause
            && self.outcome == other.outcome
    }
}

impl Eq for KeyringCustodyErrorParams {}

impl PartialEq for KeyringCustodyErrorRecoverySplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_inputs == other.error_without_inputs
            && unconsumed_inputs_eq(&self.unconsumed_inputs, &other.unconsumed_inputs)
    }
}

impl Eq for KeyringCustodyErrorRecoverySplit {}

impl PartialEq for KeyringCustodyError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.operation_kind == other.inner.operation_kind
            && self.inner.disposition == other.inner.disposition
            && self.inner.failed_capability == other.inner.failed_capability
            && self.inner.recovery_action == other.inner.recovery_action
            && self.inner.stage_idempotency_key == other.inner.stage_idempotency_key
            && self.inner.cause == other.inner.cause
            && unconsumed_inputs_eq(
                &self.inner.unconsumed_inputs,
                &other.inner.unconsumed_inputs,
            )
    }
}

impl Eq for KeyringCustodyError {}

impl Debug for KeyringCustodyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringCustodyError")
            .field("member_identifier", &self.member_identifier())
            .field("operation_kind", &self.inner.operation_kind)
            .field("disposition", &self.disposition())
            .field("failed_capability", &self.inner.failed_capability)
            .field("recovery_action", &self.inner.recovery_action)
            .field("category", &self.category())
            .field("stage_idempotency_key", &self.inner.stage_idempotency_key)
            .field("cause", &self.inner.cause)
            .field("unconsumed_inputs", &self.inner.unconsumed_inputs)
            .finish()
    }
}

fn fmt_cause_summary(cause: &KeyringCustodyCause, f: &mut Formatter<'_>) -> std::fmt::Result {
    match cause {
        KeyringCustodyCause::Declaration(err) => {
            write!(f, "declaration_invariant: {err}")
        }
        KeyringCustodyCause::BlobFraming {
            reason,
            blob_version,
            record_kind,
        } => {
            write!(f, "blob_framing_integrity: reason={}", reason.name())?;
            if let Some(version) = blob_version {
                write!(f, " blob_version={}", version.name())?;
            }
            if let Some(record) = record_kind {
                write!(f, " record_kind={}", record.name())?;
            }
            Ok(())
        }
        KeyringCustodyCause::UpgradeVerification {
            reason,
            source_blob_version,
            target_blob_version,
            credential_form,
        } => {
            write!(
                f,
                "upgrade_verification: reason={} source_blob_version={} target_blob_version={}",
                reason.name(),
                source_blob_version.name(),
                target_blob_version.name()
            )?;
            if let Some(form) = credential_form {
                write!(f, " credential_form={}", form.name())?;
            }
            Ok(())
        }
        KeyringCustodyCause::BackupExportPresence {
            device_role,
            user_presence_mode,
            reason,
        } => write!(
            f,
            "backup_export_presence: device_role={} user_presence_mode={} reason={}",
            device_role.name(),
            user_presence_mode.name(),
            reason.name()
        ),
        KeyringCustodyCause::RecoveryVerification {
            recovery_mode,
            principal_id_form,
            signing_scheme,
            pq_anchor_form,
            reason,
        } => write!(
            f,
            "recovery_verification: recovery_mode={} principal_id_form={} signing_scheme={} pq_anchor_form={} reason={}",
            recovery_mode.name(),
            principal_id_form.name(),
            signing_scheme.name(),
            pq_anchor_form.name(),
            reason.name()
        ),
        KeyringCustodyCause::CallDeadlineExpired {
            target,
            deadline_millis,
        } => write!(
            f,
            "call_deadline_expired: target={} deadline_millis={deadline_millis}",
            target.name()
        ),
        KeyringCustodyCause::CredentialStore(err) => {
            write!(f, "inner_port_failure[credential_store]: {err}")
        }
        KeyringCustodyCause::Filesystem(err) => {
            write!(f, "inner_port_failure[filesystem]: {err}")
        }
        KeyringCustodyCause::IdempotencyStore(err) => {
            write!(f, "inner_port_failure[idempotency_store]: {err}")
        }
        KeyringCustodyCause::AtRestCipher(err) => {
            write!(f, "inner_port_failure[at_rest_cipher]: {err}")
        }
        KeyringCustodyCause::Entropy(err) => {
            write!(f, "inner_port_failure[entropy]: {err}")
        }
        KeyringCustodyCause::Kdf(err) => {
            write!(f, "inner_port_failure[kdf]: {err}")
        }
        KeyringCustodyCause::Signature(err) => {
            write!(f, "inner_port_failure[signature]: {err}")
        }
        KeyringCustodyCause::Chain(err) => {
            write!(f, "inner_port_failure[chain]: {err}")
        }
    }
}

impl Display for KeyringCustodyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "adapter_custody_keyring[{}] disposition={} capability={}",
            self.member_identifier().name(),
            self.disposition().name(),
            self.inner.failed_capability.name()
        )?;
        if let Some(op) = self.inner.operation_kind {
            write!(f, " operation={}", op.name())?;
        }
        write!(f, " (")?;
        fmt_cause_summary(&self.inner.cause, f)?;
        write!(
            f,
            ") unconsumed_inputs={} recovery_action={}",
            self.inner.unconsumed_inputs,
            self.inner.recovery_action.name()
        )
    }
}

impl Error for KeyringCustodyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            KeyringCustodyCause::Declaration(err) => Some(err),
            KeyringCustodyCause::CredentialStore(err) => Some(err.as_ref()),
            KeyringCustodyCause::Filesystem(err) => Some(err.as_ref()),
            KeyringCustodyCause::IdempotencyStore(err) => Some(err.as_ref()),
            KeyringCustodyCause::AtRestCipher(err) => Some(err.as_ref()),
            KeyringCustodyCause::Entropy(err) => Some(err.as_ref()),
            KeyringCustodyCause::Kdf(err) => Some(err.as_ref()),
            KeyringCustodyCause::Signature(err) => Some(err.as_ref()),
            KeyringCustodyCause::Chain(err) => Some(err.as_ref()),
            KeyringCustodyCause::BlobFraming { .. }
            | KeyringCustodyCause::UpgradeVerification { .. }
            | KeyringCustodyCause::BackupExportPresence { .. }
            | KeyringCustodyCause::RecoveryVerification { .. }
            | KeyringCustodyCause::CallDeadlineExpired { .. } => None,
        }
    }
}
