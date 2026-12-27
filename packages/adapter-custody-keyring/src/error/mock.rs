//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use custody_port::declaration::{CustodyBlobVersion, CustodyOperationKind, CustodyRecordKind};
use custody_port::error::{
    CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsOverrides, PreCustodyDisposition, build_custody_unconsumed_inputs,
};

use super::interface::{
    KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyError, KeyringCustodyErrorOutcome,
    KeyringCustodyErrorParams, KeyringCustodyErrorRecoverySplit,
};

/// Optional field overrides for [`build_keyring_custody_error_params`] and [`build_keyring_custody_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KeyringCustodyErrorParamsOverrides {
    /// Optional replacement `operation_kind` (`Some(None)` clears, `Some(Some(op))` sets).
    pub operation_kind: Option<Option<CustodyOperationKind>>,
    /// Optional replacement [`CustodyFailedCapability`].
    pub failed_capability: Option<CustodyFailedCapability>,
    /// Optional replacement [`CustodyRecoveryAction`].
    pub recovery_action: Option<CustodyRecoveryAction>,
    /// Optional replacement `stage_idempotency_key` (`Some(None)` clears, `Some(Some(key))` sets).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`KeyringCustodyCause`].
    pub cause: Option<KeyringCustodyCause>,
    /// Optional replacement [`KeyringCustodyErrorOutcome`].
    pub outcome: Option<KeyringCustodyErrorOutcome>,
}

/// Builds a valid [`KeyringCustodyErrorParams`] defaulting to a pre-effect `BlobFraming` refusal on `ReadCustodiedMaterial` with empty unconsumed inputs.
#[must_use]
pub fn build_keyring_custody_error_params(
    overrides: KeyringCustodyErrorParamsOverrides,
) -> KeyringCustodyErrorParams {
    KeyringCustodyErrorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(CustodyOperationKind::ReadCustodiedMaterial)),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(CustodyFailedCapability::SlotFormAcceptance),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(CustodyRecoveryAction::CorrectInputFormOrSelection),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or(None),
        cause: overrides.cause.unwrap_or(KeyringCustodyCause::BlobFraming {
            reason: KeyringBlobFramingReason::TruncatedFrame,
            blob_version: Some(CustodyBlobVersion::V1),
            record_kind: Some(CustodyRecordKind::HolderSeed),
        }),
        outcome: overrides
            .outcome
            .unwrap_or_else(|| KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: build_custody_unconsumed_inputs(
                    CustodyUnconsumedInputsOverrides::default(),
                ),
            }),
    }
}

/// Builds a valid [`KeyringCustodyError`] via [`KeyringCustodyError::new`] from [`build_keyring_custody_error_params`].
#[must_use]
pub fn build_keyring_custody_error(
    overrides: KeyringCustodyErrorParamsOverrides,
) -> KeyringCustodyError {
    KeyringCustodyError::new(build_keyring_custody_error_params(overrides))
}

/// Optional field overrides for [`build_keyring_custody_error_recovery_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KeyringCustodyErrorRecoverySplitOverrides {
    /// Optional replacement input-free [`KeyringCustodyError`].
    pub error_without_inputs: Option<KeyringCustodyError>,
    /// Optional replacement moved [`CustodyUnconsumedInputs`].
    pub unconsumed_inputs: Option<CustodyUnconsumedInputs>,
}

/// Builds a valid [`KeyringCustodyErrorRecoverySplit`] with deterministic non-secret defaults.
#[must_use]
pub fn build_keyring_custody_error_recovery_split(
    overrides: KeyringCustodyErrorRecoverySplitOverrides,
) -> KeyringCustodyErrorRecoverySplit {
    KeyringCustodyErrorRecoverySplit {
        error_without_inputs: overrides.error_without_inputs.unwrap_or_else(|| {
            build_keyring_custody_error(KeyringCustodyErrorParamsOverrides::default())
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides::default())
        }),
    }
}
