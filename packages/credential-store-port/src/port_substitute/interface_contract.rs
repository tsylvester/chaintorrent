//! Cohesive `dyn`-compatible port-contract clock and subject-factory traits, [`CredentialStoreSubstituteSubjectFactory`], four-slot runner types, and internal helper return aliases for [`super`].

use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{FencingToken, SettlementOutcomeRecordVersion};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::InputFingerprintRecord;
use idempotency_store_port::port::{
    StageLeaseAcquisitionDecision, StageOutcomeSettledResponse, StageResumeDecision,
};
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteSubjectFactory;

use crate::call::{
    CONTRACT_RUNNER_SEED_BYTE_LENGTH, CredentialStoreMemberHandle, PreSeededActiveSlotsMap,
};
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope, CredentialStoreIdentifier,
    WrappingKeySlotId,
};
use crate::error::CredentialStoreError;
use crate::port::{CredentialStoreOutput, CredentialStoreSlotInspection};
use crate::reconcile::CredentialStoreReconcileOutcome;

use super::interface_identifiers_and_errors::{
    AdvanceCredentialStoreContractClockReturn, CredentialStorePortContractError,
    CredentialStoreSubstituteMemberError, PrepareCredentialStoreContractSubjectReturn,
};
use super::interface_substitute::SealedKeystoreMaterial;

/// Control parameters for [`ICredentialStorePortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceCredentialStoreContractClockParams {
    /// Deterministic virtual-clock advance delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`ICredentialStorePortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceCredentialStoreContractClockPayload {}

/// Cohesive dynamically dispatchable subject virtual-clock driver advancing keystore and backing store clocks without wall-clock sleeps.
pub trait ICredentialStorePortContractClock: Send + Sync {
    /// Advances the prepared subject's clock by `params.delta_millis` and returns the updated Unix timestamp in milliseconds.
    fn advance_subject_clock(
        &self,
        params: AdvanceCredentialStoreContractClockParams,
        payload: AdvanceCredentialStoreContractClockPayload,
    ) -> AdvanceCredentialStoreContractClockReturn;
}

/// Shared dynamically dispatchable [`ICredentialStorePortContractClock`] handle.
pub type SharedCredentialStorePortContractClock = Arc<dyn ICredentialStorePortContractClock>;

/// Control parameters for [`ICredentialStorePortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareCredentialStoreContractSubjectParams {
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Optional least-authority holder scope confining the prepared subject handle.
    pub confined_holder_scope: Option<CredentialStoreHolderScope>,
}

/// Fieldless invocation payload for [`ICredentialStorePortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareCredentialStoreContractSubjectPayload {}

/// Fresh isolated port-contract subject pairing its declaration, port handle, backing idempotency-store collaborators, optional read-only active slots, and virtual clock driver.
#[derive(Clone)]
pub struct PreparedCredentialStoreContractSubject {
    /// Effective [`CredentialStoreDeclaration`] governing the prepared subject.
    pub declaration: CredentialStoreDeclaration,
    /// Shared dynamically dispatchable [`crate::port::ICredentialStorePort`] handle under verification.
    pub port: CredentialStoreMemberHandle,
    /// Backing `idempotency-store-port` collaborator bundle for direct handoff to `reconcile_credential_store`.
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
    /// Backing `idempotency-store-port` call parameters matching `idempotency_store_deps`.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Additive settlement outcome-record version supported by `declaration`.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Starting virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Pre-seeded active slot identifiers populated solely for narrow read-only `LoadWrappingKey` declarations.
    pub pre_seeded_active_slots: PreSeededActiveSlotsMap,
    /// Virtual clock driver governing lease expiry windows across the keystore and backing store.
    pub clock_driver: SharedCredentialStorePortContractClock,
}

/// Cohesive dynamically dispatchable subject factory preparing isolated virtual-clock-driven subjects for [`super::run_credential_store_port_contract`].
pub trait ICredentialStorePortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedCredentialStoreContractSubject`] at `params.initial_unix_millis` and optional `params.confined_holder_scope`.
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCredentialStoreContractSubjectParams,
        payload: PrepareCredentialStoreContractSubjectPayload,
    ) -> PrepareCredentialStoreContractSubjectReturn;
}

/// Shared dynamically dispatchable [`ICredentialStorePortContractSubjectFactory`] handle.
pub type SharedCredentialStorePortContractSubjectFactory =
    Arc<dyn ICredentialStorePortContractSubjectFactory>;

/// Fallible constructor parameters for [`CredentialStoreSubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialStoreSubstituteSubjectFactoryConstructorParams {
    /// Validated member capability and holder-scope declaration shared across prepared subjects.
    pub declaration: CredentialStoreDeclaration,
    /// Default initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub default_initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` sealing in-memory wrapping keys.
    pub keystore_master_seal_key: SecretWrapper,
    /// Validated backing `idempotency-store-port` substitute subject factory.
    pub idempotency_store_factory: IdempotencyStoreSubstituteSubjectFactory,
    /// Backing `idempotency-store-port` call parameters verified against `idempotency_store_factory.declaration()`.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Additive settlement outcome-record version supported by `declaration`.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Validated subject factory constructing fresh isolated [`super::CredentialStorePortSubstitute`] instances (`IW-04`, `CR-07`, `XA-03`).
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialStoreSubstituteSubjectFactory {
    pub(super) declaration: CredentialStoreDeclaration,
    pub(super) default_initial_unix_millis: NonZeroU64,
    pub(super) keystore_master_seal_key: SecretWrapper,
    pub(super) idempotency_store_factory: IdempotencyStoreSubstituteSubjectFactory,
    pub(super) idempotency_store_params: IdempotencyStoreCallParams,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Collaborator dependency bundle for [`super::run_credential_store_port_contract`].
#[derive(Clone)]
pub struct CredentialStorePortContractRunnerDeps {
    /// Subject factory constructing isolated virtual-clock-driven keystore subjects per check.
    pub subject_factory: SharedCredentialStorePortContractSubjectFactory,
}

/// Static sample-count and initial-clock parameters for [`super::run_credential_store_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStorePortContractRunnerParams {
    /// Number of deterministic samples per form in `MIN_PORT_CONTRACT_SAMPLE_COUNT..=MAX_PORT_CONTRACT_SAMPLE_COUNT`.
    pub sample_count_per_form: u32,
    /// Starting virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Per-run deterministic PRNG seed payload for [`super::run_credential_store_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStorePortContractRunnerPayload {
    /// `256`-bit `ChaCha` deterministic `proptest` RNG seed.
    pub deterministic_seed: [u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
}

/// Summary report returned when all eight [`super::CredentialStorePortContractCheck`] checks pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStorePortContractReport {
    /// Keystore adapter member identifier reported by the subject's [`CredentialStoreDeclaration`].
    pub member_identifier: CredentialStoreIdentifier,
    /// Number of closed [`super::CredentialStorePortContractCheck`] checks verified (`8`).
    pub verified_check_count: u16,
    /// Total deterministic and seeded cases verified across all eight checks.
    pub cases_verified: u32,
}

pub(super) type ErasedErrorSourceRef<'a> = &'a (dyn std::error::Error + 'static);

pub(super) struct ActiveLeaseContext {
    pub(super) active_fencing_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
    pub(super) recorded_fingerprint: InputFingerprintRecord,
    pub(super) prepared_sealed: Option<SealedKeystoreMaterial>,
    pub(super) from_reclaimed_resume: bool,
}

pub(super) enum AcquireOrReplayOutcome {
    ActiveLease(ActiveLeaseContext),
    ReplayedOutput(CredentialStoreOutput),
}

pub(super) type InternalAcquireOrReplayReturn =
    Result<AcquireOrReplayOutcome, Box<CredentialStoreError>>;
pub(super) type InternalPortInvokeReturn = Result<CredentialStoreOutput, Box<CredentialStoreError>>;
pub(super) type InternalSlotInspectReturn =
    Result<CredentialStoreSlotInspection, Box<CredentialStoreError>>;

pub(super) type InternalDigestReturn = Result<KeyedDigest, CredentialStoreSubstituteMemberError>;
pub(super) type InternalSealedMaterialReturn =
    Result<SealedKeystoreMaterial, CredentialStoreSubstituteMemberError>;
pub(super) type InternalUnsealedSecretReturn =
    Result<SecretWrapper, CredentialStoreSubstituteMemberError>;
pub(super) type InternalFingerprintRecordReturn =
    Result<InputFingerprintRecord, CredentialStoreSubstituteMemberError>;
pub(super) type InternalSlotMutationReturn = Result<(), CredentialStoreSubstituteMemberError>;
pub(super) type InternalLeaseDecisionReturn =
    Result<StageLeaseAcquisitionDecision, Box<CredentialStoreError>>;
pub(super) type InternalResumeDecisionReturn =
    Result<StageResumeDecision, Box<CredentialStoreError>>;
pub(super) type InternalSettledResponseReturn =
    Result<Box<StageOutcomeSettledResponse>, Box<CredentialStoreError>>;
pub(super) type InternalPreparedSubjectReturn =
    Result<PreparedCredentialStoreContractSubject, CredentialStorePortContractError>;
pub(super) type InternalContractCheckReturn = Result<u32, CredentialStorePortContractError>;
pub(super) type InternalContractCallOutputReturn =
    Result<CredentialStoreOutput, CredentialStorePortContractError>;
pub(super) type InternalContractInspectReturn =
    Result<CredentialStoreSlotInspection, CredentialStorePortContractError>;
pub(super) type InternalContractReconcileReturn =
    Result<CredentialStoreReconcileOutcome, CredentialStorePortContractError>;
pub(super) type InternalContractClockReturn = Result<u64, CredentialStorePortContractError>;
pub(super) type InternalContractSlotIdReturn =
    Result<WrappingKeySlotId, CredentialStorePortContractError>;
pub(super) type InternalContractFencingReturn =
    Result<FencingToken, CredentialStorePortContractError>;

#[cfg(test)]
pub(super) type SubstituteUnitTestReturn = Result<(), Box<dyn std::error::Error>>;
#[cfg(test)]
pub(super) type PolledReadyReturn<T> = Result<T, String>;
