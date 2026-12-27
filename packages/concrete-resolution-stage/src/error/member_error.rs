//! `From<E>` conversions, disposition/capability/recovery/slot projections, secret-free `Display`, and `std::error::Error` implementations for [`super::HedgedResolutionError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use cas_port::error::{CasDisposition, CasError};
use chain_forms_port::error::{ChainFormsDisposition, ChainFormsError};
use chain_port::error::{ChainDisposition, ChainError};
use chain_port::quorum_view::QuorumViewError;
use clock_port::error::{ClockDisposition, ClockError};
use consumption_stage_port::error::{ConsumptionStageDisposition, ConsumptionStageError};
use custody_port::error::{CustodyDisposition, CustodyError};
use discovery_port::error::{DiscoveryDisposition, DiscoveryError};
use hashing_port::error::{HashingDisposition, HashingError};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreError};
use ingest_port::error::{IngestDisposition, IngestError};
use resolution_stage_port::acceptance::ResolutionStageCompositionRefusal;
use resolution_stage_port::declaration::{
    ResolutionInnerFamilySlot, ResolutionStageDeclarationError,
};
use resolution_stage_port::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageErrorValidationError,
};
use seed_host_port::error::{SeedHostDisposition, SeedHostError};
use storage_port::error::{StorageDisposition, StorageError};
use submission_port::error::{SubmissionDisposition, SubmissionError};
use transport_port::error::{TransportDisposition, TransportError};

use crate::declaration::HedgedResolutionDeclarationError;

use super::interface::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

macro_rules! project_four_arm_disposition {
    ($fn_name:ident, $disp_ty:ty) => {
        const fn $fn_name(disposition: $disp_ty) -> ResolutionStageDisposition {
            match disposition {
                <$disp_ty>::ValueRefusal => ResolutionStageDisposition::ValueRefusal,
                <$disp_ty>::PreEffectFailure => ResolutionStageDisposition::PreEffectFailure,
                <$disp_ty>::SettledPostEffectFailure => {
                    ResolutionStageDisposition::SettledPostEffectFailure
                }
                <$disp_ty>::AmbiguousInFlightFailure => {
                    ResolutionStageDisposition::AmbiguousInFlightFailure
                }
            }
        }
    };
}

project_four_arm_disposition!(map_cas_disposition, CasDisposition);
project_four_arm_disposition!(map_ingest_disposition, IngestDisposition);
project_four_arm_disposition!(map_consumption_disposition, ConsumptionStageDisposition);
project_four_arm_disposition!(map_chain_disposition, ChainDisposition);
project_four_arm_disposition!(map_submission_disposition, SubmissionDisposition);
project_four_arm_disposition!(map_transport_disposition, TransportDisposition);
project_four_arm_disposition!(map_discovery_disposition, DiscoveryDisposition);
project_four_arm_disposition!(map_seed_host_disposition, SeedHostDisposition);
project_four_arm_disposition!(map_custody_disposition, CustodyDisposition);
project_four_arm_disposition!(map_storage_disposition, StorageDisposition);
project_four_arm_disposition!(map_clock_disposition, ClockDisposition);
project_four_arm_disposition!(
    map_idempotency_store_disposition,
    IdempotencyStoreDisposition
);
project_four_arm_disposition!(map_hashing_disposition, HashingDisposition);
project_four_arm_disposition!(map_chain_forms_disposition, ChainFormsDisposition);

fn map_quorum_view_disposition(err: &QuorumViewError) -> ResolutionStageDisposition {
    match err {
        QuorumViewError::Chain(chain_err) => map_chain_disposition(chain_err.disposition()),
        QuorumViewError::Clock(clock_err) => map_clock_disposition(clock_err.disposition()),
        QuorumViewError::Validation(_)
        | QuorumViewError::LedgerViews(_)
        | QuorumViewError::ChainInvariant(_)
        | QuorumViewError::ClockDeclaration(_)
        | QuorumViewError::IdempotencyPrimitives(_)
        | QuorumViewError::BackwardClockRegression(_)
        | QuorumViewError::LicenseWindowClampedExpired(_) => {
            ResolutionStageDisposition::ValueRefusal
        }
    }
}

impl HedgedResolutionError {
    /// Projects this confined member error onto its concrete-independent [`ResolutionStageDisposition`] (`XA-04`).
    #[must_use]
    pub fn disposition(&self) -> ResolutionStageDisposition {
        match self {
            Self::Cas(err) => map_cas_disposition(err.disposition()),
            Self::Ingest(err) => map_ingest_disposition(err.disposition()),
            Self::ConsumptionStage(err) => map_consumption_disposition(err.disposition()),
            Self::Chain(err) => map_chain_disposition(err.disposition()),
            Self::QuorumView(err) => map_quorum_view_disposition(err),
            Self::Submission(err) => map_submission_disposition(err.disposition()),
            Self::Transport(err) => map_transport_disposition(err.disposition()),
            Self::Discovery(err) => map_discovery_disposition(err.disposition()),
            Self::SeedHost(err) => map_seed_host_disposition(err.disposition()),
            Self::Custody(err) => map_custody_disposition(err.disposition()),
            Self::Storage(err) => map_storage_disposition(err.disposition()),
            Self::Clock(err) => map_clock_disposition(err.disposition()),
            Self::IdempotencyStore(err) => map_idempotency_store_disposition(err.disposition()),
            Self::Hashing(err) => map_hashing_disposition(err.disposition()),
            Self::ChainForms(err) => map_chain_forms_disposition(err.disposition()),
            Self::Declaration(_)
            | Self::Acceptance(_)
            | Self::StageDeclaration(_)
            | Self::StageErrorValidation(_) => ResolutionStageDisposition::ValueRefusal,
            Self::ProtocolRefusal(refusal) => refusal.disposition(),
        }
    }

    /// Classifies this confined member error into its concrete-independent [`ResolutionFailedCapability`].
    #[must_use]
    pub fn failed_capability(&self) -> ResolutionFailedCapability {
        match self {
            Self::Cas(_) | Self::Hashing(_) => ResolutionFailedCapability::PlaintextCasLookup,
            Self::Ingest(_) => ResolutionFailedCapability::UpstreamIngestServe,
            Self::ConsumptionStage(_) | Self::Custody(_) => {
                ResolutionFailedCapability::CiphertextAuthorization
            }
            Self::Chain(_) | Self::QuorumView(_) | Self::Transport(_) | Self::Discovery(_) => {
                ResolutionFailedCapability::HedgedSourceResolution
            }
            Self::Submission(_) | Self::ChainForms(_) => {
                ResolutionFailedCapability::GrantRequestBatching
            }
            Self::SeedHost(_) | Self::Storage(_) => ResolutionFailedCapability::SetMatchPrefetch,
            Self::Clock(_) => ResolutionFailedCapability::IndependenceHealthProbe,
            Self::IdempotencyStore(_) => ResolutionFailedCapability::FamilyDispatch,
            Self::Declaration(_)
            | Self::Acceptance(_)
            | Self::StageDeclaration(_)
            | Self::StageErrorValidation(_) => ResolutionFailedCapability::ReceiptValidation,
            Self::ProtocolRefusal(refusal) => refusal.failed_capability(),
        }
    }

    /// Projects this confined member error onto its disposition-aware concrete-independent bypass-free [`ResolutionRecoveryAction`].
    #[must_use]
    pub fn recovery_action(&self) -> ResolutionRecoveryAction {
        match self {
            Self::Declaration(_)
            | Self::Acceptance(_)
            | Self::StageDeclaration(_)
            | Self::StageErrorValidation(_) => {
                ResolutionRecoveryAction::AlignPlanDeclarationAndRetry
            }
            Self::ProtocolRefusal(refusal) => refusal.recovery_action(),
            Self::IdempotencyStore(_) => match self.disposition() {
                ResolutionStageDisposition::ValueRefusal => {
                    ResolutionRecoveryAction::AlignPlanDeclarationAndRetry
                }
                ResolutionStageDisposition::PreEffectFailure
                | ResolutionStageDisposition::SettledPostEffectFailure
                | ResolutionStageDisposition::AmbiguousInFlightFailure => {
                    ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect
                }
            },
            Self::Cas(_)
            | Self::Ingest(_)
            | Self::ConsumptionStage(_)
            | Self::Chain(_)
            | Self::QuorumView(_)
            | Self::Submission(_)
            | Self::Transport(_)
            | Self::Discovery(_)
            | Self::SeedHost(_)
            | Self::Custody(_)
            | Self::Storage(_)
            | Self::Clock(_)
            | Self::Hashing(_)
            | Self::ChainForms(_) => match self.disposition() {
                ResolutionStageDisposition::AmbiguousInFlightFailure => {
                    ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect
                }
                ResolutionStageDisposition::SettledPostEffectFailure => {
                    ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate
                }
                ResolutionStageDisposition::ValueRefusal
                | ResolutionStageDisposition::PreEffectFailure => match self {
                    Self::Cas(_) | Self::Hashing(_) => {
                        ResolutionRecoveryAction::VerifyPlaintextCasLocally
                    }
                    Self::Ingest(_) => {
                        ResolutionRecoveryAction::ServeVerifiedUpstreamWithoutBlocking
                    }
                    Self::ConsumptionStage(_) | Self::Custody(_) => {
                        ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow
                    }
                    Self::Chain(_)
                    | Self::QuorumView(_)
                    | Self::Submission(_)
                    | Self::ChainForms(_) => {
                        ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability
                    }
                    Self::Transport(_) | Self::Discovery(_) => {
                        ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition
                    }
                    Self::SeedHost(_) | Self::Storage(_) => {
                        ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater
                    }
                    Self::Clock(_) => ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
                    Self::IdempotencyStore(_)
                    | Self::Declaration(_)
                    | Self::Acceptance(_)
                    | Self::StageDeclaration(_)
                    | Self::StageErrorValidation(_)
                    | Self::ProtocolRefusal(_) => {
                        ResolutionRecoveryAction::AlignPlanDeclarationAndRetry
                    }
                },
            },
        }
    }

    /// Attributes this error to one of the `12` declared [`ResolutionInnerFamilySlot`] dependencies when it originated in a declared inner family, or `None` otherwise.
    #[must_use]
    pub const fn inner_family_slot(&self) -> Option<ResolutionInnerFamilySlot> {
        match self {
            Self::Cas(_) => Some(ResolutionInnerFamilySlot::Cas),
            Self::Ingest(_) => Some(ResolutionInnerFamilySlot::Ingest),
            Self::ConsumptionStage(_) => Some(ResolutionInnerFamilySlot::ConsumptionStage),
            Self::Chain(_) | Self::QuorumView(_) => Some(ResolutionInnerFamilySlot::Chain),
            Self::Submission(_) => Some(ResolutionInnerFamilySlot::Submission),
            Self::Transport(_) => Some(ResolutionInnerFamilySlot::Transport),
            Self::Discovery(_) => Some(ResolutionInnerFamilySlot::Discovery),
            Self::SeedHost(_) => Some(ResolutionInnerFamilySlot::SeedHost),
            Self::Custody(_) => Some(ResolutionInnerFamilySlot::Custody),
            Self::Storage(_) => Some(ResolutionInnerFamilySlot::Storage),
            Self::Clock(_) => Some(ResolutionInnerFamilySlot::Clock),
            Self::IdempotencyStore(_) => Some(ResolutionInnerFamilySlot::IdempotencyStore),
            Self::Hashing(_)
            | Self::ChainForms(_)
            | Self::Declaration(_)
            | Self::Acceptance(_)
            | Self::StageDeclaration(_)
            | Self::StageErrorValidation(_)
            | Self::ProtocolRefusal(_) => None,
        }
    }
}

macro_rules! impl_from_boxed_variant {
    ($err_ty:ty, $variant:ident) => {
        impl From<$err_ty> for HedgedResolutionError {
            fn from(err: $err_ty) -> Self {
                Self::$variant(Box::new(err))
            }
        }
    };
}

impl_from_boxed_variant!(CasError, Cas);
impl_from_boxed_variant!(IngestError, Ingest);
impl_from_boxed_variant!(ConsumptionStageError, ConsumptionStage);
impl_from_boxed_variant!(ChainError, Chain);
impl_from_boxed_variant!(QuorumViewError, QuorumView);
impl_from_boxed_variant!(SubmissionError, Submission);
impl_from_boxed_variant!(TransportError, Transport);
impl_from_boxed_variant!(DiscoveryError, Discovery);
impl_from_boxed_variant!(SeedHostError, SeedHost);
impl_from_boxed_variant!(CustodyError, Custody);
impl_from_boxed_variant!(StorageError, Storage);
impl_from_boxed_variant!(ClockError, Clock);
impl_from_boxed_variant!(IdempotencyStoreError, IdempotencyStore);
impl_from_boxed_variant!(HashingError, Hashing);
impl_from_boxed_variant!(ChainFormsError, ChainForms);
impl_from_boxed_variant!(HedgedResolutionDeclarationError, Declaration);
impl_from_boxed_variant!(ResolutionStageCompositionRefusal, Acceptance);
impl_from_boxed_variant!(ResolutionStageDeclarationError, StageDeclaration);
impl_from_boxed_variant!(ResolutionStageErrorValidationError, StageErrorValidation);
impl_from_boxed_variant!(HedgedResolutionProtocolRefusal, ProtocolRefusal);

impl Display for HedgedResolutionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let disposition = self.disposition().name();
        let capability = self.failed_capability().name();
        let recovery = self.recovery_action().name();
        let slot_name = match self.inner_family_slot() {
            Some(slot) => slot.name(),
            None => "none",
        };
        match self {
            Self::Cas(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Ingest(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::ConsumptionStage(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Chain(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::QuorumView(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Submission(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Transport(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Discovery(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::SeedHost(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Custody(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Storage(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Clock(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::IdempotencyStore(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Hashing(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::ChainForms(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Declaration(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::Acceptance(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::StageDeclaration(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::StageErrorValidation(err) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {err}"
            ),
            Self::ProtocolRefusal(refusal) => write!(
                f,
                "hedged resolution error (disposition={disposition}, capability={capability}, recovery={recovery}, slot={slot_name}): {refusal}"
            ),
        }
    }
}

impl Error for HedgedResolutionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Cas(err) => Some(err.as_ref()),
            Self::Ingest(err) => Some(err.as_ref()),
            Self::ConsumptionStage(err) => Some(err.as_ref()),
            Self::Chain(err) => Some(err.as_ref()),
            Self::QuorumView(err) => Some(err.as_ref()),
            Self::Submission(err) => Some(err.as_ref()),
            Self::Transport(err) => Some(err.as_ref()),
            Self::Discovery(err) => Some(err.as_ref()),
            Self::SeedHost(err) => Some(err.as_ref()),
            Self::Custody(err) => Some(err.as_ref()),
            Self::Storage(err) => Some(err.as_ref()),
            Self::Clock(err) => Some(err.as_ref()),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::Hashing(err) => Some(err.as_ref()),
            Self::ChainForms(err) => Some(err.as_ref()),
            Self::Declaration(err) => Some(err.as_ref()),
            Self::Acceptance(err) => Some(err.as_ref()),
            Self::StageDeclaration(err) => Some(err.as_ref()),
            Self::StageErrorValidation(err) => Some(err.as_ref()),
            Self::ProtocolRefusal(_) => None,
        }
    }
}
