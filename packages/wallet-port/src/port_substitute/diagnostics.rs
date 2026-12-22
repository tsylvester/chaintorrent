//! Closed-set `ALL` arrays and `name()` spellings, secret-free `Display` and `std::error::Error` implementations, and secret-free `Debug` for [`WalletPortContractDeps`] and [`WalletPortSubstitute`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter, Write as _};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{WalletIdentifier, WalletOutput};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
    WalletError, WalletFailedCapability, WalletRecoveryAction, WalletRefusalDetail,
};

use super::interface::{
    WalletPortContractCheck, WalletPortSubstitute, WalletPortSubstituteError,
    WalletSubstituteCallOutcome, WalletSubstituteResponseMode, WalletSubstituteTransportError,
    WalletSubstituteTransportFaultKind,
};
use super::interface_contract::{WalletPortContractDeps, WalletPortContractError};

const OPAQUE_PORT_DEBUG_LABEL: &str = "<dyn IWalletPort>";
const REDACTED_SEED_LABEL: &str = "<redacted>";

impl WalletSubstituteResponseMode {
    /// All closed substitute response modes in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::AdmitAndSign,
        Self::RejectUserPrompt,
        Self::ExceedRpcResponseCeiling,
        Self::TransportUnavailable,
        Self::SigningDeadlineExceeded,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdmitAndSign => "admit_and_sign",
            Self::RejectUserPrompt => "reject_user_prompt",
            Self::ExceedRpcResponseCeiling => "exceed_rpc_response_ceiling",
            Self::TransportUnavailable => "transport_unavailable",
            Self::SigningDeadlineExceeded => "signing_deadline_exceeded",
        }
    }
}

impl WalletSubstituteTransportFaultKind {
    /// All closed pre-effect transport fault kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ProviderDisconnected, Self::PromptDeadlineElapsed];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProviderDisconnected => "provider_disconnected",
            Self::PromptDeadlineElapsed => "prompt_deadline_elapsed",
        }
    }
}

impl WalletSubstituteCallOutcome {
    /// All closed substitute call outcomes in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::SessionInspected,
        Self::IntentSigned,
        Self::ReceiptOrIsolationRefused,
        Self::ChainOrAccountMismatched,
        Self::PromptRejected,
        Self::PreEffectFaultRaised,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SessionInspected => "session_inspected",
            Self::IntentSigned => "intent_signed",
            Self::ReceiptOrIsolationRefused => "receipt_or_isolation_refused",
            Self::ChainOrAccountMismatched => "chain_or_account_mismatched",
            Self::PromptRejected => "prompt_rejected",
            Self::PreEffectFaultRaised => "pre_effect_fault_raised",
        }
    }
}

impl WalletPortContractCheck {
    /// All closed port-contract invariant checks in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::ActiveSessionInspection,
        Self::ExplicitNonceIntentSigning,
        Self::SigningOnlySecretIsolation,
        Self::NamespaceAndSchemeScoping,
        Self::AccessScopeAndReceiptGate,
        Self::ChainOrAccountMismatch,
        Self::UserPromptRejection,
        Self::PreEffectFaultTicketRecovery,
    ];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ActiveSessionInspection => "active_session_inspection",
            Self::ExplicitNonceIntentSigning => "explicit_nonce_intent_signing",
            Self::SigningOnlySecretIsolation => "signing_only_secret_isolation",
            Self::NamespaceAndSchemeScoping => "namespace_and_scheme_scoping",
            Self::AccessScopeAndReceiptGate => "access_scope_and_receipt_gate",
            Self::ChainOrAccountMismatch => "chain_or_account_mismatch",
            Self::UserPromptRejection => "user_prompt_rejection",
            Self::PreEffectFaultTicketRecovery => "pre_effect_fault_ticket_recovery",
        }
    }
}

impl Display for WalletSubstituteTransportError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wallet substitute transport fault {} on member {} operation {} (deadline_millis={})",
            self.fault.name(),
            self.member_id.name(),
            self.operation.name(),
            self.deadline_millis
        )
    }
}

impl Error for WalletSubstituteTransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for WalletPortSubstituteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSignatureSeed => {
                f.write_str("wallet port substitute signature_seed must not be all-zero")
            }
            Self::SessionFormMemberMismatch {
                declaration_member,
                session_form,
            } => write!(
                f,
                "active_session form {} belongs to wallet member {} rather than declared member {}",
                session_form.name(),
                session_form.wallet_identifier().name(),
                declaration_member.name()
            ),
            Self::SessionFormNotAcceptedByDeclaration {
                member_id,
                session_form,
            } => write!(
                f,
                "active_session form {} is not accepted by declaration for member {}",
                session_form.name(),
                member_id.name()
            ),
            Self::SessionSignerSchemeUnsupported {
                member_id,
                scheme_id,
            } => write!(
                f,
                "active_session signer scheme {} is unsupported by declaration for member {}",
                scheme_id.name(),
                member_id.name()
            ),
            Self::InvalidActiveSession { error } => {
                write!(f, "active_session failed receipt decoding: {error}")
            }
            Self::StateLockPoisoned => {
                f.write_str("wallet port substitute internal state mutex is poisoned")
            }
        }
    }
}

impl Error for WalletPortSubstituteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidActiveSession { error } => Some(error.as_ref()),
            Self::ZeroSignatureSeed
            | Self::SessionFormMemberMismatch { .. }
            | Self::SessionFormNotAcceptedByDeclaration { .. }
            | Self::SessionSignerSchemeUnsupported { .. }
            | Self::StateLockPoisoned => None,
        }
    }
}

impl Display for WalletPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCaseCount {
                min_cases,
                max_cases,
                actual_cases,
            } => write!(
                f,
                "invalid port contract proptest_cases {actual_cases}: must fall within {min_cases}..={max_cases}"
            ),
            Self::DeclarationIdentifierMismatch { expected, declared } => write!(
                f,
                "port contract target identifier {} disagrees with ready_member declaration {}",
                expected.name(),
                declared.name()
            ),
            Self::InvalidActiveSession { reason } => {
                write!(f, "invalid active_session for port contract: {reason}")
            }
            Self::FixtureConstructionFailed { check, reason } => write!(
                f,
                "port contract check {} fixture construction failed: {reason}",
                check.name()
            ),
            Self::CaseCounterOverflow => {
                f.write_str("port contract cases_verified u32 counter overflowed")
            }
            Self::ProducerContractFailed { error } => {
                write!(f, "delegated producer contract failed: {error}")
            }
            Self::ConsumerContractFailed { error } => {
                write!(f, "delegated consumer contract failed: {error}")
            }
            Self::ExpectedSuccessRefused {
                check,
                disposition,
                failed_capability,
                recovery_action,
            } => write!(
                f,
                "port contract check {} expected success but was refused: disposition={} capability={} recovery_action={}",
                check.name(),
                disposition.name(),
                failed_capability.name(),
                recovery_action.name()
            ),
            Self::ExpectedRefusalSucceeded { check, operation } => write!(
                f,
                "port contract check {} expected refusal on operation {} but succeeded",
                check.name(),
                operation.name()
            ),
            Self::OutputConformanceFailed { check, reason } => write!(
                f,
                "port contract check {} output conformance failed: {reason}",
                check.name()
            ),
            Self::UnexpectedRefusalClassification {
                check,
                expected_disposition,
                actual_disposition,
                expected_recovery_action,
                actual_recovery_action,
            } => write!(
                f,
                "port contract check {} refusal classification mismatch: expected ({}, {}), actual ({}, {})",
                check.name(),
                expected_disposition.name(),
                expected_recovery_action.name(),
                actual_disposition.name(),
                actual_recovery_action.name()
            ),
            Self::UnexpectedRefusalDetail {
                check,
                actual_refusal_summary,
            } => write!(
                f,
                "port contract check {} received unexpected refusal detail: {actual_refusal_summary}",
                check.name()
            ),
            Self::UnconsumedPresenceTicketLostOrAltered {
                check,
                expected_form,
                actual_form,
            } => write!(
                f,
                "port contract check {} lost or altered unconsumed presence ticket: expected={} actual={}",
                check.name(),
                expected_form,
                match actual_form {
                    Some(form) => form.to_string(),
                    None => "none".to_owned(),
                }
            ),
        }
    }
}

impl Error for WalletPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerContractFailed { error } => Some(error.as_ref()),
            Self::ConsumerContractFailed { error } => Some(error.as_ref()),
            Self::InvalidCaseCount { .. }
            | Self::DeclarationIdentifierMismatch { .. }
            | Self::InvalidActiveSession { .. }
            | Self::FixtureConstructionFailed { .. }
            | Self::CaseCounterOverflow
            | Self::ExpectedSuccessRefused { .. }
            | Self::ExpectedRefusalSucceeded { .. }
            | Self::OutputConformanceFailed { .. }
            | Self::UnexpectedRefusalClassification { .. }
            | Self::UnexpectedRefusalDetail { .. }
            | Self::UnconsumedPresenceTicketLostOrAltered { .. } => None,
        }
    }
}

impl Debug for WalletPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletPortContractDeps")
            .field("ready_member", &self.ready_member)
            .field("chain_or_account_mismatch_port", &OPAQUE_PORT_DEBUG_LABEL)
            .field("user_rejection_port", &OPAQUE_PORT_DEBUG_LABEL)
            .field("pre_effect_fault_port", &OPAQUE_PORT_DEBUG_LABEL)
            .finish()
    }
}

impl Debug for WalletPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletPortSubstitute")
            .field("declaration", &self.declaration)
            .field("signature_seed", &REDACTED_SEED_LABEL)
            .field("state", &self.state)
            .finish()
    }
}

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(super) fn summarize_wallet_error_refusal(error: &WalletError) -> String {
    match error.refusal_detail() {
        None => {
            if error.has_member_source() {
                "opaque_member_source".to_owned()
            } else {
                "none".to_owned()
            }
        }
        Some(detail) => match detail {
            WalletRefusalDetail::ReceiptFormRefusal { .. } => "receipt_form_refusal".to_owned(),
            WalletRefusalDetail::UnselectedIdentifier { identifier } => {
                format!("unselected_identifier({})", identifier.name())
            }
            WalletRefusalDetail::LiveLeaseConflict => "live_lease_conflict".to_owned(),
            WalletRefusalDetail::KeyPayloadMismatch => "key_payload_mismatch".to_owned(),
            WalletRefusalDetail::AlreadyClaimedSingleUseOutput => {
                "already_claimed_single_use_output".to_owned()
            }
            WalletRefusalDetail::SecretIsolation { .. } => "secret_isolation".to_owned(),
            WalletRefusalDetail::DeclarationValidation { .. } => {
                "declaration_validation".to_owned()
            }
            WalletRefusalDetail::NamespaceOrProtocol {
                wallet_identifier,
                namespace,
                protocol,
            } => format!(
                "namespace_or_protocol({},{},{})",
                wallet_identifier.name(),
                namespace.name(),
                protocol.name()
            ),
            WalletRefusalDetail::ChainOrAccountMismatch { .. } => {
                "chain_or_account_mismatch".to_owned()
            }
            WalletRefusalDetail::AccessScope { .. } => "access_scope".to_owned(),
            WalletRefusalDetail::SignerAuthority { actual_scheme, .. } => {
                format!("signer_authority({})", actual_scheme.name())
            }
            WalletRefusalDetail::UserPromptRejected { operation, .. } => {
                format!("user_prompt_rejected({})", operation.name())
            }
            WalletRefusalDetail::EmittedSignedIntentForm { .. } => {
                "emitted_signed_intent_form".to_owned()
            }
            WalletRefusalDetail::CompositionContract { .. } => "composition_contract".to_owned(),
            WalletRefusalDetail::ReplayedFailure { .. } => "replayed_failure".to_owned(),
        },
    }
}

pub(super) struct SubstituteTelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl SubstituteTelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

pub(super) fn emit_substitute_setting_limit_event(
    member_id: WalletIdentifier,
    setting: &'static str,
    limit: u64,
) {
    tracing::warn!(
        member_id = member_id.name(),
        setting = setting,
        limit = limit,
        "wallet_substitute_setting_limit_reached"
    );
}

pub(super) fn emit_substitute_refusal_event(
    error: &WalletError,
    stage: &'static str,
    duration_micros: u64,
) {
    let summary = summarize_wallet_error_refusal(error);
    tracing::warn!(
        outcome = "refused",
        stage = stage,
        duration_micros = duration_micros,
        disposition = error.disposition().name(),
        failed_capability = error.failed_capability().name(),
        recovery_action = error.recovery_action().name(),
        member_id = error.member_id().map_or("none", WalletIdentifier::name),
        refusal_detail = summary.as_str(),
        has_member_source = error.has_member_source(),
        has_unconsumed_presence_ticket = error.unconsumed_presence_ticket().is_some(),
        "wallet_substitute_error"
    );
}

pub(super) struct LiveRefusalEmitParams {
    pub(super) disposition: RecoverableWalletDisposition,
    pub(super) failed_capability: WalletFailedCapability,
    pub(super) member_id: WalletIdentifier,
    pub(super) recovery_action: WalletRecoveryAction,
    pub(super) detail: LiveWalletRefusalDetail,
    pub(super) unconsumed_presence_ticket: Option<SingleUseWrapper>,
    pub(super) stage: &'static str,
    pub(super) duration_micros: u64,
}

pub(super) fn emit_live_refusal(params: LiveRefusalEmitParams) -> WalletError {
    let wallet_err = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: params.disposition,
        failed_capability: params.failed_capability,
        member_id: Some(params.member_id),
        recovery_action: params.recovery_action,
        detail: params.detail,
        unconsumed_presence_ticket: params.unconsumed_presence_ticket,
    });
    emit_substitute_refusal_event(&wallet_err, params.stage, params.duration_micros);
    wallet_err
}

pub(super) fn emit_substitute_success_event(
    output: &WalletOutput,
    member_id: WalletIdentifier,
    duration_micros: u64,
) {
    tracing::info!(
        outcome = "succeeded",
        duration_micros = duration_micros,
        member_id = member_id.name(),
        operation = output.operation.name(),
        verified_session_form = output.verified_session.form_descriptor().name(),
        emitted_signed_intent_form = output
            .signed_intent
            .as_ref()
            .map_or("none", |intent| intent.form_descriptor().name()),
        presence_committed = output.presence_commit_receipt.is_some(),
        "wallet_substitute_succeeded"
    );
}
