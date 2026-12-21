//! Secret-free `Display`, `std::error::Error::source`, escalation classification, error inspectors, and single-use recovery implementations for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use idempotency_store_port::declaration::ObservedSettlementOutcomeRecord;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
};

use crate::declaration::FirewallPresenceNonce;
use crate::error::{FirewallDisposition, FirewallError};

use super::interface::{
    FirewallEscalationDisposition, FirewallOutcomeCodecError, FirewallReconcileConstructionError,
    FirewallReconcileError,
};

impl Display for FirewallOutcomeCodecError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => write!(f, "firewall declaration codec error: {err}"),
            Self::PortConstruction(err) => write!(f, "firewall output codec error: {err}"),
            Self::DeploymentIdentity(err) => {
                write!(f, "authorizing principal receipt decode error: {err}")
            }
            Self::IdempotencyPrimitive(err) => {
                write!(f, "idempotency primitive codec error: {err}")
            }
            Self::IdempotencyStoreDeclaration(err) => {
                write!(f, "idempotency store declaration codec error: {err}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized firewall reconcile identifier '{unrecognized_name}' in domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} in firewall reconcile domain '{}'",
                domain.name()
            ),
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported firewall outcome encoding version wire code {wire_code}"
            ),
            Self::UnexpectedOutputSlotIndex {
                expected_slot_index,
                actual_slot_index,
            } => write!(
                f,
                "unexpected firewall settled output slot index {actual_slot_index} (expected {expected_slot_index})"
            ),
            Self::UnexpectedOutputCustodyMode {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "unexpected firewall settled output custody mode '{}' (expected '{}')",
                actual_mode.name(),
                expected_mode.name()
            ),
            Self::UnexpectedSlotCount { actual_count } => write!(
                f,
                "unexpected firewall settled output slot count {actual_count} (expected 1)"
            ),
            Self::ObservedSettlementCannotDecodeAsOutput { fact_kind } => write!(
                f,
                "observed service settlement '{}' cannot decode as a FirewallOutput",
                fact_kind.name()
            ),
            Self::EncodedFrameLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "encoded firewall outcome frame length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::TrailingEncodedBytes {
                consumed_bytes,
                total_bytes,
            } => write!(
                f,
                "firewall outcome frame had trailing bytes (consumed {consumed_bytes} of {total_bytes})"
            ),
            Self::InvalidUtf8RuleLabel => {
                write!(f, "encoded firewall rule label bytes were not valid UTF-8")
            }
            Self::NonCanonicalReencoding => {
                write!(
                    f,
                    "decoded firewall output failed canonical V1 byte-for-byte re-encoding parity"
                )
            }
            Self::ReadOnlyOutputForbiddenInSettlement => write!(
                f,
                "read-only firewall rule observation is forbidden in durable mutation settlement records"
            ),
        }
    }
}

impl Error for FirewallOutcomeCodecError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err.as_ref()),
            Self::PortConstruction(err) => Some(err.as_ref()),
            Self::DeploymentIdentity(err) => Some(err.as_ref()),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::IdempotencyStoreDeclaration(err) => Some(err.as_ref()),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnexpectedOutputSlotIndex { .. }
            | Self::UnexpectedOutputCustodyMode { .. }
            | Self::UnexpectedSlotCount { .. }
            | Self::ObservedSettlementCannotDecodeAsOutput { .. }
            | Self::EncodedFrameLengthOutOfBounds { .. }
            | Self::TrailingEncodedBytes { .. }
            | Self::InvalidUtf8RuleLabel
            | Self::NonCanonicalReencoding
            | Self::ReadOnlyOutputForbiddenInSettlement => None,
        }
    }
}

impl Display for FirewallReconcileConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyFirewallMembers => {
                write!(
                    f,
                    "reconcile firewall deps require at least one registered IFirewallPort member"
                )
            }
            Self::FirewallMemberKeyMismatch {
                map_key,
                declared_identifier,
            } => write!(
                f,
                "firewall reconcile registry key '{}' disagreed with declared identifier '{}'",
                map_key.name(),
                declared_identifier.name()
            ),
            Self::EmptyIdempotencyStoreMembers => {
                write!(
                    f,
                    "reconcile firewall deps require at least one registered idempotency store member"
                )
            }
            Self::IdempotencyStoreMemberKeyMismatch {
                map_key,
                declared_identifier,
            } => write!(
                f,
                "idempotency store registry key '{}' disagreed with declared identifier '{}'",
                map_key.name(),
                declared_identifier.name()
            ),
        }
    }
}

impl Error for FirewallReconcileConstructionError {}

impl FirewallReconcileError {
    /// Classifies `self` onto its deterministic [`FirewallEscalationDisposition`] for `plan-orchestrator` completers.
    #[must_use]
    pub const fn escalation_disposition(&self) -> FirewallEscalationDisposition {
        match self {
            Self::Declaration(_)
            | Self::FirewallComposition(_)
            | Self::DeploymentIdentity(_)
            | Self::IdempotencyPrimitive(_)
            | Self::IdempotencyStoreDeclaration(_)
            | Self::DefinitiveRefusalSettled(_)
            | Self::UnregisteredFirewallMember { .. }
            | Self::ReadOnlyStageCannotReconcile { .. }
            | Self::ZeroCallStartTimestamp
            | Self::SagaRunKeyNotStageExecution { .. }
            | Self::IncompatibleExecutionScope { .. }
            | Self::RuleSpecPlanMismatch(_)
            | Self::QueryFormUnsupportedByMember { .. } => FirewallEscalationDisposition::Clear,
            Self::IdempotencyStore(store_err) => match store_err.refusal_detail() {
                Some(IdempotencyStoreRefusalDetail::ReplayedFailure(_)) => {
                    FirewallEscalationDisposition::Clear
                }
                Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
                    FirewallEscalationDisposition::RetryAfterLapse
                }
                Some(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                    | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                    | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                    | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                    | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                    | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                    | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                    | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                    | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
                )
                | None => match store_err.disposition() {
                    IdempotencyStoreDisposition::PreEffectFailure => {
                        FirewallEscalationDisposition::RetryAfterLapse
                    }
                    IdempotencyStoreDisposition::ValueRefusal
                    | IdempotencyStoreDisposition::SettledPostEffectFailure
                    | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                        FirewallEscalationDisposition::EscalateToOperator
                    }
                },
            },
            Self::FirewallQuery(query_err) => match query_err.disposition() {
                FirewallDisposition::PreEffectFailure => {
                    FirewallEscalationDisposition::RetryAfterLapse
                }
                FirewallDisposition::ValueRefusal
                | FirewallDisposition::SettledPostEffectFailure
                | FirewallDisposition::AmbiguousInFlightFailure => {
                    FirewallEscalationDisposition::EscalateToOperator
                }
            },
            Self::UnsettledPortFailure(failure) => failure.escalation_disposition,
            Self::PortConstruction(_)
            | Self::SingleUseWrapper(_)
            | Self::OutcomeCodec(_)
            | Self::PostEffectFailureSettled(_)
            | Self::UnexpectedStoreOutput { .. }
            | Self::NonMonotonicReclaimedToken { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::InvalidCustodiedPresenceSlots { .. }
            | Self::CustodiedSlotIndexMismatch { .. }
            | Self::CustodiedSlotFormMismatch { .. }
            | Self::RecordedFingerprintMismatch(_)
            | Self::SettledFencingTokenMismatch { .. }
            | Self::ContradictoryObservedRuleState(_) => {
                FirewallEscalationDisposition::EscalateToOperator
            }
        }
    }

    /// Borrows the underlying [`FirewallError`] on host query or re-execution failure variants.
    #[must_use]
    pub fn firewall_error(&self) -> Option<&FirewallError> {
        match self {
            Self::FirewallQuery(err) => Some(err),
            Self::DefinitiveRefusalSettled(failure) | Self::PostEffectFailureSettled(failure) => {
                Some(&failure.port_error)
            }
            Self::UnsettledPortFailure(failure) => Some(&failure.port_error),
            Self::Declaration(_)
            | Self::PortConstruction(_)
            | Self::FirewallComposition(_)
            | Self::DeploymentIdentity(_)
            | Self::IdempotencyPrimitive(_)
            | Self::IdempotencyStoreDeclaration(_)
            | Self::IdempotencyStore(_)
            | Self::SingleUseWrapper(_)
            | Self::OutcomeCodec(_)
            | Self::UnregisteredFirewallMember { .. }
            | Self::ReadOnlyStageCannotReconcile { .. }
            | Self::ZeroCallStartTimestamp
            | Self::SagaRunKeyNotStageExecution { .. }
            | Self::IncompatibleExecutionScope { .. }
            | Self::RuleSpecPlanMismatch(_)
            | Self::QueryFormUnsupportedByMember { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::NonMonotonicReclaimedToken { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::InvalidCustodiedPresenceSlots { .. }
            | Self::CustodiedSlotIndexMismatch { .. }
            | Self::CustodiedSlotFormMismatch { .. }
            | Self::RecordedFingerprintMismatch(_)
            | Self::SettledFencingTokenMismatch { .. }
            | Self::ContradictoryObservedRuleState(_) => None,
        }
    }

    /// Borrows the underlying [`IdempotencyStoreError`] when `self` carries a durable store error.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::Declaration(_)
            | Self::PortConstruction(_)
            | Self::FirewallComposition(_)
            | Self::DeploymentIdentity(_)
            | Self::IdempotencyPrimitive(_)
            | Self::IdempotencyStoreDeclaration(_)
            | Self::SingleUseWrapper(_)
            | Self::OutcomeCodec(_)
            | Self::FirewallQuery(_)
            | Self::DefinitiveRefusalSettled(_)
            | Self::PostEffectFailureSettled(_)
            | Self::UnsettledPortFailure(_)
            | Self::UnregisteredFirewallMember { .. }
            | Self::ReadOnlyStageCannotReconcile { .. }
            | Self::ZeroCallStartTimestamp
            | Self::SagaRunKeyNotStageExecution { .. }
            | Self::IncompatibleExecutionScope { .. }
            | Self::RuleSpecPlanMismatch(_)
            | Self::QueryFormUnsupportedByMember { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::NonMonotonicReclaimedToken { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::InvalidCustodiedPresenceSlots { .. }
            | Self::CustodiedSlotIndexMismatch { .. }
            | Self::CustodiedSlotFormMismatch { .. }
            | Self::RecordedFingerprintMismatch(_)
            | Self::SettledFencingTokenMismatch { .. }
            | Self::ContradictoryObservedRuleState(_) => None,
        }
    }

    /// Borrows the data-only [`ObservedSettlementOutcomeRecord`] when the store replayed a settled failure.
    #[must_use]
    pub fn replayed_failure_outcome(&self) -> Option<&ObservedSettlementOutcomeRecord> {
        let store_err = self.idempotency_store_error()?;
        match store_err.refusal_detail() {
            Some(IdempotencyStoreRefusalDetail::ReplayedFailure(record)) => Some(record.as_ref()),
            Some(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
                | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
            )
            | None => None,
        }
    }

    /// Consumes `self` by value to recover any store-released or query-returned [`FirewallPresenceNonce`] once by move.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce> {
        match self {
            Self::FirewallQuery(err) => err.into_unconsumed_presence_nonce(),
            Self::DefinitiveRefusalSettled(failure) | Self::PostEffectFailureSettled(failure) => {
                failure.port_error.into_unconsumed_presence_nonce()
            }
            Self::UnsettledPortFailure(failure) => {
                failure.port_error.into_unconsumed_presence_nonce()
            }
            Self::Declaration(_)
            | Self::PortConstruction(_)
            | Self::FirewallComposition(_)
            | Self::DeploymentIdentity(_)
            | Self::IdempotencyPrimitive(_)
            | Self::IdempotencyStoreDeclaration(_)
            | Self::IdempotencyStore(_)
            | Self::SingleUseWrapper(_)
            | Self::OutcomeCodec(_)
            | Self::UnregisteredFirewallMember { .. }
            | Self::ReadOnlyStageCannotReconcile { .. }
            | Self::ZeroCallStartTimestamp
            | Self::SagaRunKeyNotStageExecution { .. }
            | Self::IncompatibleExecutionScope { .. }
            | Self::RuleSpecPlanMismatch(_)
            | Self::QueryFormUnsupportedByMember { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::NonMonotonicReclaimedToken { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::InvalidCustodiedPresenceSlots { .. }
            | Self::CustodiedSlotIndexMismatch { .. }
            | Self::CustodiedSlotFormMismatch { .. }
            | Self::RecordedFingerprintMismatch(_)
            | Self::SettledFencingTokenMismatch { .. }
            | Self::ContradictoryObservedRuleState(_) => None,
        }
    }
}

impl Display for FirewallReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => {
                write!(f, "firewall declaration error during reconcile: {err}")
            }
            Self::PortConstruction(err) => {
                write!(f, "firewall port conformity error during reconcile: {err}")
            }
            Self::FirewallComposition(err) => {
                write!(
                    f,
                    "firewall composition acceptance refused during reconcile: {err}"
                )
            }
            Self::DeploymentIdentity(err) => {
                write!(
                    f,
                    "authorizing principal receipt error during reconcile: {err}"
                )
            }
            Self::IdempotencyPrimitive(err) => {
                write!(f, "idempotency primitive error during reconcile: {err}")
            }
            Self::IdempotencyStoreDeclaration(err) => {
                write!(
                    f,
                    "idempotency store declaration error during reconcile: {err}"
                )
            }
            Self::IdempotencyStore(err) => {
                write!(f, "durable idempotency store error during reconcile: {err}")
            }
            Self::SingleUseWrapper(err) => {
                write!(
                    f,
                    "single-use custody wrapper error during reconcile: {err}"
                )
            }
            Self::OutcomeCodec(err) => {
                write!(
                    f,
                    "firewall settled outcome codec error during reconcile: {err}"
                )
            }
            Self::FirewallQuery(err) => {
                write!(
                    f,
                    "host firewall read-only query failed during reconcile: {err}"
                )
            }
            Self::DefinitiveRefusalSettled(failure) => write!(
                f,
                "definitive host firewall refusal settled as '{}' under fencing token {}: {}",
                failure.observed_fact_kind.name(),
                failure.settled_fencing_token.sequence(),
                failure.port_error
            ),
            Self::PostEffectFailureSettled(failure) => write!(
                f,
                "post-effect host firewall failure settled as '{}' under fencing token {}: {}",
                failure.observed_fact_kind.name(),
                failure.settled_fencing_token.sequence(),
                failure.port_error
            ),
            Self::UnsettledPortFailure(failure) => write!(
                f,
                "unsettled host firewall failure under reclaimed fencing token {} (escalation '{}'): {}",
                failure.reclaimed_fencing_token.sequence(),
                failure.escalation_disposition.name(),
                failure.port_error
            ),
            Self::UnregisteredFirewallMember { identifier } => write!(
                f,
                "firewall member '{}' is not registered for reconciliation",
                identifier.name()
            ),
            Self::ReadOnlyStageCannotReconcile { operation } => write!(
                f,
                "read-only firewall operation '{}' acquires zero lease and cannot reconcile",
                operation.name()
            ),
            Self::ZeroCallStartTimestamp => write!(
                f,
                "reconcile_firewall requires nonzero call_started_at_unix_millis"
            ),
            Self::SagaRunKeyNotStageExecution { stage_key } => write!(
                f,
                "reconcile_firewall rejected '{}' run key where a stage execution key was required",
                stage_key.scope_kind().name()
            ),
            Self::IncompatibleExecutionScope { operation, scope } => write!(
                f,
                "firewall operation '{}' does not admit execution scope '{}'",
                operation.name(),
                scope.name()
            ),
            Self::RuleSpecPlanMismatch(detail) => write!(
                f,
                "rule spec range {} disagreed with planned range {} or expected form",
                detail.spec_range, detail.planned_range
            ),
            Self::QueryFormUnsupportedByMember { identifier, .. } => write!(
                f,
                "firewall member '{}' declaration omits companion read-only QueryRuleState inspection form",
                identifier.name()
            ),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "idempotency store returned '{}' output when '{}' was expected",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::NonMonotonicReclaimedToken {
                previous_lapsed_token,
                active_fencing_token,
            } => write!(
                f,
                "reclaimed fencing token {} did not strictly advance past lapsed token {}",
                active_fencing_token.sequence(),
                previous_lapsed_token.sequence()
            ),
            Self::RecordedDeduplicationMismatch {
                expected_rule_label,
            } => write!(
                f,
                "recorded service deduplication identity disagreed with rule label '{}'",
                expected_rule_label.as_str()
            ),
            Self::InvalidCustodiedPresenceSlots { actual_slot_count } => write!(
                f,
                "reclaimed or released single-use custody held {actual_slot_count} slots (expected 1)"
            ),
            Self::CustodiedSlotIndexMismatch { actual_slot_index } => write!(
                f,
                "custodied presence slot index {actual_slot_index} disagreed with canonical index 0"
            ),
            Self::CustodiedSlotFormMismatch { .. } => {
                write!(
                    f,
                    "custodied presence slot form disagreed with payload.custodied_presence_form"
                )
            }
            Self::RecordedFingerprintMismatch(_) => write!(
                f,
                "recomputed stage input fingerprint disagreed with persisted durable store fingerprint"
            ),
            Self::SettledFencingTokenMismatch {
                expected_token,
                actual_token,
            } => write!(
                f,
                "re-executed firewall output settled token {:?} disagreed with reclaimed token {}",
                actual_token.map(boundary_wrappers::idempotency_primitives::FencingToken::sequence),
                expected_token.sequence()
            ),
            Self::ContradictoryObservedRuleState(detail) => write!(
                f,
                "contradictory host firewall rule state '{}' for '{}' ('{}', expected '{}') settled as '{}' under fencing token {}",
                detail.observed_status.name(),
                detail.planned_operation.name(),
                detail.finality_mode.name(),
                detail.expected_status.name(),
                detail.fact_kind.name(),
                detail.settled_fencing_token.sequence()
            ),
        }
    }
}

impl Error for FirewallReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err.as_ref()),
            Self::PortConstruction(err) => Some(err.as_ref()),
            Self::FirewallComposition(err) => Some(err.as_ref()),
            Self::DeploymentIdentity(err) => Some(err.as_ref()),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::IdempotencyStoreDeclaration(err) => Some(err.as_ref()),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::SingleUseWrapper(err) => Some(err),
            Self::OutcomeCodec(err) => Some(err),
            Self::FirewallQuery(err) => Some(err),
            Self::DefinitiveRefusalSettled(failure) | Self::PostEffectFailureSettled(failure) => {
                Some(&failure.port_error)
            }
            Self::UnsettledPortFailure(failure) => Some(&failure.port_error),
            Self::UnregisteredFirewallMember { .. }
            | Self::ReadOnlyStageCannotReconcile { .. }
            | Self::ZeroCallStartTimestamp
            | Self::SagaRunKeyNotStageExecution { .. }
            | Self::IncompatibleExecutionScope { .. }
            | Self::RuleSpecPlanMismatch(_)
            | Self::QueryFormUnsupportedByMember { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::NonMonotonicReclaimedToken { .. }
            | Self::RecordedDeduplicationMismatch { .. }
            | Self::InvalidCustodiedPresenceSlots { .. }
            | Self::CustodiedSlotIndexMismatch { .. }
            | Self::CustodiedSlotFormMismatch { .. }
            | Self::RecordedFingerprintMismatch(_)
            | Self::SettledFencingTokenMismatch { .. }
            | Self::ContradictoryObservedRuleState(_) => None,
        }
    }
}
