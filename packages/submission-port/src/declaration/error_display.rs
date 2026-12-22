//! Secret-free [`Display`] and [`Error`] implementations for [`SubmissionDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::SubmissionDeclarationError;

impl Display for SubmissionDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive error: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
            Self::KeyCommitment(err) => write!(f, "key commitment error: {err}"),
            Self::IntentAndVoucherForms(err) => write!(f, "intent and voucher forms error: {err}"),
            Self::EmptyCanonicalEncoding => f.write_str("canonical encoding must not be empty"),
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(f, "unsupported submission encoding version wire code {wire_code}")
            }
            Self::TruncatedCanonicalFrame {
                expected_min_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated canonical frame: expected at least {expected_min_bytes}B, got {actual_bytes}B"
            ),
            Self::TrailingCanonicalBytes {
                consumed_bytes,
                actual_bytes,
            } => write!(
                f,
                "trailing canonical bytes: consumed {consumed_bytes}B of {actual_bytes}B"
            ),
            Self::InvalidBooleanWireByte { byte } => {
                write!(f, "invalid boolean wire byte {byte} (expected 0 or 1)")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling '{unrecognized_name}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code {wire_code}", domain.name())
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "digest context length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "digest transcript length overflow for context {context_bytes}B and encoding {encoding_bytes}B"
            ),
            Self::PrincipalFormNamespaceMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ZeroExpiryTimestamp => f.write_str("expiry timestamp must be nonzero"),
            Self::ZeroUnsignedIntentCommitment => {
                f.write_str("unsigned intent commitment must not be all-zero")
            }
            Self::InvalidReplayKeyingMode { actual_mode } => write!(
                f,
                "invalid replay keying mode {} (expected intent_counter)",
                actual_mode.name()
            ),
            Self::SponsorshipFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "sponsorship envelope form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SponsorshipNamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "sponsorship namespace mismatch: expected {}, got {}",
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::SponsorMatchesBeneficiary => {
                f.write_str("sponsor principal must differ from beneficiary principal")
            }
            Self::SponsorUnitsOutOfBounds {
                actual_units,
                min_units,
                max_units,
            } => write!(
                f,
                "sponsor units {actual_units} outside [{min_units}, {max_units}]"
            ),
            Self::SponsorSchemeDisallowed {
                form_descriptor,
                scheme_id,
            } => write!(
                f,
                "sponsor signature scheme {} disallowed for {}",
                scheme_id.name(),
                form_descriptor.name()
            ),
            Self::ZeroSponsorKeyCommitment => {
                f.write_str("sponsor key commitment must not be all-zero")
            }
            Self::SponsorSignatureLengthOutOfBounds {
                scheme_id,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "sponsor signature length {actual_bytes}B for {} outside [{min_bytes}, {max_bytes}]",
                scheme_id.name()
            ),
            Self::ZeroSponsorSignatureBytes { scheme_id } => write!(
                f,
                "sponsor signature bytes for {} must not be all-zero",
                scheme_id.name()
            ),
            Self::QuotaFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "quota allowance form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::GranterMatchesGrantee => {
                f.write_str("quota granter principal must differ from grantee principal")
            }
            Self::QuotaUnitsOutOfBounds {
                actual_units,
                min_units,
                max_units,
            } => write!(
                f,
                "quota units {actual_units} outside [{min_units}, {max_units}]"
            ),
            Self::QuotaRemainingExceedsLimit {
                remaining_units,
                limit_units,
            } => write!(
                f,
                "quota remaining units {remaining_units} exceed limit {limit_units}"
            ),
            Self::QuotaPeriodDurationOutOfBounds {
                actual_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "quota period duration {actual_seconds}s outside [{min_seconds}, {max_seconds}]"
            ),
            Self::QuotaPeriodLimitExceedsTotal {
                period_limit_units,
                total_limit_units,
            } => write!(
                f,
                "quota period limit {period_limit_units} exceeds total limit {total_limit_units}"
            ),
            Self::ZeroQuotaPeriodResetTimestamp => {
                f.write_str("quota period reset timestamp must be nonzero")
            }
            Self::MissingQuotaPeriodicWindow => {
                f.write_str("quota form requires a periodic window")
            }
            Self::UnexpectedQuotaPeriodicWindow => {
                f.write_str("quota form forbids a periodic window")
            }
            Self::EmptyQuotaAllowedActions => {
                f.write_str("quota allowed actions set must not be empty")
            }
            Self::UnexpectedQuotaAllowedActions => {
                f.write_str("quota form forbids an allowed actions set")
            }
            Self::QuotaAllowedActionCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "quota allowed action count {actual_count} exceeds maximum {max_count}"
            ),
            Self::NonAscendingQuotaActionWireCode {
                previous_wire_code,
                offending_wire_code,
            } => write!(
                f,
                "quota action wire code {offending_wire_code} is not strictly greater than {previous_wire_code}"
            ),
            Self::UnsponsorableActionRefused { action_kind } => write!(
                f,
                "action {} is excluded from free-path sponsorship",
                action_kind.name()
            ),
            Self::ActionNotAdmittedByQuota { action_kind } => write!(
                f,
                "action {} is not admitted by quota allowance",
                action_kind.name()
            ),
            Self::QuotaExpired {
                now_unix_seconds,
                expires_at_unix_seconds,
            } => write!(
                f,
                "quota allowance expired at {expires_at_unix_seconds} (now {now_unix_seconds})"
            ),
            Self::ZeroQuotaDebitUnits => f.write_str("quota debit units must be positive"),
            Self::InsufficientQuotaUnits {
                requested_units,
                available_units,
            } => write!(
                f,
                "insufficient quota units: requested {requested_units}, available {available_units}"
            ),
            Self::ReceiptFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "submission receipt form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ReceiptFinalityMismatch {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "submission receipt finality mismatch: expected {}, got {}",
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::ReceiptStatusDisallowedForForm {
                form_descriptor,
                status,
            } => write!(
                f,
                "settlement status {} disallowed for receipt form {}",
                status.name(),
                form_descriptor.name()
            ),
            Self::ZeroTxOrOperationId => {
                f.write_str("transaction or operation id must not be all-zero")
            }
            Self::ZeroSettlementTimestamp => f.write_str("settlement timestamp must be nonzero"),
            Self::SelfFundedSponsorshipUnitsNonzero { actual_units } => write!(
                f,
                "self-funded receipt must record zero sponsorship units, got {actual_units}"
            ),
            Self::NonCanonicalReencoding => {
                f.write_str("decoded bytes failed canonical re-encoding equality")
            }
            Self::OutcomeIdentifierMismatch {
                expected_identifier,
                actual_identifier,
            } => write!(
                f,
                "outcome identifier mismatch: expected {}, got {}",
                expected_identifier.name(),
                actual_identifier.name()
            ),
            Self::OutcomeDeduplicationKeyMismatch => {
                f.write_str("outcome deduplication key disagrees with embedded receipt")
            }
            Self::OutcomeRecordVersionMismatch {
                expected_version,
                actual_version,
            } => write!(
                f,
                "outcome record version mismatch: expected {}, got {}",
                expected_version.name(),
                actual_version.name()
            ),
            Self::OutcomeEnvelopeSlotCountInvalid { actual_count } => write!(
                f,
                "outcome envelope output slot count {actual_count} invalid (expected 1)"
            ),
            Self::OutcomeEnvelopeSlotIndexInvalid { actual_slot_index } => write!(
                f,
                "outcome envelope slot index {actual_slot_index} invalid (expected 0)"
            ),
            Self::OutcomeEnvelopeSlotCustodyInvalid { actual_mode } => write!(
                f,
                "outcome envelope slot custody mode {} invalid (expected public_multi_use)",
                actual_mode.name()
            ),
            Self::SignedIntentNamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "signed intent namespace mismatch: expected {}, got {}",
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::OperationFinalityMismatch {
                operation_kind,
                finality_mode,
            } => write!(
                f,
                "operation {} incompatible with finality mode {}",
                operation_kind.name(),
                finality_mode.name()
            ),
            Self::NonzeroPaidRequiresSelfFunded {
                funding_mode,
                payment_class,
            } => write!(
                f,
                "nonzero paid class {} requires self_funded funding, got {}",
                payment_class.name(),
                funding_mode.name()
            ),
            Self::PricedSubmissionTierBelowSoft { actual_tier } => write!(
                f,
                "priced submission tier {} is below minimum soft tier",
                actual_tier.name()
            ),
            Self::SelfFundedForbidsSponsorship => {
                f.write_str("self_funded configuration forbids sponsorship forms and units")
            }
            Self::SponsoredPlanRequiresMechanism => {
                f.write_str("sponsored configuration requires a sponsorship envelope or quota allowance")
            }
            Self::CallPayloadBoundOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "call payload bound {actual_bytes}B outside [{min_bytes}, {max_bytes}]"
            ),
            Self::DeadlineMillisOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "deadline {actual_millis}ms outside [{min_millis}, {max_millis}]"
            ),
            Self::EmptyDeclarationSet { set_kind } => {
                write!(f, "member declaration set {} must not be empty", set_kind.name())
            }
            Self::ZeroRttMustBeDisabled => {
                f.write_str("member declaration must enforce TLS 1.3 0-RTT disabled")
            }
            Self::UnexpectedInnerFamilySelection => {
                f.write_str("leaf submission member declaration forbids fixed inner family selections")
            }
            Self::InvalidIrreversibleOperationSet => {
                f.write_str("member declaration irreversible-effect flag or operation set violates finality mode")
            }
            Self::MissingCompensableHooks => {
                f.write_str("compensable member declaration requires both finalizer and compensation hooks")
            }
            Self::UnexpectedCompensableHooks { finality_mode } => write!(
                f,
                "finality mode {} forbids provisional finalizer or compensation hooks",
                finality_mode.name()
            ),
            Self::InvalidPostEffectRefusalDeclaration => {
                f.write_str("refusal_can_follow_own_effect requires can_raise_post_admission_refusal and compensable finality")
            }
            Self::CrashRepetitionPolicyMismatch {
                expected_policy,
                actual_policy,
            } => write!(
                f,
                "crash repetition policy mismatch: expected {}, got {}",
                expected_policy.name(),
                actual_policy.name()
            ),
            Self::IncompleteOutputFieldInheritance { missing_property } => write!(
                f,
                "member declaration output_field_inheritance missing {}",
                missing_property.name()
            ),
            Self::TlsProfileFormNotAccepted { actual_form } => write!(
                f,
                "TLS profile form {} not accepted by member declaration",
                actual_form.name()
            ),
        }
    }
}

impl Error for SubmissionDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::KeyCommitment(err) => Some(err),
            Self::IntentAndVoucherForms(err) => Some(err),
            Self::EmptyCanonicalEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::TruncatedCanonicalFrame { .. }
            | Self::TrailingCanonicalBytes { .. }
            | Self::InvalidBooleanWireByte { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::PrincipalFormNamespaceMismatch { .. }
            | Self::ZeroExpiryTimestamp
            | Self::ZeroUnsignedIntentCommitment
            | Self::InvalidReplayKeyingMode { .. }
            | Self::SponsorshipFormMismatch { .. }
            | Self::SponsorshipNamespaceMismatch { .. }
            | Self::SponsorMatchesBeneficiary
            | Self::SponsorUnitsOutOfBounds { .. }
            | Self::SponsorSchemeDisallowed { .. }
            | Self::ZeroSponsorKeyCommitment
            | Self::SponsorSignatureLengthOutOfBounds { .. }
            | Self::ZeroSponsorSignatureBytes { .. }
            | Self::QuotaFormMismatch { .. }
            | Self::GranterMatchesGrantee
            | Self::QuotaUnitsOutOfBounds { .. }
            | Self::QuotaRemainingExceedsLimit { .. }
            | Self::QuotaPeriodDurationOutOfBounds { .. }
            | Self::QuotaPeriodLimitExceedsTotal { .. }
            | Self::ZeroQuotaPeriodResetTimestamp
            | Self::MissingQuotaPeriodicWindow
            | Self::UnexpectedQuotaPeriodicWindow
            | Self::EmptyQuotaAllowedActions
            | Self::UnexpectedQuotaAllowedActions
            | Self::QuotaAllowedActionCountExceedsMaximum { .. }
            | Self::NonAscendingQuotaActionWireCode { .. }
            | Self::UnsponsorableActionRefused { .. }
            | Self::ActionNotAdmittedByQuota { .. }
            | Self::QuotaExpired { .. }
            | Self::ZeroQuotaDebitUnits
            | Self::InsufficientQuotaUnits { .. }
            | Self::ReceiptFormMismatch { .. }
            | Self::ReceiptFinalityMismatch { .. }
            | Self::ReceiptStatusDisallowedForForm { .. }
            | Self::ZeroTxOrOperationId
            | Self::ZeroSettlementTimestamp
            | Self::SelfFundedSponsorshipUnitsNonzero { .. }
            | Self::NonCanonicalReencoding
            | Self::OutcomeIdentifierMismatch { .. }
            | Self::OutcomeDeduplicationKeyMismatch
            | Self::OutcomeRecordVersionMismatch { .. }
            | Self::OutcomeEnvelopeSlotCountInvalid { .. }
            | Self::OutcomeEnvelopeSlotIndexInvalid { .. }
            | Self::OutcomeEnvelopeSlotCustodyInvalid { .. }
            | Self::SignedIntentNamespaceMismatch { .. }
            | Self::OperationFinalityMismatch { .. }
            | Self::NonzeroPaidRequiresSelfFunded { .. }
            | Self::PricedSubmissionTierBelowSoft { .. }
            | Self::SelfFundedForbidsSponsorship
            | Self::SponsoredPlanRequiresMechanism
            | Self::CallPayloadBoundOutOfBounds { .. }
            | Self::DeadlineMillisOutOfBounds { .. }
            | Self::EmptyDeclarationSet { .. }
            | Self::ZeroRttMustBeDisabled
            | Self::UnexpectedInnerFamilySelection
            | Self::InvalidIrreversibleOperationSet
            | Self::MissingCompensableHooks
            | Self::UnexpectedCompensableHooks { .. }
            | Self::InvalidPostEffectRefusalDeclaration
            | Self::CrashRepetitionPolicyMismatch { .. }
            | Self::IncompleteOutputFieldInheritance { .. }
            | Self::TlsProfileFormNotAccepted { .. } => None,
        }
    }
}
