//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`EntropyPortContractErrorReturn`].

use super::interface::EntropyPortContractErrorReturn;

impl std::fmt::Display for EntropyPortContractErrorReturn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InteriorSampleCountExceedsMaximum {
                requested_count,
                max_count,
            } => write!(
                f,
                "entropy port contract interior sample count {requested_count} exceeds maximum {max_count}"
            ),
            Self::InvalidNarrowedHandleScope(inner) => write!(
                f,
                "entropy port contract invalid narrowed handle scope: {inner}"
            ),
            Self::NarrowedScopeDoesNotRestrictDeclaration { declaration_bounds } => write!(
                f,
                "entropy port contract narrowed scope does not restrict member bounds [{}..={}]",
                declaration_bounds.min_draw_byte_length(),
                declaration_bounds.max_draw_byte_length()
            ),
            Self::MissingNarrowedScopeMember => f.write_str(
                "entropy port contract requires narrowed_scope_member when narrowed_handle_scope is Some",
            ),
            Self::UnexpectedNarrowedScopeMember => f.write_str(
                "entropy port contract received unexpected narrowed_scope_member when narrowed_handle_scope is None",
            ),
            Self::MissingReplayPeerMember => f.write_str(
                "entropy port contract requires deterministic replay peer for VerifySeededReplayParity",
            ),
            Self::UnexpectedReplayPeerForLiveMode => f.write_str(
                "entropy port contract forbids deterministic_replay_peer in live non-repeating mode",
            ),
            Self::AliasedReplayPeerHandle => f.write_str(
                "entropy port contract deterministic_replay_peer must not alias active_member Arc handle",
            ),
            Self::MissingPreEffectFaultMember => f.write_str(
                "entropy port contract requires pre_effect_fault_member for VerifyPreEffectMemberFault",
            ),
            Self::UnexpectedFaultMemberWhenOmitted => f.write_str(
                "entropy port contract received unexpected pre_effect_fault_member when omitted",
            ),
            Self::UnselectedDispatchAccepted {
                identifier,
                output_forms,
            } => write!(
                f,
                "entropy port contract empty-map dispatch unexpectedly accepted member '{}' producing {}",
                identifier.name(),
                output_forms.random_bytes
            ),
            Self::UnexpectedUnselectedDispatchError { identifier, error } => write!(
                f,
                "entropy port contract empty-map dispatch for member '{}' returned non-conformant error: {error}",
                identifier.name()
            ),
            Self::ReplayPeerCall {
                draw_byte_length,
                error,
            } => write!(
                f,
                "entropy port contract replay peer failed at draw width {draw_byte_length}B: {error}"
            ),
            Self::ReplayPeerOutputMismatch {
                draw_index,
                expected_form,
                actual_form,
            } => write!(
                f,
                "entropy port contract replay peer output diverged at draw index {draw_index} ({actual_form} vs {expected_form})"
            ),
            Self::ProducerContract(inner) => {
                write!(f, "entropy port contract producer contract failed: {inner}")
            }
            Self::ConsumerContract(inner) => {
                write!(f, "entropy port contract consumer contract failed: {inner}")
            }
            Self::ProbeFixtureEncoding(inner) => write!(
                f,
                "entropy port contract probe fixture encoding failed: {inner}"
            ),
            Self::ChildKeyDerivation(inner) => write!(
                f,
                "entropy port contract child idempotency-key derivation failed: {inner}"
            ),
            Self::ActiveMemberProbeCall {
                draw_byte_length,
                error,
            } => write!(
                f,
                "entropy port contract active member probe failed at draw width {draw_byte_length}B: {error}"
            ),
            Self::ActiveMemberReceiptDecode {
                expected_form,
                error,
            } => write!(
                f,
                "entropy port contract active member receipt decode failed for {expected_form}: {error}"
            ),
            Self::MemoryOnlyCustodyUnexpectedlyAdmitted { form_descriptor } => write!(
                f,
                "entropy port contract memory-only secret custody was unexpectedly admitted for {form_descriptor}"
            ),
            Self::UnexpectedMemoryOnlyCustodyError {
                form_descriptor,
                error,
            } => write!(
                f,
                "entropy port contract memory-only secret custody check for {form_descriptor} returned unexpected error: {error}"
            ),
            Self::DrawKeyedDigest(inner) => write!(
                f,
                "entropy port contract draw keyed digest verification failed: {inner}"
            ),
            Self::DrawInputFingerprint(inner) => write!(
                f,
                "entropy port contract draw input fingerprint verification failed: {inner}"
            ),
            Self::RepeatedConsecutiveDrawWindow {
                window_byte_length,
                draws_per_window,
            } => write!(
                f,
                "entropy port contract observed repeated consecutive draw window ({window_byte_length}B across {draws_per_window} draws)"
            ),
            Self::NarrowedScopeInBoundsCall {
                draw_byte_length,
                error,
            } => write!(
                f,
                "entropy port contract narrowed-scope member failed in-bounds draw width {draw_byte_length}B: {error}"
            ),
            Self::NarrowedScopeInBoundsReceiptDecode {
                expected_form,
                error,
            } => write!(
                f,
                "entropy port contract narrowed-scope member receipt decode failed for {expected_form}: {error}"
            ),
            Self::NarrowedScopeOutOfScopeAccepted {
                excluded_draw_byte_length,
                allowed_bounds,
                output_forms,
            } => write!(
                f,
                "entropy port contract narrowed-scope member accepted excluded draw width {excluded_draw_byte_length}B outside [{}..={}] producing {}",
                allowed_bounds.min_draw_byte_length(),
                allowed_bounds.max_draw_byte_length(),
                output_forms.random_bytes
            ),
            Self::UnexpectedNarrowedScopeRefusal {
                excluded_draw_byte_length,
                allowed_bounds,
                error,
            } => write!(
                f,
                "entropy port contract narrowed-scope member returned non-conformant refusal at excluded width {excluded_draw_byte_length}B outside [{}..={}]: {error}",
                allowed_bounds.min_draw_byte_length(),
                allowed_bounds.max_draw_byte_length()
            ),
            Self::FaultMemberBoundaryAccepted {
                request_form,
                output_forms,
            } => write!(
                f,
                "entropy port contract fault member unexpectedly accepted boundary check for {request_form} producing {}",
                output_forms.random_bytes
            ),
            Self::UnexpectedFaultMemberBoundaryError {
                request_form,
                error,
            } => write!(
                f,
                "entropy port contract fault member returned non-conformant boundary error for {request_form}: {error}"
            ),
            Self::PreEffectFaultUnexpectedlySucceeded {
                request_form,
                output_forms,
            } => write!(
                f,
                "entropy port contract pre-effect fault member unexpectedly succeeded for {request_form} producing {}",
                output_forms.random_bytes
            ),
            Self::UnexpectedPreEffectFaultError {
                request_form,
                error,
            } => write!(
                f,
                "entropy port contract pre-effect fault member returned non-conformant error for {request_form}: {error}"
            ),
            Self::SampleCounterOverflow => {
                f.write_str("entropy port contract sample or window counter overflowed")
            }
        }
    }
}

impl std::error::Error for EntropyPortContractErrorReturn {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidNarrowedHandleScope(inner)
            | Self::ProbeFixtureEncoding(inner)
            | Self::ActiveMemberReceiptDecode { error: inner, .. }
            | Self::DrawKeyedDigest(inner)
            | Self::NarrowedScopeInBoundsReceiptDecode { error: inner, .. } => Some(inner),
            Self::UnexpectedUnselectedDispatchError { error, .. }
            | Self::ReplayPeerCall { error, .. }
            | Self::ActiveMemberProbeCall { error, .. }
            | Self::NarrowedScopeInBoundsCall { error, .. }
            | Self::UnexpectedNarrowedScopeRefusal { error, .. }
            | Self::UnexpectedFaultMemberBoundaryError { error, .. }
            | Self::UnexpectedPreEffectFaultError { error, .. } => Some(error),
            Self::ProducerContract(inner) => Some(inner),
            Self::ConsumerContract(inner) => Some(inner),
            Self::ChildKeyDerivation(inner) | Self::DrawInputFingerprint(inner) => Some(inner),
            Self::UnexpectedMemoryOnlyCustodyError { error, .. } => Some(error),
            Self::InteriorSampleCountExceedsMaximum { .. }
            | Self::NarrowedScopeDoesNotRestrictDeclaration { .. }
            | Self::MissingNarrowedScopeMember
            | Self::UnexpectedNarrowedScopeMember
            | Self::MissingReplayPeerMember
            | Self::UnexpectedReplayPeerForLiveMode
            | Self::AliasedReplayPeerHandle
            | Self::MissingPreEffectFaultMember
            | Self::UnexpectedFaultMemberWhenOmitted
            | Self::UnselectedDispatchAccepted { .. }
            | Self::ReplayPeerOutputMismatch { .. }
            | Self::MemoryOnlyCustodyUnexpectedlyAdmitted { .. }
            | Self::RepeatedConsecutiveDrawWindow { .. }
            | Self::NarrowedScopeOutOfScopeAccepted { .. }
            | Self::FaultMemberBoundaryAccepted { .. }
            | Self::PreEffectFaultUnexpectedlySucceeded { .. }
            | Self::SampleCounterOverflow => None,
        }
    }
}
