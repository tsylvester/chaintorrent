//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::FirstFinderStageCompositionRefusal`].

use std::fmt::{Display, Formatter, Result as FmtResult};

use super::interface::FirstFinderStageCompositionRefusal;

impl Display for FirstFinderStageCompositionRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::MissingCollaboratorSelections { missing } => {
                write!(
                    formatter,
                    "missing required inner family collaborator selections: ["
                )?;
                for (index, selection) in missing.iter().enumerate() {
                    if index > 0 {
                        write!(formatter, ", ")?;
                    }
                    write!(formatter, "{}", selection.name())?;
                }
                write!(formatter, "]")
            }
            Self::OriginNotAdmitted { origin } => write!(
                formatter,
                "bootstrap trigger origin '{}' is not admitted by member declaration",
                origin.name()
            ),
            Self::BootstrapOriginConflict {
                plan_origin,
                slot_origin,
            } => write!(
                formatter,
                "deployment bootstrap origin '{}' conflicts with plan origin '{}'",
                slot_origin.name(),
                plan_origin.name()
            ),
            Self::SlotFormNotAccepted {
                slot_kind,
                actual_form,
            } => write!(
                formatter,
                "input slot '{}' form {actual_form:?} is not accepted by member declaration",
                slot_kind.name()
            ),
            Self::ContentByteLimitPolicyExceeded {
                effective_policy,
                actual_policy,
            } => write!(
                formatter,
                "content byte-limit policy {actual_policy:?} widens beyond effective policy {effective_policy:?}"
            ),
            Self::StreamingFrameLimitOutOfRange {
                declared_max_slice_bytes,
                declared_max_frame_bytes,
                actual_slice_bytes,
                actual_frame_bytes,
            } => write!(
                formatter,
                "streaming slice/frame limits (slice={actual_slice_bytes}, frame={actual_frame_bytes}) exceed allowed ceilings (slice<={declared_max_slice_bytes}, frame<={declared_max_frame_bytes})"
            ),
            Self::CompatibilityStatementConflict {
                plan_statement_form,
                bootstrap_statement_form,
            } => write!(
                formatter,
                "deployment bootstrap compatibility statement '{}' conflicts with plan statement '{}'",
                bootstrap_statement_form.name(),
                plan_statement_form.name()
            ),
            Self::CredentialStatementIncompatibility {
                plan_statement_form,
                credential_form,
                derived_statement_form,
            } => write!(
                formatter,
                "escrow credential form '{}' derives compatibility statement '{}' incompatible with plan statement '{}'",
                credential_form.name(),
                derived_statement_form.name(),
                plan_statement_form.name()
            ),
            Self::ChainFormsCapabilityRefusal {
                chain_forms,
                capability_choice,
            } => write!(
                formatter,
                "settlement chain-forms profile '{}' refuses algebraic capability choice '{}'",
                chain_forms.name(),
                capability_choice.name()
            ),
            Self::BootstrapCommitmentSchemeConflict {
                plan_scheme_id,
                slot_scheme_id,
            } => write!(
                formatter,
                "deployment bootstrap commitment scheme '{}' conflicts with plan scheme '{}'",
                slot_scheme_id.name(),
                plan_scheme_id.name()
            ),
            Self::LocatorCommitmentSchemeConflict {
                plan_scheme_id,
                locator_scheme_id,
            } => write!(
                formatter,
                "registration swarm locator commitment scheme '{}' conflicts with plan scheme '{}'",
                locator_scheme_id.name(),
                plan_scheme_id.name()
            ),
            Self::CounterLayoutConflict {
                slot_kind,
                plan_layout,
                slot_layout,
            } => write!(
                formatter,
                "input slot '{}' counter layout '{}' conflicts with plan counter layout '{}'",
                slot_kind.name(),
                slot_layout.name(),
                plan_layout.name()
            ),
            Self::SidecarWrapSuiteConflict {
                plan_wrap_suite,
                slot_wrap_suite,
            } => write!(
                formatter,
                "escrow sidecar wrap suite '{}' conflicts with plan wrap suite '{}'",
                slot_wrap_suite.name(),
                plan_wrap_suite.name()
            ),
            Self::SignedIntentFormConflict {
                plan_intent_form,
                slot_intent_form,
            } => write!(
                formatter,
                "registration signed-intent form '{}' conflicts with plan signed-intent form '{}'",
                slot_intent_form.name(),
                plan_intent_form.name()
            ),
            Self::EntitlementFormConflict {
                expected_entitlement_form,
                actual_entitlement_form,
            } => write!(
                formatter,
                "registration entitlement form '{}' conflicts with expected chain entitlement form '{}'",
                actual_entitlement_form.name(),
                expected_entitlement_form.name()
            ),
            Self::SettlementTierBelowMinimum {
                plan_minimum_tier,
                slot_tier,
            } => write!(
                formatter,
                "registration settlement tier '{}' does not satisfy plan minimum tier '{}'",
                slot_tier.name(),
                plan_minimum_tier.name()
            ),
            Self::UnsupportedCrashRepetitionPolicy { actual_policy } => write!(
                formatter,
                "crash-repetition policy '{}' is unsupported for multi-phase First Finder bootstrap",
                actual_policy.name()
            ),
            Self::IncompleteCompensableWiring {
                finalizer_wired,
                compensation_wired,
            } => write!(
                formatter,
                "incomplete compensable phase wiring: finalizer_wired={finalizer_wired}, compensation_wired={compensation_wired}"
            ),
            Self::MissingLeaseFencedReconciliation => write!(
                formatter,
                "post-registration resumable phases require wired lease-fenced reconciliation"
            ),
            Self::UpstreamNonCompensableStage => write!(
                formatter,
                "non-compensable irreversible upstream stage cannot precede a refusal-capable First Finder stage"
            ),
            Self::DownstreamRefusalAfterTerminal => write!(
                formatter,
                "refusal-capable downstream stage cannot follow the terminal EscrowRaceRegistration commit point"
            ),
            Self::ComputedOutputNotDeclared { computed_form } => write!(
                formatter,
                "computed output form {computed_form:?} is not declared in member emitted_output_forms"
            ),
        }
    }
}

impl std::error::Error for FirstFinderStageCompositionRefusal {}
