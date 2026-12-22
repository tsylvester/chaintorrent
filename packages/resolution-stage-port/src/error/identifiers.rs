//! Closed identifier `ALL` slices, boundary spelling and wire-code admissions, single-use disposition gating, safe recovery guidance, and narrowed domain-rejection widening/narrowing for [`super`].

use super::interface::{
    ResolutionFailedCapability, ResolutionFailedCapabilityAdmissionReturn,
    ResolutionRecoveryAction, ResolutionRecoveryActionAdmissionReturn, ResolutionStageDisposition,
    ResolutionStageDispositionAdmissionReturn, ResolutionStageErrorDomain,
    ResolutionStageErrorDomainAdmissionReturn, ResolutionStageErrorValidationError,
    ResolutionStageRefusalDetailKind, ResolutionStageRefusalDetailKindAdmissionReturn,
};

macro_rules! impl_closed_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending `Ord` and nonzero `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the canonical lowercase snake-case spelling for this closed variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Returns the distinct nonzero wire code for this closed variant (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary spelling into the closed identifier or fails closed with a typed domain error.
            pub fn try_from_name(name: &str) -> $ret {
                for variant in Self::ALL {
                    if variant.name() == name {
                        return Ok(variant);
                    }
                }
                Err(ResolutionStageErrorValidationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Admits a nonzero boundary wire code into the closed identifier or fails closed with a typed domain error.
            pub const fn try_from_wire_code(wire_code: u8) -> $ret {
                match wire_code {
                    $( $code => Ok(Self::$variant), )+
                    other => Err(ResolutionStageErrorValidationError::UnknownWireCode {
                        domain: $domain,
                        wire_code: other,
                    }),
                }
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ResolutionStageErrorValidationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ResolutionStageErrorValidationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_identifier!(
    ResolutionStageErrorDomain,
    ResolutionStageErrorDomainAdmissionReturn,
    ResolutionStageErrorDomain::Domain,
    9,
    [
        (Domain, "domain", 1_u8),
        (Disposition, "disposition", 2_u8),
        (FailedCapability, "failed_capability", 3_u8),
        (RecoveryAction, "recovery_action", 4_u8),
        (RefusalDetailKind, "refusal_detail_kind", 5_u8),
        (CiphertextSource, "ciphertext_source", 6_u8),
        (DefaultHedgedOperation, "default_hedged_operation", 7_u8),
        (GrantRequestRefusal, "grant_request_refusal", 8_u8),
        (UnreadyProbeStatus, "unready_probe_status", 9_u8),
    ]
);

impl_closed_identifier!(
    ResolutionStageDisposition,
    ResolutionStageDispositionAdmissionReturn,
    ResolutionStageErrorDomain::Disposition,
    4,
    [
        (ValueRefusal, "value_refusal", 1_u8),
        (PreEffectFailure, "pre_effect_failure", 2_u8),
        (
            SettledPostEffectFailure,
            "settled_post_effect_failure",
            3_u8
        ),
        (
            AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            4_u8
        ),
    ]
);

impl ResolutionStageDisposition {
    /// Returns `true` solely on `ValueRefusal` and `PreEffectFailure` so unconsumed single-use inputs return by move only before any irreversible effect enters in-flight custody or settles (`XA-04`).
    #[must_use]
    pub const fn permits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl_closed_identifier!(
    ResolutionFailedCapability,
    ResolutionFailedCapabilityAdmissionReturn,
    ResolutionStageErrorDomain::FailedCapability,
    11,
    [
        (FamilyDispatch, "family_dispatch", 1_u8),
        (ReceiptValidation, "receipt_validation", 2_u8),
        (PlaintextCasLookup, "plaintext_cas_lookup", 3_u8),
        (CiphertextAuthorization, "ciphertext_authorization", 4_u8),
        (HedgedSourceResolution, "hedged_source_resolution", 5_u8),
        (UpstreamIngestServe, "upstream_ingest_serve", 6_u8),
        (OutagePackumentSynthesis, "outage_packument_synthesis", 7_u8),
        (GrantRequestBatching, "grant_request_batching", 8_u8),
        (SetMatchPrefetch, "set_match_prefetch", 9_u8),
        (IndependenceHealthProbe, "independence_health_probe", 10_u8),
        (CacheOnlyIsolation, "cache_only_isolation", 11_u8),
    ]
);

impl_closed_identifier!(
    ResolutionRecoveryAction,
    ResolutionRecoveryActionAdmissionReturn,
    ResolutionStageErrorDomain::RecoveryAction,
    13,
    [
        (
            AlignPlanDeclarationAndRetry,
            "align_plan_declaration_and_retry",
            1_u8
        ),
        (
            KeepRequestPendingAndAwaitAcquisition,
            "keep_request_pending_and_await_acquisition",
            2_u8
        ),
        (
            VerifyPlaintextCasLocally,
            "verify_plaintext_cas_locally",
            3_u8
        ),
        (
            CompleteAuthenticatedDecryptionWorkflow,
            "complete_authenticated_decryption_workflow",
            4_u8
        ),
        (
            ServeVerifiedUpstreamWithoutBlocking,
            "serve_verified_upstream_without_blocking",
            5_u8
        ),
        (
            SupplyClientIntegrityEvidenceForAlias,
            "supply_client_integrity_evidence_for_alias",
            6_u8
        ),
        (
            WaitForKeyRegistrationOrChainAvailability,
            "wait_for_key_registration_or_chain_availability",
            7_u8
        ),
        (
            ConfirmPricedEntitlementExplicitly,
            "confirm_priced_entitlement_explicitly",
            8_u8
        ),
        (
            RefetchMatchingParameterSetDeployment,
            "refetch_matching_parameter_set_deployment",
            9_u8
        ),
        (
            RespectPrefetchLimitsAndRetryLater,
            "respect_prefetch_limits_and_retry_later",
            10_u8
        ),
        (
            RestoreEndpointHealthOrSwitchMode,
            "restore_endpoint_health_or_switch_mode",
            11_u8
        ),
        (
            ReconcileLeaseFencedResolutionEffect,
            "reconcile_lease_fenced_resolution_effect",
            12_u8
        ),
        (
            InspectMemberDiagnosticsAndEscalate,
            "inspect_member_diagnostics_and_escalate",
            13_u8
        ),
    ]
);

impl ResolutionRecoveryAction {
    /// Emits concrete-independent, secret-free, actionable safe recovery guidance that never suggests weakening integrity verification, decryption authorization, `SET_MATCH`, or `SI-20` isolation (`XA-04`).
    #[must_use]
    pub const fn guidance_message(self) -> &'static str {
        match self {
            Self::AlignPlanDeclarationAndRetry => {
                "Align plan parameters, operating mode, and member declarations with admitted compatibility forms, then retry."
            }
            Self::KeepRequestPendingAndAwaitAcquisition => {
                "Keep the package request pending while bounded grant acquisition runs in the background, then retry once an authorized source completes."
            }
            Self::VerifyPlaintextCasLocally => {
                "Verify the local plaintext CAS entry against its CtMerkle512Root locally and repair corrupted cache state without introducing remote traffic on CAS hits."
            }
            Self::CompleteAuthenticatedDecryptionWorkflow => {
                "Complete the authenticated decryption authorization workflow and obtain a verified credential before serving ciphertext."
            }
            Self::ServeVerifiedUpstreamWithoutBlocking => {
                "Serve integrity-verified upstream ingest bytes directly without blocking the request path on background chain or prefetch tasks."
            }
            Self::SupplyClientIntegrityEvidenceForAlias => {
                "Supply client-side signed statement or tarball integrity evidence to disambiguate the competing outage alias roots before retrying."
            }
            Self::WaitForKeyRegistrationOrChainAvailability => {
                "Wait for identity and envelope key PoP registration or chain and relayer availability to recover, then retry the queued grant request batch."
            }
            Self::ConfirmPricedEntitlementExplicitly => {
                "Confirm acquisition of the priced entitlement through an explicit user transaction workflow rather than automatic free-path batching."
            }
            Self::RefetchMatchingParameterSetDeployment => {
                "Refetch the ciphertext and sidecar for a deployment whose parameter set matches the granted parameter set to satisfy SET_MATCH."
            }
            Self::RespectPrefetchLimitsAndRetryLater => {
                "Respect configured bandwidth, metered-network, battery, quota, and consent limits and reschedule background prefetch when constraints clear."
            }
            Self::RestoreEndpointHealthOrSwitchMode => {
                "Restore active end-to-end readiness of the unready endpoint or explicitly select an operating mode admitting the requested operation."
            }
            Self::ReconcileLeaseFencedResolutionEffect => {
                "Reconcile the lease-fenced resolution effect via the idempotency store before initiating another write-path attempt."
            }
            Self::InspectMemberDiagnosticsAndEscalate => {
                "Inspect the opaque member diagnostic source through the appropriate observability channel and escalate to operations."
            }
        }
    }
}

impl_closed_identifier!(
    ResolutionStageRefusalDetailKind,
    ResolutionStageRefusalDetailKindAdmissionReturn,
    ResolutionStageErrorDomain::RefusalDetailKind,
    21,
    [
        (ReceiptFormRefusal, "receipt_form_refusal", 1_u8),
        (UnselectedIdentifier, "unselected_identifier", 2_u8),
        (ReplayedFailure, "replayed_failure", 3_u8),
        (LiveLeaseConflict, "live_lease_conflict", 4_u8),
        (KeyPayloadMismatch, "key_payload_mismatch", 5_u8),
        (
            AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
            6_u8
        ),
        (
            CrossSlotRelationViolation,
            "cross_slot_relation_violation",
            7_u8
        ),
        (AllSourcesExhausted, "all_sources_exhausted", 8_u8),
        (SourceOrderViolation, "source_order_violation", 9_u8),
        (
            PlaintextCasIsolationViolation,
            "plaintext_cas_isolation_violation",
            10_u8
        ),
        (
            PlaintextIntegrityMismatch,
            "plaintext_integrity_mismatch",
            11_u8
        ),
        (
            CiphertextAuthorizationRequired,
            "ciphertext_authorization_required",
            12_u8
        ),
        (
            UpstreamServeBlockedByBackgroundWork,
            "upstream_serve_blocked_by_background_work",
            13_u8
        ),
        (
            CompetingAliasRootsUnresolved,
            "competing_alias_roots_unresolved",
            14_u8
        ),
        (
            GrantRequestAssetRefused,
            "grant_request_asset_refused",
            15_u8
        ),
        (
            DeadDeploymentRootDetected,
            "dead_deployment_root_detected",
            16_u8
        ),
        (
            PrefetchDeferredByConstraint,
            "prefetch_deferred_by_constraint",
            17_u8
        ),
        (
            SetMatchDeploymentMismatch,
            "set_match_deployment_mismatch",
            18_u8
        ),
        (
            IndependenceEvaluationIncomplete,
            "independence_evaluation_incomplete",
            19_u8
        ),
        (
            HealthProbeComponentUnready,
            "health_probe_component_unready",
            20_u8
        ),
        (CacheOnlyModeViolation, "cache_only_mode_violation", 21_u8),
    ]
);

pub(super) use impl_closed_identifier;
