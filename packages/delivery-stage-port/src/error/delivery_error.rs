//! Infallible family-refusal and opaque-member-source constructors, accessors, downcasting, by-value single-use recovery, and production outer equality for [`DeliveryStageError`].

use std::error::Error;

use crate::declaration::DeliveryStageOperationKind;

use super::interface::{
    DeliveryStageCapabilityIdentifier, DeliveryStageDisposition, DeliveryStageRecoveryAction,
    DeliveryStageRefusalDetail, DeliveryStageRefusalKind,
};
use super::interface_error::{
    AlreadyClaimedSingleUseOutputErrorParams, AmbiguousInFlightMemberErrorParams,
    DeliveryStageError, DeliveryStageErrorCause, DeliveryStageErrorState,
    DeliveryStageRecoveredInputForms, DeliveryStageRecoveredInputs,
    EntitlementScopeGrantRefusalErrorParams, KeyPayloadMismatchErrorParams,
    LiveLeaseConflictErrorParams, PreEffectMemberErrorParams, ReceiptFormRefusalErrorParams,
    ReplayedFailureErrorParams, SettledPostEffectMemberErrorParams,
    UnselectedIdentifierErrorParams,
};

fn normalize_unconsumed_inputs(
    unconsumed_inputs: Option<DeliveryStageRecoveredInputs>,
) -> Option<DeliveryStageRecoveredInputs> {
    unconsumed_inputs.filter(|inputs| !inputs.is_empty())
}

impl DeliveryStageError {
    /// Infallibly constructs a `ValueRefusal` error for a receipt form refusal ahead of decode and single-use consumption (`CD-01` to `CD-06`, `XA-04`).
    #[must_use]
    pub fn from_receipt_form_refusal(params: ReceiptFormRefusalErrorParams) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: DeliveryStageDisposition::ValueRefusal,
                operation_kind: params.operation_kind,
                failed_capability: DeliveryStageCapabilityIdentifier::ReceiptAcceptance,
                recovery_action: DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry,
                cause: DeliveryStageErrorCause::RefusalDetail(
                    DeliveryStageRefusalDetail::ReceiptFormRefusal {
                        operation_kind: params.operation_kind,
                        expected_slot: params.expected_slot,
                        rejected_form: params.rejected_form,
                    },
                ),
                unconsumed_inputs: normalize_unconsumed_inputs(params.unconsumed_inputs),
            }),
        }
    }

    /// Infallibly constructs a `ValueRefusal` error refusing holder-assisted grant authorship under an entitlement-scoped credential form (`CD-08`, `XA-04`).
    #[must_use]
    pub fn from_entitlement_scope_grant_refusal(
        params: EntitlementScopeGrantRefusalErrorParams,
    ) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: DeliveryStageDisposition::ValueRefusal,
                operation_kind: DeliveryStageOperationKind::AssetScopeGrant,
                failed_capability: DeliveryStageCapabilityIdentifier::ReceiptAcceptance,
                recovery_action: DeliveryStageRecoveryAction::UseIssuerMintOrAssetScopeSuite,
                cause: DeliveryStageErrorCause::RefusalDetail(
                    DeliveryStageRefusalDetail::HolderAssistedGrantEntitlementScopeRefusal {
                        credential_form: params.credential_form,
                    },
                ),
                unconsumed_inputs: normalize_unconsumed_inputs(params.unconsumed_inputs),
            }),
        }
    }

    /// Infallibly constructs a `PreEffectFailure` error when a requested member identifier is absent from `DeliveryStageCallDeps` (`XA-04`).
    #[must_use]
    pub fn from_unselected_identifier(params: UnselectedIdentifierErrorParams) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: DeliveryStageDisposition::PreEffectFailure,
                operation_kind: params.operation_kind,
                failed_capability: DeliveryStageCapabilityIdentifier::StageDispatch,
                recovery_action: DeliveryStageRecoveryAction::SelectDeclaredStageMember,
                cause: DeliveryStageErrorCause::RefusalDetail(
                    DeliveryStageRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                ),
                unconsumed_inputs: normalize_unconsumed_inputs(params.unconsumed_inputs),
            }),
        }
    }

    /// Infallibly constructs a replayed-failure error carrying strictly data-only [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`] with `unconsumed_inputs: None` (`XA-04`).
    #[must_use]
    pub fn from_replayed_failure(params: ReplayedFailureErrorParams) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: params.disposition.into_disposition(),
                operation_kind: params.operation_kind,
                failed_capability: DeliveryStageCapabilityIdentifier::IdempotencyCustody,
                recovery_action: DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay,
                cause: DeliveryStageErrorCause::RefusalDetail(
                    DeliveryStageRefusalDetail::ReplayedFailure {
                        outcome: params.outcome,
                    },
                ),
                unconsumed_inputs: None,
            }),
        }
    }

    /// Infallibly constructs a `PreEffectFailure` error for an active non-lapsed lease conflict (`XA-04`).
    #[must_use]
    pub fn from_live_lease_conflict(params: LiveLeaseConflictErrorParams) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: DeliveryStageDisposition::PreEffectFailure,
                operation_kind: params.operation_kind,
                failed_capability: DeliveryStageCapabilityIdentifier::IdempotencyCustody,
                recovery_action: DeliveryStageRecoveryAction::RetryAfterLeaseExpiryOrReconcile,
                cause: DeliveryStageErrorCause::RefusalDetail(
                    DeliveryStageRefusalDetail::LiveLeaseConflict,
                ),
                unconsumed_inputs: normalize_unconsumed_inputs(params.unconsumed_inputs),
            }),
        }
    }

    /// Infallibly constructs a `ValueRefusal` error when a reused stage idempotency key carries a mismatched payload fingerprint (`XA-04`).
    #[must_use]
    pub fn from_key_payload_mismatch(params: KeyPayloadMismatchErrorParams) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: DeliveryStageDisposition::ValueRefusal,
                operation_kind: params.operation_kind,
                failed_capability: DeliveryStageCapabilityIdentifier::IdempotencyCustody,
                recovery_action: DeliveryStageRecoveryAction::IssueFreshIdempotencyKey,
                cause: DeliveryStageErrorCause::RefusalDetail(
                    DeliveryStageRefusalDetail::KeyPayloadMismatch,
                ),
                unconsumed_inputs: normalize_unconsumed_inputs(params.unconsumed_inputs),
            }),
        }
    }

    /// Infallibly constructs a `SettledPostEffectFailure` error when a claim-once single-use output slot was already delivered (`CD-06`, `XA-04`).
    #[must_use]
    pub fn from_already_claimed_single_use_output(
        params: AlreadyClaimedSingleUseOutputErrorParams,
    ) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: DeliveryStageDisposition::SettledPostEffectFailure,
                operation_kind: params.operation_kind,
                failed_capability: DeliveryStageCapabilityIdentifier::IdempotencyCustody,
                recovery_action: DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay,
                cause: DeliveryStageErrorCause::RefusalDetail(
                    DeliveryStageRefusalDetail::AlreadyClaimedSingleUseOutput {
                        output_slot: params.output_slot,
                    },
                ),
                unconsumed_inputs: None,
            }),
        }
    }

    /// Infallibly wraps a uniquely owned opaque concrete member error on a pre-effect disposition, returning normalized unconsumed single-use inputs by move (`CD-01` to `CD-06`, `XA-04`).
    #[must_use]
    pub fn from_pre_effect_member_source(params: PreEffectMemberErrorParams) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: params.disposition.into_disposition(),
                operation_kind: params.operation_kind,
                failed_capability: params.failed_capability,
                recovery_action: params.recovery_action,
                cause: DeliveryStageErrorCause::MemberSource(params.source),
                unconsumed_inputs: normalize_unconsumed_inputs(params.unconsumed_inputs),
            }),
        }
    }

    /// Infallibly wraps a uniquely owned opaque concrete member error observed after an irreversible delivery effect settled, with `unconsumed_inputs: None` (`CD-01` to `CD-06`, `XA-04`).
    #[must_use]
    pub fn from_settled_post_effect_member_source(
        params: SettledPostEffectMemberErrorParams,
    ) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: DeliveryStageDisposition::SettledPostEffectFailure,
                operation_kind: params.operation_kind,
                failed_capability: params.failed_capability,
                recovery_action: params.recovery_action,
                cause: DeliveryStageErrorCause::MemberSource(params.source),
                unconsumed_inputs: None,
            }),
        }
    }

    /// Infallibly wraps a uniquely owned opaque concrete member error raised while an irreversible delivery effect is in flight under lease custody, fixing `ReconcileInFlightLease` and `unconsumed_inputs: None` (`CD-01` to `CD-06`, `XA-04`).
    #[must_use]
    pub fn from_ambiguous_in_flight_member_source(
        params: AmbiguousInFlightMemberErrorParams,
    ) -> Self {
        Self {
            state: Box::new(DeliveryStageErrorState {
                disposition: DeliveryStageDisposition::AmbiguousInFlightFailure,
                operation_kind: params.operation_kind,
                failed_capability: params.failed_capability,
                recovery_action: DeliveryStageRecoveryAction::ReconcileInFlightLease,
                cause: DeliveryStageErrorCause::MemberSource(params.source),
                unconsumed_inputs: None,
            }),
        }
    }

    /// Returns this error's concrete-independent [`DeliveryStageDisposition`].
    #[must_use]
    pub fn disposition(&self) -> DeliveryStageDisposition {
        self.state.disposition
    }

    /// Returns the [`DeliveryStageOperationKind`] that failed.
    #[must_use]
    pub fn operation_kind(&self) -> DeliveryStageOperationKind {
        self.state.operation_kind
    }

    /// Returns the closed `XA-04` [`DeliveryStageCapabilityIdentifier`] naming the failed capability.
    #[must_use]
    pub fn failed_capability(&self) -> DeliveryStageCapabilityIdentifier {
        self.state.failed_capability
    }

    /// Returns the closed `XA-04` [`DeliveryStageRecoveryAction`] naming the safe recovery step.
    #[must_use]
    pub fn recovery_action(&self) -> DeliveryStageRecoveryAction {
        self.state.recovery_action
    }

    /// Borrows the family-level [`DeliveryStageRefusalDetail`], or `None` for an opaque member source.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&DeliveryStageRefusalDetail> {
        match &self.state.cause {
            DeliveryStageErrorCause::RefusalDetail(detail) => Some(detail),
            DeliveryStageErrorCause::MemberSource(_) => None,
        }
    }

    /// Projects the parameterless [`DeliveryStageRefusalKind`], or `None` for an opaque member source.
    #[must_use]
    pub fn refusal_kind(&self) -> Option<DeliveryStageRefusalKind> {
        match &self.state.cause {
            DeliveryStageErrorCause::RefusalDetail(detail) => Some(detail.kind()),
            DeliveryStageErrorCause::MemberSource(_) => None,
        }
    }

    /// Borrows the uniquely owned opaque concrete member error source, or `None` for a family-level refusal detail.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.state.cause {
            DeliveryStageErrorCause::MemberSource(source) => Some(source.as_ref()),
            DeliveryStageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Attempts a non-consuming downcast by exact concrete error type `E` onto the carried opaque member source.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.state.cause {
            DeliveryStageErrorCause::MemberSource(source) => {
                let err: &(dyn Error + 'static) = source.as_ref();
                err.downcast_ref::<E>()
            }
            DeliveryStageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Returns `true` exclusively when non-empty unconsumed single-use inputs are attached to `self`.
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        self.state.unconsumed_inputs.is_some()
    }

    /// Projects secret-free [`DeliveryStageRecoveredInputForms`] when unconsumed single-use inputs are attached.
    #[must_use]
    pub fn recovered_input_forms(&self) -> Option<DeliveryStageRecoveredInputForms> {
        self.state
            .unconsumed_inputs
            .as_ref()
            .map(DeliveryStageRecoveredInputs::form_descriptors)
    }

    /// Consumes `self` and moves any attached unconsumed [`DeliveryStageRecoveredInputs`] back to the caller.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> Option<DeliveryStageRecoveredInputs> {
        self.state.unconsumed_inputs
    }
}

impl PartialEq for DeliveryStageError {
    fn eq(&self, other: &Self) -> bool {
        let causes_equal = match (&self.state.cause, &other.state.cause) {
            (
                DeliveryStageErrorCause::RefusalDetail(left),
                DeliveryStageErrorCause::RefusalDetail(right),
            ) => left == right,
            (
                DeliveryStageErrorCause::MemberSource(_),
                DeliveryStageErrorCause::MemberSource(_),
            ) => true,
            (
                DeliveryStageErrorCause::RefusalDetail(_),
                DeliveryStageErrorCause::MemberSource(_),
            )
            | (
                DeliveryStageErrorCause::MemberSource(_),
                DeliveryStageErrorCause::RefusalDetail(_),
            ) => false,
        };
        self.state.disposition == other.state.disposition
            && self.state.operation_kind == other.state.operation_kind
            && self.state.failed_capability == other.state.failed_capability
            && self.state.recovery_action == other.state.recovery_action
            && causes_equal
            && self.recovered_input_forms() == other.recovered_input_forms()
    }
}

impl Eq for DeliveryStageError {}
