//! Validated [`SubmissionMemberDeclaration`] capability checks and `XA-11` TLS 1.3 profile admission (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptor, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorReceiptParams,
};

use super::identifier_policies::is_action_sponsorable_on_free_path;
use super::interface::{
    MAX_SPONSOR_UNITS, MIN_SPONSOR_UNITS, QuotaAllowanceFormDescriptor,
    SUBMISSION_RECEIPT_FIELD_INHERITANCE, SponsorshipEnvelopeFormDescriptor,
    SubmissionCrashRepetitionPolicy, SubmissionDeclarationError, SubmissionDeclarationSetKind,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclaration, SubmissionMemberDeclarationConstructorParams,
    SubmissionMemberDeclarationTryNewReturn, SubmissionOperationKind,
    SubmissionOutputFieldInheritance, SubmissionPaymentClassForm, TlsProfileAdmissionReturn,
};

fn require_non_empty<T>(
    set: &BTreeSet<T>,
    set_kind: SubmissionDeclarationSetKind,
) -> Result<(), SubmissionDeclarationError> {
    if set.is_empty() {
        return Err(SubmissionDeclarationError::EmptyDeclarationSet { set_kind });
    }
    Ok(())
}

fn validate_member_funding_and_sponsorship(
    params: &SubmissionMemberDeclarationConstructorParams,
    first_namespace: Caip2ChainNamespace,
) -> Result<(), SubmissionDeclarationError> {
    match params.funding_mode {
        SubmissionFundingMode::SelfFunded => {
            if !params.accepted_sponsorship_envelope_forms.is_empty()
                || !params.accepted_quota_allowance_forms.is_empty()
                || params.max_sponsor_units != 0
            {
                return Err(SubmissionDeclarationError::SelfFundedForbidsSponsorship);
            }
        }
        SubmissionFundingMode::Sponsored => {
            for &payment_class in &params.accepted_payment_classes {
                if payment_class.is_nonzero_paid() {
                    return Err(SubmissionDeclarationError::NonzeroPaidRequiresSelfFunded {
                        funding_mode: params.funding_mode,
                        payment_class,
                    });
                }
            }
            for &action_kind in &params.accepted_actions {
                if !is_action_sponsorable_on_free_path(action_kind) {
                    return Err(SubmissionDeclarationError::UnsponsorableActionRefused {
                        action_kind,
                    });
                }
            }
            if !(MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS).contains(&params.max_sponsor_units) {
                return Err(SubmissionDeclarationError::SponsorUnitsOutOfBounds {
                    actual_units: params.max_sponsor_units,
                    min_units: MIN_SPONSOR_UNITS,
                    max_units: MAX_SPONSOR_UNITS,
                });
            }
            if params.accepted_sponsorship_envelope_forms.is_empty()
                && params.accepted_quota_allowance_forms.is_empty()
            {
                return Err(SubmissionDeclarationError::SponsoredPlanRequiresMechanism);
            }
            for &sponsorship_form in &params.accepted_sponsorship_envelope_forms {
                let actual_namespace = sponsorship_form.caip2_namespace();
                if !params.accepted_chain_namespaces.contains(&actual_namespace) {
                    return Err(SubmissionDeclarationError::SponsorshipNamespaceMismatch {
                        expected_namespace: first_namespace,
                        actual_namespace,
                    });
                }
            }
        }
    }
    Ok(())
}

fn validate_member_finality_and_hooks(
    params: &SubmissionMemberDeclarationConstructorParams,
) -> Result<(), SubmissionDeclarationError> {
    match params.finality_mode {
        SubmissionFinalityMode::Compensable => {
            if !params.performs_irreversible_effect
                || !params
                    .supported_operations
                    .contains(&SubmissionOperationKind::SubmitIntent)
                || !params
                    .supported_operations
                    .contains(&SubmissionOperationKind::CompensateProvisional)
                || !params
                    .supported_operations
                    .contains(&SubmissionOperationKind::FinalizeProvisional)
            {
                return Err(SubmissionDeclarationError::InvalidIrreversibleOperationSet);
            }
            if !params.supports_idempotent_finalizer || !params.supports_idempotent_compensation {
                return Err(SubmissionDeclarationError::MissingCompensableHooks);
            }
        }
        SubmissionFinalityMode::Terminal => {
            if !params.performs_irreversible_effect
                || !params
                    .supported_operations
                    .contains(&SubmissionOperationKind::SubmitIntent)
            {
                return Err(SubmissionDeclarationError::InvalidIrreversibleOperationSet);
            }
            for &op in &params.supported_operations {
                match op {
                    SubmissionOperationKind::SubmitIntent
                    | SubmissionOperationKind::QueryReceipt => {}
                    SubmissionOperationKind::CompensateProvisional
                    | SubmissionOperationKind::FinalizeProvisional => {
                        return Err(SubmissionDeclarationError::OperationFinalityMismatch {
                            operation_kind: op,
                            finality_mode: params.finality_mode,
                        });
                    }
                }
            }
            if params.supports_idempotent_finalizer || params.supports_idempotent_compensation {
                return Err(SubmissionDeclarationError::UnexpectedCompensableHooks {
                    finality_mode: params.finality_mode,
                });
            }
        }
        SubmissionFinalityMode::Resumable => {
            if params.performs_irreversible_effect {
                return Err(SubmissionDeclarationError::InvalidIrreversibleOperationSet);
            }
            for &op in &params.supported_operations {
                match op {
                    SubmissionOperationKind::QueryReceipt => {}
                    SubmissionOperationKind::SubmitIntent
                    | SubmissionOperationKind::CompensateProvisional
                    | SubmissionOperationKind::FinalizeProvisional => {
                        return Err(SubmissionDeclarationError::OperationFinalityMismatch {
                            operation_kind: op,
                            finality_mode: params.finality_mode,
                        });
                    }
                }
            }
            if params.supports_idempotent_finalizer || params.supports_idempotent_compensation {
                return Err(SubmissionDeclarationError::UnexpectedCompensableHooks {
                    finality_mode: params.finality_mode,
                });
            }
        }
    }
    if params.refusal_can_follow_own_effect
        && (!params.can_raise_post_admission_refusal
            || !params.finality_mode.permits_refusal_after_own_effect())
    {
        return Err(SubmissionDeclarationError::InvalidPostEffectRefusalDeclaration);
    }
    let expected_policy = params.finality_mode.default_crash_repetition_policy();
    if params.crash_repetition_policy != expected_policy {
        return Err(SubmissionDeclarationError::CrashRepetitionPolicyMismatch {
            expected_policy,
            actual_policy: params.crash_repetition_policy,
        });
    }
    Ok(())
}

impl SubmissionMemberDeclaration {
    /// Validates every submission-member declaration invariant over `funding_mode` and declared sets without branching on [`SubmissionIdentifier`].
    pub fn try_new(
        params: SubmissionMemberDeclarationConstructorParams,
    ) -> SubmissionMemberDeclarationTryNewReturn {
        require_non_empty(
            &params.accepted_chain_namespaces,
            SubmissionDeclarationSetKind::ChainNamespaces,
        )?;
        require_non_empty(
            &params.accepted_signed_intent_forms,
            SubmissionDeclarationSetKind::SignedIntentForms,
        )?;
        require_non_empty(
            &params.accepted_tls_profile_forms,
            SubmissionDeclarationSetKind::TlsProfileForms,
        )?;
        require_non_empty(
            &params.accepted_payment_classes,
            SubmissionDeclarationSetKind::PaymentClasses,
        )?;
        require_non_empty(
            &params.accepted_actions,
            SubmissionDeclarationSetKind::AcceptedActions,
        )?;
        require_non_empty(
            &params.supported_operations,
            SubmissionDeclarationSetKind::SupportedOperations,
        )?;
        require_non_empty(
            &params.supported_confirmation_tiers,
            SubmissionDeclarationSetKind::ConfirmationTiers,
        )?;
        require_non_empty(
            &params.emitted_outcome_record_versions,
            SubmissionDeclarationSetKind::OutcomeRecordVersions,
        )?;
        let Some(&first_namespace) = params.accepted_chain_namespaces.first() else {
            return Err(SubmissionDeclarationError::EmptyDeclarationSet {
                set_kind: SubmissionDeclarationSetKind::ChainNamespaces,
            });
        };
        for &intent_form in &params.accepted_signed_intent_forms {
            let actual_namespace = intent_form.caip2_namespace();
            if !params.accepted_chain_namespaces.contains(&actual_namespace) {
                return Err(SubmissionDeclarationError::SignedIntentNamespaceMismatch {
                    expected_namespace: first_namespace,
                    actual_namespace,
                });
            }
        }
        validate_member_funding_and_sponsorship(&params, first_namespace)?;
        if params.replay_keying_mode != ReplayKeyingModeIdentifier::IntentCounter {
            return Err(SubmissionDeclarationError::InvalidReplayKeyingMode {
                actual_mode: params.replay_keying_mode,
            });
        }
        if !params.requires_zero_rtt_disabled {
            return Err(SubmissionDeclarationError::ZeroRttMustBeDisabled);
        }
        if !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES)
            .contains(&params.max_call_payload_bytes)
        {
            return Err(SubmissionDeclarationError::CallPayloadBoundOutOfBounds {
                actual_bytes: params.max_call_payload_bytes,
                min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
            });
        }
        if params.has_fixed_inner_family_selections {
            return Err(SubmissionDeclarationError::UnexpectedInnerFamilySelection);
        }
        validate_member_finality_and_hooks(&params)?;
        for entry in SUBMISSION_RECEIPT_FIELD_INHERITANCE {
            if !params.output_field_inheritance.contains(&entry) {
                return Err(
                    SubmissionDeclarationError::IncompleteOutputFieldInheritance {
                        missing_property: entry.output_property,
                    },
                );
            }
        }
        Ok(Self {
            identifier: params.identifier,
            funding_mode: params.funding_mode,
            accepted_chain_namespaces: params.accepted_chain_namespaces,
            accepted_signed_intent_forms: params.accepted_signed_intent_forms,
            accepted_tls_profile_forms: params.accepted_tls_profile_forms,
            accepted_sponsorship_envelope_forms: params.accepted_sponsorship_envelope_forms,
            accepted_quota_allowance_forms: params.accepted_quota_allowance_forms,
            accepted_payment_classes: params.accepted_payment_classes,
            accepted_actions: params.accepted_actions,
            supported_operations: params.supported_operations,
            supported_confirmation_tiers: params.supported_confirmation_tiers,
            emitted_outcome_record_versions: params.emitted_outcome_record_versions,
            output_field_inheritance: params.output_field_inheritance,
            replay_keying_mode: params.replay_keying_mode,
            requires_zero_rtt_disabled: params.requires_zero_rtt_disabled,
            max_call_payload_bytes: params.max_call_payload_bytes,
            max_sponsor_units: params.max_sponsor_units,
            has_fixed_inner_family_selections: params.has_fixed_inner_family_selections,
            performs_irreversible_effect: params.performs_irreversible_effect,
            finality_mode: params.finality_mode,
            supports_idempotent_finalizer: params.supports_idempotent_finalizer,
            supports_idempotent_compensation: params.supports_idempotent_compensation,
            crash_repetition_policy: params.crash_repetition_policy,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Verifies `accepted_tls_profile_forms` membership and delegates full `XA-11` TLS 1.3 conformance to [`TlsProfileDescriptor::decode_receipt`].
    pub fn admits_tls_profile(&self, profile: &TlsProfileDescriptor) -> TlsProfileAdmissionReturn {
        let actual_form = profile.form_descriptor();
        if !self.accepted_tls_profile_forms.contains(&actual_form) {
            return Err(SubmissionDeclarationError::TlsProfileFormNotAccepted { actual_form });
        }
        profile
            .decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: actual_form,
            })
            .map_err(SubmissionDeclarationError::KeyCommitment)
    }

    /// Returns the owning [`SubmissionIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> SubmissionIdentifier {
        self.identifier
    }

    /// Returns the declared [`SubmissionFundingMode`].
    #[must_use]
    pub const fn funding_mode(&self) -> SubmissionFundingMode {
        self.funding_mode
    }

    /// Borrows the accepted `CAIP-2` chain namespaces set.
    #[must_use]
    pub const fn accepted_chain_namespaces(&self) -> &BTreeSet<Caip2ChainNamespace> {
        &self.accepted_chain_namespaces
    }

    /// Borrows the accepted signed-intent form descriptors set.
    #[must_use]
    pub const fn accepted_signed_intent_forms(&self) -> &BTreeSet<SignedIntentFormDescriptor> {
        &self.accepted_signed_intent_forms
    }

    /// Borrows the accepted `XA-11` TLS 1.3 profile form descriptors set.
    #[must_use]
    pub const fn accepted_tls_profile_forms(
        &self,
    ) -> &BTreeSet<TlsProfileDescriptorFormDescriptor> {
        &self.accepted_tls_profile_forms
    }

    /// Borrows the accepted sponsorship envelope form descriptors set.
    #[must_use]
    pub const fn accepted_sponsorship_envelope_forms(
        &self,
    ) -> &BTreeSet<SponsorshipEnvelopeFormDescriptor> {
        &self.accepted_sponsorship_envelope_forms
    }

    /// Borrows the accepted quota allowance form descriptors set.
    #[must_use]
    pub const fn accepted_quota_allowance_forms(&self) -> &BTreeSet<QuotaAllowanceFormDescriptor> {
        &self.accepted_quota_allowance_forms
    }

    /// Borrows the accepted payment class forms set.
    #[must_use]
    pub const fn accepted_payment_classes(&self) -> &BTreeSet<SubmissionPaymentClassForm> {
        &self.accepted_payment_classes
    }

    /// Borrows the accepted signed-intent action kinds set.
    #[must_use]
    pub const fn accepted_actions(&self) -> &BTreeSet<IntentActionKind> {
        &self.accepted_actions
    }

    /// Borrows the supported submission operations set.
    #[must_use]
    pub const fn supported_operations(&self) -> &BTreeSet<SubmissionOperationKind> {
        &self.supported_operations
    }

    /// Borrows the supported settlement confirmation tiers set.
    #[must_use]
    pub const fn supported_confirmation_tiers(&self) -> &BTreeSet<SettlementTierIdentifier> {
        &self.supported_confirmation_tiers
    }

    /// Borrows the emitted durable settlement outcome-record versions set.
    #[must_use]
    pub const fn emitted_outcome_record_versions(
        &self,
    ) -> &BTreeSet<SettlementOutcomeRecordVersion> {
        &self.emitted_outcome_record_versions
    }

    /// Borrows the declared output-field inheritance bindings set.
    #[must_use]
    pub const fn output_field_inheritance(&self) -> &BTreeSet<SubmissionOutputFieldInheritance> {
        &self.output_field_inheritance
    }

    /// Returns the explicit replay-keying mode (`IntentCounter`).
    #[must_use]
    pub const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        self.replay_keying_mode
    }

    /// Returns whether `0-RTT` disabled is enforced (`true`).
    #[must_use]
    pub const fn requires_zero_rtt_disabled(&self) -> bool {
        self.requires_zero_rtt_disabled
    }

    /// Returns the maximum admitted call payload byte ceiling.
    #[must_use]
    pub const fn max_call_payload_bytes(&self) -> usize {
        self.max_call_payload_bytes
    }

    /// Returns the maximum admitted sponsorship units (`0` under `SelfFunded`).
    #[must_use]
    pub const fn max_sponsor_units(&self) -> u64 {
        self.max_sponsor_units
    }

    /// Returns whether fixed inner-family selections exist (`false` on leaf adapters).
    #[must_use]
    pub const fn has_fixed_inner_family_selections(&self) -> bool {
        self.has_fixed_inner_family_selections
    }

    /// Returns whether this member performs an irreversible external effect.
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.performs_irreversible_effect
    }

    /// Returns the declared primary-submission [`SubmissionFinalityMode`].
    #[must_use]
    pub const fn finality_mode(&self) -> SubmissionFinalityMode {
        self.finality_mode
    }

    /// Returns whether this member exposes an idempotent finalizer.
    #[must_use]
    pub const fn supports_idempotent_finalizer(&self) -> bool {
        self.supports_idempotent_finalizer
    }

    /// Returns whether this member exposes idempotent compensation.
    #[must_use]
    pub const fn supports_idempotent_compensation(&self) -> bool {
        self.supports_idempotent_compensation
    }

    /// Returns the declared [`SubmissionCrashRepetitionPolicy`].
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> SubmissionCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Returns whether post-admission refusals can be raised.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether post-admission refusals can follow this member's own effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}
