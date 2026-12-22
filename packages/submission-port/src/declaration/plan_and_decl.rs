//! Validated pre-run [`SubmissionPlanParameters`] implementation (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use super::interface::{
    MAX_SPONSOR_UNITS, MAX_SUBMISSION_DEADLINE_MILLIS, MIN_SPONSOR_UNITS,
    MIN_SUBMISSION_DEADLINE_MILLIS, QuotaAllowanceFormDescriptor,
    SponsorshipEnvelopeFormDescriptor, SubmissionDeclarationError, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParams,
    SubmissionPlanParametersTryNewReturn,
};

impl SubmissionPlanParameters {
    /// Validates all pre-run plan parameter invariants without branching on [`super::SubmissionIdentifier`].
    pub fn try_new(
        params: SubmissionPlanParametersConstructorParams,
    ) -> SubmissionPlanParametersTryNewReturn {
        let expected_namespace = params.target_chain_id.namespace();
        let actual_intent_namespace = params.signed_intent_form.caip2_namespace();
        if actual_intent_namespace != expected_namespace {
            return Err(SubmissionDeclarationError::SignedIntentNamespaceMismatch {
                expected_namespace,
                actual_namespace: actual_intent_namespace,
            });
        }
        if !params
            .operation_kind
            .admits_finality_mode(params.finality_mode)
        {
            return Err(SubmissionDeclarationError::OperationFinalityMismatch {
                operation_kind: params.operation_kind,
                finality_mode: params.finality_mode,
            });
        }
        if params.payment_class.is_nonzero_paid() {
            if !params.funding_mode.admits_nonzero_paid() {
                return Err(SubmissionDeclarationError::NonzeroPaidRequiresSelfFunded {
                    funding_mode: params.funding_mode,
                    payment_class: params.payment_class,
                });
            }
            if !params
                .minimum_confirmation_tier
                .satisfies_minimum(SettlementTierIdentifier::Soft)
            {
                return Err(SubmissionDeclarationError::PricedSubmissionTierBelowSoft {
                    actual_tier: params.minimum_confirmation_tier,
                });
            }
        }
        match params.funding_mode {
            SubmissionFundingMode::SelfFunded => {
                if params.sponsorship_envelope_form.is_some()
                    || params.quota_allowance_form.is_some()
                    || params.max_sponsor_units != 0
                {
                    return Err(SubmissionDeclarationError::SelfFundedForbidsSponsorship);
                }
            }
            SubmissionFundingMode::Sponsored => {
                if !(MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS).contains(&params.max_sponsor_units) {
                    return Err(SubmissionDeclarationError::SponsorUnitsOutOfBounds {
                        actual_units: params.max_sponsor_units,
                        min_units: MIN_SPONSOR_UNITS,
                        max_units: MAX_SPONSOR_UNITS,
                    });
                }
                if params.sponsorship_envelope_form.is_none()
                    && params.quota_allowance_form.is_none()
                {
                    return Err(SubmissionDeclarationError::SponsoredPlanRequiresMechanism);
                }
                if let Some(sponsorship_form) = params.sponsorship_envelope_form {
                    let actual_sponsorship_ns = sponsorship_form.caip2_namespace();
                    if actual_sponsorship_ns != expected_namespace {
                        return Err(SubmissionDeclarationError::SponsorshipNamespaceMismatch {
                            expected_namespace,
                            actual_namespace: actual_sponsorship_ns,
                        });
                    }
                }
            }
        }
        if params.replay_keying_mode != ReplayKeyingModeIdentifier::IntentCounter {
            return Err(SubmissionDeclarationError::InvalidReplayKeyingMode {
                actual_mode: params.replay_keying_mode,
            });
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
        if !(MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS)
            .contains(&params.deadline_millis)
        {
            return Err(SubmissionDeclarationError::DeadlineMillisOutOfBounds {
                actual_millis: params.deadline_millis,
                min_millis: MIN_SUBMISSION_DEADLINE_MILLIS,
                max_millis: MAX_SUBMISSION_DEADLINE_MILLIS,
            });
        }
        Ok(Self {
            funding_mode: params.funding_mode,
            target_chain_id: params.target_chain_id,
            signed_intent_form: params.signed_intent_form,
            operation_kind: params.operation_kind,
            payment_class: params.payment_class,
            sponsorship_envelope_form: params.sponsorship_envelope_form,
            quota_allowance_form: params.quota_allowance_form,
            tls_profile_form: params.tls_profile_form,
            minimum_confirmation_tier: params.minimum_confirmation_tier,
            finality_mode: params.finality_mode,
            replay_keying_mode: params.replay_keying_mode,
            max_call_payload_bytes: params.max_call_payload_bytes,
            deadline_millis: params.deadline_millis,
            max_sponsor_units: params.max_sponsor_units,
        })
    }

    /// Returns the orthogonal funding policy (`SelfFunded` vs `Sponsored`).
    #[must_use]
    pub const fn funding_mode(&self) -> SubmissionFundingMode {
        self.funding_mode
    }

    /// Borrows the target `CAIP-2` chain identifier.
    #[must_use]
    pub const fn target_chain_id(&self) -> &Caip2ChainId {
        &self.target_chain_id
    }

    /// Returns the required [`SignedIntentFormDescriptor`].
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        self.signed_intent_form
    }

    /// Returns the planned [`SubmissionOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> SubmissionOperationKind {
        self.operation_kind
    }

    /// Returns the [`SubmissionPaymentClassForm`].
    #[must_use]
    pub const fn payment_class(&self) -> SubmissionPaymentClassForm {
        self.payment_class
    }

    /// Returns the optional [`SponsorshipEnvelopeFormDescriptor`].
    #[must_use]
    pub const fn sponsorship_envelope_form(&self) -> Option<SponsorshipEnvelopeFormDescriptor> {
        self.sponsorship_envelope_form
    }

    /// Returns the optional [`QuotaAllowanceFormDescriptor`].
    #[must_use]
    pub const fn quota_allowance_form(&self) -> Option<QuotaAllowanceFormDescriptor> {
        self.quota_allowance_form
    }

    /// Returns the required `XA-11` [`TlsProfileDescriptorFormDescriptor`].
    #[must_use]
    pub const fn tls_profile_form(&self) -> TlsProfileDescriptorFormDescriptor {
        self.tls_profile_form
    }

    /// Returns the minimum required [`SettlementTierIdentifier`].
    #[must_use]
    pub const fn minimum_confirmation_tier(&self) -> SettlementTierIdentifier {
        self.minimum_confirmation_tier
    }

    /// Returns the planned [`SubmissionFinalityMode`].
    #[must_use]
    pub const fn finality_mode(&self) -> SubmissionFinalityMode {
        self.finality_mode
    }

    /// Returns the explicit replay-keying mode (`IntentCounter`, `X33`).
    #[must_use]
    pub const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        self.replay_keying_mode
    }

    /// Returns the maximum call payload byte ceiling.
    #[must_use]
    pub const fn max_call_payload_bytes(&self) -> usize {
        self.max_call_payload_bytes
    }

    /// Returns the bounded operational deadline in milliseconds.
    #[must_use]
    pub const fn deadline_millis(&self) -> u64 {
        self.deadline_millis
    }

    /// Returns the maximum sponsorship units (`0` under `SelfFunded`).
    #[must_use]
    pub const fn max_sponsor_units(&self) -> u64 {
        self.max_sponsor_units
    }
}
