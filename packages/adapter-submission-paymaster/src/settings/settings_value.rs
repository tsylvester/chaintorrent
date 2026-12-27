//! Validated aggregate [`PaymasterSubmissionSettings`] constructor and accessors for [`super`].

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptor, TlsProfileDescriptorReceiptParams,
};
use submission_port::declaration::{
    MAX_QUOTA_ALLOWED_ACTIONS, QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionPaymentClassForm,
    is_action_sponsorable_on_free_path,
};

use super::interface::{
    MAX_ADMITTED_CHAIN_IDS, MAX_WIRE_RESPONSE_BYTES, MIN_WIRE_RESPONSE_BYTES, PaymasterEndpointUrl,
    PaymasterLiabilityBounds, PaymasterRetryBackoffPolicy, PaymasterSettingsAdmissionReturn,
    PaymasterSettingsConfigurationRefusal, PaymasterSettingsSchemaVersion,
    PaymasterSubmissionSettings, PaymasterSubmissionSettingsConstructorParams,
};

impl PaymasterSubmissionSettings {
    /// Validates cross-field `XA-11`, `CAIP-2`, `LC07`, `RO-02`, and `XA-01` invariants and constructs [`Self`].
    pub fn try_new(
        params: PaymasterSubmissionSettingsConstructorParams,
    ) -> PaymasterSettingsAdmissionReturn {
        let _decoded_tls = params
            .tls_profile
            .decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: params.tls_profile.form_descriptor(),
            })
            .map_err(PaymasterSettingsConfigurationRefusal::KeyCommitment)?;

        if params.admitted_chain_ids.is_empty() {
            return Err(PaymasterSettingsConfigurationRefusal::EmptyAdmittedChainIds);
        }
        if params.admitted_chain_ids.len() > MAX_ADMITTED_CHAIN_IDS {
            return Err(
                PaymasterSettingsConfigurationRefusal::AdmittedChainIdsExceedMaximum {
                    actual_count: params.admitted_chain_ids.len(),
                    max_count: MAX_ADMITTED_CHAIN_IDS,
                },
            );
        }

        let mut accepted_chain_namespaces = BTreeSet::new();
        let mut accepted_signed_intent_forms = BTreeSet::new();
        let mut accepted_sponsorship_envelope_forms = BTreeSet::new();
        for chain_id in &params.admitted_chain_ids {
            match chain_id.namespace() {
                Caip2ChainNamespace::Eip155 => {
                    accepted_chain_namespaces.insert(Caip2ChainNamespace::Eip155);
                    accepted_signed_intent_forms.insert(SignedIntentFormDescriptor::EvmEip712);
                    accepted_sponsorship_envelope_forms
                        .insert(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster);
                }
                Caip2ChainNamespace::ChainPq => {
                    accepted_chain_namespaces.insert(Caip2ChainNamespace::ChainPq);
                    accepted_signed_intent_forms
                        .insert(SignedIntentFormDescriptor::PqNativeMlDsa87);
                    accepted_sponsorship_envelope_forms
                        .insert(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87);
                }
            }
        }

        let has_chain_pq = accepted_chain_namespaces.contains(&Caip2ChainNamespace::ChainPq);
        if has_chain_pq && params.accepted_quota_allowance_forms.is_empty() {
            return Err(PaymasterSettingsConfigurationRefusal::MissingQuotaFormsForChainPq);
        }
        if !has_chain_pq && !params.accepted_quota_allowance_forms.is_empty() {
            return Err(PaymasterSettingsConfigurationRefusal::UnexpectedQuotaFormsWithoutChainPq);
        }

        if params.accepted_actions.is_empty() {
            return Err(PaymasterSettingsConfigurationRefusal::EmptyAcceptedActions);
        }
        if params.accepted_actions.len() > MAX_QUOTA_ALLOWED_ACTIONS {
            return Err(
                PaymasterSettingsConfigurationRefusal::AcceptedActionsExceedMaximum {
                    actual_count: params.accepted_actions.len(),
                    max_count: MAX_QUOTA_ALLOWED_ACTIONS,
                },
            );
        }
        for &action_kind in &params.accepted_actions {
            if !is_action_sponsorable_on_free_path(action_kind) {
                return Err(
                    PaymasterSettingsConfigurationRefusal::UnsponsorableActionRefused {
                        action_kind,
                    },
                );
            }
        }

        if !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES)
            .contains(&params.max_call_payload_bytes)
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::CallPayloadBoundOutOfBounds {
                    actual_bytes: params.max_call_payload_bytes,
                    min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                    max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                },
            );
        }
        if !(MIN_WIRE_RESPONSE_BYTES..=MAX_WIRE_RESPONSE_BYTES)
            .contains(&params.max_wire_response_bytes)
        {
            return Err(
                PaymasterSettingsConfigurationRefusal::WireResponseBoundOutOfBounds {
                    actual_bytes: params.max_wire_response_bytes,
                    min_bytes: MIN_WIRE_RESPONSE_BYTES,
                    max_bytes: MAX_WIRE_RESPONSE_BYTES,
                },
            );
        }

        Ok(Self {
            schema_version: params.schema_version,
            endpoint_url: params.endpoint_url,
            tls_profile: params.tls_profile,
            admitted_chain_ids: params.admitted_chain_ids,
            accepted_chain_namespaces,
            accepted_signed_intent_forms,
            accepted_sponsorship_envelope_forms,
            accepted_quota_allowance_forms: params.accepted_quota_allowance_forms,
            accepted_actions: params.accepted_actions,
            max_call_payload_bytes: params.max_call_payload_bytes,
            max_wire_response_bytes: params.max_wire_response_bytes,
            liability_bounds: params.liability_bounds,
            retry_backoff: params.retry_backoff,
        })
    }

    /// Returns the admitted configuration schema version.
    pub const fn schema_version(&self) -> PaymasterSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the validated HTTPS paymaster/bundler endpoint URL.
    pub fn endpoint_url(&self) -> &PaymasterEndpointUrl {
        &self.endpoint_url
    }

    /// Returns the validated `0-RTT`-rejecting `XA-11` TLS 1.3 profile descriptor.
    pub fn tls_profile(&self) -> &TlsProfileDescriptor {
        &self.tls_profile
    }

    /// Returns the admitted `CAIP-2` chain identifiers.
    pub fn admitted_chain_ids(&self) -> &BTreeSet<Caip2ChainId> {
        &self.admitted_chain_ids
    }

    /// Returns the deterministically projected `CAIP-2` chain namespaces.
    pub fn accepted_chain_namespaces(&self) -> &BTreeSet<Caip2ChainNamespace> {
        &self.accepted_chain_namespaces
    }

    /// Returns the deterministically projected signed-intent form descriptors.
    pub fn accepted_signed_intent_forms(&self) -> &BTreeSet<SignedIntentFormDescriptor> {
        &self.accepted_signed_intent_forms
    }

    /// Returns the deterministically projected sponsorship-envelope form descriptors.
    pub fn accepted_sponsorship_envelope_forms(
        &self,
    ) -> &BTreeSet<SponsorshipEnvelopeFormDescriptor> {
        &self.accepted_sponsorship_envelope_forms
    }

    /// Returns the admitted `LC07` quota-allowance form descriptors.
    pub fn accepted_quota_allowance_forms(&self) -> &BTreeSet<QuotaAllowanceFormDescriptor> {
        &self.accepted_quota_allowance_forms
    }

    /// Returns the admitted free-path sponsorable actions.
    pub fn accepted_actions(&self) -> &BTreeSet<IntentActionKind> {
        &self.accepted_actions
    }

    /// Returns the maximum intent call payload byte ceiling.
    pub const fn max_call_payload_bytes(&self) -> usize {
        self.max_call_payload_bytes
    }

    /// Returns the maximum remote wire-response byte ceiling.
    pub const fn max_wire_response_bytes(&self) -> usize {
        self.max_wire_response_bytes
    }

    /// Returns the validated `LC-10` liability bounds.
    pub const fn liability_bounds(&self) -> PaymasterLiabilityBounds {
        self.liability_bounds
    }

    /// Returns the validated deadline and exponential retry-backoff policy.
    pub const fn retry_backoff(&self) -> PaymasterRetryBackoffPolicy {
        self.retry_backoff
    }

    /// Returns the fixed submission member identifier (`SubmissionIdentifier::Paymaster`).
    pub const fn identifier(&self) -> SubmissionIdentifier {
        SubmissionIdentifier::Paymaster
    }

    /// Returns the fixed submission funding mode (`SubmissionFundingMode::Sponsored`).
    pub const fn funding_mode(&self) -> SubmissionFundingMode {
        SubmissionFundingMode::Sponsored
    }

    /// Returns the fixed payment class form (`SubmissionPaymentClassForm::ZeroPricedFreePath`).
    pub const fn payment_class(&self) -> SubmissionPaymentClassForm {
        SubmissionPaymentClassForm::ZeroPricedFreePath
    }

    /// Returns the fixed explicit replay-keying mode (`ReplayKeyingModeIdentifier::IntentCounter`).
    pub const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        ReplayKeyingModeIdentifier::IntentCounter
    }
}
