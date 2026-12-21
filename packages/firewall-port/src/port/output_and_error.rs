//! Validated [`FirewallOutput`] construction, getters, input-spec conformity verification, and domain-separated `KMAC256` fingerprinting for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretWrapperError,
};
use protocol_products::deployment_identity::{PrincipalId, ProductKeyedDigestParams};

use crate::declaration::{
    FirewallInterfaceTarget, FirewallInterfaceTargetKind, FirewallOutputFormDescriptor,
    FirewallOutputSlot, FirewallPortRange, FirewallPortSelectionMode, FirewallRuleAppliedStatus,
    FirewallRuleLabel, MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_DIGEST_CONTEXT_BYTES,
};

use super::interface::{
    FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION, FIREWALL_RULE_OUTCOME_CUSTODY_MODE,
    FirewallConsentTraceDisposition, FirewallOutput, FirewallOutputConformityReturn,
    FirewallOutputConstructorParams, FirewallOutputDigestParams, FirewallOutputDigestReturn,
    FirewallOutputReturn, FirewallOutputVerifyParams, FirewallPortConstructionError,
    FirewallPortMappingStatus, InternalPortAdmissionReturn,
};

pub(super) const fn output_form_variant_name(form: FirewallOutputFormDescriptor) -> &'static str {
    match form {
        FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. } => "provisional_rule_applied",
        FirewallOutputFormDescriptor::CommittedRuleActive { .. } => "committed_rule_active",
        FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => "observed_rule_status",
        FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => "compensated_rule_removed",
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> InternalPortAdmissionReturn<()> {
    let len_u32 = u32::try_from(bytes.len()).map_err(|_| {
        FirewallPortConstructionError::SecretWrapper(
            SecretWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: bytes.len(),
                max_byte_length: MAX_FIREWALL_DIGEST_CONTEXT_BYTES,
            },
        )
    })?;
    buf.extend_from_slice(&len_u32.to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn encode_output_header_transcript(
    output: &FirewallOutput,
) -> InternalPortAdmissionReturn<Vec<u8>> {
    let base = output.output_form.base();
    let mut transcript = Vec::with_capacity(output.rule_label.as_str().len().saturating_add(192));
    push_len_prefixed(&mut transcript, output.rule_label.as_str().as_bytes())?;
    push_len_prefixed(
        &mut transcript,
        output_form_variant_name(output.output_form).as_bytes(),
    )?;
    push_len_prefixed(&mut transcript, base.platform.name().as_bytes())?;
    push_len_prefixed(&mut transcript, base.protocol.name().as_bytes())?;
    push_len_prefixed(&mut transcript, base.port_selection_mode.name().as_bytes())?;
    push_len_prefixed(&mut transcript, base.interface_scope.name().as_bytes())?;
    push_len_prefixed(&mut transcript, base.port_mapping.name().as_bytes())?;
    push_len_prefixed(&mut transcript, base.privilege_scope.name().as_bytes())?;
    push_len_prefixed(&mut transcript, base.principal_form.name().as_bytes())?;
    push_len_prefixed(
        &mut transcript,
        output.output_form.consent_policy().name().as_bytes(),
    )?;
    push_len_prefixed(&mut transcript, output.applied_status.name().as_bytes())?;
    transcript.extend_from_slice(&output.effective_port_range.start_port().to_le_bytes());
    transcript.extend_from_slice(&output.effective_port_range.end_port().to_le_bytes());
    match output.effective_interface_target.kind() {
        FirewallInterfaceTargetKind::AllInterfaces => transcript.push(1_u8),
        FirewallInterfaceTargetKind::LoopbackOnly => transcript.push(2_u8),
        FirewallInterfaceTargetKind::LocalNetworkOnly => transcript.push(3_u8),
        FirewallInterfaceTargetKind::GlobalUnicastOnly => transcript.push(4_u8),
        FirewallInterfaceTargetKind::SpecificIpv4(endpoint) => {
            transcript.push(5_u8);
            transcript.extend_from_slice(&endpoint.octets);
            transcript.extend_from_slice(&endpoint.port.to_le_bytes());
        }
        FirewallInterfaceTargetKind::SpecificIpv6(endpoint) => {
            transcript.push(6_u8);
            transcript.extend_from_slice(&endpoint.octets);
            transcript.extend_from_slice(&endpoint.port.to_le_bytes());
        }
    }
    push_len_prefixed(
        &mut transcript,
        output.port_mapping_status.name().as_bytes(),
    )?;
    push_len_prefixed(
        &mut transcript,
        output.consent_trace_disposition.name().as_bytes(),
    )?;
    match output.settled_fencing_token {
        None => transcript.push(0_u8),
        Some(token) => {
            transcript.push(1_u8);
            transcript.extend_from_slice(&token.sequence().to_le_bytes());
        }
    }
    Ok(transcript)
}

const fn random_interface_target_matches(
    requested: FirewallInterfaceTarget,
    effective: FirewallInterfaceTarget,
) -> bool {
    match (requested.kind(), effective.kind()) {
        (
            FirewallInterfaceTargetKind::AllInterfaces,
            FirewallInterfaceTargetKind::AllInterfaces,
        )
        | (FirewallInterfaceTargetKind::LoopbackOnly, FirewallInterfaceTargetKind::LoopbackOnly)
        | (
            FirewallInterfaceTargetKind::LocalNetworkOnly,
            FirewallInterfaceTargetKind::LocalNetworkOnly,
        )
        | (
            FirewallInterfaceTargetKind::GlobalUnicastOnly,
            FirewallInterfaceTargetKind::GlobalUnicastOnly,
        ) => true,
        (
            FirewallInterfaceTargetKind::SpecificIpv4(req),
            FirewallInterfaceTargetKind::SpecificIpv4(eff),
        ) => {
            req.octets[0] == eff.octets[0]
                && req.octets[1] == eff.octets[1]
                && req.octets[2] == eff.octets[2]
                && req.octets[3] == eff.octets[3]
        }
        (
            FirewallInterfaceTargetKind::SpecificIpv6(req),
            FirewallInterfaceTargetKind::SpecificIpv6(eff),
        ) => {
            let mut idx = 0_usize;
            while idx < req.octets.len() {
                if req.octets[idx] != eff.octets[idx] {
                    return false;
                }
                idx = idx.saturating_add(1);
            }
            true
        }
        (
            FirewallInterfaceTargetKind::AllInterfaces,
            FirewallInterfaceTargetKind::LoopbackOnly
            | FirewallInterfaceTargetKind::LocalNetworkOnly
            | FirewallInterfaceTargetKind::GlobalUnicastOnly
            | FirewallInterfaceTargetKind::SpecificIpv4(_)
            | FirewallInterfaceTargetKind::SpecificIpv6(_),
        )
        | (
            FirewallInterfaceTargetKind::LoopbackOnly,
            FirewallInterfaceTargetKind::AllInterfaces
            | FirewallInterfaceTargetKind::LocalNetworkOnly
            | FirewallInterfaceTargetKind::GlobalUnicastOnly
            | FirewallInterfaceTargetKind::SpecificIpv4(_)
            | FirewallInterfaceTargetKind::SpecificIpv6(_),
        )
        | (
            FirewallInterfaceTargetKind::LocalNetworkOnly,
            FirewallInterfaceTargetKind::AllInterfaces
            | FirewallInterfaceTargetKind::LoopbackOnly
            | FirewallInterfaceTargetKind::GlobalUnicastOnly
            | FirewallInterfaceTargetKind::SpecificIpv4(_)
            | FirewallInterfaceTargetKind::SpecificIpv6(_),
        )
        | (
            FirewallInterfaceTargetKind::GlobalUnicastOnly,
            FirewallInterfaceTargetKind::AllInterfaces
            | FirewallInterfaceTargetKind::LoopbackOnly
            | FirewallInterfaceTargetKind::LocalNetworkOnly
            | FirewallInterfaceTargetKind::SpecificIpv4(_)
            | FirewallInterfaceTargetKind::SpecificIpv6(_),
        )
        | (
            FirewallInterfaceTargetKind::SpecificIpv4(_),
            FirewallInterfaceTargetKind::AllInterfaces
            | FirewallInterfaceTargetKind::LoopbackOnly
            | FirewallInterfaceTargetKind::LocalNetworkOnly
            | FirewallInterfaceTargetKind::GlobalUnicastOnly
            | FirewallInterfaceTargetKind::SpecificIpv6(_),
        )
        | (
            FirewallInterfaceTargetKind::SpecificIpv6(_),
            FirewallInterfaceTargetKind::AllInterfaces
            | FirewallInterfaceTargetKind::LoopbackOnly
            | FirewallInterfaceTargetKind::LocalNetworkOnly
            | FirewallInterfaceTargetKind::GlobalUnicastOnly
            | FirewallInterfaceTargetKind::SpecificIpv4(_),
        ) => false,
    }
}

impl FirewallOutput {
    /// Validates applied status, settlement fencing token, interface scope, port-selection span, specific-endpoint containment, port-mapping status, consent-trace disposition, and authorizing principal form.
    pub fn try_new(params: FirewallOutputConstructorParams) -> FirewallOutputReturn {
        if let Some(expected_status) = params.output_form.expected_applied_status()
            && expected_status != params.applied_status
        {
            return Err(FirewallPortConstructionError::AppliedStatusMismatch {
                output_form: params.output_form,
                expected_status,
                actual_status: params.applied_status,
            });
        }
        match (params.output_form, params.settled_fencing_token) {
            (FirewallOutputFormDescriptor::ObservedRuleStatus { .. }, Some(fencing_token)) => {
                return Err(
                    FirewallPortConstructionError::UnexpectedFencingTokenOnReadOnlyOutput {
                        fencing_token,
                    },
                );
            }
            (
                FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. }
                | FirewallOutputFormDescriptor::CommittedRuleActive { .. }
                | FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. },
                None,
            ) => {
                return Err(FirewallPortConstructionError::MissingSettledFencingToken {
                    output_form: params.output_form,
                });
            }
            (FirewallOutputFormDescriptor::ObservedRuleStatus { .. }, None)
            | (
                FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. }
                | FirewallOutputFormDescriptor::CommittedRuleActive { .. }
                | FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. },
                Some(_),
            ) => {}
        }
        let base = params.output_form.base();
        let actual_scope = params.effective_interface_target.scope();
        if actual_scope != base.interface_scope {
            return Err(
                FirewallPortConstructionError::OutputInterfaceScopeMismatch {
                    expected_scope: base.interface_scope,
                    actual_scope,
                },
            );
        }
        params
            .effective_port_range
            .validate_for_selection_mode(base.port_selection_mode, MAX_EXPLICIT_FIREWALL_PORT_SPAN)
            .map_err(FirewallPortConstructionError::Declaration)?;
        if let Some(endpoint_port) = params.effective_interface_target.specific_port()
            && !params.effective_port_range.contains_port(endpoint_port)
        {
            return Err(
                FirewallPortConstructionError::SpecificEndpointPortOutsideEffectiveRange {
                    endpoint_port,
                    effective_range: params.effective_port_range,
                },
            );
        }
        if !params
            .port_mapping_status
            .is_admitted_for(base.port_mapping, params.applied_status)
        {
            return Err(
                FirewallPortConstructionError::IncompatiblePortMappingStatus {
                    policy: base.port_mapping,
                    applied_status: params.applied_status,
                    status: params.port_mapping_status,
                },
            );
        }
        if !params
            .consent_trace_disposition
            .is_admitted_for_output_form(params.output_form)
        {
            return Err(
                FirewallPortConstructionError::IncompatibleConsentTraceDisposition {
                    output_form: params.output_form,
                    disposition: params.consent_trace_disposition,
                },
            );
        }
        let actual_principal_form = params.authorizing_principal.form_descriptor();
        if actual_principal_form != base.principal_form {
            return Err(FirewallPortConstructionError::OutputPrincipalFormMismatch {
                expected_form: base.principal_form,
                actual_form: actual_principal_form,
            });
        }
        Ok(Self {
            rule_label: params.rule_label,
            output_form: params.output_form,
            applied_status: params.applied_status,
            effective_port_range: params.effective_port_range,
            effective_interface_target: params.effective_interface_target,
            port_mapping_status: params.port_mapping_status,
            consent_trace_disposition: params.consent_trace_disposition,
            authorizing_principal: params.authorizing_principal,
            settled_fencing_token: params.settled_fencing_token,
        })
    }

    /// Borrows the validated owned [`FirewallRuleLabel`].
    #[must_use]
    pub const fn rule_label(&self) -> &FirewallRuleLabel {
        &self.rule_label
    }

    /// Returns the closed [`FirewallOutputFormDescriptor`].
    #[must_use]
    pub const fn output_form(&self) -> FirewallOutputFormDescriptor {
        self.output_form
    }

    /// Returns the effective [`FirewallRuleAppliedStatus`].
    #[must_use]
    pub const fn applied_status(&self) -> FirewallRuleAppliedStatus {
        self.applied_status
    }

    /// Returns the effective [`FirewallPortRange`].
    #[must_use]
    pub const fn effective_port_range(&self) -> FirewallPortRange {
        self.effective_port_range
    }

    /// Returns the effective [`FirewallInterfaceTarget`].
    #[must_use]
    pub const fn effective_interface_target(&self) -> FirewallInterfaceTarget {
        self.effective_interface_target
    }

    /// Returns the effective [`FirewallPortMappingStatus`].
    #[must_use]
    pub const fn port_mapping_status(&self) -> FirewallPortMappingStatus {
        self.port_mapping_status
    }

    /// Returns the recorded [`FirewallConsentTraceDisposition`].
    #[must_use]
    pub const fn consent_trace_disposition(&self) -> FirewallConsentTraceDisposition {
        self.consent_trace_disposition
    }

    /// Borrows the validated authorizing [`PrincipalId`].
    #[must_use]
    pub const fn authorizing_principal(&self) -> &PrincipalId {
        &self.authorizing_principal
    }

    /// Returns the optional settlement [`FencingToken`].
    #[must_use]
    pub const fn settled_fencing_token(&self) -> Option<FencingToken> {
        self.settled_fencing_token
    }

    /// Returns the canonical [`FirewallOutputSlot::RuleOutcome`] slot identifier.
    #[must_use]
    pub const fn output_slot(&self) -> FirewallOutputSlot {
        FirewallOutputSlot::RuleOutcome
    }

    /// Returns [`FIREWALL_RULE_OUTCOME_CUSTODY_MODE`] (`OutputSlotCustodyMode::PublicMultiUse`).
    #[must_use]
    pub const fn output_slot_custody_mode(&self) -> OutputSlotCustodyMode {
        FIREWALL_RULE_OUTCOME_CUSTODY_MODE
    }

    /// Verifies `self` against `params.rule_spec` and `params.effect_mode` for output-form inheritance, label, principal, port-range, and interface-target conformity.
    pub fn verify_against_input_spec(
        &self,
        params: FirewallOutputVerifyParams<'_>,
    ) -> FirewallOutputConformityReturn {
        let expected_form = FirewallOutputFormDescriptor::derive_from_rule_form(
            params.rule_spec.rule_form(),
            params.effect_mode,
        )
        .map_err(FirewallPortConstructionError::Declaration)?;
        if self.output_form != expected_form {
            return Err(FirewallPortConstructionError::OutputFormMismatch {
                expected_form,
                actual_form: self.output_form,
            });
        }
        if self.rule_label != *params.rule_spec.rule_label() {
            return Err(FirewallPortConstructionError::OutputRuleLabelMismatch {
                expected_label: params.rule_spec.rule_label().clone(),
                actual_label: self.rule_label.clone(),
            });
        }
        if self.authorizing_principal != *params.rule_spec.authorizing_principal() {
            return Err(
                FirewallPortConstructionError::OutputAuthorizingPrincipalMismatch {
                    expected_principal: params.rule_spec.authorizing_principal().clone(),
                    actual_principal: self.authorizing_principal.clone(),
                },
            );
        }
        let selection_mode = self.output_form.base().port_selection_mode;
        let requested_range = params.rule_spec.port_range();
        let range_conforms = match selection_mode {
            FirewallPortSelectionMode::Random => {
                self.effective_port_range.is_within(requested_range)
            }
            FirewallPortSelectionMode::ExplicitPort | FirewallPortSelectionMode::ExplicitRange => {
                self.effective_port_range == requested_range
            }
        };
        if !range_conforms {
            return Err(
                FirewallPortConstructionError::EffectivePortRangeOutsideRequested {
                    selection_mode,
                    requested_range,
                    effective_range: self.effective_port_range,
                },
            );
        }
        let requested_target = params.rule_spec.interface_target();
        let target_conforms = match selection_mode {
            FirewallPortSelectionMode::ExplicitPort | FirewallPortSelectionMode::ExplicitRange => {
                self.effective_interface_target == requested_target
            }
            FirewallPortSelectionMode::Random => {
                random_interface_target_matches(requested_target, self.effective_interface_target)
            }
        };
        if !target_conforms {
            return Err(
                FirewallPortConstructionError::EffectiveInterfaceTargetMismatch {
                    selection_mode,
                    requested_target,
                    effective_target: self.effective_interface_target,
                },
            );
        }
        Ok(expected_form)
    }

    /// Computes a `64`-byte domain-separated `NIST SP 800-185` `KMAC256` digest binding canonical output header fields, authorizing principal, and caller context.
    pub fn keyed_digest(
        &self,
        params: FirewallOutputDigestParams<'_>,
    ) -> FirewallOutputDigestReturn {
        let output_header = encode_output_header_transcript(self)?;
        let output_header_digest = params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION,
                context: &output_header,
            })
            .map_err(FirewallPortConstructionError::SecretWrapper)?;
        let principal_digest = self
            .authorizing_principal
            .keyed_digest(ProductKeyedDigestParams {
                secret: params.secret,
                digest_key: params.digest_key,
                context: params.context,
            })
            .map_err(FirewallPortConstructionError::DeploymentIdentity)?;
        let context_len_u32 = u32::try_from(params.context.len()).map_err(|_| {
            FirewallPortConstructionError::SecretWrapper(
                SecretWrapperError::DigestContextExceedsMaximum {
                    actual_byte_length: params.context.len(),
                    max_byte_length: MAX_FIREWALL_DIGEST_CONTEXT_BYTES,
                },
            )
        })?;
        let mut combined = Vec::with_capacity(
            KEYED_DIGEST_BYTE_LENGTH
                .saturating_mul(2)
                .saturating_add(4)
                .saturating_add(params.context.len()),
        );
        combined.extend_from_slice(&output_header_digest.bytes);
        combined.extend_from_slice(&principal_digest.bytes);
        combined.extend_from_slice(&context_len_u32.to_le_bytes());
        combined.extend_from_slice(params.context);
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION,
                context: &combined,
            })
            .map_err(FirewallPortConstructionError::SecretWrapper)
    }
}
