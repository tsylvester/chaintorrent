//! Move-only [`FirewallPresenceNonce`], [`FirewallPresenceNonceCommitError`], and [`FirewallRuleSpec`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, CompositeInputFingerprintParams, ExecutionStageIdempotencyKey,
    InputFingerprint, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdFormDescriptor, ProductKeyedDigestParams,
};

use super::interface::{
    FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION, FIREWALL_RULE_DIGEST_CUSTOMIZATION,
    FirewallActivePresenceForm, FirewallConsentPolicy, FirewallCrossSlotRelation,
    FirewallDeclarationError, FirewallIdentifier, FirewallInputFingerprintParams,
    FirewallInputFingerprintReturn, FirewallInterfaceScope, FirewallInterfaceTarget,
    FirewallInterfaceTargetKind, FirewallKeyedDigestReturn, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortSelectionMode, FirewallPresenceCommitReturn,
    FirewallPresenceInspectReturn, FirewallPresenceNonce, FirewallPresenceNonceCommitError,
    FirewallPresenceNonceConstructorParams, FirewallPresenceNonceReturn,
    FirewallPresenceSlotFormDescriptor, FirewallPresenceSlotFormNarrowing, FirewallPrivilegeScope,
    FirewallRuleDigestParams, FirewallRuleFormDescriptor, FirewallRuleLabel, FirewallRuleSpec,
    FirewallRuleSpecConstructorParams, FirewallRuleSpecReturn, FirewallTransportProtocol,
    MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_DIGEST_CONTEXT_BYTES,
    MAX_FIREWALL_RULE_LABEL_BYTES,
};
use super::interface_types::InternalAdmissionReturn;

const EXECUTION_KEY_SERIALIZED_BYTES: usize = 1_usize
    .saturating_add(CORRELATION_ID_BYTE_LENGTH)
    .saturating_add(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    .saturating_add(8);

impl Debug for FirewallPresenceNonceConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPresenceNonceConstructorParams")
            .field("slot_form", &self.slot_form)
            .field("byte_length", &self.nonce_bytes.len())
            .finish()
    }
}

impl FirewallPresenceNonce {
    /// Validates and wraps a non-zero single-use interactive presence-confirmation nonce (`32` or `64` bytes) into move-only custody.
    pub fn try_new(
        mut params: FirewallPresenceNonceConstructorParams,
    ) -> FirewallPresenceNonceReturn {
        let active_form = match params.slot_form.into_narrowing() {
            FirewallPresenceSlotFormNarrowing::Absent => {
                params.nonce_bytes.fill(0_u8);
                return Err(FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce);
            }
            FirewallPresenceSlotFormNarrowing::Active(active_form) => active_form,
        };
        let declared_byte_length = active_form.declared_nonce_bytes();
        if params.nonce_bytes.len() == declared_byte_length
            && params.nonce_bytes.iter().all(|&byte| byte == 0_u8)
        {
            params.nonce_bytes.fill(0_u8);
            return Err(FirewallDeclarationError::AllZeroPresenceNonce {
                declared_byte_length,
            });
        }
        let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: active_form.single_use_form_descriptor(),
            material: SingleUseMaterial::Public(params.nonce_bytes),
        })
        .map_err(FirewallDeclarationError::SingleUseWrapper)?;
        Ok(Self {
            active_form,
            wrapper,
        })
    }

    /// Returns the narrowed active presence-confirmation nonce form without consuming `self`.
    #[must_use]
    pub const fn active_form(&self) -> FirewallActivePresenceForm {
        self.active_form
    }

    /// Returns the widened [`FirewallPresenceSlotFormDescriptor`] without consuming `self`.
    #[must_use]
    pub const fn slot_form(&self) -> FirewallPresenceSlotFormDescriptor {
        self.active_form.into_slot_form()
    }

    /// Returns the underlying [`SingleUseFormDescriptor`] without consuming `self`.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.active_form.single_use_form_descriptor()
    }

    /// Borrows the validated presence-confirmation nonce slice after checking `expected_slot_form`, without consuming `self`.
    pub fn inspect_for_receipt(
        &self,
        expected_slot_form: FirewallPresenceSlotFormDescriptor,
    ) -> FirewallPresenceInspectReturn<'_> {
        let Some(accepted_form) = expected_slot_form.single_use_form_descriptor() else {
            return Err(FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce);
        };
        self.wrapper
            .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
            .map_err(FirewallDeclarationError::SingleUseWrapper)
    }

    /// Computes a `64`-byte domain-separated `NIST SP 800-185` `KMAC256` digest over the presence nonce without consuming `self`.
    pub fn keyed_digest(&self, digest_key: &[u8], context: &[u8]) -> FirewallKeyedDigestReturn {
        self.wrapper
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION,
                context,
            })
            .map_err(FirewallDeclarationError::SingleUseWrapper)
    }

    /// Consumes `self` once under `params.mode`, returning `SingleUseCommitReceipt` or preserving unconsumed `self` on pre-effect refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> FirewallPresenceCommitReturn {
        let Self {
            active_form,
            wrapper,
        } = self;
        match wrapper.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(commit_error) => {
                let reason = Box::new(FirewallDeclarationError::SingleUseWrapper(
                    commit_error.reason,
                ));
                let unconsumed = Self {
                    active_form,
                    wrapper: commit_error.into_unconsumed(),
                };
                Err(FirewallPresenceNonceCommitError { reason, unconsumed })
            }
        }
    }
}

impl Debug for FirewallPresenceNonce {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPresenceNonce")
            .field("active_form", &self.active_form.name())
            .field("wrapper", &self.wrapper)
            .finish()
    }
}

impl Display for FirewallPresenceNonce {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FirewallPresenceNonce(form={}, wrapper={})",
            self.active_form.name(),
            self.wrapper
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
const fn active_presence_form_tag(form: FirewallActivePresenceForm) -> u8 {
    match form {
        FirewallActivePresenceForm::SingleUsePresenceNonce32 => 1_u8,
        FirewallActivePresenceForm::SingleUsePresenceNonce64 => 2_u8,
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for FirewallPresenceNonce {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        active_presence_form_tag(self.active_form)
            .ct_eq(&active_presence_form_tag(other.active_form))
            & self.wrapper.ct_eq(&other.wrapper)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallPresenceNonce {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallPresenceNonce {}

impl FirewallPresenceNonceCommitError {
    /// Borrows the secret-free [`FirewallDeclarationError`] explaining why commit refused consumption.
    #[must_use]
    pub fn reason(&self) -> &FirewallDeclarationError {
        &self.reason
    }

    /// Moves out the intact unconsumed [`FirewallPresenceNonce`] for pre-effect single-use recovery.
    #[must_use]
    pub fn into_unconsumed(self) -> FirewallPresenceNonce {
        self.unconsumed
    }
}

impl Debug for FirewallPresenceNonceCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallPresenceNonceCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for FirewallPresenceNonceCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "firewall presence nonce commit refused ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for FirewallPresenceNonceCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.reason.as_ref())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallPresenceNonceCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && bool::from(subtle::ConstantTimeEq::ct_eq(
                &self.unconsumed,
                &other.unconsumed,
            ))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallPresenceNonceCommitError {}

const fn platform_tag(value: FirewallIdentifier) -> u8 {
    match value {
        FirewallIdentifier::Windows => 1_u8,
        FirewallIdentifier::Macos => 2_u8,
        FirewallIdentifier::Linux => 3_u8,
    }
}

const fn protocol_tag(value: FirewallTransportProtocol) -> u8 {
    match value {
        FirewallTransportProtocol::Tcp => 1_u8,
        FirewallTransportProtocol::Udp => 2_u8,
        FirewallTransportProtocol::TcpAndUdp => 3_u8,
    }
}

const fn port_selection_tag(value: FirewallPortSelectionMode) -> u8 {
    match value {
        FirewallPortSelectionMode::Random => 1_u8,
        FirewallPortSelectionMode::ExplicitPort => 2_u8,
        FirewallPortSelectionMode::ExplicitRange => 3_u8,
    }
}

const fn interface_scope_tag(value: FirewallInterfaceScope) -> u8 {
    match value {
        FirewallInterfaceScope::All => 1_u8,
        FirewallInterfaceScope::Loopback => 2_u8,
        FirewallInterfaceScope::LocalNetwork => 3_u8,
        FirewallInterfaceScope::GlobalUnicast => 4_u8,
        FirewallInterfaceScope::SpecificEndpoint => 5_u8,
    }
}

const fn port_mapping_tag(value: FirewallPortMappingPolicy) -> u8 {
    match value {
        FirewallPortMappingPolicy::On => 1_u8,
        FirewallPortMappingPolicy::Off => 2_u8,
    }
}

const fn privilege_scope_tag(value: FirewallPrivilegeScope) -> u8 {
    match value {
        FirewallPrivilegeScope::UnprivilegedApplicationPrompt => 1_u8,
        FirewallPrivilegeScope::ElevatedSystemRule => 2_u8,
    }
}

const fn principal_form_tag(value: PrincipalIdFormDescriptor) -> u8 {
    match value {
        PrincipalIdFormDescriptor::EvmBytes20 => 1_u8,
        PrincipalIdFormDescriptor::ProtocolBytes64 => 2_u8,
    }
}

const fn consent_policy_tag(value: FirewallConsentPolicy) -> u8 {
    match value {
        FirewallConsentPolicy::Prompt => 1_u8,
        FirewallConsentPolicy::PreConsented => 2_u8,
        FirewallConsentPolicy::Disabled => 3_u8,
    }
}

const fn rule_form_variant_tag(value: FirewallRuleFormDescriptor) -> u8 {
    match value {
        FirewallRuleFormDescriptor::ApplyConsentedRule { .. } => 1_u8,
        FirewallRuleFormDescriptor::QueryRuleState { .. } => 2_u8,
        FirewallRuleFormDescriptor::CompensateRule { .. } => 3_u8,
        FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. } => 4_u8,
    }
}

fn encode_rule_header_transcript(spec: &FirewallRuleSpec) -> InternalAdmissionReturn<Vec<u8>> {
    let label_bytes = spec.rule_label.as_str().as_bytes();
    let label_len_u32 = u32::try_from(label_bytes.len()).map_err(|_| {
        FirewallDeclarationError::RuleLabelExceedsMaximum {
            actual_bytes: label_bytes.len(),
            max_bytes: MAX_FIREWALL_RULE_LABEL_BYTES,
        }
    })?;
    let base = spec.rule_form.base();
    let mut transcript = Vec::with_capacity(label_bytes.len().saturating_add(40));
    transcript.extend_from_slice(&label_len_u32.to_le_bytes());
    transcript.extend_from_slice(label_bytes);
    transcript.push(rule_form_variant_tag(spec.rule_form));
    transcript.push(platform_tag(base.platform));
    transcript.push(protocol_tag(base.protocol));
    transcript.push(port_selection_tag(base.port_selection_mode));
    transcript.push(interface_scope_tag(base.interface_scope));
    transcript.push(port_mapping_tag(base.port_mapping));
    transcript.push(privilege_scope_tag(base.privilege_scope));
    transcript.push(principal_form_tag(base.principal_form));
    transcript.push(consent_policy_tag(spec.rule_form.consent_policy()));
    transcript.extend_from_slice(&spec.port_range.start_port().to_le_bytes());
    transcript.extend_from_slice(&spec.port_range.end_port().to_le_bytes());
    match spec.interface_target.kind() {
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
    Ok(transcript)
}

fn encode_execution_key_bytes(execution_key: &ExecutionStageIdempotencyKey) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(EXECUTION_KEY_SERIALIZED_BYTES);
    bytes.push(execution_key.scope_kind().tag());
    bytes.extend_from_slice(execution_key.correlation_id());
    bytes.extend_from_slice(execution_key.stage_identity_digest());
    bytes.extend_from_slice(&execution_key.issued_at_unix_millis().to_le_bytes());
    bytes
}

impl FirewallRuleSpec {
    /// Validates interface scope, port-selection span, optional specific-endpoint port containment, and authorizing principal form parity.
    pub fn try_new(params: FirewallRuleSpecConstructorParams) -> FirewallRuleSpecReturn {
        let base = params.rule_form.base();
        let actual_scope = params.interface_target.scope();
        if actual_scope != base.interface_scope {
            return Err(FirewallDeclarationError::InterfaceScopeMismatch {
                expected_scope: base.interface_scope,
                actual_scope,
            });
        }
        params.port_range.validate_for_selection_mode(
            base.port_selection_mode,
            MAX_EXPLICIT_FIREWALL_PORT_SPAN,
        )?;
        if let Some(endpoint_port) = params.interface_target.specific_port()
            && !params.port_range.contains_port(endpoint_port)
        {
            return Err(FirewallDeclarationError::SpecificEndpointPortOutsideRange {
                endpoint_port,
                range: params.port_range,
            });
        }
        let actual_principal_form = params.authorizing_principal.form_descriptor();
        if actual_principal_form != base.principal_form {
            return Err(FirewallDeclarationError::PrincipalFormMismatch {
                expected_form: base.principal_form,
                actual_form: actual_principal_form,
            });
        }
        Ok(Self {
            rule_label: params.rule_label,
            rule_form: params.rule_form,
            port_range: params.port_range,
            interface_target: params.interface_target,
            authorizing_principal: params.authorizing_principal,
        })
    }

    /// Borrows the validated owned [`FirewallRuleLabel`].
    #[must_use]
    pub const fn rule_label(&self) -> &FirewallRuleLabel {
        &self.rule_label
    }

    /// Returns the closed [`FirewallRuleFormDescriptor`].
    #[must_use]
    pub const fn rule_form(&self) -> FirewallRuleFormDescriptor {
        self.rule_form
    }

    /// Returns the validated inclusive [`FirewallPortRange`].
    #[must_use]
    pub const fn port_range(&self) -> FirewallPortRange {
        self.port_range
    }

    /// Returns the validated [`FirewallInterfaceTarget`].
    #[must_use]
    pub const fn interface_target(&self) -> FirewallInterfaceTarget {
        self.interface_target
    }

    /// Borrows the validated authorizing [`PrincipalId`].
    #[must_use]
    pub const fn authorizing_principal(&self) -> &PrincipalId {
        &self.authorizing_principal
    }

    /// Computes a `64`-byte domain-separated `NIST SP 800-185` `KMAC256` digest binding rule header, authorizing principal, and caller context.
    pub fn keyed_digest(&self, params: FirewallRuleDigestParams<'_>) -> FirewallKeyedDigestReturn {
        let rule_header = encode_rule_header_transcript(self)?;
        let rule_header_digest = params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: FIREWALL_RULE_DIGEST_CUSTOMIZATION,
                context: &rule_header,
            })
            .map_err(FirewallDeclarationError::SecretWrapper)?;
        let principal_digest = self
            .authorizing_principal
            .keyed_digest(ProductKeyedDigestParams {
                secret: params.secret,
                digest_key: params.digest_key,
                context: params.context,
            })
            .map_err(FirewallDeclarationError::DeploymentIdentity)?;
        let context_len_u32 = u32::try_from(params.context.len()).map_err(|_| {
            FirewallDeclarationError::SecretWrapper(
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
        combined.extend_from_slice(&rule_header_digest.bytes);
        combined.extend_from_slice(&principal_digest.bytes);
        combined.extend_from_slice(&context_len_u32.to_le_bytes());
        combined.extend_from_slice(params.context);
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: FIREWALL_RULE_DIGEST_CUSTOMIZATION,
                context: &combined,
            })
            .map_err(FirewallDeclarationError::SecretWrapper)
    }

    /// Computes a deterministic [`InputFingerprint`] binding `self`, `execution_key`, and optional `presence_nonce` without consuming `presence_nonce`.
    pub fn input_fingerprint(
        &self,
        params: FirewallInputFingerprintParams<'_>,
    ) -> FirewallInputFingerprintReturn {
        let operation = self.rule_form.operation_kind();
        let scope = params.execution_key.execution_scope_kind();
        if !operation.admits_execution_scope(scope) {
            return Err(FirewallDeclarationError::IncompatibleExecutionScope { operation, scope });
        }
        let presence_form = match params.presence_nonce {
            Some(nonce) => nonce.slot_form(),
            None => FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
        };
        if !FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence
            .is_satisfied_by(self.rule_form, presence_form)
        {
            return Err(FirewallDeclarationError::CrossSlotPresenceViolation {
                operation,
                presence_form,
            });
        }
        let execution_key_bytes = encode_execution_key_bytes(params.execution_key);
        let rule_digest = self.keyed_digest(FirewallRuleDigestParams {
            secret: params.secret,
            digest_key: params.digest_key,
            context: &execution_key_bytes,
        })?;
        match params.presence_nonce {
            Some(nonce) => {
                let nonce_digest = nonce.keyed_digest(params.digest_key, &execution_key_bytes)?;
                InputFingerprint::from_components(CompositeInputFingerprintParams {
                    digest_key: params.digest_key,
                    customization: params.customization,
                    public_input_bytes: &execution_key_bytes,
                    secret_digests: &[rule_digest, nonce_digest],
                })
                .map_err(FirewallDeclarationError::IdempotencyPrimitive)
            }
            None => InputFingerprint::from_components(CompositeInputFingerprintParams {
                digest_key: params.digest_key,
                customization: params.customization,
                public_input_bytes: &execution_key_bytes,
                secret_digests: &[rule_digest],
            })
            .map_err(FirewallDeclarationError::IdempotencyPrimitive),
        }
    }
}
