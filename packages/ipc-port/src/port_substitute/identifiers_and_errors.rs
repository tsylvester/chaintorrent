//! Closed-set identifier tables, boundary admission, secret-free `Display`/`Error` implementations, and form-descriptor-only `Debug` formatting for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};

use super::interface::{
    IdentifierNameFn, IdentifierWireCodeFn, InternalSubstituteAdmissionReturn, IpcPortContractDeps,
    IpcPortContractViolation, IpcPortSubstitute, IpcPortSubstituteConstructorParams,
    IpcSubstituteConfigError, IpcSubstituteDomain, IpcSubstituteDomainAdmissionReturn,
    IpcSubstituteFaultStage, IpcSubstituteFaultStageAdmissionReturn, IpcSubstituteServiceState,
    IpcSubstituteServiceStateAdmissionReturn, IpcSubstituteTransportError,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: IdentifierNameFn<T>,
    domain: IpcSubstituteDomain,
    candidate: &str,
) -> InternalSubstituteAdmissionReturn<T> {
    for &item in all {
        if name_fn(item) == candidate {
            return Ok(item);
        }
    }
    Err(IpcSubstituteConfigError::UnknownIdentifierName { domain })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_code_fn: IdentifierWireCodeFn<T>,
    domain: IpcSubstituteDomain,
    wire_code: u8,
) -> InternalSubstituteAdmissionReturn<T> {
    if wire_code == 0_u8 {
        return Err(IpcSubstituteConfigError::UnknownWireCode { domain, wire_code });
    }
    for &item in all {
        if wire_code_fn(item) == wire_code {
            return Ok(item);
        }
    }
    Err(IpcSubstituteConfigError::UnknownWireCode { domain, wire_code })
}

impl IpcSubstituteDomain {
    /// Complete ordered array of all three closed [`IpcSubstituteDomain`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Domain, Self::ServiceState, Self::FaultStage];

    /// Total canonical lowercase snake-case spelling for this substitute identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ServiceState => "service_state",
            Self::FaultStage => "fault_stage",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ServiceState => 2_u8,
            Self::FaultStage => 3_u8,
        }
    }

    /// Admits exact canonical boundary text into [`IpcSubstituteDomain`].
    pub fn try_from_name(name: &str) -> IpcSubstituteDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a nonzero `u8` wire code (`1_u8..=3_u8`) into [`IpcSubstituteDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> IpcSubstituteDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for IpcSubstituteDomain {
    type Error = IpcSubstituteConfigError;

    fn try_from(value: &str) -> IpcSubstituteDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IpcSubstituteDomain {
    type Error = IpcSubstituteConfigError;

    fn try_from(value: u8) -> IpcSubstituteDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IpcSubstituteServiceState {
    /// Complete ordered array of all seven closed [`IpcSubstituteServiceState`] variants (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::Normal,
        Self::InboundQueueSaturated,
        Self::DeadlineExceeded,
        Self::PeerCredentialsRejected,
        Self::PresencePromptRejected,
        Self::PreEffectTransportFault,
        Self::PostCustodyTransportFault,
    ];

    /// Total canonical lowercase snake-case spelling for this substitute service state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::InboundQueueSaturated => "inbound_queue_saturated",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::PeerCredentialsRejected => "peer_credentials_rejected",
            Self::PresencePromptRejected => "presence_prompt_rejected",
            Self::PreEffectTransportFault => "pre_effect_transport_fault",
            Self::PostCustodyTransportFault => "post_custody_transport_fault",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Normal => 1_u8,
            Self::InboundQueueSaturated => 2_u8,
            Self::DeadlineExceeded => 3_u8,
            Self::PeerCredentialsRejected => 4_u8,
            Self::PresencePromptRejected => 5_u8,
            Self::PreEffectTransportFault => 6_u8,
            Self::PostCustodyTransportFault => 7_u8,
        }
    }

    /// Admits exact canonical boundary text into [`IpcSubstituteServiceState`].
    pub fn try_from_name(name: &str) -> IpcSubstituteServiceStateAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IpcSubstituteDomain::ServiceState,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code (`1_u8..=7_u8`) into [`IpcSubstituteServiceState`].
    pub fn try_from_wire_code(wire_code: u8) -> IpcSubstituteServiceStateAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IpcSubstituteDomain::ServiceState,
            wire_code,
        )
    }
}

impl TryFrom<&str> for IpcSubstituteServiceState {
    type Error = IpcSubstituteConfigError;

    fn try_from(value: &str) -> IpcSubstituteServiceStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IpcSubstituteServiceState {
    type Error = IpcSubstituteConfigError;

    fn try_from(value: u8) -> IpcSubstituteServiceStateAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IpcSubstituteFaultStage {
    /// Complete ordered array of all three closed [`IpcSubstituteFaultStage`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::PreEffect, Self::PostCustody, Self::LedgerLockPoisoned];

    /// Total canonical lowercase snake-case spelling for this substitute fault stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreEffect => "pre_effect",
            Self::PostCustody => "post_custody",
            Self::LedgerLockPoisoned => "ledger_lock_poisoned",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PreEffect => 1_u8,
            Self::PostCustody => 2_u8,
            Self::LedgerLockPoisoned => 3_u8,
        }
    }

    /// Admits exact canonical boundary text into [`IpcSubstituteFaultStage`].
    pub fn try_from_name(name: &str) -> IpcSubstituteFaultStageAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            IpcSubstituteDomain::FaultStage,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code (`1_u8..=3_u8`) into [`IpcSubstituteFaultStage`].
    pub fn try_from_wire_code(wire_code: u8) -> IpcSubstituteFaultStageAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            IpcSubstituteDomain::FaultStage,
            wire_code,
        )
    }
}

impl TryFrom<&str> for IpcSubstituteFaultStage {
    type Error = IpcSubstituteConfigError;

    fn try_from(value: &str) -> IpcSubstituteFaultStageAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IpcSubstituteFaultStage {
    type Error = IpcSubstituteConfigError;

    fn try_from(value: u8) -> IpcSubstituteFaultStageAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl Display for IpcSubstituteTransportError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ipc_substitute_transport_error(member_id={}, fault_stage={})",
            self.member_id.name(),
            self.fault_stage.name()
        )
    }
}

impl Error for IpcSubstituteTransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for IpcSubstituteConfigError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    f,
                    "unknown ipc substitute identifier name in domain {}",
                    domain.name()
                )
            }
            Self::UnknownWireCode { domain, wire_code } => {
                write!(
                    f,
                    "unknown ipc substitute wire code {wire_code} in domain {}",
                    domain.name()
                )
            }
            Self::InvalidFingerprintDigestKeyMaterial { actual_kind } => {
                write!(
                    f,
                    "ipc substitute fingerprint digest key requires verification_secret, got {}",
                    actual_kind.name()
                )
            }
            Self::InvalidControlAuthTokenForm { form } => {
                write!(
                    f,
                    "ipc substitute control auth token form invalid(kind={}, declared_bytes={})",
                    form.material_kind().name(),
                    form.declared_byte_length()
                )
            }
            Self::ControlAuthTokenFormMismatch {
                key_form,
                wrapper_form,
            } => {
                write!(
                    f,
                    "ipc substitute control auth token form mismatch(key_kind={}, key_bytes={}, wrapper_kind={}, wrapper_bytes={})",
                    key_form.material_kind().name(),
                    key_form.declared_byte_length(),
                    wrapper_form.material_kind().name(),
                    wrapper_form.declared_byte_length()
                )
            }
            Self::MissingDeclaredControlAuthToken { expected_form } => {
                write!(
                    f,
                    "ipc substitute missing declared control auth token(kind={}, declared_bytes={})",
                    expected_form.material_kind().name(),
                    expected_form.declared_byte_length()
                )
            }
            Self::ResponsePayloadExceedsCeiling {
                actual_bytes,
                max_bytes,
            } => {
                write!(
                    f,
                    "ipc substitute response payload {actual_bytes} bytes exceeds ceiling {max_bytes}"
                )
            }
            Self::LedgerLockPoisoned => {
                write!(f, "ipc substitute ledger lock poisoned")
            }
        }
    }
}

impl Error for IpcSubstituteConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for IpcPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingScenario { state } => {
                write!(f, "missing port contract scenario {}", state.name())
            }
            Self::UnregisteredScenarioMember { state, member_id } => {
                write!(
                    f,
                    "unregistered member {} in port contract scenario {}",
                    member_id.name(),
                    state.name()
                )
            }
            Self::ProducerContract(inner) => {
                write!(f, "producer contract violation: {inner}")
            }
            Self::ConsumerContract(inner) => {
                write!(f, "consumer contract violation: {inner}")
            }
            Self::ScenarioFixtureEncoding { state, source } => {
                write!(
                    f,
                    "scenario {} fixture encoding failed: {source}",
                    state.name()
                )
            }
            Self::UnexpectedScenarioSuccess { state, operation } => {
                write!(
                    f,
                    "scenario {} unexpectedly succeeded for operation {}",
                    state.name(),
                    operation.name()
                )
            }
            Self::ScenarioDispositionMismatch {
                state,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "scenario {} disposition mismatch(expected={}, actual={})",
                    state.name(),
                    expected.name(),
                    actual.name()
                )
            }
            Self::ScenarioErrorCauseMismatch { state, member_id } => {
                write!(
                    f,
                    "scenario {} error cause mismatch for member {}",
                    state.name(),
                    member_id.name()
                )
            }
            Self::ScenarioInputRecoveryMismatch { state, member_id } => {
                write!(
                    f,
                    "scenario {} unconsumed input recovery mismatch for member {}",
                    state.name(),
                    member_id.name()
                )
            }
            Self::RecoveredNonceFollowUpFailed { member_id, source } => {
                write!(
                    f,
                    "recovered presence nonce follow-up failed for member {}: {source}",
                    member_id.name()
                )
            }
        }
    }
}

impl Error for IpcPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerContract(inner) | Self::ConsumerContract(inner) => Some(inner),
            Self::ScenarioFixtureEncoding { source, .. } => Some(source),
            Self::RecoveredNonceFollowUpFailed { source, .. } => Some(source.as_ref()),
            Self::MissingScenario { .. }
            | Self::UnregisteredScenarioMember { .. }
            | Self::UnexpectedScenarioSuccess { .. }
            | Self::ScenarioDispositionMismatch { .. }
            | Self::ScenarioErrorCauseMismatch { .. }
            | Self::ScenarioInputRecoveryMismatch { .. } => None,
        }
    }
}

impl Debug for IpcPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let token_forms: Vec<SecretFormDescriptor> =
            self.control_auth_tokens.keys().copied().collect();
        f.debug_struct("IpcPortSubstituteConstructorParams")
            .field("member_id", &self.declaration.member_id())
            .field("service_state", &self.service_state)
            .field("control_auth_token_forms", &token_forms)
            .field(
                "fingerprint_digest_key_form",
                &SecretWrapper::form_descriptor(&self.fingerprint_digest_key),
            )
            .field(
                "response_payload_body_len",
                &self.response_payload_body.len(),
            )
            .field(
                "initial_consumed_nonce_digest_count",
                &self.initial_consumed_nonce_digests.len(),
            )
            .finish()
    }
}

impl Debug for IpcPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let token_forms: Vec<SecretFormDescriptor> =
            self.control_auth_tokens.keys().copied().collect();
        f.debug_struct("IpcPortSubstitute")
            .field("member_id", &self.declaration.member_id())
            .field("service_state", &self.service_state)
            .field("control_auth_token_forms", &token_forms)
            .field(
                "fingerprint_digest_key_form",
                &SecretWrapper::form_descriptor(&self.fingerprint_digest_key),
            )
            .field(
                "response_payload_body_len",
                &self.response_payload_body.len(),
            )
            .finish()
    }
}

impl Debug for IpcPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcPortContractDeps")
            .field("scenarios", &self.scenarios)
            .finish()
    }
}
