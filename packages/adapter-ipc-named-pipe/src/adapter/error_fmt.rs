//! Secret-free `std::fmt::Display`, `std::error::Error`, and form-descriptor-only `std::fmt::Debug` implementations for [`super`].

use std::error::Error;
use std::fmt;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use super::interface::{
    NamedPipeIpcAdapter, NamedPipeIpcAdapterConstructorParams, NamedPipeIpcAdapterInitError,
};

impl fmt::Display for NamedPipeIpcAdapterInitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(err) => {
                write!(formatter, "named-pipe adapter declaration failed: {err}")
            }
            Self::MissingInnerEntropyCollaborator => {
                write!(
                    formatter,
                    "named-pipe adapter requires inner entropy collaborator for local-presence escalation"
                )
            }
            Self::UnexpectedInnerEntropyCollaborator => {
                write!(
                    formatter,
                    "named-pipe adapter received unexpected inner entropy collaborator without local-presence escalation"
                )
            }
            Self::EntropyMemberNotRegistered { member_id } => {
                write!(
                    formatter,
                    "named-pipe adapter inner entropy member '{}' is not registered",
                    member_id.name()
                )
            }
            Self::InvalidFingerprintDigestKeyMaterial { actual_kind } => {
                write!(
                    formatter,
                    "named-pipe adapter fingerprint_digest_key requires verification_secret material, got '{}'",
                    actual_kind.name()
                )
            }
            Self::InvalidControlAuthTokenForm { form } => {
                write!(
                    formatter,
                    "named-pipe adapter control auth token form {form:?} violates control-token bounds"
                )
            }
            Self::ControlAuthTokenFormMismatch {
                key_form,
                wrapper_form,
            } => {
                write!(
                    formatter,
                    "named-pipe adapter control auth token map key form {key_form:?} disagrees with wrapper form {wrapper_form:?}"
                )
            }
            Self::MissingDeclaredControlAuthToken { expected_form } => {
                write!(
                    formatter,
                    "named-pipe adapter missing declared control auth token for form {expected_form:?}"
                )
            }
            Self::ResponsePayloadExceedsCeiling {
                actual_bytes,
                max_bytes,
            } => {
                write!(
                    formatter,
                    "named-pipe adapter response payload length {actual_bytes} exceeds ceiling {max_bytes}"
                )
            }
            Self::RuntimeStateLockPoisoned => {
                write!(
                    formatter,
                    "named-pipe adapter internal runtime state mutex is poisoned"
                )
            }
        }
    }
}

impl Error for NamedPipeIpcAdapterInitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::MissingInnerEntropyCollaborator
            | Self::UnexpectedInnerEntropyCollaborator
            | Self::EntropyMemberNotRegistered { .. }
            | Self::InvalidFingerprintDigestKeyMaterial { .. }
            | Self::InvalidControlAuthTokenForm { .. }
            | Self::ControlAuthTokenFormMismatch { .. }
            | Self::MissingDeclaredControlAuthToken { .. }
            | Self::ResponsePayloadExceedsCeiling { .. }
            | Self::RuntimeStateLockPoisoned => None,
        }
    }
}

impl fmt::Debug for NamedPipeIpcAdapterConstructorParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token_forms: Vec<SecretFormDescriptor> =
            self.control_auth_tokens.keys().copied().collect();
        formatter
            .debug_struct("NamedPipeIpcAdapterConstructorParams")
            .field("endpoint_label", &self.settings.endpoint_label().as_str())
            .field("has_entropy_deps", &self.entropy_deps.is_some())
            .field(
                "has_entropy_declaration",
                &self.entropy_declaration.is_some(),
            )
            .field("control_auth_token_forms", &token_forms)
            .field(
                "fingerprint_digest_key_form",
                &self.fingerprint_digest_key.form_descriptor(),
            )
            .field(
                "response_payload_body_len",
                &self.response_payload_body.len(),
            )
            .finish()
    }
}

impl fmt::Debug for NamedPipeIpcAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token_forms: Vec<SecretFormDescriptor> =
            self.control_auth_tokens.keys().copied().collect();
        formatter
            .debug_struct("NamedPipeIpcAdapter")
            .field("member_id", &self.declaration.member_id().name())
            .field("pipe_endpoint_path", &self.pipe_endpoint_path)
            .field("has_inner_entropy", &self.inner_entropy.is_some())
            .field("control_auth_token_forms", &token_forms)
            .field(
                "fingerprint_digest_key_form",
                &self.fingerprint_digest_key.form_descriptor(),
            )
            .field(
                "response_payload_body_len",
                &self.response_payload_body.len(),
            )
            .finish()
    }
}
