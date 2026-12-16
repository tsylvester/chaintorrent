//! Metadata-only `Debug` and `Display` implementations and `#[cfg(any(test, feature = "test-support"))]` constant-time-preserving equality for [`super`] payloads, tokens, envelopes, and outputs.

use std::fmt::{Debug, Display, Formatter};

use protocol_products::merkle_commitment::MerkleRootProduct;

use super::interface::{
    FilesystemFreshInput, FilesystemInvocationEnvelope, FilesystemPortCallPayload,
    FilesystemResumeInput, FilesystemSingleUseToken, FilesystemWriteContent,
    FilesystemWritePayload,
};

impl Debug for FilesystemWriteContent {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicOrAtRestCiphertext(bytes) => f
                .debug_struct("PublicOrAtRestCiphertext")
                .field("byte_length", &bytes.len())
                .finish(),
            Self::CustodyProtectedSecret(secret) => f
                .debug_struct("CustodyProtectedSecret")
                .field("form_descriptor", &secret.form_descriptor())
                .finish(),
        }
    }
}

impl Display for FilesystemWriteContent {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicOrAtRestCiphertext(bytes) => {
                write!(f, "PublicOrAtRestCiphertext(byte_length={})", bytes.len())
            }
            Self::CustodyProtectedSecret(secret) => {
                write!(f, "CustodyProtectedSecret({})", secret.form_descriptor())
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemWriteContent {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::PublicOrAtRestCiphertext(lhs), Self::PublicOrAtRestCiphertext(rhs)) => {
                lhs == rhs
            }
            (Self::CustodyProtectedSecret(lhs), Self::CustodyProtectedSecret(rhs)) => lhs == rhs,
            (Self::PublicOrAtRestCiphertext(_), Self::CustodyProtectedSecret(_))
            | (Self::CustodyProtectedSecret(_), Self::PublicOrAtRestCiphertext(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemWriteContent {}

impl Debug for FilesystemWritePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemWritePayload")
            .field("write_form", &self.write_form)
            .field("content", &self.content)
            .field("payload_byte_length", &self.payload_byte_length)
            .finish()
    }
}

impl Display for FilesystemWritePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemWritePayload(scope={}, bytes={}, content={})",
            self.write_form.holder_scope().name(),
            self.payload_byte_length,
            self.content
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemWritePayload {
    fn eq(&self, other: &Self) -> bool {
        self.write_form == other.write_form
            && self.payload_byte_length == other.payload_byte_length
            && self.content == other.content
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemWritePayload {}

impl Debug for FilesystemSingleUseToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wrapper(wrapper) => f.debug_tuple("Wrapper").field(wrapper).finish(),
            Self::DeploymentAllocation(allocation) => f
                .debug_tuple("DeploymentAllocation")
                .field(allocation)
                .finish(),
        }
    }
}

impl Display for FilesystemSingleUseToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wrapper(wrapper) => write!(f, "FilesystemSingleUseToken::Wrapper({wrapper})"),
            Self::DeploymentAllocation(allocation) => {
                write!(
                    f,
                    "FilesystemSingleUseToken::DeploymentAllocation({allocation})"
                )
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemSingleUseToken {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Wrapper(lhs), Self::Wrapper(rhs)) => lhs == rhs,
            (Self::DeploymentAllocation(lhs), Self::DeploymentAllocation(rhs)) => lhs == rhs,
            (Self::Wrapper(_), Self::DeploymentAllocation(_))
            | (Self::DeploymentAllocation(_), Self::Wrapper(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemSingleUseToken {}

impl Debug for FilesystemFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemFreshInput")
            .field("directive", &self.directive)
            .field("target_path_form", &self.target_path.path_form_descriptor())
            .field("principal_permission", &self.principal_permission)
            .field("optional_write_payload", &self.optional_write_payload)
            .field("optional_single_use_token", &self.optional_single_use_token)
            .field(
                "optional_merkle_root_form",
                &self
                    .optional_merkle_root
                    .as_ref()
                    .map(MerkleRootProduct::form),
            )
            .finish()
    }
}

impl Display for FilesystemFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemFreshInput(op={}, scope={}, perm={}, has_write={}, has_token={}, has_merkle={})",
            self.operation_kind().name(),
            self.target_path.holder_scope().name(),
            self.principal_permission.name(),
            self.optional_write_payload.is_some(),
            self.optional_single_use_token.is_some(),
            self.optional_merkle_root.is_some()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemFreshInput {
    fn eq(&self, other: &Self) -> bool {
        self.directive == other.directive
            && self.target_path == other.target_path
            && self.principal_permission == other.principal_permission
            && self.optional_write_payload == other.optional_write_payload
            && self.optional_single_use_token == other.optional_single_use_token
            && self.optional_merkle_root == other.optional_merkle_root
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemFreshInput {}

impl Display for FilesystemResumeInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemResumeInput(op={}, scope={}, perm={}, has_merkle={})",
            self.operation_kind().name(),
            self.target_path.holder_scope().name(),
            self.principal_permission.name(),
            self.optional_merkle_root.is_some()
        )
    }
}

impl Debug for FilesystemInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(fresh) => f.debug_tuple("Fresh").field(fresh).finish(),
            Self::ResumeByKey(resume) => f
                .debug_struct("ResumeByKey")
                .field("operation_kind", &resume.operation_kind())
                .field(
                    "target_path_form",
                    &resume.target_path().path_form_descriptor(),
                )
                .field("principal_permission", &resume.principal_permission())
                .field(
                    "optional_merkle_root_form",
                    &resume.optional_merkle_root().map(MerkleRootProduct::form),
                )
                .finish(),
        }
    }
}

impl Display for FilesystemInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(fresh) => write!(f, "FilesystemInvocationEnvelope::Fresh({fresh})"),
            Self::ResumeByKey(resume) => {
                write!(f, "FilesystemInvocationEnvelope::ResumeByKey({resume})")
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(lhs), Self::Fresh(rhs)) => lhs == rhs,
            (Self::ResumeByKey(lhs), Self::ResumeByKey(rhs)) => lhs == rhs,
            (Self::Fresh(_), Self::ResumeByKey(_)) | (Self::ResumeByKey(_), Self::Fresh(_)) => {
                false
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemInvocationEnvelope {}

impl Debug for FilesystemPortCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemPortCallPayload")
            .field("idempotency_scope", &self.idempotency_key.scope_kind())
            .field("optional_fencing_token", &self.optional_fencing_token)
            .field(
                "has_input_fingerprint",
                &self.optional_input_fingerprint.is_some(),
            )
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for FilesystemPortCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemPortCallPayload(key_scope={}, fenced={}, fingerprinted={}, envelope={})",
            self.idempotency_key.scope_kind().name(),
            self.optional_fencing_token.is_some(),
            self.optional_input_fingerprint.is_some(),
            self.envelope
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemPortCallPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key
            && self.optional_fencing_token == other.optional_fencing_token
            && self.optional_input_fingerprint == other.optional_input_fingerprint
            && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemPortCallPayload {}
