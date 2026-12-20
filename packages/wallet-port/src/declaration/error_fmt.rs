//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`WalletDeclarationError`] and `test-support` `WalletDeclarationConformanceError`.

use std::error::Error;
use std::fmt;

#[cfg(any(test, feature = "test-support"))]
use super::interface_error::WalletDeclarationConformanceError;
use super::interface_error::WalletDeclarationError;

impl fmt::Display for WalletDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper error: {err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive error: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
            Self::KeyCommitment(err) => write!(f, "key commitment error: {err}"),
            Self::IntentAndVoucherForms(err) => write!(f, "intent and voucher forms error: {err}"),
            Self::EmptyProductEncoding => f.write_str("wallet product encoding is empty"),
            Self::ProductEncodingExceedsMaximum {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "wallet product encoding length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::TruncatedEncodingFrame {
                expected_min_bytes,
                actual_bytes,
            } => write!(
                f,
                "wallet product encoding truncated: expected at least {expected_min_bytes} bytes, got {actual_bytes}"
            ),
            Self::InvalidFixedEncodingLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "wallet session encoding length {actual_bytes} disagrees with fixed width {expected_bytes}"
            ),
            Self::TrailingEncodingBytes {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "wallet signing request has trailing bytes: expected {expected_bytes}, got {actual_bytes}"
            ),
            Self::EncodingLengthOverflow => {
                f.write_str("checked integer arithmetic overflowed while sizing wallet encoding")
            }
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(f, "unsupported wallet encoding version wire code {wire_code}")
            }
            Self::NonCanonicalReencoding => {
                f.write_str("decoded wallet product failed canonical byte-for-byte re-encoding")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name {unrecognized_name:?} in wallet domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} in wallet domain {}",
                domain.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "digest context length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "digest transcript sizing overflowed for context {context_bytes} and encoding {encoding_bytes}"
            ),
            Self::CustodySecretForbiddenInExternalWallet { material_kind } => write!(
                f,
                "custody-protected secret kind {} is forbidden in external wallet slots",
                material_kind.name()
            ),
            Self::CryptographicRuntimeSecretForbiddenInExternalWallet { material_kind } => write!(
                f,
                "cryptographic runtime secret kind {} is forbidden in external wallet slots",
                material_kind.name()
            ),
            Self::SecretSingleUseTicketForbiddenInExternalWallet => f.write_str(
                "secret-backed single-use wrapper is forbidden in external wallet presence-ticket slots",
            ),
            Self::InvalidPresenceTicketForm { actual_form } => {
                write!(f, "presence ticket form {actual_form} is not PublicUnscoped presence_confirmation_nonce")
            }
            Self::UnexpectedTransportAuthSecret => {
                f.write_str("transport session authentication secret supplied under no_transport_auth_secret policy")
            }
            Self::SagaRunScopeKeyRefused => {
                f.write_str("SagaRun scope idempotency key is refused at wallet-port execution boundary")
            }
            Self::Caip10LengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "CAIP-10 account length {actual_bytes} outside [{min_bytes}, {max_bytes}]"
            ),
            Self::InvalidCaip10AccountSyntax { byte_length } => {
                write!(f, "invalid CAIP-10 account syntax of length {byte_length}")
            }
            Self::Caip10PrincipalNamespaceMismatch {
                namespace,
                actual_principal_form,
            } => write!(
                f,
                "CAIP-10 principal form {} mismatches namespace {}",
                actual_principal_form.name(),
                namespace.name()
            ),
            Self::NamespaceUnsupportedByWalletMember {
                wallet_identifier,
                namespace,
            } => write!(
                f,
                "wallet member {} does not support CAIP-2 namespace {}",
                wallet_identifier.name(),
                namespace.name()
            ),
            Self::SessionProtocolMismatch {
                expected_protocol,
                actual_protocol,
            } => write!(
                f,
                "expected signing protocol {}, got {}",
                expected_protocol.name(),
                actual_protocol.name()
            ),
            Self::SessionFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "expected session form {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SigningRequestFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "expected signing request form {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SessionWalletMemberMismatch {
                expected_member,
                actual_member,
            } => write!(
                f,
                "expected wallet member {}, got {}",
                expected_member.name(),
                actual_member.name()
            ),
            Self::AccountChainIdMismatch {
                expected_chain_id,
                actual_chain_id,
            } => write!(
                f,
                "account chain ID {actual_chain_id} disagrees with expected {expected_chain_id}"
            ),
            Self::DisallowedSignerSchemeForProtocolOrAction {
                protocol,
                action_kind,
                actual_scheme,
            } => write!(
                f,
                "signer scheme {} is disallowed for protocol {} and action {}",
                actual_scheme.name(),
                protocol.name(),
                action_kind.name()
            ),
            Self::ZeroTargetContract => f.write_str("target contract principal is all-zero"),
            Self::ZeroActingIdentity => f.write_str("acting identity principal is all-zero"),
            Self::ZeroIntentExpiry => f.write_str("intent expiration timestamp is zero"),
            Self::ZeroEip712DomainSeparator => {
                f.write_str("EIP-712 domain separator digest is all-zero")
            }
            Self::ZeroEip712StructHash => f.write_str("EIP-712 struct hash digest is all-zero"),
            Self::ZeroUnsignedIntentDigest => {
                f.write_str("Chain_PQ unsigned intent digest is all-zero")
            }
            Self::ZeroSignerKeyCommitment => {
                f.write_str("signer 64-byte public-key commitment is all-zero")
            }
            Self::CallPayloadLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "call payload length {actual_bytes} outside [{min_bytes}, {max_bytes}]"
            ),
            Self::SigningDeadlineOutOfBounds {
                min_millis,
                max_millis,
                actual_millis,
            } => write!(
                f,
                "signing deadline {actual_millis} ms outside [{min_millis}, {max_millis}]"
            ),
            Self::RpcResponseCeilingOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "RPC response ceiling {actual_bytes} bytes outside [{min_bytes}, {max_bytes}]"
            ),
            Self::ChainPqRpcResponseCeilingBelowFloor {
                min_chain_pq_bytes,
                actual_bytes,
            } => write!(
                f,
                "Chain_PQ RPC response ceiling {actual_bytes} below minimum floor {min_chain_pq_bytes}"
            ),
            Self::EmptyWalletRpcResponse => f.write_str("external wallet RPC response is empty"),
            Self::WalletRpcResponseExceedsCeiling {
                ceiling_bytes,
                actual_bytes,
            } => write!(
                f,
                "external wallet RPC response length {actual_bytes} exceeds ceiling {ceiling_bytes}"
            ),
            Self::TransientRetryAttemptsExceedMaximum {
                max_attempts,
                actual_attempts,
            } => write!(
                f,
                "transient retry attempts {actual_attempts} exceed maximum {max_attempts}"
            ),
            Self::UnexpectedBackoffWithoutRetries => {
                f.write_str("retry backoff provided while max_transient_retries is 0")
            }
            Self::MissingBackoffForRetries => {
                f.write_str("retry backoff missing while max_transient_retries >= 1")
            }
            Self::RetryBackoffOutOfBounds {
                min_millis,
                max_millis,
                initial_millis,
                max_backoff_millis,
                deadline_millis,
            } => write!(
                f,
                "retry backoff ({initial_millis}..={max_backoff_millis} ms) invalid for [{min_millis}, {max_millis}] and deadline {deadline_millis} ms"
            ),
            Self::ScopeCollectionExceedsMaximum {
                domain,
                max_items,
                actual_items,
            } => write!(
                f,
                "scope collection in domain {} has {actual_items} items exceeding maximum {max_items}",
                domain.name()
            ),
            Self::ScopeAccountOutsideAllowedChains { account } => {
                write!(f, "scope account {account} is outside allowed_chains")
            }
            Self::ScopeContractPrincipalFormUnsupported { contract_form } => write!(
                f,
                "contract principal form {} is not covered by allowed_chains",
                contract_form.name()
            ),
            Self::EmptyRequiredDeclarationSet { required_set } => {
                write!(f, "required declaration set {} is empty", required_set.name())
            }
            Self::PlanOperationRequestFormInconsistent {
                operation,
                has_request_form,
            } => write!(
                f,
                "planned operation {} inconsistent with expected_signing_request_form present={has_request_form}",
                operation.name()
            ),
            Self::PlanPqAnchorPolicyInsufficient {
                required_minimum,
                actual_policy,
            } => write!(
                f,
                "plan PQ anchor policy {} falls below required minimum {}",
                actual_policy.name(),
                required_minimum.name()
            ),
            Self::DeclarationScopeMemberMismatch {
                declared_member,
                scope_member,
            } => write!(
                f,
                "declaration member {} disagrees with access_scope member {}",
                declared_member.name(),
                scope_member.name()
            ),
            Self::DeclarationSessionFormBelongsToDifferentMember {
                declared_member,
                session_form,
            } => write!(
                f,
                "session form {} does not belong to declared member {}",
                session_form.name(),
                declared_member.name()
            ),
            Self::DeclarationRequestFormsMismatchSessionForms => {
                f.write_str("accepted_signing_request_forms disagrees with accepted_session_forms")
            }
            Self::DeclarationEmittedFormsMismatchRequestForms => {
                f.write_str("emitted_signed_intent_forms disagrees with accepted_signing_request_forms")
            }
            Self::DeclarationMissingMlDsa87ForPqOrRotation => {
                f.write_str("declaration admitting Chain_PQ or PQ rotation must support ml_dsa_87")
            }
            Self::DeclarationMissingRequiredPqAnchorForms => {
                f.write_str("declaration admitting Chain_PQ or PQ rotation lacks required PQ anchor forms")
            }
        }
    }
}

impl Error for WalletDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::KeyCommitment(err) => Some(err),
            Self::IntentAndVoucherForms(err) => Some(err),
            Self::EmptyProductEncoding
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::TruncatedEncodingFrame { .. }
            | Self::InvalidFixedEncodingLength { .. }
            | Self::TrailingEncodingBytes { .. }
            | Self::EncodingLengthOverflow
            | Self::UnsupportedEncodingVersion { .. }
            | Self::NonCanonicalReencoding
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::CustodySecretForbiddenInExternalWallet { .. }
            | Self::CryptographicRuntimeSecretForbiddenInExternalWallet { .. }
            | Self::SecretSingleUseTicketForbiddenInExternalWallet
            | Self::InvalidPresenceTicketForm { .. }
            | Self::UnexpectedTransportAuthSecret
            | Self::SagaRunScopeKeyRefused
            | Self::Caip10LengthOutOfBounds { .. }
            | Self::InvalidCaip10AccountSyntax { .. }
            | Self::Caip10PrincipalNamespaceMismatch { .. }
            | Self::NamespaceUnsupportedByWalletMember { .. }
            | Self::SessionProtocolMismatch { .. }
            | Self::SessionFormMismatch { .. }
            | Self::SigningRequestFormMismatch { .. }
            | Self::SessionWalletMemberMismatch { .. }
            | Self::AccountChainIdMismatch { .. }
            | Self::DisallowedSignerSchemeForProtocolOrAction { .. }
            | Self::ZeroTargetContract
            | Self::ZeroActingIdentity
            | Self::ZeroIntentExpiry
            | Self::ZeroEip712DomainSeparator
            | Self::ZeroEip712StructHash
            | Self::ZeroUnsignedIntentDigest
            | Self::ZeroSignerKeyCommitment
            | Self::CallPayloadLengthOutOfBounds { .. }
            | Self::SigningDeadlineOutOfBounds { .. }
            | Self::RpcResponseCeilingOutOfBounds { .. }
            | Self::ChainPqRpcResponseCeilingBelowFloor { .. }
            | Self::EmptyWalletRpcResponse
            | Self::WalletRpcResponseExceedsCeiling { .. }
            | Self::TransientRetryAttemptsExceedMaximum { .. }
            | Self::UnexpectedBackoffWithoutRetries
            | Self::MissingBackoffForRetries
            | Self::RetryBackoffOutOfBounds { .. }
            | Self::ScopeCollectionExceedsMaximum { .. }
            | Self::ScopeAccountOutsideAllowedChains { .. }
            | Self::ScopeContractPrincipalFormUnsupported { .. }
            | Self::EmptyRequiredDeclarationSet { .. }
            | Self::PlanOperationRequestFormInconsistent { .. }
            | Self::PlanPqAnchorPolicyInsufficient { .. }
            | Self::DeclarationScopeMemberMismatch { .. }
            | Self::DeclarationSessionFormBelongsToDifferentMember { .. }
            | Self::DeclarationRequestFormsMismatchSessionForms
            | Self::DeclarationEmittedFormsMismatchRequestForms
            | Self::DeclarationMissingMlDsa87ForPqOrRotation
            | Self::DeclarationMissingRequiredPqAnchorForms => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl fmt::Display for WalletDeclarationConformanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wallet declaration conformance check {} failed: {}",
            self.check.name(),
            self.detail
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Error for WalletDeclarationConformanceError {}
