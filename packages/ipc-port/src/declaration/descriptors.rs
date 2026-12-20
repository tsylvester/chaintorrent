//! Closed bounded form descriptor metadata, validation, pre-parse size checking, canonical byte sizing, and single-use form projections for [`super`].

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};

use super::interface::{
    IPC_ENCODING_VERSION_TAG_BYTES, IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor,
    IpcControlPrincipalFormValidationReturn, IpcDeclarationError, IpcFrameBoundFormDescriptor,
    IpcFrameBoundValidationReturn, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeFormValidationReturn, IpcPresenceConfirmationSurface,
    IpcPresenceNonceEncodedLengthReturn, IpcPresenceNonceFormDescriptor,
    IpcPresenceNonceFormValidationReturn, IpcPresenceNonceSingleUseFormReturn,
    IpcPresenceReceiptEncodedLengthReturn, IpcPresenceReceiptFormDescriptor,
    IpcPrincipalAuthMechanism, MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_INBOUND_QUEUE_DEPTH,
    MAX_PRE_PARSE_FRAME_BYTES, MAX_PRESENCE_CONFIRMATION_TTL_MILLIS, MAX_PRESENCE_NONCE_BYTES,
    MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_INBOUND_QUEUE_DEPTH, MIN_PRE_PARSE_FRAME_BYTES,
    MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_PRESENCE_NONCE_BYTES, PreParseFrameSizeCheckParams,
    PreParseFrameSizeCheckReturn,
};

pub(super) const fn principal_encoded_byte_len(form: PrincipalIdFormDescriptor) -> usize {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    }
}

impl IpcFrameBoundFormDescriptor {
    /// Total canonical lowercase snake-case spelling for this frame-bound form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LengthPrefixedBoundedFrame { .. } => "length_prefixed_bounded_frame",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LengthPrefixedBoundedFrame { .. } => 1_u8,
        }
    }

    /// Validates inbound/outbound frame ceilings (`256..=1_048_576`) and inbound queue depth (`1..=1_024`).
    pub fn validate(self) -> IpcFrameBoundValidationReturn {
        let Self::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes,
            max_outbound_frame_bytes,
            max_inbound_queue_depth,
        } = self;
        if !(MIN_PRE_PARSE_FRAME_BYTES..=MAX_PRE_PARSE_FRAME_BYTES)
            .contains(&max_inbound_frame_bytes)
        {
            return Err(IpcDeclarationError::FrameBoundOutOfRange {
                direction: IpcFrameDirection::Inbound,
                bound_bytes: max_inbound_frame_bytes,
                min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
            });
        }
        if !(MIN_PRE_PARSE_FRAME_BYTES..=MAX_PRE_PARSE_FRAME_BYTES)
            .contains(&max_outbound_frame_bytes)
        {
            return Err(IpcDeclarationError::FrameBoundOutOfRange {
                direction: IpcFrameDirection::Outbound,
                bound_bytes: max_outbound_frame_bytes,
                min_bytes: MIN_PRE_PARSE_FRAME_BYTES,
                max_bytes: MAX_PRE_PARSE_FRAME_BYTES,
            });
        }
        if !(MIN_INBOUND_QUEUE_DEPTH..=MAX_INBOUND_QUEUE_DEPTH).contains(&max_inbound_queue_depth) {
            return Err(IpcDeclarationError::InboundQueueDepthOutOfRange {
                depth: max_inbound_queue_depth,
                min_depth: MIN_INBOUND_QUEUE_DEPTH,
                max_depth: MAX_INBOUND_QUEUE_DEPTH,
            });
        }
        Ok(self)
    }

    /// Evaluates a declared wire frame byte count against the directional pre-parse bound strictly before parsing (`XA-01`).
    pub fn check_pre_parse_frame_size(
        self,
        params: PreParseFrameSizeCheckParams,
    ) -> PreParseFrameSizeCheckReturn {
        let validated = self.validate()?;
        let Self::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes,
            max_outbound_frame_bytes,
            ..
        } = validated;
        if params.declared_frame_bytes == 0_u32 {
            return Err(IpcDeclarationError::EmptyFrame);
        }
        let max_bound_bytes = match params.direction {
            IpcFrameDirection::Inbound => max_inbound_frame_bytes,
            IpcFrameDirection::Outbound => max_outbound_frame_bytes,
        };
        if params.declared_frame_bytes > max_bound_bytes {
            return Err(IpcDeclarationError::FrameSizeExceedsPreParseBound {
                direction: params.direction,
                actual_bytes: params.declared_frame_bytes,
                max_bound_bytes,
            });
        }
        Ok(params.declared_frame_bytes)
    }
}

impl IpcControlPrincipalFormDescriptor {
    /// Total canonical lowercase snake-case spelling for this control-principal form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PackageCallerOnly => "package_caller_only",
            Self::ControlPrincipalPeerCreds { .. } => "control_principal_peer_creds",
            Self::ControlPrincipalTokenFile { .. } => "control_principal_token_file",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PackageCallerOnly => 1_u8,
            Self::ControlPrincipalPeerCreds { .. } => 2_u8,
            Self::ControlPrincipalTokenFile { .. } => 3_u8,
        }
    }

    /// Returns the closed [`IpcPrincipalAuthMechanism`] paired with this form descriptor.
    #[must_use]
    pub const fn auth_mechanism(self) -> IpcPrincipalAuthMechanism {
        match self {
            Self::PackageCallerOnly => IpcPrincipalAuthMechanism::UnauthenticatedLocal,
            Self::ControlPrincipalPeerCreds { .. } => IpcPrincipalAuthMechanism::OsPeerCredentials,
            Self::ControlPrincipalTokenFile { .. } => IpcPrincipalAuthMechanism::UserOnlyTokenFile,
        }
    }

    /// Returns the maximum [`IpcCallerAuthorityTier`] permitted by this form descriptor.
    #[must_use]
    pub const fn max_authority_tier(self) -> IpcCallerAuthorityTier {
        match self {
            Self::PackageCallerOnly => IpcCallerAuthorityTier::AnyLocalCaller,
            Self::ControlPrincipalPeerCreds {
                allows_local_presence_escalation,
                ..
            }
            | Self::ControlPrincipalTokenFile {
                allows_local_presence_escalation,
                ..
            } => {
                if allows_local_presence_escalation {
                    IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
                } else {
                    IpcCallerAuthorityTier::ControlPrincipal
                }
            }
        }
    }

    /// Returns the required [`PrincipalIdFormDescriptor`] for authenticated control callers, or `None` for `PackageCallerOnly`.
    #[must_use]
    pub const fn principal_form(self) -> Option<PrincipalIdFormDescriptor> {
        match self {
            Self::PackageCallerOnly => None,
            Self::ControlPrincipalPeerCreds { principal_form, .. }
            | Self::ControlPrincipalTokenFile { principal_form, .. } => Some(principal_form),
        }
    }

    /// Returns the required memory-only `VerificationSecret` form descriptor for `ControlPrincipalTokenFile`, or `None` otherwise.
    #[must_use]
    pub const fn token_secret_form(self) -> Option<SecretFormDescriptor> {
        match self {
            Self::PackageCallerOnly | Self::ControlPrincipalPeerCreds { .. } => None,
            Self::ControlPrincipalTokenFile {
                token_secret_form, ..
            } => Some(token_secret_form),
        }
    }

    /// Validates token material kind (`VerificationSecret`) and byte length (`32..=64`) on `ControlPrincipalTokenFile`.
    pub fn validate(self) -> IpcControlPrincipalFormValidationReturn {
        match self {
            Self::PackageCallerOnly | Self::ControlPrincipalPeerCreds { .. } => Ok(self),
            Self::ControlPrincipalTokenFile {
                token_secret_form, ..
            } => {
                let actual_kind = token_secret_form.material_kind();
                if actual_kind != SecretMaterialKind::VerificationSecret {
                    return Err(IpcDeclarationError::ControlTokenMaterialKindInvalid {
                        actual_kind,
                    });
                }
                let declared_bytes = token_secret_form.declared_byte_length();
                if !(MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES)
                    .contains(&declared_bytes)
                {
                    return Err(IpcDeclarationError::ControlTokenLengthOutOfRange {
                        declared_bytes,
                        min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
                        max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
                    });
                }
                Ok(self)
            }
        }
    }
}

impl IpcPresenceNonceFormDescriptor {
    /// Total canonical lowercase snake-case spelling for this presence-nonce form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DaemonIssuedPendingNonce { .. } => "daemon_issued_pending_nonce",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DaemonIssuedPendingNonce { .. } => 1_u8,
        }
    }

    /// Validates nonce length (`32..=64`) and maximum confirmation TTL (`5_000..=300_000`).
    pub fn validate(self) -> IpcPresenceNonceFormValidationReturn {
        let Self::DaemonIssuedPendingNonce {
            nonce_byte_length,
            max_ttl_millis,
            ..
        } = self;
        if !(MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES).contains(&nonce_byte_length) {
            return Err(IpcDeclarationError::PresenceNonceLengthOutOfRange {
                declared_bytes: nonce_byte_length,
                min_bytes: MIN_PRESENCE_NONCE_BYTES,
                max_bytes: MAX_PRESENCE_NONCE_BYTES,
            });
        }
        if !(MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=MAX_PRESENCE_CONFIRMATION_TTL_MILLIS)
            .contains(&max_ttl_millis)
        {
            return Err(IpcDeclarationError::PresenceTtlOutOfRange {
                ttl_millis: max_ttl_millis,
                min_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
                max_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
            });
        }
        Ok(self)
    }

    /// Computes exact `V1` canonical byte length using checked arithmetic.
    pub fn encoded_byte_length(self) -> IpcPresenceNonceEncodedLengthReturn {
        let validated = self.validate()?;
        let Self::DaemonIssuedPendingNonce {
            nonce_byte_length,
            principal_form,
            ..
        } = validated;
        let principal_len = principal_encoded_byte_len(principal_form);
        IPC_ENCODING_VERSION_TAG_BYTES
            .checked_add(1) // surface
            .and_then(|n| n.checked_add(1)) // operation
            .and_then(|n| n.checked_add(CORRELATION_ID_BYTE_LENGTH))
            .and_then(|n| n.checked_add(1)) // principal_form
            .and_then(|n| n.checked_add(principal_len))
            .and_then(|n| n.checked_add(8)) // issued_at_le
            .and_then(|n| n.checked_add(8)) // expires_at_le
            .and_then(|n| n.checked_add(1)) // nonce_len_u8
            .and_then(|n| n.checked_add(nonce_byte_length))
            .ok_or(IpcDeclarationError::ArithmeticOverflow)
    }

    /// Projects this presence-nonce form descriptor onto [`SingleUseFormDescriptor::PublicUnscoped`].
    pub fn single_use_form_descriptor(self) -> IpcPresenceNonceSingleUseFormReturn {
        let declared_byte_length = self.encoded_byte_length()?;
        Ok(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length,
        })
    }
}

impl IpcPresenceReceiptFormDescriptor {
    /// Total canonical lowercase snake-case spelling for this presence-receipt form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DaemonConfirmedPresenceReceipt { .. } => "daemon_confirmed_presence_receipt",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DaemonConfirmedPresenceReceipt { .. } => 1_u8,
        }
    }

    /// Returns the bound caller [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::DaemonConfirmedPresenceReceipt { principal_form, .. } => principal_form,
        }
    }

    /// Returns the daemon-owned interactive [`IpcPresenceConfirmationSurface`].
    #[must_use]
    pub const fn confirmation_surface(self) -> IpcPresenceConfirmationSurface {
        match self {
            Self::DaemonConfirmedPresenceReceipt {
                confirmation_surface,
                ..
            } => confirmation_surface,
        }
    }

    /// Computes exact `V1` canonical byte length (`129` for `EvmBytes20` or `173` for `ProtocolBytes64`) using checked arithmetic.
    pub fn encoded_byte_length(self) -> IpcPresenceReceiptEncodedLengthReturn {
        let principal_len = principal_encoded_byte_len(self.principal_form());
        IPC_ENCODING_VERSION_TAG_BYTES
            .checked_add(1) // surface
            .and_then(|n| n.checked_add(1)) // operation
            .and_then(|n| n.checked_add(CORRELATION_ID_BYTE_LENGTH))
            .and_then(|n| n.checked_add(1)) // principal_form
            .and_then(|n| n.checked_add(principal_len))
            .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH)) // nonce_digest
            .and_then(|n| n.checked_add(8)) // confirmed_at_le
            .and_then(|n| n.checked_add(1)) // consent_trace_recorded
            .ok_or(IpcDeclarationError::ArithmeticOverflow)
    }
}

impl IpcFrameEnvelopeFormDescriptor {
    /// Total canonical lowercase snake-case spelling for this frame-envelope form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FramedOperationEnvelope { .. } => "framed_operation_envelope",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FramedOperationEnvelope { .. } => 1_u8,
        }
    }

    /// Returns this envelope's [`IpcFrameDirection`].
    #[must_use]
    pub const fn direction(self) -> IpcFrameDirection {
        match self {
            Self::FramedOperationEnvelope { direction, .. } => direction,
        }
    }

    /// Returns this envelope's [`IpcFrameBoundFormDescriptor`].
    #[must_use]
    pub const fn frame_bound(self) -> IpcFrameBoundFormDescriptor {
        match self {
            Self::FramedOperationEnvelope { frame_bound, .. } => frame_bound,
        }
    }

    /// Returns this envelope's [`IpcCallerAuthorityTier`].
    #[must_use]
    pub const fn authority_tier(self) -> IpcCallerAuthorityTier {
        match self {
            Self::FramedOperationEnvelope { authority_tier, .. } => authority_tier,
        }
    }

    /// Returns whether operations on this envelope require an issue-time `StageIdempotencyKey`.
    #[must_use]
    pub const fn requires_idempotency_key(self) -> bool {
        match self {
            Self::FramedOperationEnvelope {
                requires_idempotency_key,
                ..
            } => requires_idempotency_key,
        }
    }

    /// Validates `frame_bound` and refuses `AnyLocalCaller` combined with `requires_idempotency_key == true`.
    pub fn validate(self) -> IpcFrameEnvelopeFormValidationReturn {
        let Self::FramedOperationEnvelope {
            frame_bound,
            authority_tier,
            requires_idempotency_key,
            ..
        } = self;
        let _ = frame_bound.validate()?;
        if authority_tier == IpcCallerAuthorityTier::AnyLocalCaller && requires_idempotency_key {
            return Err(IpcDeclarationError::IdempotencyKeyNotPermittedForAnyLocalCaller);
        }
        Ok(self)
    }
}
