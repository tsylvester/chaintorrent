//! Closed-set `ALL`, `name`, `try_from_name`, and `TryFrom<&str>` implementations for [`super`].

use super::interface::{
    UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION, UnixSocketIpcSettingsError, UnixSocketSettingsField,
    UnixSocketSettingsFieldAdmissionReturn, UnixSocketSettingsSchemaVersion,
    UnixSocketSettingsSchemaVersionAdmissionReturn, UnixSocketSettingsValueKind,
};

impl UnixSocketSettingsSchemaVersion {
    /// All closed schema version variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase spelling of this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION,
        }
    }

    /// Admits a canonical schema version name fail-closed without echoing untrusted text.
    pub fn try_from_name(name: &str) -> UnixSocketSettingsSchemaVersionAdmissionReturn {
        if name == UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION {
            Ok(Self::V1)
        } else {
            Err(UnixSocketIpcSettingsError::UnsupportedSchemaVersion)
        }
    }
}

impl TryFrom<&str> for UnixSocketSettingsSchemaVersion {
    type Error = UnixSocketIpcSettingsError;

    fn try_from(value: &str) -> UnixSocketSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl UnixSocketSettingsField {
    /// All `15` admitted JSON settings keys in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 15] = [
        Self::SchemaVersion,
        Self::EndpointLabel,
        Self::MaxInboundFrameBytes,
        Self::MaxOutboundFrameBytes,
        Self::MaxInboundQueueDepth,
        Self::MaxCallerAuthorityTier,
        Self::ControlAuthMechanism,
        Self::ControlAuthTokenBytes,
        Self::AllowedOperations,
        Self::RequiredPresenceSurfaces,
        Self::PresenceNonceBytes,
        Self::PresenceTtlMillis,
        Self::MaxPendingPresenceNonces,
        Self::RequestDeadlineMillis,
        Self::MaxConcurrentConnections,
    ];

    /// Returns the canonical lowercase snake-case JSON key name of this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::EndpointLabel => "endpoint_label",
            Self::MaxInboundFrameBytes => "max_inbound_frame_bytes",
            Self::MaxOutboundFrameBytes => "max_outbound_frame_bytes",
            Self::MaxInboundQueueDepth => "max_inbound_queue_depth",
            Self::MaxCallerAuthorityTier => "max_caller_authority_tier",
            Self::ControlAuthMechanism => "control_auth_mechanism",
            Self::ControlAuthTokenBytes => "control_auth_token_bytes",
            Self::AllowedOperations => "allowed_operations",
            Self::RequiredPresenceSurfaces => "required_presence_surfaces",
            Self::PresenceNonceBytes => "presence_nonce_bytes",
            Self::PresenceTtlMillis => "presence_ttl_millis",
            Self::MaxPendingPresenceNonces => "max_pending_presence_nonces",
            Self::RequestDeadlineMillis => "request_deadline_millis",
            Self::MaxConcurrentConnections => "max_concurrent_connections",
        }
    }

    /// Admits an exact canonical JSON settings key name fail-closed without echoing untrusted key text.
    pub fn try_from_name(name: &str) -> UnixSocketSettingsFieldAdmissionReturn {
        match name {
            "schema_version" => Ok(Self::SchemaVersion),
            "endpoint_label" => Ok(Self::EndpointLabel),
            "max_inbound_frame_bytes" => Ok(Self::MaxInboundFrameBytes),
            "max_outbound_frame_bytes" => Ok(Self::MaxOutboundFrameBytes),
            "max_inbound_queue_depth" => Ok(Self::MaxInboundQueueDepth),
            "max_caller_authority_tier" => Ok(Self::MaxCallerAuthorityTier),
            "control_auth_mechanism" => Ok(Self::ControlAuthMechanism),
            "control_auth_token_bytes" => Ok(Self::ControlAuthTokenBytes),
            "allowed_operations" => Ok(Self::AllowedOperations),
            "required_presence_surfaces" => Ok(Self::RequiredPresenceSurfaces),
            "presence_nonce_bytes" => Ok(Self::PresenceNonceBytes),
            "presence_ttl_millis" => Ok(Self::PresenceTtlMillis),
            "max_pending_presence_nonces" => Ok(Self::MaxPendingPresenceNonces),
            "request_deadline_millis" => Ok(Self::RequestDeadlineMillis),
            "max_concurrent_connections" => Ok(Self::MaxConcurrentConnections),
            _ => Err(UnixSocketIpcSettingsError::UnknownSettingsField),
        }
    }
}

impl TryFrom<&str> for UnixSocketSettingsField {
    type Error = UnixSocketIpcSettingsError;

    fn try_from(value: &str) -> UnixSocketSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl UnixSocketSettingsValueKind {
    /// All closed JSON value kinds in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::Object,
        Self::String,
        Self::UnsignedInteger,
        Self::StringArray,
    ];

    /// Returns the canonical lowercase snake-case spelling of this JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::String => "string",
            Self::UnsignedInteger => "unsigned_integer",
            Self::StringArray => "string_array",
        }
    }
}
