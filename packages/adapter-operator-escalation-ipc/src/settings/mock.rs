//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, untrusted JSON invalidator, production-typed function mock, and re-exported `proptest` generators and regression fixtures for [`super`] (`XA-04`, `RO-05`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use super::interface::{
    AdmitIpcOperatorEscalationSettingsDeps, AdmitIpcOperatorEscalationSettingsFn,
    AdmitIpcOperatorEscalationSettingsParams, AdmitIpcOperatorEscalationSettingsReturn,
    AdmitIpcOperatorEscalationSettingsSuccessReturn, DEFAULT_ESCALATION_ALERT_FRAME_BYTES,
    DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS, DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES,
    EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkTransportKind,
    IpcOperatorEscalationDefaultSettingsParams, IpcOperatorEscalationSettings,
    IpcOperatorEscalationSettingsField, IpcOperatorEscalationSettingsParams,
    IpcOperatorEscalationSettingsRegressionCase, IpcOperatorEscalationSettingsSchemaVersion,
};
pub use super::mock_proptest::{
    arb_ipc_operator_escalation_settings_json, arb_malformed_ipc_operator_escalation_settings_json,
    ipc_operator_escalation_settings_regression_cases,
};

pub(super) const DEFAULT_UNIX_SOCKET_ENDPOINT: &str = "/run/chaintorrent/operator-escalation.sock";
pub(super) const DEFAULT_WINDOWS_NAMED_PIPE_ENDPOINT: &str =
    r"\\.\pipe\chaintorrent-operator-escalation";
const DEFAULT_REGRESSION_CASE_NAME: &str = "remote_unc_named_pipe_refused";
const DEFAULT_REGRESSION_RAW_JSON_BYTES: &[u8] = br#"{"schema_version":"v1","sink_transport":"windows_named_pipe","sink_endpoint":"\\\\remote-host\\pipe\\escalation"}"#;

/// Optional overrides for [`build_admit_ipc_operator_escalation_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitIpcOperatorEscalationSettingsDepsOverrides {}

/// Builds [`AdmitIpcOperatorEscalationSettingsDeps`].
#[must_use]
pub const fn build_admit_ipc_operator_escalation_settings_deps(
    overrides: AdmitIpcOperatorEscalationSettingsDepsOverrides,
) -> AdmitIpcOperatorEscalationSettingsDeps {
    let AdmitIpcOperatorEscalationSettingsDepsOverrides {} = overrides;
    AdmitIpcOperatorEscalationSettingsDeps {}
}

/// Optional overrides for [`build_admit_ipc_operator_escalation_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitIpcOperatorEscalationSettingsParamsOverrides {}

/// Builds [`AdmitIpcOperatorEscalationSettingsParams`].
#[must_use]
pub const fn build_admit_ipc_operator_escalation_settings_params(
    overrides: AdmitIpcOperatorEscalationSettingsParamsOverrides,
) -> AdmitIpcOperatorEscalationSettingsParams {
    let AdmitIpcOperatorEscalationSettingsParamsOverrides {} = overrides;
    AdmitIpcOperatorEscalationSettingsParams {}
}

/// Optional field overrides for [`build_escalation_sink_endpoint_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EscalationSinkEndpointParamsOverrides {
    /// Optional replacement local IPC sink transport (defaults to `UnixDomainSocket`).
    pub transport: Option<EscalationSinkTransportKind>,
    /// Optional replacement endpoint address string (defaults to a valid canonical address for `transport`).
    pub address: Option<String>,
}

/// Builds [`EscalationSinkEndpointParams`], choosing a valid default address matching the selected transport when `address` is `None`.
#[must_use]
pub fn build_escalation_sink_endpoint_params(
    overrides: EscalationSinkEndpointParamsOverrides,
) -> EscalationSinkEndpointParams {
    let transport = overrides
        .transport
        .unwrap_or(EscalationSinkTransportKind::UnixDomainSocket);
    let address = overrides.address.unwrap_or_else(|| match transport {
        EscalationSinkTransportKind::UnixDomainSocket => DEFAULT_UNIX_SOCKET_ENDPOINT.to_owned(),
        EscalationSinkTransportKind::WindowsNamedPipe => {
            DEFAULT_WINDOWS_NAMED_PIPE_ENDPOINT.to_owned()
        }
    });
    EscalationSinkEndpointParams { transport, address }
}

/// Optional field overrides for [`build_escalation_sink_endpoint`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EscalationSinkEndpointOverrides {
    /// Optional replacement local IPC sink transport (defaults to `UnixDomainSocket`).
    pub transport: Option<EscalationSinkTransportKind>,
    /// Optional replacement local IPC endpoint address (defaults to a valid canonical address for `transport`).
    pub address: Option<String>,
}

/// Builds a validated [`EscalationSinkEndpoint`] through [`EscalationSinkEndpoint::try_new`].
#[must_use]
pub fn build_escalation_sink_endpoint(
    overrides: EscalationSinkEndpointOverrides,
) -> EscalationSinkEndpoint {
    let params = build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
        transport: overrides.transport,
        address: overrides.address,
    });
    EscalationSinkEndpoint::try_new(params)
        .expect("built EscalationSinkEndpoint overrides must satisfy endpoint admission")
}

/// Builds a validated Unix domain socket [`EscalationSinkEndpoint`] at the canonical test socket path.
#[must_use]
pub fn build_unix_socket_escalation_sink_endpoint() -> EscalationSinkEndpoint {
    build_escalation_sink_endpoint(EscalationSinkEndpointOverrides {
        transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
        address: None,
    })
}

/// Builds a validated local Windows named-pipe [`EscalationSinkEndpoint`] under `\\.\pipe\`.
#[must_use]
pub fn build_windows_named_pipe_escalation_sink_endpoint() -> EscalationSinkEndpoint {
    build_escalation_sink_endpoint(EscalationSinkEndpointOverrides {
        transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
        address: None,
    })
}

/// Optional field overrides for [`build_ipc_operator_escalation_settings_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationSettingsParamsOverrides {
    /// Optional replacement configuration schema version (defaults to `V1`).
    pub schema_version: Option<IpcOperatorEscalationSettingsSchemaVersion>,
    /// Optional replacement validated local IPC sink endpoint.
    pub sink_endpoint: Option<EscalationSinkEndpoint>,
    /// Optional replacement pre-parse alert frame ceiling (defaults to `DEFAULT_ESCALATION_ALERT_FRAME_BYTES`).
    pub max_alert_frame_bytes: Option<usize>,
    /// Optional replacement pre-parse receipt frame ceiling (defaults to `DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES`).
    pub max_receipt_frame_bytes: Option<usize>,
    /// Optional replacement operational call deadline in milliseconds (defaults to `DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS`).
    pub call_deadline_millis: Option<u64>,
}

/// Builds [`IpcOperatorEscalationSettingsParams`].
#[must_use]
pub fn build_ipc_operator_escalation_settings_params(
    overrides: IpcOperatorEscalationSettingsParamsOverrides,
) -> IpcOperatorEscalationSettingsParams {
    IpcOperatorEscalationSettingsParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(IpcOperatorEscalationSettingsSchemaVersion::V1),
        sink_endpoint: overrides
            .sink_endpoint
            .unwrap_or_else(build_unix_socket_escalation_sink_endpoint),
        max_alert_frame_bytes: overrides
            .max_alert_frame_bytes
            .unwrap_or(DEFAULT_ESCALATION_ALERT_FRAME_BYTES),
        max_receipt_frame_bytes: overrides
            .max_receipt_frame_bytes
            .unwrap_or(DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_ipc_operator_escalation_default_settings_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationDefaultSettingsParamsOverrides {
    /// Optional replacement configuration schema version (defaults to `V1`).
    pub schema_version: Option<IpcOperatorEscalationSettingsSchemaVersion>,
    /// Optional replacement validated local IPC sink endpoint.
    pub sink_endpoint: Option<EscalationSinkEndpoint>,
}

/// Builds [`IpcOperatorEscalationDefaultSettingsParams`].
#[must_use]
pub fn build_ipc_operator_escalation_default_settings_params(
    overrides: IpcOperatorEscalationDefaultSettingsParamsOverrides,
) -> IpcOperatorEscalationDefaultSettingsParams {
    IpcOperatorEscalationDefaultSettingsParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(IpcOperatorEscalationSettingsSchemaVersion::V1),
        sink_endpoint: overrides
            .sink_endpoint
            .unwrap_or_else(build_unix_socket_escalation_sink_endpoint),
    }
}

/// Optional field overrides for [`build_ipc_operator_escalation_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationSettingsOverrides {
    /// Optional replacement configuration schema version (defaults to `V1`).
    pub schema_version: Option<IpcOperatorEscalationSettingsSchemaVersion>,
    /// Optional replacement validated local IPC sink endpoint.
    pub sink_endpoint: Option<EscalationSinkEndpoint>,
    /// Optional replacement pre-parse alert frame ceiling.
    pub max_alert_frame_bytes: Option<usize>,
    /// Optional replacement pre-parse receipt frame ceiling.
    pub max_receipt_frame_bytes: Option<usize>,
    /// Optional replacement operational call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a validated [`IpcOperatorEscalationSettings`] through [`IpcOperatorEscalationSettings::try_new`].
#[must_use]
pub fn build_ipc_operator_escalation_settings(
    overrides: IpcOperatorEscalationSettingsOverrides,
) -> IpcOperatorEscalationSettings {
    let params = build_ipc_operator_escalation_settings_params(
        IpcOperatorEscalationSettingsParamsOverrides {
            schema_version: overrides.schema_version,
            sink_endpoint: overrides.sink_endpoint,
            max_alert_frame_bytes: overrides.max_alert_frame_bytes,
            max_receipt_frame_bytes: overrides.max_receipt_frame_bytes,
            call_deadline_millis: overrides.call_deadline_millis,
        },
    );
    IpcOperatorEscalationSettings::try_new(params)
        .expect("built IpcOperatorEscalationSettings overrides must satisfy settings bounds")
}

/// Optional field overrides for [`build_admit_ipc_operator_escalation_settings_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitIpcOperatorEscalationSettingsSuccessReturnOverrides {
    /// Optional replacement validated [`IpcOperatorEscalationSettings`].
    pub settings: Option<IpcOperatorEscalationSettings>,
}

/// Builds [`AdmitIpcOperatorEscalationSettingsSuccessReturn`].
#[must_use]
pub fn build_admit_ipc_operator_escalation_settings_success_return(
    overrides: AdmitIpcOperatorEscalationSettingsSuccessReturnOverrides,
) -> AdmitIpcOperatorEscalationSettingsSuccessReturn {
    AdmitIpcOperatorEscalationSettingsSuccessReturn {
        settings:
            overrides.settings.unwrap_or_else(|| {
                build_ipc_operator_escalation_settings(
                    IpcOperatorEscalationSettingsOverrides::default(),
                )
            }),
    }
}

/// Optional field overrides for [`build_ipc_operator_escalation_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationSettingsJsonOverrides {
    /// Optional replacement schema version (defaults to `V1`).
    pub schema_version: Option<IpcOperatorEscalationSettingsSchemaVersion>,
    /// Optional replacement local IPC sink transport (defaults to `UnixDomainSocket`).
    pub sink_transport: Option<EscalationSinkTransportKind>,
    /// Optional replacement local IPC sink endpoint address (defaults to a valid canonical address for `sink_transport`).
    pub sink_endpoint: Option<String>,
    /// Optional explicit `"max_alert_frame_bytes"` JSON field (omitted when `None`).
    pub max_alert_frame_bytes: Option<usize>,
    /// Optional explicit `"max_receipt_frame_bytes"` JSON field (omitted when `None`).
    pub max_receipt_frame_bytes: Option<usize>,
    /// Optional explicit `"call_deadline_millis"` JSON field (omitted when `None`).
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid settings JSON object carrying the required fields plus any explicitly supplied optional operational bounds.
#[must_use]
pub fn build_ipc_operator_escalation_settings_json(
    overrides: IpcOperatorEscalationSettingsJsonOverrides,
) -> serde_json::Value {
    let schema_version = overrides
        .schema_version
        .unwrap_or(IpcOperatorEscalationSettingsSchemaVersion::V1);
    let sink_transport = overrides
        .sink_transport
        .unwrap_or(EscalationSinkTransportKind::UnixDomainSocket);
    let sink_endpoint = overrides
        .sink_endpoint
        .unwrap_or_else(|| match sink_transport {
            EscalationSinkTransportKind::UnixDomainSocket => {
                DEFAULT_UNIX_SOCKET_ENDPOINT.to_owned()
            }
            EscalationSinkTransportKind::WindowsNamedPipe => {
                DEFAULT_WINDOWS_NAMED_PIPE_ENDPOINT.to_owned()
            }
        });

    let mut entries = serde_json::Map::new();
    entries.insert(
        IpcOperatorEscalationSettingsField::SchemaVersion
            .name()
            .to_owned(),
        serde_json::Value::String(schema_version.name().to_owned()),
    );
    entries.insert(
        IpcOperatorEscalationSettingsField::SinkTransport
            .name()
            .to_owned(),
        serde_json::Value::String(sink_transport.name().to_owned()),
    );
    entries.insert(
        IpcOperatorEscalationSettingsField::SinkEndpoint
            .name()
            .to_owned(),
        serde_json::Value::String(sink_endpoint),
    );
    if let Some(alert_bytes) = overrides.max_alert_frame_bytes {
        entries.insert(
            IpcOperatorEscalationSettingsField::MaxAlertFrameBytes
                .name()
                .to_owned(),
            serde_json::Value::Number(serde_json::Number::from(alert_bytes)),
        );
    }
    if let Some(receipt_bytes) = overrides.max_receipt_frame_bytes {
        entries.insert(
            IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes
                .name()
                .to_owned(),
            serde_json::Value::Number(serde_json::Number::from(receipt_bytes)),
        );
    }
    if let Some(deadline_millis) = overrides.call_deadline_millis {
        entries.insert(
            IpcOperatorEscalationSettingsField::CallDeadlineMillis
                .name()
                .to_owned(),
            serde_json::Value::Number(serde_json::Number::from(deadline_millis)),
        );
    }
    serde_json::Value::Object(entries)
}

/// Targeted corruptions applied by [`invalidate_ipc_operator_escalation_settings_json`] to synthesize untrusted malformed JSON settings documents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcOperatorEscalationSettingsJsonCorruptions {
    /// Optional replacement top-level JSON document (such as `null`, boolean, number, string, or array).
    pub replacement_document: Option<serde_json::Value>,
    /// Closed-set known fields omitted from the base valid JSON object.
    pub omit_fields: BTreeSet<IpcOperatorEscalationSettingsField>,
    /// Optional replacement raw JSON value for `"schema_version"`.
    pub schema_version: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"sink_transport"`.
    pub sink_transport: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"sink_endpoint"`.
    pub sink_endpoint: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"max_alert_frame_bytes"`.
    pub max_alert_frame_bytes: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"max_receipt_frame_bytes"`.
    pub max_receipt_frame_bytes: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"call_deadline_millis"`.
    pub call_deadline_millis: Option<serde_json::Value>,
    /// Extra untrusted JSON keys inserted into the settings object.
    pub extra_fields: BTreeMap<String, serde_json::Value>,
}

/// Produces an untrusted malformed [`serde_json::Value`] settings document from a valid base document; defaults to inserting an unrecognized key when all corruption fields are empty.
#[must_use]
pub fn invalidate_ipc_operator_escalation_settings_json(
    corruptions: IpcOperatorEscalationSettingsJsonCorruptions,
) -> serde_json::Value {
    if let Some(replacement) = corruptions.replacement_document {
        return replacement;
    }

    let is_empty_corruption = corruptions.omit_fields.is_empty()
        && corruptions.schema_version.is_none()
        && corruptions.sink_transport.is_none()
        && corruptions.sink_endpoint.is_none()
        && corruptions.max_alert_frame_bytes.is_none()
        && corruptions.max_receipt_frame_bytes.is_none()
        && corruptions.call_deadline_millis.is_none()
        && corruptions.extra_fields.is_empty();

    let mut document = build_ipc_operator_escalation_settings_json(
        IpcOperatorEscalationSettingsJsonOverrides::default(),
    );
    let entries = document
        .as_object_mut()
        .expect("default settings JSON document is a JSON object");

    if let Some(value) = corruptions.schema_version {
        entries.insert(
            IpcOperatorEscalationSettingsField::SchemaVersion
                .name()
                .to_owned(),
            value,
        );
    }
    if let Some(value) = corruptions.sink_transport {
        entries.insert(
            IpcOperatorEscalationSettingsField::SinkTransport
                .name()
                .to_owned(),
            value,
        );
    }
    if let Some(value) = corruptions.sink_endpoint {
        entries.insert(
            IpcOperatorEscalationSettingsField::SinkEndpoint
                .name()
                .to_owned(),
            value,
        );
    }
    if let Some(value) = corruptions.max_alert_frame_bytes {
        entries.insert(
            IpcOperatorEscalationSettingsField::MaxAlertFrameBytes
                .name()
                .to_owned(),
            value,
        );
    }
    if let Some(value) = corruptions.max_receipt_frame_bytes {
        entries.insert(
            IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes
                .name()
                .to_owned(),
            value,
        );
    }
    if let Some(value) = corruptions.call_deadline_millis {
        entries.insert(
            IpcOperatorEscalationSettingsField::CallDeadlineMillis
                .name()
                .to_owned(),
            value,
        );
    }
    for (key, value) in corruptions.extra_fields {
        entries.insert(key, value);
    }
    for omitted in corruptions.omit_fields {
        entries.remove(omitted.name());
    }
    if is_empty_corruption {
        entries.insert(
            "unexpected_bypass_flag".to_owned(),
            serde_json::Value::Bool(true),
        );
    }

    document
}

/// Optional field overrides for [`build_ipc_operator_escalation_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcOperatorEscalationSettingsRegressionCaseOverrides {
    /// Optional replacement descriptive regression case name.
    pub case_name: Option<String>,
    /// Optional replacement reduced raw UTF-8 JSON bytes.
    pub raw_json_bytes: Option<Vec<u8>>,
}

/// Builds a persisted [`IpcOperatorEscalationSettingsRegressionCase`] fixture defaulting to a remote UNC named-pipe refusal case.
#[must_use]
pub fn build_ipc_operator_escalation_settings_regression_case(
    overrides: IpcOperatorEscalationSettingsRegressionCaseOverrides,
) -> IpcOperatorEscalationSettingsRegressionCase {
    IpcOperatorEscalationSettingsRegressionCase {
        case_name: overrides
            .case_name
            .unwrap_or_else(|| DEFAULT_REGRESSION_CASE_NAME.to_owned()),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| DEFAULT_REGRESSION_RAW_JSON_BYTES.to_vec()),
    }
}

/// Production-typed function mock implementing [`AdmitIpcOperatorEscalationSettingsFn`] returning built defaults.
pub fn mock_admit_ipc_operator_escalation_settings(
    _deps: &AdmitIpcOperatorEscalationSettingsDeps,
    _params: AdmitIpcOperatorEscalationSettingsParams,
    _payload: serde_json::Value,
) -> AdmitIpcOperatorEscalationSettingsReturn {
    Ok(build_admit_ipc_operator_escalation_settings_success_return(
        AdmitIpcOperatorEscalationSettingsSuccessReturnOverrides::default(),
    ))
}

const _: AdmitIpcOperatorEscalationSettingsFn = mock_admit_ipc_operator_escalation_settings;
