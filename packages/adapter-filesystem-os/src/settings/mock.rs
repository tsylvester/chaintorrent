//! Reusable `test-support` owned-object builders, untrusted JSON invalidator, production-typed function mock, and seeded `proptest`/fuzz generators for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use filesystem_port::declaration::FilesystemHolderScope;

use super::admit_os_filesystem_settings;
use super::interface::{
    AdmitOsFilesystemSettingsDeps, AdmitOsFilesystemSettingsParams,
    AdmitOsFilesystemSettingsReturn, DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS,
    DEFAULT_FILESYSTEM_MAX_IO_BYTES, OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION, OsFilesystemSettings,
    OsFilesystemSettingsField,
};
pub use super::mock_proptest::{
    arb_malformed_os_filesystem_settings_document, arb_os_filesystem_settings,
    arb_os_filesystem_settings_document, malformed_os_filesystem_settings_seed_corpus,
};

#[cfg(windows)]
pub(super) const DEFAULT_TEST_ROOT_DIRECTORY: &str = r"C:\chaintorrent-test\plaintext-cas-store";

#[cfg(not(windows))]
pub(super) const DEFAULT_TEST_ROOT_DIRECTORY: &str =
    "/var/lib/chaintorrent-test/plaintext-cas-store";

#[cfg(windows)]
pub(super) const HOST_BARE_ROOT_DIRECTORY: &str = r"C:\";

#[cfg(not(windows))]
pub(super) const HOST_BARE_ROOT_DIRECTORY: &str = "/";

#[cfg(windows)]
pub(super) const HOST_PATH_SEPARATOR: char = '\\';

#[cfg(not(windows))]
pub(super) const HOST_PATH_SEPARATOR: char = '/';

pub(super) fn host_absolute_path_from_segments(segments: &[&str]) -> String {
    let mut path = String::from(HOST_BARE_ROOT_DIRECTORY);
    for (index, segment) in segments.iter().enumerate() {
        if index > 0 {
            path.push(HOST_PATH_SEPARATOR);
        }
        path.push_str(segment);
    }
    path
}

/// Optional field overrides for [`build_admit_os_filesystem_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitOsFilesystemSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitOsFilesystemSettingsDeps`] value.
#[must_use]
pub const fn build_admit_os_filesystem_settings_deps(
    overrides: AdmitOsFilesystemSettingsDepsOverrides,
) -> AdmitOsFilesystemSettingsDeps {
    let AdmitOsFilesystemSettingsDepsOverrides {} = overrides;
    AdmitOsFilesystemSettingsDeps {}
}

/// Optional field overrides for [`build_admit_os_filesystem_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitOsFilesystemSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitOsFilesystemSettingsParams`] value.
#[must_use]
pub const fn build_admit_os_filesystem_settings_params(
    overrides: AdmitOsFilesystemSettingsParamsOverrides,
) -> AdmitOsFilesystemSettingsParams {
    let AdmitOsFilesystemSettingsParamsOverrides {} = overrides;
    AdmitOsFilesystemSettingsParams {}
}

/// Optional field overrides for [`build_os_filesystem_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemSettingsOverrides {
    /// Optional replacement least-authority [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement host-absolute UTF-8 root directory.
    pub root_directory: Option<PathBuf>,
    /// Optional replacement operational call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement per-call I/O byte ceiling.
    pub max_io_bytes: Option<u64>,
}

pub(super) fn build_default_valid_settings_json() -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        String::from(OsFilesystemSettingsField::SchemaVersion.name()),
        serde_json::Value::Number(u64::from(OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION).into()),
    );
    map.insert(
        String::from(OsFilesystemSettingsField::HolderScope.name()),
        serde_json::Value::String(String::from(
            FilesystemHolderScope::PlaintextCasStore.name(),
        )),
    );
    map.insert(
        String::from(OsFilesystemSettingsField::RootDirectory.name()),
        serde_json::Value::String(String::from(DEFAULT_TEST_ROOT_DIRECTORY)),
    );
    map.insert(
        String::from(OsFilesystemSettingsField::CallDeadlineMillis.name()),
        serde_json::Value::Number(DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS.into()),
    );
    map.insert(
        String::from(OsFilesystemSettingsField::MaxIoBytes.name()),
        serde_json::Value::Number(DEFAULT_FILESYSTEM_MAX_IO_BYTES.into()),
    );
    serde_json::Value::Object(map)
}

/// Builds a valid [`OsFilesystemSettings`] exclusively through [`admit_os_filesystem_settings`], defaulting to `FilesystemHolderScope::PlaintextCasStore`, a deterministic host-absolute root directory, `DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS`, and `DEFAULT_FILESYSTEM_MAX_IO_BYTES`.
#[must_use]
pub fn build_os_filesystem_settings(
    overrides: OsFilesystemSettingsOverrides,
) -> OsFilesystemSettings {
    let holder_scope = overrides
        .holder_scope
        .unwrap_or(FilesystemHolderScope::PlaintextCasStore);
    let root_directory_text = match overrides.root_directory {
        Some(path) => path
            .to_str()
            .expect("override root_directory must be valid UTF-8")
            .to_owned(),
        None => String::from(DEFAULT_TEST_ROOT_DIRECTORY),
    };
    let call_deadline_millis = overrides
        .call_deadline_millis
        .unwrap_or(DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS);
    let max_io_bytes = overrides
        .max_io_bytes
        .unwrap_or(DEFAULT_FILESYSTEM_MAX_IO_BYTES);

    let mut map = serde_json::Map::new();
    map.insert(
        String::from(OsFilesystemSettingsField::SchemaVersion.name()),
        serde_json::Value::Number(u64::from(OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION).into()),
    );
    map.insert(
        String::from(OsFilesystemSettingsField::HolderScope.name()),
        serde_json::Value::String(String::from(holder_scope.name())),
    );
    map.insert(
        String::from(OsFilesystemSettingsField::RootDirectory.name()),
        serde_json::Value::String(root_directory_text),
    );
    map.insert(
        String::from(OsFilesystemSettingsField::CallDeadlineMillis.name()),
        serde_json::Value::Number(call_deadline_millis.into()),
    );
    map.insert(
        String::from(OsFilesystemSettingsField::MaxIoBytes.name()),
        serde_json::Value::Number(max_io_bytes.into()),
    );

    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    admit_os_filesystem_settings(&deps, params, serde_json::Value::Object(map))
        .expect("built OsFilesystemSettings overrides must satisfy settings admission")
}

/// Targeted corruptions applied by [`invalidate_os_filesystem_settings`] to produce untrusted malformed JSON documents without constructing invalid [`OsFilesystemSettings`] instances.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsFilesystemSettingsCorruptions {
    /// Optional replacement root JSON document (for example `null`, booleans, numbers, strings, or arrays).
    pub replacement_document: Option<serde_json::Value>,
    /// Closed-set known fields omitted from the base configuration object.
    pub omit_fields: BTreeSet<OsFilesystemSettingsField>,
    /// Optional replacement raw JSON value for `"schema_version"`.
    pub schema_version: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"holder_scope"`.
    pub holder_scope: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"root_directory"`.
    pub root_directory: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"call_deadline_millis"`.
    pub call_deadline_millis: Option<serde_json::Value>,
    /// Optional replacement raw JSON value for `"max_io_bytes"`.
    pub max_io_bytes: Option<serde_json::Value>,
    /// Extra untrusted key-value pairs inserted into the JSON object (such as unknown or oversized keys).
    pub extra_fields: BTreeMap<String, serde_json::Value>,
}

/// Produces an untrusted corrupted [`serde_json::Value`] settings document from a valid base document; defaults to inserting an unrecognized key when all corruption fields are empty.
#[must_use]
pub fn invalidate_os_filesystem_settings(
    corruptions: OsFilesystemSettingsCorruptions,
) -> serde_json::Value {
    if let Some(replacement) = corruptions.replacement_document {
        return replacement;
    }

    let is_empty_corruption = corruptions.omit_fields.is_empty()
        && corruptions.schema_version.is_none()
        && corruptions.holder_scope.is_none()
        && corruptions.root_directory.is_none()
        && corruptions.call_deadline_millis.is_none()
        && corruptions.max_io_bytes.is_none()
        && corruptions.extra_fields.is_empty();

    let mut document = build_default_valid_settings_json();
    let fields = document
        .as_object_mut()
        .expect("default settings JSON document is an object");

    if let Some(value) = corruptions.schema_version {
        fields.insert(
            String::from(OsFilesystemSettingsField::SchemaVersion.name()),
            value,
        );
    }
    if let Some(value) = corruptions.holder_scope {
        fields.insert(
            String::from(OsFilesystemSettingsField::HolderScope.name()),
            value,
        );
    }
    if let Some(value) = corruptions.root_directory {
        fields.insert(
            String::from(OsFilesystemSettingsField::RootDirectory.name()),
            value,
        );
    }
    if let Some(value) = corruptions.call_deadline_millis {
        fields.insert(
            String::from(OsFilesystemSettingsField::CallDeadlineMillis.name()),
            value,
        );
    }
    if let Some(value) = corruptions.max_io_bytes {
        fields.insert(
            String::from(OsFilesystemSettingsField::MaxIoBytes.name()),
            value,
        );
    }
    for (key, value) in corruptions.extra_fields {
        fields.insert(key, value);
    }
    for omitted in corruptions.omit_fields {
        fields.remove(omitted.name());
    }
    if is_empty_corruption {
        fields.insert(
            String::from("unexpected_setting"),
            serde_json::Value::Bool(true),
        );
    }

    document
}

/// Production-typed function mock implementing [`super::AdmitOsFilesystemSettingsFn`] and returning built defaults via `Ok(build_os_filesystem_settings(Default::default()))`.
pub fn mock_admit_os_filesystem_settings(
    _deps: &AdmitOsFilesystemSettingsDeps,
    _params: AdmitOsFilesystemSettingsParams,
    _payload: serde_json::Value,
) -> AdmitOsFilesystemSettingsReturn {
    Ok(build_os_filesystem_settings(
        OsFilesystemSettingsOverrides::default(),
    ))
}
