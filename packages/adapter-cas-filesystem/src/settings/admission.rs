//! Pre-fold JSON bytes and `serde_json::Value` configuration admission for [`super`].

use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm, CasQuotaBytes,
    CasQuotaBytesConstructorParams, CasQuotaFormDescriptor, CasQuotaMode, CasSymlinkPolicyForm,
    CasTarballByteLimit, CasTarballByteLimitConstructorParams, CasTarballLimitPresetParams,
};
use serde_json::{Map, Value};

use super::interface::{
    DEFAULT_CAS_EVICTION_FORM, DEFAULT_CAS_QUOTA_FORM, DEFAULT_CAS_TARBALL_LIMIT_PRESET,
    FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1, FilesystemCasCallDeadline,
    FilesystemCasCallDeadlineParams, FilesystemCasConcurrencyLimit,
    FilesystemCasConcurrencyLimitParams, FilesystemCasJsonBytesAdmissionParams,
    FilesystemCasJsonExpectedType, FilesystemCasJsonValueAdmissionParams,
    FilesystemCasPinCardinalityLimit, FilesystemCasPinCardinalityLimitParams,
    FilesystemCasRootPath, FilesystemCasRootPathParams, FilesystemCasSettings,
    FilesystemCasSettingsError, FilesystemCasSettingsField, FilesystemCasSettingsParams,
    FilesystemCasSettingsReturn, FilesystemCasStagingSubdir, FilesystemCasStagingSubdirParams,
    MAX_CAS_MAX_CONCURRENT_COMMITS, MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
    MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES, MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH,
    MIN_CAS_MAX_CONCURRENT_COMMITS, MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
};

/// Admits untrusted raw UTF-8 JSON configuration bytes into a validated [`FilesystemCasSettings`].
///
/// Enforces [`MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES`] before invoking `serde_json::from_slice`,
/// and delegates parsed documents to [`admit_filesystem_cas_settings_value`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-04, PR-05, PR-06, BRANCH-ADMIT-BYTES-DELEGATE-VALUE, BRANCH-ADMIT-VALUE-SUCCESS
/// // Contract: admit_filesystem_cas_settings_json_bytes decodes bounded UTF-8 JSON bytes and applies declared defaults.
/// // Arrange: a minimal v1 JSON configuration byte buffer naming an absolute cas_root_path.
/// // Act: call admit_filesystem_cas_settings_json_bytes.
/// // Assert: returns Ok with matching cas_root_path, default staging_subdir, and CasIdentifier::Filesystem.
/// use adapter_cas_filesystem::settings::{
///     DEFAULT_CAS_STAGING_SUBDIR_NAME, FilesystemCasJsonBytesAdmissionParams,
///     FilesystemCasSettingsError, admit_filesystem_cas_settings_json_bytes,
/// };
/// use cas_port::declaration::CasIdentifier;
///
/// // Arrange
/// let raw_json = br#"{"schema_version":1,"cas_root_path":"/var/lib/chaintorrent/cas"}"#;
///
/// // Act
/// let settings = admit_filesystem_cas_settings_json_bytes(
///     FilesystemCasJsonBytesAdmissionParams { raw_json },
/// )?;
///
/// // Assert
/// assert_eq!(settings.cas_root_path().as_str(), "/var/lib/chaintorrent/cas");
/// assert_eq!(settings.staging_subdir().as_str(), DEFAULT_CAS_STAGING_SUBDIR_NAME);
/// assert_eq!(settings.member_identifier(), CasIdentifier::Filesystem);
/// # Ok::<(), FilesystemCasSettingsError>(())
/// ```
pub fn admit_filesystem_cas_settings_json_bytes(
    params: FilesystemCasJsonBytesAdmissionParams<'_>,
) -> FilesystemCasSettingsReturn {
    if params.raw_json.len() > MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES {
        return Err(FilesystemCasSettingsError::RawJsonExceedsCeiling {
            actual_bytes: params.raw_json.len(),
            max_bytes: MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES,
        });
    }
    let parsed: Value = serde_json::from_slice(params.raw_json)
        .map_err(|_| FilesystemCasSettingsError::MalformedJsonSyntax)?;
    admit_filesystem_cas_settings_value(FilesystemCasJsonValueAdmissionParams { document: &parsed })
}

/// Admits an untrusted parsed [`serde_json::Value`] configuration document into a validated [`FilesystemCasSettings`].
///
/// Enforces iterative structural nesting depth, object-only root framing, closed-set keys,
/// explicit `schema_version`, required `cas_root_path`, compliant policy invariants, and
/// cross-field quota coherence.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-04, PR-05, PR-06, BRANCH-ADMIT-VALUE-SUCCESS, BRANCH-ADMIT-VALUE-REJECT-NON-COMPLIANT-POLICY-OVERRIDE
/// // Contract: admit_filesystem_cas_settings_value admits compliant v1 JSON objects and refuses non-compliant symlink overrides.
/// // Arrange: a valid v1 JSON object and one requesting symlinks_permitted.
/// // Act: call admit_filesystem_cas_settings_value on both documents.
/// // Assert: the valid object succeeds with ZeroSymlinks and the non-compliant object returns NonCompliantPolicyOverride.
/// use adapter_cas_filesystem::settings::{
///     FilesystemCasJsonValueAdmissionParams, FilesystemCasSettingsError,
///     FilesystemCasSettingsField, admit_filesystem_cas_settings_value,
/// };
/// use cas_port::declaration::CasSymlinkPolicyForm;
/// use serde_json::json;
///
/// // Arrange
/// let valid = json!({"schema_version": 1, "cas_root_path": "/var/lib/chaintorrent/cas"});
/// let invalid = json!({
///     "schema_version": 1,
///     "cas_root_path": "/var/lib/chaintorrent/cas",
///     "symlink_policy": "symlinks_permitted"
/// });
///
/// // Act
/// let admitted = admit_filesystem_cas_settings_value(FilesystemCasJsonValueAdmissionParams {
///     document: &valid,
/// })?;
/// let refused = admit_filesystem_cas_settings_value(FilesystemCasJsonValueAdmissionParams {
///     document: &invalid,
/// });
///
/// // Assert
/// assert_eq!(admitted.symlink_policy(), CasSymlinkPolicyForm::ZeroSymlinks);
/// assert_eq!(
///     refused,
///     Err(FilesystemCasSettingsError::NonCompliantPolicyOverride {
///         field: FilesystemCasSettingsField::SymlinkPolicy,
///     })
/// );
/// # Ok::<(), FilesystemCasSettingsError>(())
/// ```
pub fn admit_filesystem_cas_settings_value(
    params: FilesystemCasJsonValueAdmissionParams<'_>,
) -> FilesystemCasSettingsReturn {
    check_json_depth(params.document)?;
    let map = match params.document {
        Value::Object(map) => map,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return Err(FilesystemCasSettingsError::UnexpectedJsonType {
                field: None,
                expected: FilesystemCasJsonExpectedType::Object,
            });
        }
    };
    validate_closed_keys(map)?;
    validate_schema_version(map)?;

    let cas_root_path = parse_root_path(map)?;
    let staging_subdir = parse_staging_subdir(map)?;
    validate_policy_overrides(map)?;
    let quota_form = parse_quota_form(map)?;
    let eviction_form = parse_eviction_form(map)?;
    let max_tarball_byte_limit = parse_tarball_limit(map)?;
    let call_deadline = parse_call_deadline(map)?;
    let concurrency_limit = parse_concurrency_limit(map)?;
    let pin_cardinality_limit = parse_pin_cardinality_limit(map)?;

    FilesystemCasSettings::try_new(FilesystemCasSettingsParams {
        cas_root_path,
        staging_subdir,
        quota_form,
        eviction_form,
        max_tarball_byte_limit,
        call_deadline,
        concurrency_limit,
        pin_cardinality_limit,
    })
}

fn check_json_depth(document: &Value) -> Result<(), FilesystemCasSettingsError> {
    let mut stack = vec![(document, 1_usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH {
            return Err(FilesystemCasSettingsError::JsonDepthExceedsCeiling {
                max_depth: MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH,
            });
        }
        let next_depth =
            depth
                .checked_add(1)
                .ok_or(FilesystemCasSettingsError::JsonDepthExceedsCeiling {
                    max_depth: MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH,
                })?;
        match node {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            Value::Array(items) => {
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(entries) => {
                for value in entries.values() {
                    stack.push((value, next_depth));
                }
            }
        }
    }
    Ok(())
}

fn validate_closed_keys(map: &Map<String, Value>) -> Result<(), FilesystemCasSettingsError> {
    for key in map.keys() {
        let recognized = FilesystemCasSettingsField::ALL
            .iter()
            .any(|field| field.name() == key.as_str());
        if !recognized {
            return Err(FilesystemCasSettingsError::UnknownSettingsKey);
        }
    }
    Ok(())
}

fn get_optional_str(
    map: &Map<String, Value>,
    field: FilesystemCasSettingsField,
) -> Result<Option<&str>, FilesystemCasSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or(FilesystemCasSettingsError::UnexpectedJsonType {
            field: Some(field),
            expected: FilesystemCasJsonExpectedType::String,
        })
}

fn get_optional_u64(
    map: &Map<String, Value>,
    field: FilesystemCasSettingsField,
) -> Result<Option<u64>, FilesystemCasSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    value
        .as_u64()
        .map(Some)
        .ok_or(FilesystemCasSettingsError::UnexpectedJsonType {
            field: Some(field),
            expected: FilesystemCasJsonExpectedType::UnsignedInteger,
        })
}

fn validate_schema_version(map: &Map<String, Value>) -> Result<(), FilesystemCasSettingsError> {
    let Some(declared_version) = get_optional_u64(map, FilesystemCasSettingsField::SchemaVersion)?
    else {
        return Err(FilesystemCasSettingsError::MissingRequiredField {
            field: FilesystemCasSettingsField::SchemaVersion,
        });
    };
    if declared_version != u64::from(FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1) {
        return Err(FilesystemCasSettingsError::UnsupportedSchemaVersion {
            declared_version,
            supported_version: FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1,
        });
    }
    Ok(())
}

fn parse_root_path(
    map: &Map<String, Value>,
) -> Result<FilesystemCasRootPath, FilesystemCasSettingsError> {
    let Some(raw) = get_optional_str(map, FilesystemCasSettingsField::CasRootPath)? else {
        return Err(FilesystemCasSettingsError::MissingRequiredField {
            field: FilesystemCasSettingsField::CasRootPath,
        });
    };
    FilesystemCasRootPath::try_new(FilesystemCasRootPathParams {
        raw: raw.to_owned(),
    })
}

fn parse_staging_subdir(
    map: &Map<String, Value>,
) -> Result<FilesystemCasStagingSubdir, FilesystemCasSettingsError> {
    match get_optional_str(map, FilesystemCasSettingsField::StagingSubdirName)? {
        Some(name) => FilesystemCasStagingSubdir::try_new(FilesystemCasStagingSubdirParams {
            name: name.to_owned(),
        }),
        None => Ok(FilesystemCasStagingSubdir::default_staging()),
    }
}

fn validate_policy_overrides(map: &Map<String, Value>) -> Result<(), FilesystemCasSettingsError> {
    if let Some(raw_symlink) = get_optional_str(map, FilesystemCasSettingsField::SymlinkPolicy)? {
        let policy = CasSymlinkPolicyForm::try_from_name(raw_symlink)
            .map_err(FilesystemCasSettingsError::Declaration)?;
        match policy {
            CasSymlinkPolicyForm::ZeroSymlinks => {}
            CasSymlinkPolicyForm::SymlinksPermitted => {
                return Err(FilesystemCasSettingsError::NonCompliantPolicyOverride {
                    field: FilesystemCasSettingsField::SymlinkPolicy,
                });
            }
        }
    }
    if let Some(raw_isolation) =
        get_optional_str(map, FilesystemCasSettingsField::CiphertextIsolation)?
    {
        let isolation = CasCiphertextIsolationForm::try_from_name(raw_isolation)
            .map_err(FilesystemCasSettingsError::Declaration)?;
        match isolation {
            CasCiphertextIsolationForm::IndependentFromSeedHostObligations => {}
            CasCiphertextIsolationForm::SharedWithCiphertextStore => {
                return Err(FilesystemCasSettingsError::NonCompliantPolicyOverride {
                    field: FilesystemCasSettingsField::CiphertextIsolation,
                });
            }
        }
    }
    if let Some(raw_boundary) =
        get_optional_str(map, FilesystemCasSettingsField::HitAccessBoundary)?
    {
        let boundary = CasHitAccessBoundaryForm::try_from_name(raw_boundary)
            .map_err(FilesystemCasSettingsError::Declaration)?;
        match boundary {
            CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth => {}
            CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization => {
                return Err(FilesystemCasSettingsError::NonCompliantPolicyOverride {
                    field: FilesystemCasSettingsField::HitAccessBoundary,
                });
            }
        }
    }
    Ok(())
}

fn parse_quota_form(
    map: &Map<String, Value>,
) -> Result<CasQuotaFormDescriptor, FilesystemCasSettingsError> {
    let quota_mode = match get_optional_str(map, FilesystemCasSettingsField::QuotaMode)? {
        Some(raw) => {
            CasQuotaMode::try_from_name(raw).map_err(FilesystemCasSettingsError::Declaration)?
        }
        None => DEFAULT_CAS_QUOTA_FORM.mode(),
    };
    let raw_max_retained = get_optional_u64(map, FilesystemCasSettingsField::MaxRetainedBytes)?;
    match (quota_mode, raw_max_retained) {
        (CasQuotaMode::UnboundedRetention, Some(_)) => {
            Err(FilesystemCasSettingsError::UnexpectedMaxRetainedBytesForUnboundedQuota)
        }
        (CasQuotaMode::UnboundedRetention, None) => Ok(CasQuotaFormDescriptor::UnboundedRetention),
        (CasQuotaMode::BoundedBytes, None) => {
            Err(FilesystemCasSettingsError::MissingMaxRetainedBytesForBoundedQuota)
        }
        (CasQuotaMode::BoundedBytes, Some(max_retained_bytes)) => {
            let max_retained_bytes =
                CasQuotaBytes::try_new(CasQuotaBytesConstructorParams { max_retained_bytes })
                    .map_err(FilesystemCasSettingsError::Declaration)?;
            Ok(CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes })
        }
    }
}

fn parse_eviction_form(
    map: &Map<String, Value>,
) -> Result<CasEvictionFormDescriptor, FilesystemCasSettingsError> {
    match get_optional_str(map, FilesystemCasSettingsField::EvictionPolicy)? {
        Some(raw) => CasEvictionFormDescriptor::try_from_name(raw)
            .map_err(FilesystemCasSettingsError::Declaration),
        None => Ok(DEFAULT_CAS_EVICTION_FORM),
    }
}

fn parse_tarball_limit(
    map: &Map<String, Value>,
) -> Result<CasTarballByteLimit, FilesystemCasSettingsError> {
    match get_optional_u64(map, FilesystemCasSettingsField::MaxTarballBytes)? {
        Some(max_tarball_bytes) => {
            CasTarballByteLimit::try_new(CasTarballByteLimitConstructorParams { max_tarball_bytes })
                .map_err(FilesystemCasSettingsError::Declaration)
        }
        None => Ok(CasTarballByteLimit::from_preset(
            CasTarballLimitPresetParams {
                preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET,
            },
        )),
    }
}

fn parse_call_deadline(
    map: &Map<String, Value>,
) -> Result<FilesystemCasCallDeadline, FilesystemCasSettingsError> {
    match get_optional_u64(map, FilesystemCasSettingsField::CallDeadlineMillis)? {
        Some(millis) => {
            FilesystemCasCallDeadline::try_new(FilesystemCasCallDeadlineParams { millis })
        }
        None => Ok(FilesystemCasCallDeadline::default_deadline()),
    }
}

fn parse_concurrency_limit(
    map: &Map<String, Value>,
) -> Result<FilesystemCasConcurrencyLimit, FilesystemCasSettingsError> {
    match get_optional_u64(map, FilesystemCasSettingsField::MaxConcurrentCommits)? {
        Some(raw) => match u16::try_from(raw) {
            Ok(max_concurrent_commits) => {
                FilesystemCasConcurrencyLimit::try_new(FilesystemCasConcurrencyLimitParams {
                    max_concurrent_commits,
                })
            }
            Err(_) => Err(FilesystemCasSettingsError::ConcurrencyLimitOutOfBounds {
                declared_limit: raw,
                min_limit: MIN_CAS_MAX_CONCURRENT_COMMITS,
                max_limit: MAX_CAS_MAX_CONCURRENT_COMMITS,
            }),
        },
        None => Ok(FilesystemCasConcurrencyLimit::default_limit()),
    }
}

fn parse_pin_cardinality_limit(
    map: &Map<String, Value>,
) -> Result<FilesystemCasPinCardinalityLimit, FilesystemCasSettingsError> {
    match get_optional_u64(map, FilesystemCasSettingsField::MaxPinnedProjectsPerRoot)? {
        Some(raw) => match u32::try_from(raw) {
            Ok(max_pinned_projects_per_root) => {
                FilesystemCasPinCardinalityLimit::try_new(FilesystemCasPinCardinalityLimitParams {
                    max_pinned_projects_per_root,
                })
            }
            Err(_) => Err(FilesystemCasSettingsError::PinCardinalityLimitOutOfBounds {
                declared_limit: raw,
                min_limit: MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
                max_limit: MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
            }),
        },
        None => Ok(FilesystemCasPinCardinalityLimit::default_limit()),
    }
}
