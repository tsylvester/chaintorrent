//! Unit tests for `IdentityStageSettingsError` thread-safety, `Display`, and `std::error::Error` in [`super`].

use std::error::Error;

use super::{
    Argon2idOverrideField, CustodyUpgradeVersionPolicy, IdentityStageSettingsDomain,
    IdentityStageSettingsError, IdentityStageSettingsField,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, NF-M13
/// Contract: IdentityStageSettingsError is Send + Sync + 'static, implements std::error::Error with None source, and renders non-empty secret-free Display text for every variant.
/// Arrange: one sample of each IdentityStageSettingsError variant.
/// Act: assert Send + Sync + 'static and render Display and Error::source() on every variant.
/// Assert: every Display message is non-empty and every Error::source() returns None.
#[test]
fn settings_error_is_thread_safe_and_formats_all_variants() {
    // Arrange
    assert_send_sync_static::<IdentityStageSettingsError>();
    let variants = [
        IdentityStageSettingsError::JsonBytesExceedMaximum {
            actual_bytes: 16_385,
            max_bytes: 16_384,
        },
        IdentityStageSettingsError::InvalidUtf8Json,
        IdentityStageSettingsError::JsonDepthExceedsMaximum { max_depth: 4 },
        IdentityStageSettingsError::JsonKeyCountExceedsMaximum {
            actual_keys: 33,
            max_keys: 32,
        },
        IdentityStageSettingsError::DuplicateJsonKey {
            key: "schema_version".to_owned(),
        },
        IdentityStageSettingsError::MalformedJsonSyntax,
        IdentityStageSettingsError::ExpectedJsonObject,
        IdentityStageSettingsError::MissingRequiredField {
            field: IdentityStageSettingsField::SchemaVersion,
        },
        IdentityStageSettingsError::MissingRequiredArgon2idField {
            field: Argon2idOverrideField::Lanes,
        },
        IdentityStageSettingsError::UnknownTopLevelField {
            field_name: "extra".to_owned(),
        },
        IdentityStageSettingsError::UnknownArgon2idField {
            field_name: "extra".to_owned(),
        },
        IdentityStageSettingsError::InvalidFieldType {
            field: IdentityStageSettingsField::TauSoftFreshnessSeconds,
        },
        IdentityStageSettingsError::InvalidArgon2idFieldType {
            field: Argon2idOverrideField::MemoryKib,
        },
        IdentityStageSettingsError::IntegerOutOfRange {
            field: IdentityStageSettingsField::QuorumEndpointCount,
        },
        IdentityStageSettingsError::Argon2idIntegerOutOfRange {
            field: Argon2idOverrideField::TimeCost,
        },
        IdentityStageSettingsError::UnknownIdentifierName {
            domain: IdentityStageSettingsDomain::Argon2idPreset,
            unrecognized_name: "bad".to_owned(),
        },
        IdentityStageSettingsError::UnsupportedSchemaVersion {
            version_text: "v2".to_owned(),
        },
        IdentityStageSettingsError::InvalidMinimumRevocationTier {
            unrecognized_name: "bad".to_owned(),
        },
        IdentityStageSettingsError::InvalidDefaultSubmissionMode {
            unrecognized_name: "bad".to_owned(),
        },
        IdentityStageSettingsError::Argon2idMemoryOutOfBounds {
            memory_kib: 100,
            min_kib: 19_456,
            max_kib: 262_144,
        },
        IdentityStageSettingsError::Argon2idTimeCostOutOfBounds {
            time_cost: 1,
            min_time: 2,
            max_time: 16,
        },
        IdentityStageSettingsError::Argon2idLanesOutOfBounds {
            lanes: 0,
            min_lanes: 1,
            max_lanes: 8,
        },
        IdentityStageSettingsError::Argon2idMemoryBelowLaneMinimum {
            memory_kib: 7,
            lanes: 1,
            min_required_kib: 8,
        },
        IdentityStageSettingsError::Argon2idMemoryTimeProductOutOfBounds {
            product_kib: 1_310_720,
            min_product_kib: 38_912,
            max_product_kib: 1_048_576,
        },
        IdentityStageSettingsError::TauSoftFreshnessOutOfBounds {
            seconds: 0,
            min_seconds: 1,
            max_seconds: 86_400,
        },
        IdentityStageSettingsError::QuorumEndpointCountOutOfBounds {
            count: 2,
            min_count: 3,
            max_count: 15,
        },
        IdentityStageSettingsError::QuorumAgreementThresholdInvalid {
            threshold: 2,
            endpoint_count: 4,
        },
        IdentityStageSettingsError::OverflowChunkSizeOutOfBounds {
            chunk_size: 0,
            min_size: 1,
            max_size: 256,
        },
        IdentityStageSettingsError::MaxOverflowChunksOutOfBounds {
            requested_chunks: 0,
            min_chunks: 1,
            max_chunks: 64,
        },
        IdentityStageSettingsError::OverflowEnvelopeCountExceedsCapacity {
            overflow_count: 1_025,
            max_overflow_capacity: 1_024,
        },
        IdentityStageSettingsError::RevocationViewAgeOutOfBounds {
            seconds: 0,
            min_seconds: 1,
            max_seconds: 86_400,
        },
        IdentityStageSettingsError::CheckpointLeaseTtlOutOfBounds {
            seconds: 1,
            min_seconds: 5,
            max_seconds: 3_600,
        },
        IdentityStageSettingsError::CustodyAdapterVersionBoundsInvalid {
            min_version: 0,
            max_target_version: 1,
            floor_version: 1,
            ceiling_version: 1_024,
        },
        IdentityStageSettingsError::CustodyUpgradeVersionRefused {
            policy: CustodyUpgradeVersionPolicy::StrictNextVersion,
            previous_version: 1,
            target_version: 3,
            min_version: 1,
            max_target_version: 16,
        },
    ];

    // Act
    let rendered: Vec<(String, bool)> = variants
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for (message, source_is_none) in rendered {
        assert!(!message.is_empty());
        assert!(source_is_none);
    }
} // settings_error_is_thread_safe_and_formats_all_variants
