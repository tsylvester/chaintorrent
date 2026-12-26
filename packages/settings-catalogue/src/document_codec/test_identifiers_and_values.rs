//! Unit tests for closed-set document-codec identifiers, `SettingsDocumentByteCeiling`, `SettingsDocumentTimestamp`, and `AdmittedSettingsDocument` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use ipc_port::declaration::MIN_PRESENCE_NONCE_BYTES;

use crate::declaration::{
    MAX_SETTINGS_DOCUMENT_BYTES, MIN_SETTINGS_DOCUMENT_BYTES,
    PreParseIntakeBoundsConfigConstructorParamsOverrides, SettingsBoundFieldKind,
    SettingsDeclarationError, SettingsDocumentVersion, build_pre_parse_intake_bounds_config,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause,
};

use super::test::assert_send_sync_static;
use super::{
    AdmittedSettingsDocument, AdmittedSettingsDocumentParts,
    AdmittedSettingsDocumentPartsOverrides, DocumentCeilingFromIntakeBoundsParams,
    DocumentCeilingPresetParams, ImportSettingsDocumentDepsOverrides, ImportSettingsDocumentFn,
    ImportSettingsDocumentParams, ImportSettingsDocumentParamsOverrides,
    ImportSettingsDocumentPayload, SETTINGS_DOCUMENT_V1_ENTRY_FIELD_COUNT,
    SETTINGS_DOCUMENT_V1_TOP_LEVEL_FIELD_COUNT, STANDARD_SETTINGS_DOCUMENT_BYTES,
    SettingsDocumentByteCeiling, SettingsDocumentByteCeilingConstructorParams,
    SettingsDocumentCeilingPreset, SettingsDocumentEntryField, SettingsDocumentKind,
    SettingsDocumentMetadata, SettingsDocumentTimestamp,
    SettingsDocumentTimestampConstructorParams, SettingsDocumentV1Field,
    ValidatedSettingsDocumentTimestampParams, build_admitted_settings_document,
    build_import_settings_document_deps, build_import_settings_document_params,
    build_settings_document_timestamp, mock_import_settings_document,
};

fn expected_invalid_spelling_error() -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            setting: None,
        },
        context: None,
        unconsumed_single_use_input: None,
    })
}

/// Covers: ST-04@v2, IC-04, XA-01, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL across all four closed-set document-codec identifiers is strictly ascending in derived Ord and nonzero wire_code order matching BTreeSet iteration, and validated value objects compare deterministically via Ord.
/// Arrange: ALL arrays for SettingsDocumentKind, SettingsDocumentV1Field, SettingsDocumentEntryField, and SettingsDocumentCeilingPreset, plus ordered pairs of ceilings, timestamps, and metadata.
/// Act: insert each ALL slice into a BTreeSet, inspect adjacent Ord and wire_code pairs, and compare value objects.
/// Assert: BTreeSet iteration matches ALL exactly, wire codes increment strictly from 1..=N, and value objects order deterministically.
#[test]
fn closed_set_identifiers_and_value_objects_order_deterministically() {
    // Arrange & Act
    let kind_set: BTreeSet<SettingsDocumentKind> = SettingsDocumentKind::ALL.into_iter().collect();
    let v1_set: BTreeSet<SettingsDocumentV1Field> =
        SettingsDocumentV1Field::ALL.into_iter().collect();
    let entry_set: BTreeSet<SettingsDocumentEntryField> =
        SettingsDocumentEntryField::ALL.into_iter().collect();
    let preset_set: BTreeSet<SettingsDocumentCeilingPreset> =
        SettingsDocumentCeilingPreset::ALL.into_iter().collect();

    // Assert
    assert_eq!(
        kind_set.into_iter().collect::<Vec<_>>(),
        SettingsDocumentKind::ALL
    );
    assert_eq!(
        v1_set.into_iter().collect::<Vec<_>>(),
        SettingsDocumentV1Field::ALL
    );
    assert_eq!(
        SettingsDocumentV1Field::ALL.len(),
        SETTINGS_DOCUMENT_V1_TOP_LEVEL_FIELD_COUNT
    );
    assert_eq!(
        entry_set.into_iter().collect::<Vec<_>>(),
        SettingsDocumentEntryField::ALL
    );
    assert_eq!(
        SettingsDocumentEntryField::ALL.len(),
        SETTINGS_DOCUMENT_V1_ENTRY_FIELD_COUNT
    );
    assert_eq!(
        preset_set.into_iter().collect::<Vec<_>>(),
        SettingsDocumentCeilingPreset::ALL
    );

    for pair in SettingsDocumentKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in SettingsDocumentV1Field::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in SettingsDocumentEntryField::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in SettingsDocumentCeilingPreset::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }

    let c_min = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
        preset: SettingsDocumentCeilingPreset::Minimum256B,
    });
    let c_std = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
        preset: SettingsDocumentCeilingPreset::Standard64KiB,
    });
    let t1 = SettingsDocumentTimestamp::from_nonzero(ValidatedSettingsDocumentTimestampParams {
        unix_millis: NonZeroU64::new(100).expect("non-zero"),
    });
    let t2 = SettingsDocumentTimestamp::from_nonzero(ValidatedSettingsDocumentTimestampParams {
        unix_millis: NonZeroU64::new(200).expect("non-zero"),
    });
    let m1 = SettingsDocumentMetadata {
        schema_version: SettingsDocumentVersion::V1,
        document_kind: SettingsDocumentKind::Backup,
        exported_at_unix_millis: t1,
    };
    let m2 = SettingsDocumentMetadata {
        schema_version: SettingsDocumentVersion::V1,
        document_kind: SettingsDocumentKind::Export,
        exported_at_unix_millis: t2,
    };
    assert!(c_min < c_std);
    assert!(t1 < t2);
    assert!(m1 < m2);
} // closed_set_identifiers_and_value_objects_order_deterministically

/// Covers: ST-03@v2, ST-04@v2, IC-04, XA-01, BRANCH-IDENTIFIER-SPELLING-WIRE-CODE-AND-PRESET-BYTES, BRANCH-IDENTIFIER-ADMISSION-VALID, BRANCH-IDENTIFIER-ADMISSION-UNKNOWN
/// Contract: every closed-set document-codec identifier maps exhaustively to distinct snake-case names and nonzero wire codes 1..=N, preset max_bytes matches exact bounds, valid names/codes admit via try_from_* and TryFrom, and invalid names or zero/out-of-range codes fail closed with InvalidIdentifierSpelling.
/// Arrange: all variants across the four identifier enums plus invalid text and wire-code edge cases (0 and N+1).
/// Act: query name(), wire_code(), max_bytes(), try_from_name(), try_from_wire_code(), TryFrom<&str>, and TryFrom<u8>.
/// Assert: exact names, codes, preset bytes, round-trip admissions, and whole-error InvalidIdentifierSpelling refusals.
#[test]
fn identifier_spellings_wire_codes_presets_and_admissions_enforce_closed_sets() {
    // Arrange
    let expected_err = expected_invalid_spelling_error();
    let bad_names = ["", " ", "BACKUP", "export ", "v1", "unknown_field"];

    // Act & Assert: SettingsDocumentKind
    let kind_table = [
        (SettingsDocumentKind::Backup, "backup", 1_u8),
        (SettingsDocumentKind::Export, "export", 2_u8),
    ];
    for (variant, name, code) in kind_table {
        assert_eq!(variant.name(), name);
        assert_eq!(variant.wire_code(), code);
        assert_eq!(SettingsDocumentKind::try_from_name(name), Ok(variant));
        assert_eq!(SettingsDocumentKind::try_from(name), Ok(variant));
        assert_eq!(SettingsDocumentKind::try_from_wire_code(code), Ok(variant));
        assert_eq!(SettingsDocumentKind::try_from(code), Ok(variant));
    }
    for bad in bad_names {
        assert_eq!(
            SettingsDocumentKind::try_from_name(bad),
            Err(expected_invalid_spelling_error())
        );
        assert_eq!(
            SettingsDocumentKind::try_from(bad),
            Err(expected_invalid_spelling_error())
        );
    }
    for bad_code in [0_u8, 3_u8, u8::MAX] {
        assert_eq!(
            SettingsDocumentKind::try_from_wire_code(bad_code),
            Err(expected_invalid_spelling_error())
        );
        assert_eq!(
            SettingsDocumentKind::try_from(bad_code),
            Err(expected_invalid_spelling_error())
        );
    }

    // Act & Assert: SettingsDocumentV1Field
    let v1_table = [
        (
            SettingsDocumentV1Field::SchemaVersion,
            "schema_version",
            1_u8,
        ),
        (SettingsDocumentV1Field::DocumentKind, "document_kind", 2_u8),
        (
            SettingsDocumentV1Field::ExportedAtUnixMillis,
            "exported_at_unix_millis",
            3_u8,
        ),
        (SettingsDocumentV1Field::Entries, "entries", 4_u8),
    ];
    for (variant, name, code) in v1_table {
        assert_eq!(variant.name(), name);
        assert_eq!(variant.wire_code(), code);
        assert_eq!(SettingsDocumentV1Field::try_from_name(name), Ok(variant));
        assert_eq!(SettingsDocumentV1Field::try_from(name), Ok(variant));
        assert_eq!(
            SettingsDocumentV1Field::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(SettingsDocumentV1Field::try_from(code), Ok(variant));
    }
    for bad in bad_names {
        assert_eq!(
            SettingsDocumentV1Field::try_from_name(bad),
            Err(expected_invalid_spelling_error())
        );
    }
    for bad_code in [0_u8, 5_u8, u8::MAX] {
        assert_eq!(
            SettingsDocumentV1Field::try_from_wire_code(bad_code),
            Err(expected_invalid_spelling_error())
        );
    }

    // Act & Assert: SettingsDocumentEntryField
    let entry_table = [
        (SettingsDocumentEntryField::Key, "key", 1_u8),
        (SettingsDocumentEntryField::Value, "value", 2_u8),
    ];
    for (variant, name, code) in entry_table {
        assert_eq!(variant.name(), name);
        assert_eq!(variant.wire_code(), code);
        assert_eq!(SettingsDocumentEntryField::try_from_name(name), Ok(variant));
        assert_eq!(SettingsDocumentEntryField::try_from(name), Ok(variant));
        assert_eq!(
            SettingsDocumentEntryField::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(SettingsDocumentEntryField::try_from(code), Ok(variant));
    }
    for bad in bad_names {
        assert_eq!(
            SettingsDocumentEntryField::try_from_name(bad),
            Err(expected_invalid_spelling_error())
        );
    }
    for bad_code in [0_u8, 3_u8, u8::MAX] {
        assert_eq!(
            SettingsDocumentEntryField::try_from_wire_code(bad_code),
            Err(expected_invalid_spelling_error())
        );
    }

    // Act & Assert: SettingsDocumentCeilingPreset
    let preset_table = [
        (
            SettingsDocumentCeilingPreset::Minimum256B,
            "minimum_256b",
            1_u8,
            MIN_SETTINGS_DOCUMENT_BYTES,
        ),
        (
            SettingsDocumentCeilingPreset::Standard64KiB,
            "standard_64kib",
            2_u8,
            STANDARD_SETTINGS_DOCUMENT_BYTES,
        ),
        (
            SettingsDocumentCeilingPreset::Maximum1MiB,
            "maximum_1mib",
            3_u8,
            MAX_SETTINGS_DOCUMENT_BYTES,
        ),
    ];
    for (variant, name, code, max_bytes) in preset_table {
        assert_eq!(variant.name(), name);
        assert_eq!(variant.wire_code(), code);
        assert_eq!(variant.max_bytes(), max_bytes);
        assert_eq!(
            SettingsDocumentCeilingPreset::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(SettingsDocumentCeilingPreset::try_from(name), Ok(variant));
        assert_eq!(
            SettingsDocumentCeilingPreset::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(SettingsDocumentCeilingPreset::try_from(code), Ok(variant));
    }
    for bad in bad_names {
        assert_eq!(
            SettingsDocumentCeilingPreset::try_from_name(bad),
            Err(expected_invalid_spelling_error())
        );
    }
    for bad_code in [0_u8, 4_u8, u8::MAX] {
        assert_eq!(
            SettingsDocumentCeilingPreset::try_from_wire_code(bad_code),
            Err(expected_invalid_spelling_error())
        );
    }
    assert_eq!(expected_err.context(), None);
} // identifier_spellings_wire_codes_presets_and_admissions_enforce_closed_sets

/// Covers: ST-03@v2, XA-01, BRANCH-DOCUMENT-CEILING-BELOW-MINIMUM, BRANCH-DOCUMENT-CEILING-EXCEEDS-MAXIMUM, BRANCH-DOCUMENT-CEILING-VALID
/// Contract: SettingsDocumentByteCeiling refuses max_bytes < 256 with BoundBelowMinimum and > 1_048_576 with BoundExceedsMaximum, while admitting 256..=1_048_576 via try_new and infallibly via from_pre_parse_intake_bounds and from_preset.
/// Arrange: out-of-range values 0, 255, 1_048_577, u32::MAX, boundary valid values 256, 65_536, 1_048_576, and PreParseIntakeBoundsConfig.
/// Act: invoke try_new, from_pre_parse_intake_bounds, and from_preset.
/// Assert: exact DeclarationValidation errors on out-of-range inputs and exact max_bytes() values on valid constructions.
#[test]
fn document_byte_ceiling_enforces_min_max_bounds_and_infallible_constructors() {
    // Arrange
    let bounds = build_pre_parse_intake_bounds_config(
        PreParseIntakeBoundsConfigConstructorParamsOverrides {
            settings_document_max_bytes: Some(131_072),
            ..Default::default()
        },
    );

    // Act & Assert: below minimum
    for below in [0_u32, 1_u32, MIN_SETTINGS_DOCUMENT_BYTES.saturating_sub(1)] {
        let err =
            SettingsDocumentByteCeiling::try_new(SettingsDocumentByteCeilingConstructorParams {
                max_bytes: below,
            })
            .expect_err("below-minimum ceiling must fail");
        assert_eq!(
            err,
            SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                cause: SettingsLocalRefusalCause::DeclarationValidation {
                    source: SettingsDeclarationError::BoundBelowMinimum {
                        field: SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
                        actual: u64::from(below),
                        min_allowed: u64::from(MIN_SETTINGS_DOCUMENT_BYTES),
                    },
                },
                context: None,
                unconsumed_single_use_input: None,
            })
        );
    }

    // Act & Assert: above maximum
    for above in [MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1), u32::MAX] {
        let err =
            SettingsDocumentByteCeiling::try_new(SettingsDocumentByteCeilingConstructorParams {
                max_bytes: above,
            })
            .expect_err("over-maximum ceiling must fail");
        assert_eq!(
            err,
            SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                cause: SettingsLocalRefusalCause::DeclarationValidation {
                    source: SettingsDeclarationError::BoundExceedsMaximum {
                        field: SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
                        actual: u64::from(above),
                        max_allowed: u64::from(MAX_SETTINGS_DOCUMENT_BYTES),
                    },
                },
                context: None,
                unconsumed_single_use_input: None,
            })
        );
    }

    // Act & Assert: valid boundary and infallible constructors
    let at_min =
        SettingsDocumentByteCeiling::try_new(SettingsDocumentByteCeilingConstructorParams {
            max_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
        })
        .expect("minimum bound is valid");
    let at_max =
        SettingsDocumentByteCeiling::try_new(SettingsDocumentByteCeilingConstructorParams {
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
        .expect("maximum bound is valid");
    let from_intake = SettingsDocumentByteCeiling::from_pre_parse_intake_bounds(
        DocumentCeilingFromIntakeBoundsParams { bounds },
    );
    let from_preset = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
        preset: SettingsDocumentCeilingPreset::Standard64KiB,
    });
    assert_eq!(at_min.max_bytes(), MIN_SETTINGS_DOCUMENT_BYTES);
    assert_eq!(at_max.max_bytes(), MAX_SETTINGS_DOCUMENT_BYTES);
    assert_eq!(from_intake.max_bytes(), 131_072);
    assert_eq!(from_preset.max_bytes(), STANDARD_SETTINGS_DOCUMENT_BYTES);
} // document_byte_ceiling_enforces_min_max_bounds_and_infallible_constructors

/// Covers: ST-03@v2, XA-01, BRANCH-DOCUMENT-TIMESTAMP-ZERO-REFUSED, BRANCH-DOCUMENT-TIMESTAMP-VALID
/// Contract: SettingsDocumentTimestamp refuses 0_u64 with UnexpectedFieldType and admits >= 1 via try_new and from_nonzero.
/// Arrange: 0_u64, 1_u64, u64::MAX, and NonZeroU64(1).
/// Act: construct via try_new and from_nonzero and read unix_millis() and nonzero_unix_millis().
/// Assert: 0_u64 returns whole UnexpectedFieldType error; valid inputs succeed and expose identical getters.
#[test]
fn document_timestamp_refuses_zero_and_admits_nonzero_values() {
    // Arrange
    let one_nz = NonZeroU64::new(1).expect("1 is non-zero");

    // Act
    let zero_err = SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
        unix_millis: 0,
    })
    .expect_err("zero timestamp must fail");
    let from_one = SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
        unix_millis: 1,
    })
    .expect("1 must be admitted");
    let from_nz =
        SettingsDocumentTimestamp::from_nonzero(ValidatedSettingsDocumentTimestampParams {
            unix_millis: one_nz,
        });
    let from_max = SettingsDocumentTimestamp::try_new(SettingsDocumentTimestampConstructorParams {
        unix_millis: u64::MAX,
    })
    .expect("u64::MAX must be admitted");

    // Assert
    assert_eq!(
        zero_err,
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            context: None,
            unconsumed_single_use_input: None,
        })
    );
    assert_eq!(from_one, from_nz);
    assert_eq!(from_one.unix_millis(), 1);
    assert_eq!(from_one.nonzero_unix_millis(), one_nz);
    assert_eq!(from_max.unix_millis(), u64::MAX);
} // document_timestamp_refuses_zero_and_admits_nonzero_values

/// Covers: ST-03@v2, ST-04@v2, IC-04, XA-01, BRANCH-ADMITTED-DOCUMENT-INSPECTION-AND-PARTS
/// Contract: AdmittedSettingsDocument and AdmittedSettingsDocumentParts are Send + Sync + 'static, expose read-only metadata/snapshot/store-roots/flags/has_presence_nonce without consuming held SingleUseWrapper, format descriptor-only Debug without leaking nonce bytes, and move every field via into_parts().
/// Arrange: AdmittedSettingsDocument carrying a custom 32-byte PresenceConfirmationNonce marker and non-default policy flags.
/// Act: inspect accessors, format Debug, test mock_import_settings_document against ImportSettingsDocumentFn, and consume via into_parts().
/// Assert: accessors match fields, Debug omits raw nonce bytes while naming form descriptor, into_parts() preserves the unconsumed nonce intact, and mock_import_settings_document returns Ok.
#[test]
fn admitted_document_inspection_debug_and_into_parts_preserve_single_use_nonce() {
    // Arrange
    assert_send_sync_static::<AdmittedSettingsDocument>();
    assert_send_sync_static::<AdmittedSettingsDocumentParts>();
    assert_send_sync_static::<ImportSettingsDocumentParams>();

    let marker_bytes = b"MARKER_NONCE_SECRET_BYTES_012345".to_vec();
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
    };
    let nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: nonce_form,
        material: SingleUseMaterial::Public(marker_bytes.clone()),
    })
    .expect("32-byte nonce is valid");
    let custom_meta = SettingsDocumentMetadata {
        schema_version: SettingsDocumentVersion::V1,
        document_kind: SettingsDocumentKind::Backup,
        exported_at_unix_millis: build_settings_document_timestamp(Default::default()),
    };
    let doc = build_admitted_settings_document(AdmittedSettingsDocumentPartsOverrides {
        metadata: Some(custom_meta),
        effective_cache_only_mode: Some(true),
        requires_daemon_restart: Some(true),
        requires_migration_job: Some(true),
        presence_nonce: Some(Some(nonce)),
        ..Default::default()
    });

    // Act
    let debug_text = format!("{doc:?}");
    let meta = doc.metadata();
    let entry_count = doc.admitted_snapshot().entries().len();
    let root_syntax = doc.effective_store_roots().path_syntax();
    let cache_only = doc.effective_cache_only_mode();
    let restart = doc.requires_daemon_restart();
    let migration = doc.requires_migration_job();
    let has_nonce = doc.has_presence_nonce();
    let parts = doc.into_parts();
    let parts_debug = format!("{parts:?}");

    let mock_fn: ImportSettingsDocumentFn = mock_import_settings_document;
    let mock_result = mock_fn(
        &build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default()),
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedBytes(Vec::new()),
    )
    .expect("mock_import_settings_document returns Ok default");

    // Assert
    assert_eq!(meta, custom_meta);
    assert!(entry_count > 0);
    assert_eq!(parts.effective_store_roots.path_syntax(), root_syntax);
    assert!(cache_only);
    assert!(restart);
    assert!(migration);
    assert!(has_nonce);
    assert!(!debug_text.contains("MARKER_NONCE_SECRET_BYTES_012345"));
    assert!(debug_text.contains("PresenceConfirmationNonce"));
    assert!(!parts_debug.contains("MARKER_NONCE_SECRET_BYTES_012345"));
    assert_eq!(parts.metadata, custom_meta);
    assert!(parts.effective_cache_only_mode);
    assert!(parts.requires_daemon_restart);
    assert!(parts.requires_migration_job);
    let recovered_nonce = parts
        .presence_nonce
        .expect("presence nonce must move intact into parts");
    let inspected = recovered_nonce
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: nonce_form,
        })
        .expect("moved nonce remains unconsumed");
    assert_eq!(inspected, marker_bytes.as_slice());
    assert!(mock_result.has_presence_nonce());
} // admitted_document_inspection_debug_and_into_parts_preserve_single_use_nonce
