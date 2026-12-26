//! Unit tests for `admit_plan_document` pre-parse byte ceilings, JSON syntax, duplicate-key detection, root/plan-name structure, schema version admission, and `compatibility_suite` binding.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use crate::error::{
    ConfigurationRefusalDetail, ConfigurationSectionKind,
    IntakeConfigurationRefusalParamsOverrides, OrchestratorRecoveryAction,
    build_configuration_refusal,
};

use super::admit_plan_document;
use super::interface::MIN_PLAN_DOCUMENT_BYTE_CEILING;
use super::mock::{
    AdmitPlanDocumentDepsOverrides, AdmitPlanDocumentParamsOverrides,
    AdmitPlanDocumentPayloadOverrides, PlanDocumentByteCeilingParamsOverrides,
    build_admit_plan_document_deps, build_admit_plan_document_params,
    build_admit_plan_document_payload, build_plan_document_byte_ceiling,
};

/// Covers: XA-01@v2, BRANCH-INTAKE-BYTE-CEILING-EXCEEDED@v2
/// Contract: raw document slices exceeding params.byte_ceiling fail pre-parse ahead of JSON parsing with DocumentByteCeilingExceeded carrying exact actual and max byte lengths.
/// Arrange: Minimum byte ceiling (64 B) and a 65-byte invalid-JSON buffer that would fail syntax if parsed.
/// Act: invoke admit_plan_document.
/// Assert: returns Err(ConfigurationRefusal) with DocumentByteCeilingExceeded { actual_byte_length: 65, max_byte_length: 64 } and FixPlanDocumentAndRetry.
#[test]
fn admit_plan_document_refuses_oversized_payload_ahead_of_json_parse() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides {
        byte_ceiling: Some(build_plan_document_byte_ceiling(
            PlanDocumentByteCeilingParamsOverrides {
                max_bytes: Some(MIN_PLAN_DOCUMENT_BYTE_CEILING),
            },
        )),
        admitted_versions: None,
    });
    let oversized = vec![b'{'; MIN_PLAN_DOCUMENT_BYTE_CEILING.saturating_add(1)];
    let payload =
        build_admit_plan_document_payload(&oversized, AdmitPlanDocumentPayloadOverrides::default());

    // Act
    let refusal = admit_plan_document(&deps, params, payload)
        .expect_err("oversized document must fail before JSON parsing");

    // Assert
    assert_eq!(
        refusal,
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
                actual_byte_length: MIN_PLAN_DOCUMENT_BYTE_CEILING.saturating_add(1),
                max_byte_length: MIN_PLAN_DOCUMENT_BYTE_CEILING,
            }),
        })
    );
    assert_eq!(
        refusal.recovery_action(),
        OrchestratorRecoveryAction::FixPlanDocumentAndRetry
    );
} // admit_plan_document_refuses_oversized_payload_ahead_of_json_parse

/// Covers: XA-01@v2, BRANCH-INTAKE-JSON-SYNTAX-INVALID@v2
/// Contract: bounded invalid UTF-8 or malformed JSON syntax fails with JsonSyntax carrying one-based line and column numbers.
/// Arrange: one invalid UTF-8 slice and one multi-line truncated JSON slice.
/// Act: invoke admit_plan_document on both slices.
/// Assert: both return JsonSyntax with positive line and column coordinates and FixPlanDocumentAndRetry.
#[test]
fn admit_plan_document_refuses_invalid_utf8_and_malformed_json_syntax() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let cases: [(&[u8], usize); 2] = [(&[0xFF, 0xFE], 1), (b"{\n  \"schema_version\": ", 2)];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(raw, expected_min_line)| {
            let payload = build_admit_plan_document_payload(
                raw,
                AdmitPlanDocumentPayloadOverrides::default(),
            );
            (
                expected_min_line,
                admit_plan_document(&deps, params.clone(), payload),
            )
        })
        .collect();

    // Assert
    for (expected_min_line, result) in outcomes {
        let refusal = result.expect_err("malformed bytes must fail JSON parsing");
        let (line, column) = match refusal.detail() {
            ConfigurationRefusalDetail::JsonSyntax { line, column } => (*line, *column),
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded { .. }
            | ConfigurationRefusalDetail::MissingSchemaVersion
            | ConfigurationRefusalDetail::UnsupportedSchemaVersion { .. }
            | ConfigurationRefusalDetail::MalformedStructure { .. }
            | ConfigurationRefusalDetail::DuplicateStage { .. }
            | ConfigurationRefusalDetail::UnknownFamily { .. }
            | ConfigurationRefusalDetail::UnknownMember { .. }
            | ConfigurationRefusalDetail::MemberSettings { .. } => {
                panic!("expected JsonSyntax refusal, got {:?}", refusal.detail())
            }
        };
        assert!(line >= expected_min_line && column >= 1);
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::JsonSyntax { line, column }),
            })
        );
        assert_eq!(
            refusal.recovery_action(),
            OrchestratorRecoveryAction::FixPlanDocumentAndRetry
        );
    }
} // admit_plan_document_refuses_invalid_utf8_and_malformed_json_syntax

/// Covers: XA-01@v2, BRANCH-INTAKE-DUPLICATE-JSON-KEY@v2
/// Contract: duplicate JSON object keys (including Unicode-escaped equivalent keys) in any object fail closed with MalformedStructure attributed to the offending ConfigurationSectionKind and stage_id: None.
/// Arrange: valid-syntax JSON documents containing duplicate keys at root, stage entry, stage parameters, edge entry, and member settings (including \uXXXX escapes).
/// Act: invoke admit_plan_document on every duplicate-key case.
/// Assert: every case returns MalformedStructure { section, stage_id: None } matching the exact offending section.
#[test]
fn admit_plan_document_refuses_duplicate_json_keys_including_unicode_escapes() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let cases: [(&[u8], ConfigurationSectionKind); 6] = [
        (
            br#"{"schema_version":"v1","\u0073chema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
            ConfigurationSectionKind::RootObject,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","stage_id":"s2","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
            ConfigurationSectionKind::StageEntry,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{"mode":"a","\u006dode":"b"}}],"edges":[]}"#,
            ConfigurationSectionKind::StageParameters,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[{"from_stage":"a","from_output_slot":"o","to_stage":"b","to_input_slot":"i","to_input_slot":"i2"}]}"#,
            ConfigurationSectionKind::EdgeEntry,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"s":{"k":1},"s":{"k":2}}}"#,
            ConfigurationSectionKind::MemberSettings,
        ),
        (
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[],"member_settings":{"s":{"nested":{"a":1,"\u0061":2}}}}"#,
            ConfigurationSectionKind::MemberSettings,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(raw, expected_section)| {
            let payload = build_admit_plan_document_payload(
                raw,
                AdmitPlanDocumentPayloadOverrides::default(),
            );
            (
                expected_section,
                admit_plan_document(&deps, params.clone(), payload),
            )
        })
        .collect();

    // Assert
    for (expected_section, result) in outcomes {
        let refusal = result.expect_err("duplicate JSON key must fail closed");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: expected_section,
                    stage_id: None,
                }),
            })
        );
    }
} // admit_plan_document_refuses_duplicate_json_keys_including_unicode_escapes

/// Covers: XA-01@v2, IC-05@v2, BRANCH-INTAKE-ROOT-OBJECT-OR-PLAN-NAME-MALFORMED@v2
/// Contract: non-object roots, unknown top-level keys, missing plan_name, non-string plan_name, and invalid PlanName spellings fail with MalformedStructure { section: RootObject, stage_id: None }.
/// Arrange: five JSON documents each violating one root-object or plan_name rule.
/// Act: invoke admit_plan_document on all five documents.
/// Assert: all five return MalformedStructure { section: RootObject, stage_id: None }.
#[test]
fn admit_plan_document_refuses_malformed_root_object_and_plan_name() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let cases: [&[u8]; 5] = [
        br#"[]"#,
        br#"{"schema_version":"v1","plan_name":"p","unexpected":true,"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":42,"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"BadUpper","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|raw| {
            let payload = build_admit_plan_document_payload(
                raw,
                AdmitPlanDocumentPayloadOverrides::default(),
            );
            admit_plan_document(&deps, params.clone(), payload)
        })
        .collect();

    // Assert
    for result in outcomes {
        let refusal = result.expect_err("malformed root or plan_name must fail closed");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::RootObject,
                    stage_id: None,
                }),
            })
        );
    }
} // admit_plan_document_refuses_malformed_root_object_and_plan_name

/// Covers: XA-01@v2, IC-05@v2, BRANCH-INTAKE-MISSING-SCHEMA-VERSION@v2, BRANCH-INTAKE-MALFORMED-SCHEMA-VERSION@v2, BRANCH-INTAKE-UNSUPPORTED-SCHEMA-VERSION@v2
/// Contract: missing schema_version returns MissingSchemaVersion, non-string schema_version returns MalformedStructure { SchemaVersion, None }, and unknown or caller-unadmitted schema_version returns UnsupportedSchemaVersion { declared_version_byte_length }.
/// Arrange: documents omitting schema_version, supplying integer schema_version, supplying "v999", and supplying "v1" when admitted_versions is empty.
/// Act: invoke admit_plan_document on all four cases.
/// Assert: each case returns its exact ConfigurationRefusalDetail variant.
#[test]
fn admit_plan_document_enforces_missing_malformed_and_unsupported_schema_version() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let standard = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let empty_admitted = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides {
        byte_ceiling: None,
        admitted_versions: Some(BTreeSet::new()),
    });

    // Act
    let missing = admit_plan_document(
        &deps,
        standard.clone(),
        build_admit_plan_document_payload(
            br#"{"plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    )
    .expect_err("missing schema_version must fail");

    let non_string = admit_plan_document(
        &deps,
        standard.clone(),
        build_admit_plan_document_payload(
            br#"{"schema_version":1,"plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    )
    .expect_err("non-string schema_version must fail");

    let unknown_str = admit_plan_document(
        &deps,
        standard,
        build_admit_plan_document_payload(
            br#"{"schema_version":"v999","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    )
    .expect_err("unknown schema_version string must fail");

    let disallowed_v1 = admit_plan_document(
        &deps,
        empty_admitted,
        build_admit_plan_document_payload(
            br#"{"schema_version":"v1","plan_name":"p","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
            AdmitPlanDocumentPayloadOverrides::default(),
        ),
    )
    .expect_err("v1 absent from admitted_versions must fail");

    // Assert
    assert_eq!(
        missing,
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::MissingSchemaVersion),
        })
    );
    assert_eq!(
        non_string,
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                section: ConfigurationSectionKind::SchemaVersion,
                stage_id: None,
            }),
        })
    );
    assert_eq!(
        unknown_str,
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::UnsupportedSchemaVersion {
                declared_version_byte_length: 4,
            }),
        })
    );
    assert_eq!(
        disallowed_v1,
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::UnsupportedSchemaVersion {
                declared_version_byte_length: 2,
            }),
        })
    );
} // admit_plan_document_enforces_missing_malformed_and_unsupported_schema_version

/// Covers: IC-09@v2, BRANCH-INTAKE-COMPATIBILITY-SUITE-INVALID@v2
/// Contract: malformed compatibility_suite sections (non-object, unknown key, missing required identifier, bad identifier spelling, pairing collaborators on PurePostQuantumLattice, omitted collaborators on HybridDualCombiner/ClassicalPairingLaunch, or PostQuantumOnly paired with ClassicalPairingLaunch) fail closed with MalformedStructure { section: RootObject, stage_id: None }.
/// Arrange: seven JSON documents each violating one compatibility_suite invariant.
/// Act: invoke admit_plan_document on every document.
/// Assert: every document returns MalformedStructure { section: RootObject, stage_id: None }.
#[test]
fn admit_plan_document_refuses_invalid_compatibility_suite_bindings() {
    // Arrange
    let deps = build_admit_plan_document_deps(AdmitPlanDocumentDepsOverrides::default());
    let params = build_admit_plan_document_params(AdmitPlanDocumentParamsOverrides::default());
    let cases: [&[u8]; 7] = [
        br#"{"schema_version":"v1","plan_name":"p","compatibility_suite":"not_obj","stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","compatibility_suite":{"release_set_form":"release_compatibility_set_dual_stage","statement_form":"compatibility_statement_pure_pq_lattice","chain_forms":"pq","kem":"c12_mp","envelope":"mlwe_envelope","proof":"lnp22_ve","payload_cipher":"aes_256_ctr","kdf":"kmac256","canonical_codec":"evm_abi","extra_field":"bad"},"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","compatibility_suite":{"release_set_form":"release_compatibility_set_dual_stage","statement_form":"compatibility_statement_pure_pq_lattice","chain_forms":"pq","kem":"c12_mp","envelope":"mlwe_envelope","proof":"lnp22_ve","payload_cipher":"aes_256_ctr","kdf":"kmac256"},"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","compatibility_suite":{"release_set_form":"release_compatibility_set_dual_stage","statement_form":"compatibility_statement_pure_pq_lattice","chain_forms":"pq","kem":"unknown_kem","envelope":"mlwe_envelope","proof":"lnp22_ve","payload_cipher":"aes_256_ctr","kdf":"kmac256","canonical_codec":"evm_abi"},"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","compatibility_suite":{"release_set_form":"release_compatibility_set_dual_stage","statement_form":"compatibility_statement_pure_pq_lattice","chain_forms":"pq","kem":"c12_mp","envelope":"mlwe_envelope","proof":"lnp22_ve","payload_cipher":"aes_256_ctr","kdf":"kmac256","canonical_codec":"evm_abi","hash_to_scalar":"cshake256_wide","target_group_encoding":"bls12_381_cfrg_eip2537_fp12_be"},"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","compatibility_suite":{"release_set_form":"release_compatibility_set_dual_stage","statement_form":"compatibility_statement_hybrid_dual_combiner","chain_forms":"pq","kem":"dual_c12_bls12_381","envelope":"dual_mlwe_elgamal_bls12_381","proof":"dual_lnp22_schnorr_bls12_381","payload_cipher":"aes_256_ctr","kdf":"kmac256","canonical_codec":"evm_abi"},"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
        br#"{"schema_version":"v1","plan_name":"p","compatibility_suite":{"release_set_form":"release_compatibility_set_pq_only","statement_form":"compatibility_statement_classical_pairing_launch","chain_forms":"evm","kem":"bb1_depth_one","envelope":"pairing_elgamal","proof":"schnorr_fs","payload_cipher":"aes_256_ctr","kdf":"blake3_keyed","canonical_codec":"evm_abi","hash_to_scalar":"keccak256","target_group_encoding":"bls12_381_cfrg_eip2537_fp12_be"},"stages":[{"stage_id":"s","family":"chain","member":"base","parameters":{}}],"edges":[]}"#,
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|raw| {
            let payload = build_admit_plan_document_payload(
                raw,
                AdmitPlanDocumentPayloadOverrides::default(),
            );
            admit_plan_document(&deps, params.clone(), payload)
        })
        .collect();

    // Assert
    for result in outcomes {
        let refusal = result.expect_err("invalid compatibility_suite must fail closed");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                    section: ConfigurationSectionKind::RootObject,
                    stage_id: None,
                }),
            })
        );
    }
} // admit_plan_document_refuses_invalid_compatibility_suite_bindings
