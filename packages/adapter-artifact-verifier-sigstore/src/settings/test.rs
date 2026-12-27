//! Unit tests for closed-set ordering, spellings, wire codes, and shipped defaults.

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::ArtifactTargetOs;

use super::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CLOCK_SKEW_MILLIS, DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH, DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
    DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES, DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
    DEFAULT_REKOR_CHECKPOINT_QUORUM, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_RETRY_JITTER_RATIO_BPS, DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_TRUSTED_ROOT_ID,
    HistoricalSignerPolicy, RekorInclusionPolicy, SigstoreSettingsDomain, SigstoreSettingsField,
    SigstoreSettingsRegressionKind, SigstoreSettingsSchemaVersion, SigstoreVerifierSettings,
    SigstoreVerifierSettingsConstructorParamsOverrides, SigstoreVerifierSettingsError,
    build_sigstore_verifier_settings_constructor_params,
};

/// Covers: XA-01, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set ALL array is strictly ascending under Ord and wire_code and matches BTreeSet iteration order.
/// Arrange: ALL slices for all five wire-coded closed sets plus SigstoreSettingsRegressionKind.
/// Act: collect each ALL slice into a BTreeSet and inspect adjacent Ord and wire_code pairs.
/// Assert: adjacent pairs are strictly ascending in Ord and wire_code (1..=N) and BTreeSet order equals ALL.
#[test]
fn closed_set_all_arrays_match_derived_ord_wire_codes_and_btreeset_order() {
    // Arrange
    let domains = SigstoreSettingsDomain::ALL;
    let versions = SigstoreSettingsSchemaVersion::ALL;
    let rekor_policies = RekorInclusionPolicy::ALL;
    let signer_policies = HistoricalSignerPolicy::ALL;
    let fields = SigstoreSettingsField::ALL;
    let regression_kinds = SigstoreSettingsRegressionKind::ALL;

    // Act
    let domain_set: Vec<_> = domains
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let version_set: Vec<_> = versions
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let rekor_set: Vec<_> = rekor_policies
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let signer_set: Vec<_> = signer_policies
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<_> = fields
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kind_set: Vec<_> = regression_kinds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    for (idx, item) in domains.iter().enumerate() {
        assert_eq!(usize::from(item.wire_code()), idx + 1);
    }
    for pair in domains.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for (idx, item) in versions.iter().enumerate() {
        assert_eq!(usize::from(item.wire_code()), idx + 1);
    }
    for pair in rekor_policies.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in signer_policies.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for (idx, item) in fields.iter().enumerate() {
        assert_eq!(usize::from(item.wire_code()), idx + 1);
    }
    for pair in fields.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in regression_kinds.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(domain_set, domains.to_vec());
    assert_eq!(version_set, versions.to_vec());
    assert_eq!(rekor_set, rekor_policies.to_vec());
    assert_eq!(signer_set, signer_policies.to_vec());
    assert_eq!(field_set, fields.to_vec());
    assert_eq!(kind_set, regression_kinds.to_vec());
}

/// Covers: XA-01, XA-08@v2, S30@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: every closed identifier maps to distinct lowercase snake-case spellings and nonzero wire codes, round-trips known names/codes via try_from_* and TryFrom, and refuses unknown names and reserved/unknown codes fail-closed.
/// Arrange: ALL variants of all five closed identifiers plus unknown names and invalid codes 0_u8..255_u8.
/// Act: round-trip every variant through name, try_from_name, TryFrom<&str>, wire_code, try_from_wire_code, and TryFrom<u8>, and probe unknown inputs.
/// Assert: every variant round-trips with distinct spellings and wire codes, and every unknown input returns the exact typed error.
#[test]
fn closed_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let mut domain_names = BTreeSet::new();
    let mut field_names = BTreeSet::new();
    let mut regression_names = BTreeSet::new();

    // Act
    for variant in SigstoreSettingsDomain::ALL {
        assert!(domain_names.insert(variant.name()));
        assert_eq!(
            SigstoreSettingsDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            SigstoreSettingsDomain::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            SigstoreSettingsDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            SigstoreSettingsDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in SigstoreSettingsSchemaVersion::ALL {
        assert_eq!(
            SigstoreSettingsSchemaVersion::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            SigstoreSettingsSchemaVersion::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            SigstoreSettingsSchemaVersion::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            SigstoreSettingsSchemaVersion::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in RekorInclusionPolicy::ALL {
        assert_eq!(
            RekorInclusionPolicy::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(RekorInclusionPolicy::try_from(variant.name()), Ok(variant));
        assert_eq!(
            RekorInclusionPolicy::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RekorInclusionPolicy::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in HistoricalSignerPolicy::ALL {
        assert_eq!(
            HistoricalSignerPolicy::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            HistoricalSignerPolicy::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            HistoricalSignerPolicy::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            HistoricalSignerPolicy::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in SigstoreSettingsField::ALL {
        assert!(field_names.insert(variant.name()));
        assert_eq!(
            SigstoreSettingsField::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(SigstoreSettingsField::try_from(variant.name()), Ok(variant));
        assert_eq!(
            SigstoreSettingsField::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            SigstoreSettingsField::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for kind in SigstoreSettingsRegressionKind::ALL {
        assert!(regression_names.insert(kind.name()));
    }

    // Assert
    assert_eq!(domain_names.len(), SigstoreSettingsDomain::ALL.len());
    assert_eq!(field_names.len(), SigstoreSettingsField::ALL.len());
    assert_eq!(
        regression_names.len(),
        SigstoreSettingsRegressionKind::ALL.len()
    );
    assert_eq!(
        SigstoreSettingsDomain::try_from_name("unknown_value"),
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::Domain,
            unrecognized_name: "unknown_value".to_owned(),
        })
    );
    assert_eq!(
        SigstoreSettingsSchemaVersion::try_from_name("v2"),
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::SchemaVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        RekorInclusionPolicy::try_from_name("disabled"),
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::RekorPolicy,
            unrecognized_name: "disabled".to_owned(),
        })
    );
    assert_eq!(
        HistoricalSignerPolicy::try_from_name("allow_revoked"),
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::SignerLifecycle,
            unrecognized_name: "allow_revoked".to_owned(),
        })
    );
    assert_eq!(
        SigstoreSettingsField::try_from_name("extra"),
        Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
            domain: SigstoreSettingsDomain::SettingField,
            unrecognized_name: "extra".to_owned(),
        })
    );
    assert_eq!(
        SigstoreSettingsDomain::try_from_wire_code(0_u8),
        Err(SigstoreVerifierSettingsError::UnknownWireCode {
            domain: SigstoreSettingsDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        SigstoreSettingsSchemaVersion::try_from_wire_code(2_u8),
        Err(SigstoreVerifierSettingsError::UnknownWireCode {
            domain: SigstoreSettingsDomain::SchemaVersion,
            wire_code: 2_u8,
        })
    );
    assert_eq!(
        RekorInclusionPolicy::try_from_wire_code(0_u8),
        Err(SigstoreVerifierSettingsError::UnknownWireCode {
            domain: SigstoreSettingsDomain::RekorPolicy,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        HistoricalSignerPolicy::try_from_wire_code(3_u8),
        Err(SigstoreVerifierSettingsError::UnknownWireCode {
            domain: SigstoreSettingsDomain::SignerLifecycle,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        SigstoreSettingsField::try_from_wire_code(255_u8),
        Err(SigstoreVerifierSettingsError::UnknownWireCode {
            domain: SigstoreSettingsDomain::SettingField,
            wire_code: 255_u8,
        })
    );
}

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-SHIPPED-DEFAULTS, BRANCH-TRY-NEW-ADMIT-SETTINGS
/// Contract: shipped_defaults returns validated SigstoreVerifierSettings matching all seventeen declared defaults and matches try_new over default constructor params.
/// Arrange: default constructor params built from test-support overrides.
/// Act: construct shipped_defaults and try_new(default_params).
/// Assert: both instances are equal and every getter matches its declared DEFAULT_* constant and ArtifactTargetOs::ALL.
#[test]
fn shipped_defaults_and_try_new_admit_all_seventeen_default_fields() {
    // Arrange
    let params = build_sigstore_verifier_settings_constructor_params(
        SigstoreVerifierSettingsConstructorParamsOverrides::default(),
    );
    let expected_oses: BTreeSet<ArtifactTargetOs> = ArtifactTargetOs::ALL.into_iter().collect();

    // Act
    let defaults = SigstoreVerifierSettings::shipped_defaults();
    let constructed = SigstoreVerifierSettings::try_new(params);

    // Assert
    assert_eq!(constructed, Ok(defaults.clone()));
    assert_eq!(defaults.schema_version(), SigstoreSettingsSchemaVersion::V1);
    assert_eq!(defaults.trusted_root_id(), DEFAULT_TRUSTED_ROOT_ID);
    assert_eq!(
        defaults.rekor_inclusion_policy(),
        RekorInclusionPolicy::CheckpointQuorum
    );
    assert_eq!(
        defaults.min_rekor_checkpoint_quorum(),
        DEFAULT_REKOR_CHECKPOINT_QUORUM
    );
    assert_eq!(
        defaults.historical_signer_policy(),
        HistoricalSignerPolicy::ValidityWindow
    );
    assert_eq!(
        defaults.max_trusted_signer_keys(),
        DEFAULT_MAX_TRUSTED_SIGNER_KEYS
    );
    assert_eq!(
        defaults.max_certificate_chain_depth(),
        DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH
    );
    assert_eq!(defaults.max_artifact_bytes(), DEFAULT_MAX_ARTIFACT_BYTES);
    assert_eq!(
        defaults.max_signature_bundle_bytes(),
        DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES
    );
    assert_eq!(
        defaults.max_provenance_payload_bytes(),
        DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES
    );
    assert_eq!(defaults.max_clock_skew_millis(), DEFAULT_CLOCK_SKEW_MILLIS);
    assert_eq!(defaults.allowed_target_oses(), &expected_oses);
    assert_eq!(
        defaults.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(defaults.max_retry_attempts(), DEFAULT_RETRY_ATTEMPTS);
    assert_eq!(
        defaults.retry_initial_backoff_millis(),
        DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        defaults.retry_max_backoff_millis(),
        DEFAULT_RETRY_MAX_BACKOFF_MILLIS
    );
    assert_eq!(
        defaults.retry_jitter_ratio_bps(),
        DEFAULT_RETRY_JITTER_RATIO_BPS
    );
}
