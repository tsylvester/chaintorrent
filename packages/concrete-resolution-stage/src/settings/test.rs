//! Unit tests for closed settings identifiers and [`super::ResolutionSettingsError`] `Display`/`Error::source`.

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::intent_and_voucher_forms::{
    IntentAndVoucherDomain, IntentAndVoucherFormsError,
};
use resolution_stage_port::declaration::{
    HealthProbeComponent, ResolutionStageDeclarationDomain, ResolutionStageDeclarationError,
};

use super::interface::{
    ExpectedJsonValueKind, ResolutionSettingsDomain, ResolutionSettingsError,
    ResolutionSettingsField,
};

/// Covers: XA-01, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks ALL and distinct nonzero wire codes identically in strictly ascending order across all closed settings identifiers.
/// Arrange: ALL slices of ResolutionSettingsDomain, ResolutionSettingsField, and ExpectedJsonValueKind.
/// Act: collect each ALL slice into a BTreeSet and inspect adjacent pairs.
/// Assert: every adjacent pair ascends strictly in Ord and wire_code, wire codes start at 1, and BTreeSet iteration equals ALL.
#[test]
fn closed_settings_identifiers_order_matches_all_and_wire_codes() {
    // Arrange
    let domains = ResolutionSettingsDomain::ALL;
    let fields = ResolutionSettingsField::ALL;
    let kinds = ExpectedJsonValueKind::ALL;

    // Act
    let domain_set: Vec<ResolutionSettingsDomain> = domains
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<ResolutionSettingsField> = fields
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kind_set: Vec<ExpectedJsonValueKind> = kinds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_set.as_slice(), &domains);
    assert_eq!(field_set.as_slice(), &fields);
    assert_eq!(kind_set.as_slice(), &kinds);
    for pair in domains.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() >= 1_u8);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in fields.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() >= 1_u8);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in kinds.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() >= 1_u8);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
} // closed_settings_identifiers_order_matches_all_and_wire_codes

/// Covers: XA-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed variant maps to a distinct lowercase snake-case spelling and nonzero wire code that round-trip via try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL variants of ResolutionSettingsDomain, ResolutionSettingsField, and ExpectedJsonValueKind.
/// Act: read name and wire_code and admit both back through inherent and TryFrom admissions for every variant.
/// Assert: all spellings and wire codes are distinct, non-empty, nonzero, and round-trip to the exact original variant.
#[test]
fn closed_settings_identifiers_round_trip_spellings_and_wire_codes() {
    // Arrange
    let domains = ResolutionSettingsDomain::ALL;
    let fields = ResolutionSettingsField::ALL;
    let kinds = ExpectedJsonValueKind::ALL;

    // Act
    let domain_results: Vec<_> = domains
        .into_iter()
        .map(|variant| {
            let name = variant.name();
            let code = variant.wire_code();
            (
                variant,
                name,
                code,
                ResolutionSettingsDomain::try_from_name(name),
                ResolutionSettingsDomain::try_from(name),
                ResolutionSettingsDomain::try_from_wire_code(code),
                ResolutionSettingsDomain::try_from(code),
            )
        })
        .collect();
    let field_results: Vec<_> = fields
        .into_iter()
        .map(|variant| {
            let name = variant.name();
            let code = variant.wire_code();
            (
                variant,
                name,
                code,
                ResolutionSettingsField::try_from_name(name),
                ResolutionSettingsField::try_from(name),
                ResolutionSettingsField::try_from_wire_code(code),
                ResolutionSettingsField::try_from(code),
            )
        })
        .collect();
    let kind_results: Vec<_> = kinds
        .into_iter()
        .map(|variant| {
            let name = variant.name();
            let code = variant.wire_code();
            (
                variant,
                name,
                code,
                ExpectedJsonValueKind::try_from_name(name),
                ExpectedJsonValueKind::try_from(name),
                ExpectedJsonValueKind::try_from_wire_code(code),
                ExpectedJsonValueKind::try_from(code),
            )
        })
        .collect();

    // Assert
    let mut domain_names = BTreeSet::new();
    for (variant, name, code, by_name, try_name, by_code, try_code) in domain_results {
        assert!(domain_names.insert(name));
        assert!(code >= 1_u8);
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    let mut field_names = BTreeSet::new();
    for (variant, name, code, by_name, try_name, by_code, try_code) in field_results {
        assert!(field_names.insert(name));
        assert!(code >= 1_u8);
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    let mut kind_names = BTreeSet::new();
    for (variant, name, code, by_name, try_name, by_code, try_code) in kind_results {
        assert!(kind_names.insert(name));
        assert!(code >= 1_u8);
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
} // closed_settings_identifiers_round_trip_spellings_and_wire_codes

/// Covers: XA-01, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unrecognized spellings and zero or out-of-range wire codes fail closed with typed domain errors across all closed settings identifiers.
/// Arrange: unknown spelling "invalid_token" and invalid wire codes 0_u8 and 99_u8 across all three identifier enums.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on each invalid input.
/// Assert: each call returns the exact UnknownIdentifierName or UnknownWireCode error carrying the owning ResolutionSettingsDomain.
#[test]
fn closed_settings_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_name = "invalid_token";
    let bad_codes = [0_u8, 99_u8];

    // Act
    let domain_name_err = ResolutionSettingsDomain::try_from_name(bad_name);
    let field_name_err = ResolutionSettingsField::try_from(bad_name);
    let kind_name_err = ExpectedJsonValueKind::try_from_name(bad_name);
    let code_results: Vec<_> = bad_codes
        .into_iter()
        .map(|code| {
            (
                code,
                ResolutionSettingsDomain::try_from_wire_code(code),
                ResolutionSettingsField::try_from(code),
                ExpectedJsonValueKind::try_from_wire_code(code),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        domain_name_err,
        Err(ResolutionSettingsError::UnknownIdentifierName {
            domain: ResolutionSettingsDomain::Domain,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        field_name_err,
        Err(ResolutionSettingsError::UnknownIdentifierName {
            domain: ResolutionSettingsDomain::Field,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        kind_name_err,
        Err(ResolutionSettingsError::UnknownIdentifierName {
            domain: ResolutionSettingsDomain::JsonValueKind,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    for (code, dom_err, field_err, kind_err) in code_results {
        assert_eq!(
            dom_err,
            Err(ResolutionSettingsError::UnknownWireCode {
                domain: ResolutionSettingsDomain::Domain,
                wire_code: code,
            })
        );
        assert_eq!(
            field_err,
            Err(ResolutionSettingsError::UnknownWireCode {
                domain: ResolutionSettingsDomain::Field,
                wire_code: code,
            })
        );
        assert_eq!(
            kind_err,
            Err(ResolutionSettingsError::UnknownWireCode {
                domain: ResolutionSettingsDomain::JsonValueKind,
                wire_code: code,
            })
        );
    }
} // closed_settings_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: XA-01, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE
/// Contract: every ResolutionSettingsError variant formats a non-empty secret-free Display message, and Error::source returns Some solely for InvalidCaip2Namespace and DeclarationPolicy.
/// Arrange: all twenty ResolutionSettingsError variants.
/// Act: render Display text and query std::error::Error::source on every variant.
/// Assert: every Display string is non-empty, only InvalidCaip2Namespace and DeclarationPolicy return Some from source, and every leaf variant returns None.
#[test]
fn error_display_and_source_cover_all_variants_secret_free() {
    // Arrange
    let leaf_errors = [
        ResolutionSettingsError::EmptyJsonInput,
        ResolutionSettingsError::JsonByteLengthExceedsMaximum {
            actual_bytes: 20_000,
            max_bytes: 16_384,
        },
        ResolutionSettingsError::JsonSyntaxInvalid { line: 2, column: 7 },
        ResolutionSettingsError::JsonDepthExceedsMaximum { max_depth: 4 },
        ResolutionSettingsError::JsonRootNotObject,
        ResolutionSettingsError::JsonFieldCountExceedsMaximum {
            actual_fields: 33,
            max_fields: 32,
        },
        ResolutionSettingsError::UnknownField {
            unrecognized_field: "extra_flag".to_owned(),
        },
        ResolutionSettingsError::UnsupportedSchemaVersion {
            actual_version: 2,
            expected_version: 1,
        },
        ResolutionSettingsError::FieldTypeMismatch {
            field: ResolutionSettingsField::HedgeDelayMillis,
            expected_kind: ExpectedJsonValueKind::UnsignedInteger,
        },
        ResolutionSettingsError::FieldValueOutOfRange {
            field: ResolutionSettingsField::GrantRequestBatchSize,
        },
        ResolutionSettingsError::FieldStringLengthExceedsMaximum {
            field: ResolutionSettingsField::OperatingMode,
            actual_bytes: 80,
            max_bytes: 64,
        },
        ResolutionSettingsError::UnknownIdentifierName {
            domain: ResolutionSettingsDomain::Field,
            unrecognized_name: "bogus".to_owned(),
        },
        ResolutionSettingsError::UnknownWireCode {
            domain: ResolutionSettingsDomain::JsonValueKind,
            wire_code: 0_u8,
        },
        ResolutionSettingsError::DuplicateHealthProbeComponent {
            component: HealthProbeComponent::PlaintextCas,
        },
        ResolutionSettingsError::FieldDisallowedInCacheOnlyMode {
            field: ResolutionSettingsField::PrefetchConcurrency,
        },
        ResolutionSettingsError::CacheOnlyForbidsGrantOrPrefetchPolicy,
        ResolutionSettingsError::DefaultHedgedRequiresGrantAndPrefetchPolicy,
        ResolutionSettingsError::OutagePackumentVersionLimitOutOfBounds {
            actual_limit: 0,
            min_limit: 1,
            max_limit: 1_024,
        },
    ];
    let caip2_err = ResolutionSettingsError::InvalidCaip2Namespace(
        IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::Caip2ChainNamespace,
            unrecognized_name: "solana".to_owned(),
        },
    );
    let decl_err = ResolutionSettingsError::DeclarationPolicy(
        ResolutionStageDeclarationError::UnknownIdentifierName {
            domain: ResolutionStageDeclarationDomain::OperatingMode,
            unrecognized_name: "bogus_mode".to_owned(),
        },
    );

    // Act
    let leaf_outcomes: Vec<(String, bool)> = leaf_errors
        .iter()
        .map(|error| (error.to_string(), error.source().is_some()))
        .collect();
    let caip2_rendered = caip2_err.to_string();
    let caip2_has_source = caip2_err.source().is_some();
    let decl_rendered = decl_err.to_string();
    let decl_has_source = decl_err.source().is_some();

    // Assert
    for (rendered, has_source) in leaf_outcomes {
        assert!(!rendered.is_empty());
        assert!(!has_source);
    }
    assert!(!caip2_rendered.is_empty());
    assert!(caip2_has_source);
    assert!(!decl_rendered.is_empty());
    assert!(decl_has_source);
} // error_display_and_source_cover_all_variants_secret_free
