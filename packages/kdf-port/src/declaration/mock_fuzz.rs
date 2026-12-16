//! Deterministic persisted regression fixtures and `proptest` malformed boundary-intake generators for [`super`] boundary intakes.

use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};

use super::interface::{
    KdfContextKind, KdfCrashRepetition, KdfCrossSlotRelation, KdfDeclarationDomain,
    KdfDomainProfile, KdfFinalityDeclaration, KdfIdentifier, KdfInheritedSlotProperty,
    KdfInputSlot, KdfKeyInputKind, KdfOperationMode, KdfOutputKind, KdfOutputWidthKind,
    MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_OUTPUT_BYTES, MIN_KDF_OUTPUT_BYTES,
    PLAINTEXT_ROOT_KEY_CUSTOMIZATION, RESERVED_PROTOCOL_DOMAIN_PREFIX,
};

const MALFORMED_IDENTIFIER_NAMES: &[&str] = &[
    "",
    " ",
    "kmac256 ",
    " kmac256",
    "KMAC256",
    "ct.publisher-root.v1",
    "kmac256\0",
    "unknown_kdf_identifier",
];

const MALFORMED_CUSTOM_DOMAIN_LABELS: &[&str] = &[
    "",
    " ",
    " leading.space.v1",
    "trailing.space.v1 ",
    "ct.spoofed-protocol-profile.v1",
    "ct.",
    PLAINTEXT_ROOT_KEY_CUSTOMIZATION,
    "non-printable\nlabel",
    "del\x7flabel",
];

const WIRE_CODES_OUTSIDE_13: &[u8] = &[0_u8, 14_u8, 18_u8, 0x7F_u8, 0x80_u8, u8::MAX];
const WIRE_CODES_OUTSIDE_2: &[u8] = &[0_u8, 3_u8, 4_u8, 18_u8, 0x80_u8, u8::MAX];
const WIRE_CODES_OUTSIDE_3: &[u8] = &[0_u8, 4_u8, 5_u8, 18_u8, 0x80_u8, u8::MAX];
const WIRE_CODES_OUTSIDE_17: &[u8] = &[0_u8, 18_u8, 19_u8, 0x7F_u8, 0x80_u8, u8::MAX];
const WIRE_CODES_OUTSIDE_4: &[u8] = &[0_u8, 5_u8, 6_u8, 18_u8, 0x80_u8, u8::MAX];
const WIRE_CODES_OUTSIDE_5: &[u8] = &[0_u8, 6_u8, 7_u8, 18_u8, 0x80_u8, u8::MAX];
const WIRE_CODES_OUTSIDE_6: &[u8] = &[0_u8, 7_u8, 8_u8, 18_u8, 0x80_u8, u8::MAX];

const MALFORMED_STREAM_WIDTH_BYTES: &[usize] = &[0, 1, 16, 31, 262_145, usize::MAX];

/// Returns persisted minimal regression fixtures of unrecognized identifier spellings rejected across all thirteen closed identifier sets.
#[must_use]
pub const fn malformed_identifier_name_regression_fixtures() -> &'static [&'static str] {
    MALFORMED_IDENTIFIER_NAMES
}

/// Returns persisted minimal regression fixtures of invalid `u8` wire codes (`0_u8` and out-of-range codes) rejected for `domain`.
#[must_use]
pub const fn malformed_wire_code_regression_fixtures(
    domain: KdfDeclarationDomain,
) -> &'static [u8] {
    match domain {
        KdfDeclarationDomain::Domain => WIRE_CODES_OUTSIDE_13,
        KdfDeclarationDomain::Member
        | KdfDeclarationDomain::OperationMode
        | KdfDeclarationDomain::CrashRepetition => WIRE_CODES_OUTSIDE_2,
        KdfDeclarationDomain::InputSlot => WIRE_CODES_OUTSIDE_3,
        KdfDeclarationDomain::DomainProfile => WIRE_CODES_OUTSIDE_17,
        KdfDeclarationDomain::OutputWidthKind
        | KdfDeclarationDomain::KeyInputKind
        | KdfDeclarationDomain::Finality
        | KdfDeclarationDomain::InheritedProperty => WIRE_CODES_OUTSIDE_4,
        KdfDeclarationDomain::ContextKind => WIRE_CODES_OUTSIDE_5,
        KdfDeclarationDomain::OutputKind | KdfDeclarationDomain::CrossSlotRelation => {
            WIRE_CODES_OUTSIDE_6
        }
    }
}

/// Returns persisted minimal regression fixtures of invalid or reserved custom domain labels rejected by [`super::CustomDomainLabel::try_new`].
#[must_use]
pub const fn malformed_custom_domain_label_regression_fixtures() -> &'static [&'static str] {
    MALFORMED_CUSTOM_DOMAIN_LABELS
}

/// Returns persisted minimal regression fixtures of out-of-bounds or bit-overflowing stream byte widths rejected by [`super::BoundedStreamWidth::try_new`].
#[must_use]
pub const fn malformed_stream_width_regression_fixtures() -> &'static [usize] {
    MALFORMED_STREAM_WIDTH_BYTES
}

fn is_known_identifier_spelling(candidate: &str) -> bool {
    KdfDeclarationDomain::ALL
        .iter()
        .any(|v| v.name() == candidate)
        || KdfIdentifier::ALL.iter().any(|v| v.name() == candidate)
        || KdfOperationMode::ALL.iter().any(|v| v.name() == candidate)
        || KdfInputSlot::ALL.iter().any(|v| v.name() == candidate)
        || KdfDomainProfile::ALL.iter().any(|v| v.name() == candidate)
        || KdfOutputWidthKind::ALL
            .iter()
            .any(|v| v.name() == candidate)
        || KdfKeyInputKind::ALL.iter().any(|v| v.name() == candidate)
        || KdfContextKind::ALL.iter().any(|v| v.name() == candidate)
        || KdfOutputKind::ALL.iter().any(|v| v.name() == candidate)
        || KdfFinalityDeclaration::ALL
            .iter()
            .any(|v| v.name() == candidate)
        || KdfCrashRepetition::ALL
            .iter()
            .any(|v| v.name() == candidate)
        || KdfCrossSlotRelation::ALL
            .iter()
            .any(|v| v.name() == candidate)
        || KdfInheritedSlotProperty::ALL
            .iter()
            .any(|v| v.name() == candidate)
}

const fn max_valid_wire_code(domain: KdfDeclarationDomain) -> u8 {
    match domain {
        KdfDeclarationDomain::Domain => 13_u8,
        KdfDeclarationDomain::Member
        | KdfDeclarationDomain::OperationMode
        | KdfDeclarationDomain::CrashRepetition => 2_u8,
        KdfDeclarationDomain::InputSlot => 3_u8,
        KdfDeclarationDomain::DomainProfile => 17_u8,
        KdfDeclarationDomain::OutputWidthKind
        | KdfDeclarationDomain::KeyInputKind
        | KdfDeclarationDomain::Finality
        | KdfDeclarationDomain::InheritedProperty => 4_u8,
        KdfDeclarationDomain::ContextKind => 5_u8,
        KdfDeclarationDomain::OutputKind | KdfDeclarationDomain::CrossSlotRelation => 6_u8,
    }
}

/// Shrinking `proptest` strategy generating unrecognized identifier spellings rejected across all thirteen closed identifier sets.
pub fn arb_malformed_identifier_name() -> BoxedStrategy<String> {
    prop_oneof![
        Just(String::new()),
        "[A-Z][A-Za-z0-9_]{0,31}",
        " [a-z0-9_]{1,24}",
        "[a-z0-9_]{1,24} ",
        "[a-z0-9_.-]{1,40}",
    ]
    .prop_filter("must not match any closed identifier spelling", |s| {
        !is_known_identifier_spelling(s)
    })
    .boxed()
}

/// Shrinking `proptest` strategy generating invalid `u8` wire codes (`0_u8` or above the closed ceiling) for `domain`.
pub fn arb_malformed_wire_code(domain: KdfDeclarationDomain) -> BoxedStrategy<u8> {
    let first_invalid = max_valid_wire_code(domain).saturating_add(1_u8);
    prop_oneof![Just(0_u8), first_invalid..=u8::MAX].boxed()
}

/// Shrinking `proptest` strategy generating malformed or reserved custom domain labels rejected by [`super::CustomDomainLabel::try_new`].
pub fn arb_malformed_custom_domain_label() -> BoxedStrategy<String> {
    let oversized_len = MAX_KDF_CUSTOMIZATION_BYTES.saturating_add(1);
    prop_oneof![
        Just(String::new()),
        Just(PLAINTEXT_ROOT_KEY_CUSTOMIZATION.to_owned()),
        "[a-z0-9.-]{0,32}".prop_map(|suffix| format!("{RESERVED_PROTOCOL_DOMAIN_PREFIX}{suffix}")),
        "[a-z0-9.-]{1,24}".prop_map(|body| format!(" {body}")),
        "[a-z0-9.-]{1,24}".prop_map(|body| format!("{body} ")),
        "[a-z0-9.-]{1,16}".prop_map(|body| format!("{body}\ncontrol")),
        (oversized_len..=oversized_len.saturating_add(32)).prop_map(|len| "a".repeat(len)),
    ]
    .boxed()
}

/// Shrinking `proptest` strategy generating out-of-bounds or bit-overflowing stream widths rejected by [`super::BoundedStreamWidth::try_new`].
pub fn arb_malformed_stream_width_bytes() -> BoxedStrategy<usize> {
    let over_max = MAX_KDF_OUTPUT_BYTES.saturating_add(1);
    let overflow_floor = usize::MAX
        .checked_div(8)
        .unwrap_or(MAX_KDF_OUTPUT_BYTES)
        .saturating_add(1);
    prop_oneof![
        0_usize..MIN_KDF_OUTPUT_BYTES,
        over_max..=over_max.saturating_add(4_096),
        overflow_floor..=usize::MAX,
    ]
    .boxed()
}
