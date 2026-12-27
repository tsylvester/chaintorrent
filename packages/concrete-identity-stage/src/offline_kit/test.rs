//! Unit tests covering closed identifiers, plaintext-secret refusal, and QR version selection in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::error::OfflineKitRefusal;

use super::{
    MAX_QR_V16_EC_M_BYTES, MAX_QR_V16_EC_Q_BYTES, OfflineKitKind, OfflineKitRenderFormat,
    QR_V12_EC_M_BYTES, QR_V12_EC_Q_BYTES, QR_V13_EC_M_BYTES, QR_V13_EC_Q_BYTES, QR_V14_EC_M_BYTES,
    QR_V14_EC_Q_BYTES, QR_V15_EC_M_BYTES, QR_V15_EC_Q_BYTES, QrErrorCorrectionLevel,
    QrSymbolVersion, reject_plaintext_seed_export, select_qr_version,
};

/// Covers: IW-05, IC-10, CR-07, XA-01, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL arrays on OfflineKitKind, QrErrorCorrectionLevel, QrSymbolVersion, and OfflineKitRenderFormat are strictly ascending in derived Ord and nonzero wire_code order matching BTreeSet iteration.
/// Arrange: ALL slices and BTreeSet collections across all four closed identifier enums.
/// Act: compare adjacent Ord pairs, wire codes, and BTreeSet iteration order.
/// Assert: every closed set is strictly ascending with nonzero wire codes matching BTreeSet order.
#[test]
fn closed_set_order_and_nonzero_wire_codes() {
    // Arrange
    let kinds = OfflineKitKind::ALL;
    let ec_levels = QrErrorCorrectionLevel::ALL;
    let versions = QrSymbolVersion::ALL;
    let formats = OfflineKitRenderFormat::ALL;

    // Act
    let kind_set: Vec<OfflineKitKind> = BTreeSet::from(kinds).into_iter().collect();
    let ec_set: Vec<QrErrorCorrectionLevel> = BTreeSet::from(ec_levels).into_iter().collect();
    let version_set: Vec<QrSymbolVersion> = BTreeSet::from(versions).into_iter().collect();
    let format_set: Vec<OfflineKitRenderFormat> = BTreeSet::from(formats).into_iter().collect();
    let kinds_asc = kinds
        .windows(2)
        .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code());
    let ec_asc = ec_levels
        .windows(2)
        .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code());
    let ver_asc = versions
        .windows(2)
        .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code());
    let fmt_asc = formats
        .windows(2)
        .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code());

    // Assert
    assert!(kinds_asc);
    assert!(ec_asc);
    assert!(ver_asc);
    assert!(fmt_asc);
    assert_eq!(kind_set.as_slice(), kinds.as_slice());
    assert_eq!(ec_set.as_slice(), ec_levels.as_slice());
    assert_eq!(version_set.as_slice(), versions.as_slice());
    assert_eq!(format_set.as_slice(), formats.as_slice());
    assert!(kinds.iter().all(|v| v.wire_code() != 0_u8));
    assert!(ec_levels.iter().all(|v| v.wire_code() != 0_u8));
    assert!(versions.iter().all(|v| v.wire_code() != 0_u8));
    assert!(formats.iter().all(|v| v.wire_code() != 0_u8));
} // closed_set_order_and_nonzero_wire_codes

/// Covers: IW-05, IC-10, XA-01, BRANCH-OFFLINE-KIT-IDENTIFIER-SPELLING-AND-ADMIT
/// Contract: Every closed offline-kit identifier maps to canonical snake-case name(), nonzero wire_code(), exact ISO/IEC 18004 capacities, round-trips try_from_name/TryFrom<&str>, and refuses unknown spellings with InvalidBech32mEncoding.
/// Arrange: ALL variants of all four closed identifier enums plus unrecognized spellings.
/// Act: invoke name(), wire_code(), max_v16_bytes(), capacity_bytes(), try_from_name(), and TryFrom<&str>.
/// Assert: all known spellings round-trip identically, capacities match ISO/IEC 18004, and unknown spellings refuse with InvalidBech32mEncoding.
#[test]
fn identifier_spellings_capacities_and_boundary_admission() {
    // Arrange
    let expected_medium = [
        QR_V12_EC_M_BYTES,
        QR_V13_EC_M_BYTES,
        QR_V14_EC_M_BYTES,
        QR_V15_EC_M_BYTES,
        MAX_QR_V16_EC_M_BYTES,
    ];
    let expected_quartile = [
        QR_V12_EC_Q_BYTES,
        QR_V13_EC_Q_BYTES,
        QR_V14_EC_Q_BYTES,
        QR_V15_EC_Q_BYTES,
        MAX_QR_V16_EC_Q_BYTES,
    ];

    // Act
    let kind_roundtrips: Vec<Result<OfflineKitKind, OfflineKitRefusal>> = OfflineKitKind::ALL
        .iter()
        .map(|&v| OfflineKitKind::try_from(v.name()))
        .collect();
    let ec_roundtrips: Vec<Result<QrErrorCorrectionLevel, OfflineKitRefusal>> =
        QrErrorCorrectionLevel::ALL
            .iter()
            .map(|&v| QrErrorCorrectionLevel::try_from(v.name()))
            .collect();
    let ver_roundtrips: Vec<Result<QrSymbolVersion, OfflineKitRefusal>> = QrSymbolVersion::ALL
        .iter()
        .map(|&v| QrSymbolVersion::try_from(v.name()))
        .collect();
    let fmt_roundtrips: Vec<Result<OfflineKitRenderFormat, OfflineKitRefusal>> =
        OfflineKitRenderFormat::ALL
            .iter()
            .map(|&v| OfflineKitRenderFormat::try_from(v.name()))
            .collect();
    let medium_caps =
        QrSymbolVersion::ALL.map(|v| v.capacity_bytes(QrErrorCorrectionLevel::Medium));
    let quartile_caps =
        QrSymbolVersion::ALL.map(|v| v.capacity_bytes(QrErrorCorrectionLevel::Quartile));
    let bad_kind = OfflineKitKind::try_from_name("plaintext_seed_pdf");
    let bad_ec = QrErrorCorrectionLevel::try_from_name("low");
    let bad_ver = QrSymbolVersion::try_from_name("v17");
    let bad_fmt = OfflineKitRenderFormat::try_from_name("pdf_raw");

    // Assert
    assert_eq!(
        kind_roundtrips,
        vec![
            Ok(OfflineKitKind::CompanionSheet),
            Ok(OfflineKitKind::EncryptedPaperQr),
        ]
    );
    assert_eq!(
        ec_roundtrips,
        vec![
            Ok(QrErrorCorrectionLevel::Medium),
            Ok(QrErrorCorrectionLevel::Quartile),
        ]
    );
    assert_eq!(
        ver_roundtrips,
        vec![
            Ok(QrSymbolVersion::Twelve),
            Ok(QrSymbolVersion::Thirteen),
            Ok(QrSymbolVersion::Fourteen),
            Ok(QrSymbolVersion::Fifteen),
            Ok(QrSymbolVersion::Sixteen),
        ]
    );
    assert_eq!(
        fmt_roundtrips,
        vec![
            Ok(OfflineKitRenderFormat::HtmlPrint),
            Ok(OfflineKitRenderFormat::Utf8Cli),
        ]
    );
    assert_eq!(medium_caps, expected_medium);
    assert_eq!(quartile_caps, expected_quartile);
    assert_eq!(
        QrErrorCorrectionLevel::Medium.max_v16_bytes(),
        MAX_QR_V16_EC_M_BYTES
    );
    assert_eq!(
        QrErrorCorrectionLevel::Quartile.max_v16_bytes(),
        MAX_QR_V16_EC_Q_BYTES
    );
    assert_eq!(bad_kind, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(bad_ec, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(bad_ver, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(bad_fmt, Err(OfflineKitRefusal::InvalidBech32mEncoding));
} // identifier_spellings_capacities_and_boundary_admission

/// Covers: IW-05, CR-07, BRANCH-REJECT-PLAINTEXT-SEED-EXPORT
/// Contract: reject_plaintext_seed_export unconditionally refuses HolderSeed, PublisherDerivationSeed, and DerivedKeyMaterial SecretWrapper inputs with PlaintextHolderSeedForbidden without exposing secret bytes.
/// Arrange: three SecretWrapper instances across HolderSeed, PublisherDerivationSeed, and DerivedKeyMaterial.
/// Act: invoke reject_plaintext_seed_export on each SecretWrapper.
/// Assert: every call returns Err(OfflineKitRefusal::PlaintextHolderSeedForbidden).
#[test]
fn reject_plaintext_seed_export_refuses_every_secret_kind() {
    // Arrange
    let holder = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x11_u8; 32]),
    });
    let publisher = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x22_u8; 32]),
    });
    let derived = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x33_u8; 32]),
    });

    // Act
    let r_holder = reject_plaintext_seed_export(&holder);
    let r_publisher = reject_plaintext_seed_export(&publisher);
    let r_derived = reject_plaintext_seed_export(&derived);

    // Assert
    assert_eq!(
        r_holder,
        Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)
    );
    assert_eq!(
        r_publisher,
        Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)
    );
    assert_eq!(
        r_derived,
        Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)
    );
} // reject_plaintext_seed_export_refuses_every_secret_kind

/// Covers: IW-05, XA-01, BRANCH-QR-VERSION-SELECTED, BRANCH-QR-VERSION-EXCEEDS-V16-CAPACITY
/// Contract: select_qr_version picks the minimal QR v12..=v16 symbol version covering payload_bytes under Medium and Quartile and refuses payloads exceeding v16 capacity with exact QrCapacityExceeded bounds.
/// Arrange: exact boundary sizes across v12..=v16 and v16 + 1 for both Medium and Quartile.
/// Act: call select_qr_version for each boundary and over-capacity size.
/// Assert: every boundary maps to its minimal QrSymbolVersion and over-capacity returns QrCapacityExceeded with exact actual_bytes and max_bytes.
#[test]
fn select_qr_version_boundaries_and_overflow_refusal() {
    // Arrange
    let medium_cases = [
        (QR_V12_EC_M_BYTES, Ok(QrSymbolVersion::Twelve)),
        (
            QR_V12_EC_M_BYTES.saturating_add(1),
            Ok(QrSymbolVersion::Thirteen),
        ),
        (QR_V13_EC_M_BYTES, Ok(QrSymbolVersion::Thirteen)),
        (QR_V14_EC_M_BYTES, Ok(QrSymbolVersion::Fourteen)),
        (QR_V15_EC_M_BYTES, Ok(QrSymbolVersion::Fifteen)),
        (MAX_QR_V16_EC_M_BYTES, Ok(QrSymbolVersion::Sixteen)),
        (
            MAX_QR_V16_EC_M_BYTES.saturating_add(1),
            Err(OfflineKitRefusal::QrCapacityExceeded {
                actual_bytes: MAX_QR_V16_EC_M_BYTES.saturating_add(1),
                max_bytes: MAX_QR_V16_EC_M_BYTES,
            }),
        ),
    ];
    let quartile_cases = [
        (QR_V12_EC_Q_BYTES, Ok(QrSymbolVersion::Twelve)),
        (QR_V13_EC_Q_BYTES, Ok(QrSymbolVersion::Thirteen)),
        (QR_V14_EC_Q_BYTES, Ok(QrSymbolVersion::Fourteen)),
        (QR_V15_EC_Q_BYTES, Ok(QrSymbolVersion::Fifteen)),
        (MAX_QR_V16_EC_Q_BYTES, Ok(QrSymbolVersion::Sixteen)),
        (
            MAX_QR_V16_EC_Q_BYTES.saturating_add(1),
            Err(OfflineKitRefusal::QrCapacityExceeded {
                actual_bytes: MAX_QR_V16_EC_Q_BYTES.saturating_add(1),
                max_bytes: MAX_QR_V16_EC_Q_BYTES,
            }),
        ),
    ];

    // Act
    let medium_outcomes: Vec<_> = medium_cases
        .iter()
        .map(|(size, _)| select_qr_version(*size, QrErrorCorrectionLevel::Medium))
        .collect();
    let quartile_outcomes: Vec<_> = quartile_cases
        .iter()
        .map(|(size, _)| select_qr_version(*size, QrErrorCorrectionLevel::Quartile))
        .collect();

    // Assert
    for (outcome, (_, expected)) in medium_outcomes.into_iter().zip(medium_cases.iter()) {
        assert_eq!(&outcome, expected);
    }
    for (outcome, (_, expected)) in quartile_outcomes.into_iter().zip(quartile_cases.iter()) {
        assert_eq!(&outcome, expected);
    }
} // select_qr_version_boundaries_and_overflow_refusal
