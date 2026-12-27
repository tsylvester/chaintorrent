//! Public constants, closed identifiers, owned secret-free offline-kit records, parameter bundles, and two-arm return aliases for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::BYTES64_DIGEST_BYTE_LENGTH;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use crate::error::{IdentityLifecycleError, OfflineKitRefusal};
use crate::recovery_bundle::AdmittedRecoveryBundle;

/// Reserved leading tag byte (`0x00_u8`) refused fail-closed as [`OfflineKitRefusal::PlaintextHolderSeedForbidden`] so zeroed buffers or plaintext-seed sentinels never decode as paper QR records (`IW-05`, `CR-07`).
pub const OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG: u8 = 0x00_u8;
/// Binary encrypted paper QR record format version `v1` leading byte (`0x01_u8`).
pub const OFFLINE_KIT_QR_RECORD_VERSION_V1: u8 = 0x01_u8;
/// Exact minimum byte length of a valid `v1` encrypted paper QR binary record (`293` bytes: `EvmBytes20`, `3`-byte `caip2_chain_id`, `RecoveryKeyKmac256`, holder-only `49`-byte ciphertext).
pub const MIN_QR_RECORD_BYTES: usize = 293;

/// ISO/IEC 18004 byte-mode capacity for QR version `12` at Error Correction `Medium` (`M`).
pub const QR_V12_EC_M_BYTES: usize = 287;
/// ISO/IEC 18004 byte-mode capacity for QR version `13` at Error Correction `Medium` (`M`).
pub const QR_V13_EC_M_BYTES: usize = 331;
/// ISO/IEC 18004 byte-mode capacity for QR version `14` at Error Correction `Medium` (`M`).
pub const QR_V14_EC_M_BYTES: usize = 362;
/// ISO/IEC 18004 byte-mode capacity for QR version `15` at Error Correction `Medium` (`M`).
pub const QR_V15_EC_M_BYTES: usize = 412;
/// ISO/IEC 18004 byte-mode capacity ceiling for QR version `16` at Error Correction `Medium` (`M`).
pub const MAX_QR_V16_EC_M_BYTES: usize = 450;

/// ISO/IEC 18004 byte-mode capacity for QR version `12` at Error Correction `Quartile` (`Q`).
pub const QR_V12_EC_Q_BYTES: usize = 203;
/// ISO/IEC 18004 byte-mode capacity for QR version `13` at Error Correction `Quartile` (`Q`).
pub const QR_V13_EC_Q_BYTES: usize = 241;
/// ISO/IEC 18004 byte-mode capacity for QR version `14` at Error Correction `Quartile` (`Q`).
pub const QR_V14_EC_Q_BYTES: usize = 258;
/// ISO/IEC 18004 byte-mode capacity for QR version `15` at Error Correction `Quartile` (`Q`).
pub const QR_V15_EC_Q_BYTES: usize = 292;
/// ISO/IEC 18004 byte-mode capacity ceiling for QR version `16` at Error Correction `Quartile` (`Q`).
pub const MAX_QR_V16_EC_Q_BYTES: usize = 322;

/// BIP-350 Bech32m checksum constant preserving 4-error BCH detection up to `89` characters (`IW-05`, `XA-01`).
pub const BECH32M_CONST: u32 = 0x2bc8_30a3;
/// Lowercase ASCII human-readable part for ChainTorrent recovery kit Bech32m chunks (`5` chars).
pub const OFFLINE_KIT_BECH32M_HRP: &str = "ctrk1";
/// Fixed BIP-350 Bech32m checksum length in 5-bit characters (`6`).
pub const BECH32M_CHECKSUM_CHARS: usize = 6;
/// Strict inclusive per-line character ceiling for chunked BIP-350 Bech32m (`65` chars).
pub const MAX_BECH32M_LINE_CHARS: usize = 65;
/// Fixed per-chunk binary header width (`6` bytes: `[chunk_index, total_chunks, record_tag[0..4]]`).
pub const BECH32M_CHUNK_HEADER_BYTES: usize = 6;
/// Maximum payload bytes carried inside one `<= 65`-char Bech32m chunk (`27` bytes; `6 + 27 = 33` raw bytes).
pub const BECH32M_CHUNK_DATA_BYTES: usize = 27;
/// Maximum admitted Bech32m chunk count bounding untrusted sequence intake (`32`, covering `450` B in `17` chunks).
pub const MAX_BECH32M_CHUNKS: u16 = 32;

/// Non-empty `hashing-port` `DomainSeparated` tag isolating `.ctrecovery.json` `bytes64` bundle fingerprints (`27` bytes).
pub const OFFLINE_KIT_BUNDLE_FINGERPRINT_DOMAIN: &[u8] = b"CT-OFFLINE-KIT-BUNDLE-FP-V1";
/// Inclusive UTF-8 byte ceiling on optional non-secret physical storage labels (`128` bytes).
pub const MAX_COMPANION_SHEET_LABEL_BYTES: usize = 128;
/// Inclusive UTF-8 byte ceiling on rendered WCAG 2.2 AA companion-sheet HTML documents (`32_768` bytes).
pub const MAX_COMPANION_SHEET_HTML_BYTES: usize = 32_768;
/// Inclusive UTF-8 byte ceiling on rendered `IC-10` UTF-8 CLI companion-sheet text (`8_192` bytes).
pub const MAX_COMPANION_SHEET_TEXT_BYTES: usize = 8_192;

/// Canonical `IC-10` plain-language anti-reset warning shared verbatim across HTML and UTF-8 CLI outputs.
pub const COMPANION_SHEET_ANTI_RESET_WARNING: &str = "WARNING: ChainTorrent cannot reset or recover your passphrase or 256-bit recovery key. Keep your encrypted .ctrecovery.json file and your analog passphrase stored separately.";
/// Canonical empty analog ink passphrase write-in box marker shared verbatim across HTML and UTF-8 CLI outputs.
pub const COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER: &str =
    "[ BLANK ANALOG INK PASSPHRASE BOX - WRITE BY HAND AFTER PRINTING; NEVER PRINT SECRETS ]";

/// Closed offline recovery kit artifact kind (`IW-05`, `IC-10`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, IC-10, CR-07, BRANCH-CLOSED-SET-ORDER, BRANCH-OFFLINE-KIT-IDENTIFIER-SPELLING-AND-ADMIT
/// // Contract: OfflineKitKind::ALL ascends in Ord and nonzero wire_code order, round-trips try_from_name, and refuses unknown names.
/// // Arrange: OfflineKitKind::ALL and an unrecognized spelling "plaintext_pdf".
/// // Act: inspect ALL ordering, round-trip every name(), and admit "plaintext_pdf".
/// // Assert: ALL is strictly ascending with wire codes 1..=2 and "plaintext_pdf" refuses with InvalidBech32mEncoding.
/// use concrete_identity_stage::error::OfflineKitRefusal;
/// use concrete_identity_stage::offline_kit::OfflineKitKind;
///
/// // Arrange
/// let all = OfflineKitKind::ALL;
///
/// // Act
/// let ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let first = OfflineKitKind::try_from_name(all[0].name());
/// let second = OfflineKitKind::try_from_name(all[1].name());
/// let refused = OfflineKitKind::try_from_name("plaintext_pdf");
///
/// // Assert
/// assert!(ascending);
/// assert_eq!(all[0].wire_code(), 1_u8);
/// assert_eq!(all[1].wire_code(), 2_u8);
/// assert_eq!(first, Ok(OfflineKitKind::CompanionSheet));
/// assert_eq!(second, Ok(OfflineKitKind::EncryptedPaperQr));
/// assert_eq!(refused, Err(OfflineKitRefusal::InvalidBech32mEncoding));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OfflineKitKind {
    /// Default zero-secret `C-KIT-COMPANION-SHEET` (`"companion_sheet"`, wire code `1_u8`).
    CompanionSheet,
    /// Optional `C-KIT-ENCRYPTED-PAPER-QR` (`"encrypted_paper_qr"`, wire code `2_u8`).
    EncryptedPaperQr,
}

/// Closed ISO/IEC 18004 QR error correction level admitted for encrypted paper QR records (`IW-05`, `XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-01, BRANCH-OFFLINE-KIT-IDENTIFIER-SPELLING-AND-ADMIT, BRANCH-QR-VERSION-SELECTED
/// // Contract: QrErrorCorrectionLevel exposes exact QR v16 capacities (450 for Medium, 322 for Quartile) and select_qr_version picks the minimal fitting version.
/// // Arrange: Medium and Quartile error correction levels and a 322-byte payload.
/// // Act: query max_v16_bytes() and select_qr_version(322, level).
/// // Assert: Medium has ceiling 450 and selects Thirteen; Quartile has ceiling 322 and selects Sixteen.
/// use concrete_identity_stage::offline_kit::{
///     QrErrorCorrectionLevel, QrSymbolVersion, select_qr_version,
/// };
///
/// // Arrange
/// let medium = QrErrorCorrectionLevel::Medium;
/// let quartile = QrErrorCorrectionLevel::Quartile;
///
/// // Act
/// let medium_cap = medium.max_v16_bytes();
/// let quartile_cap = quartile.max_v16_bytes();
/// let medium_version = select_qr_version(322, medium);
/// let quartile_version = select_qr_version(322, quartile);
///
/// // Assert
/// assert_eq!(medium_cap, 450);
/// assert_eq!(quartile_cap, 322);
/// assert_eq!(medium_version, Ok(QrSymbolVersion::Thirteen));
/// assert_eq!(quartile_version, Ok(QrSymbolVersion::Sixteen));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QrErrorCorrectionLevel {
    /// Error Correction Level `M` (`"medium"`, wire code `1_u8`, v16 ceiling `450` B).
    Medium,
    /// Error Correction Level `Q` (`"quartile"`, wire code `2_u8`, v16 ceiling `322` B).
    Quartile,
}

/// Closed ISO/IEC 18004 QR symbol version `v12`–`v16` admitted for encrypted paper QR records (`IW-05`, `XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QrSymbolVersion {
    /// QR version `12` (`"v12"`, wire code `12_u8`).
    Twelve,
    /// QR version `13` (`"v13"`, wire code `13_u8`).
    Thirteen,
    /// QR version `14` (`"v14"`, wire code `14_u8`).
    Fourteen,
    /// QR version `15` (`"v15"`, wire code `15_u8`).
    Fifteen,
    /// QR version `16` (`"v16"`, wire code `16_u8`).
    Sixteen,
}

/// Closed rendering output format pairing WCAG 2.2 AA print HTML with `IC-10` UTF-8 CLI parity (`IC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OfflineKitRenderFormat {
    /// WCAG 2.2 AA printable semantic HTML5 document (`"html_print"`, wire code `1_u8`).
    HtmlPrint,
    /// `NO_COLOR`-safe structured UTF-8 CLI text (`"utf8_cli"`, wire code `2_u8`).
    Utf8Cli,
}

/// Narrow collaborator dependency bundle providing [`HashingCallDeps`] for `.ctrecovery.json` `bytes64` fingerprinting.
#[derive(Clone, Copy, Debug)]
pub struct OfflineKitHashDeps<'a> {
    /// Wired `hashing-port` collaborator map providing `HashingIdentifier::CtMerkle`.
    pub hashing: &'a HashingCallDeps,
}

/// Parameters for [`super::render_companion_sheet`] over canonical `.ctrecovery.json` bytes (`IW-05`, `IC-10`, `CR-07`).
#[derive(Clone, Copy, Debug)]
pub struct CompanionSheetRenderParams<'a> {
    /// Untrusted or canonical UTF-8 `.ctrecovery.json` `v1` bytes to parse, fingerprint, and summarize.
    pub canonical_bundle_json: &'a [u8],
    /// Optional non-secret physical storage label (`1..=128` UTF-8 bytes, zero ASCII control chars).
    pub storage_label: Option<&'a str>,
    /// Structural plaintext-secret refusal sentinel: any `Some(&SecretWrapper)` is refused fail-closed without reading secret bytes.
    pub forbidden_plaintext_secret: Option<&'a SecretWrapper>,
}

/// Parameters for pure [`super::render_companion_sheet_with_fingerprint`] over an already-admitted bundle and `64`-byte fingerprint (`IW-05`, `IC-10`, `CR-07`).
#[derive(Clone, Copy, Debug)]
pub struct CompanionSheetWithFingerprintParams<'a> {
    /// Admitted `.ctrecovery.json` bundle providing public commitment and header metadata.
    pub bundle: &'a AdmittedRecoveryBundle,
    /// Domain-separated `64`-byte `hashing-port` fingerprint of the canonical `.ctrecovery.json` file.
    pub bundle_fingerprint: [u8; BYTES64_DIGEST_BYTE_LENGTH],
    /// Optional non-secret physical storage label (`1..=128` UTF-8 bytes, zero ASCII control chars).
    pub storage_label: Option<&'a str>,
    /// Structural plaintext-secret refusal sentinel: any `Some(&SecretWrapper)` is refused fail-closed without reading secret bytes.
    pub forbidden_plaintext_secret: Option<&'a SecretWrapper>,
}

/// Owned zero-secret `C-KIT-COMPANION-SHEET` carrying WCAG 2.2 AA printable HTML and exact `IC-10` UTF-8 CLI parity (`IW-05`, `IC-10`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RenderedCompanionSheet {
    pub(super) kit_kind: OfflineKitKind,
    pub(super) bundle_fingerprint_hex: String,
    pub(super) html_document: String,
    pub(super) utf8_cli_text: String,
}

/// Owned encoded encrypted paper QR binary record paired with its selected QR v12–16 symbol version and EC level (`IW-05`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EncodedEncryptedPaperQrRecord {
    pub(super) symbol_version: QrSymbolVersion,
    pub(super) ec_level: QrErrorCorrectionLevel,
    pub(super) record_bytes: Vec<u8>,
}

/// Parameters for [`super::render_encrypted_paper_qr_kit`] over canonical `.ctrecovery.json` bytes (`IW-05`, `IC-10`, `CR-07`, `XA-01`).
#[derive(Clone, Copy, Debug)]
pub struct EncryptedPaperQrKitRenderParams<'a> {
    /// Untrusted or canonical UTF-8 `.ctrecovery.json` `v1` bytes to parse, fingerprint, and encode.
    pub canonical_bundle_json: &'a [u8],
    /// Target ISO/IEC 18004 QR error correction level (`Medium` `450` B or `Quartile` `322` B).
    pub ec_level: QrErrorCorrectionLevel,
    /// Optional non-secret physical storage label (`1..=128` UTF-8 bytes, zero ASCII control chars).
    pub storage_label: Option<&'a str>,
    /// Structural plaintext-secret refusal sentinel: any `Some(&SecretWrapper)` is refused fail-closed without reading secret bytes.
    pub forbidden_plaintext_secret: Option<&'a SecretWrapper>,
}

/// Owned `C-KIT-ENCRYPTED-PAPER-QR` bundle combining zero-secret companion metadata, QR v12–16 binary payload, `<= 65`-char chunked BIP-350 Bech32m lines, WCAG 2.2 AA HTML, and exact `IC-10` UTF-8 CLI parity (`IW-05`, `IC-10`, `CR-07`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RenderedEncryptedPaperQrKit {
    pub(super) kit_kind: OfflineKitKind,
    pub(super) companion_sheet: RenderedCompanionSheet,
    pub(super) qr_record: EncodedEncryptedPaperQrRecord,
    pub(super) bech32m_lines: Vec<String>,
    pub(super) html_document: String,
    pub(super) utf8_cli_text: String,
}

/// Direct two-arm return alias for [`super::reject_plaintext_seed_export`].
pub type OfflineKitPlaintextGuardReturn = Result<(), OfflineKitRefusal>;
/// Direct two-arm return alias for [`super::select_qr_version`].
pub type OfflineKitQrVersionReturn = Result<QrSymbolVersion, OfflineKitRefusal>;
/// Direct two-arm return alias for [`super::encode_encrypted_paper_qr_record`].
pub type OfflineKitQrRecordEncodeReturn = Result<EncodedEncryptedPaperQrRecord, OfflineKitRefusal>;
/// Direct two-arm return alias for [`super::decode_encrypted_paper_qr_record`].
pub type OfflineKitQrRecordDecodeReturn = Result<AdmittedRecoveryBundle, OfflineKitRefusal>;
/// Direct two-arm return alias for [`super::encode_chunked_bech32m_lines`].
pub type OfflineKitBech32mEncodeReturn = Result<Vec<String>, OfflineKitRefusal>;
/// Direct two-arm return alias for [`super::decode_chunked_bech32m_lines`].
pub type OfflineKitBech32mDecodeReturn = Result<Vec<u8>, OfflineKitRefusal>;
/// Direct two-arm return alias for [`super::render_companion_sheet_with_fingerprint`].
pub type OfflineKitCompanionSheetPureReturn = Result<RenderedCompanionSheet, OfflineKitRefusal>;
/// Direct two-arm return alias for [`super::render_companion_sheet`].
pub type OfflineKitCompanionSheetReturn = Result<RenderedCompanionSheet, IdentityLifecycleError>;
/// Direct two-arm return alias for [`super::render_encrypted_paper_qr_kit`].
pub type OfflineKitEncryptedPaperQrReturn =
    Result<RenderedEncryptedPaperQrKit, IdentityLifecycleError>;

/// Valid multi-sample offline-kit specimen generated by `arb_valid_offline_kit_bundle` (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineKitValidSample {
    /// Admitted recovery bundle (covering `EvmBytes20`/`ProtocolBytes64`, both KDFs, both binding statuses, optional publisher seed).
    pub bundle: AdmittedRecoveryBundle,
    /// Target QR error correction level.
    pub ec_level: QrErrorCorrectionLevel,
    /// Optional valid printable storage label.
    pub storage_label: Option<String>,
}

/// Shrinking malformed-input category generated by `arb_malformed_offline_kit_input` (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineKitMalformedInput {
    /// Malformed raw encrypted paper QR binary record bytes (including `0x00` sentinels, oversized `> 450` B, truncated/corrupted headers, invalid Argon2id bounds).
    QrRecordBytes(Vec<u8>),
    /// Malformed chunked BIP-350 Bech32m lines (overlong `> 65` chars, mixed-case, bad HRP, bad checksum, non-zero padding, duplicate/missing chunks, mismatched `record_tag`, or oversized reassembly).
    Bech32mLines(Vec<String>),
    /// Invalid companion-sheet storage label (empty/whitespace-only, control chars, or `> 128` bytes).
    StorageLabel(String),
}

/// Persisted deterministic regression fixture replayed by unit tests and fuzz target `offline_kit` (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineKitRegressionCase {
    /// Human-readable regression case identifier.
    pub case_name: String,
    /// Malformed input specimen under test.
    pub input: OfflineKitMalformedInput,
    /// Expected exact [`OfflineKitRefusal`] variant.
    pub expected_refusal: OfflineKitRefusal,
}

/// Named `proptest` strategy alias returned by `arb_valid_offline_kit_bundle`.
#[cfg(any(test, feature = "test-support"))]
pub type ValidOfflineKitBundleStrategy = BoxedStrategy<OfflineKitValidSample>;

/// Named `proptest` strategy alias returned by `arb_malformed_offline_kit_input`.
#[cfg(any(test, feature = "test-support"))]
pub type MalformedOfflineKitInputStrategy = BoxedStrategy<OfflineKitMalformedInput>;
