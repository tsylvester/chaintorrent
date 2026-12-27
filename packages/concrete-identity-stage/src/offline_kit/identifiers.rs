//! Closed offline-kit identifier methods, read-only record accessors, plaintext-secret guard, and QR version selector for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::error::OfflineKitRefusal;

use super::interface::{
    EncodedEncryptedPaperQrRecord, MAX_QR_V16_EC_M_BYTES, MAX_QR_V16_EC_Q_BYTES, OfflineKitKind,
    OfflineKitPlaintextGuardReturn, OfflineKitQrVersionReturn, OfflineKitRenderFormat,
    QR_V12_EC_M_BYTES, QR_V12_EC_Q_BYTES, QR_V13_EC_M_BYTES, QR_V13_EC_Q_BYTES, QR_V14_EC_M_BYTES,
    QR_V14_EC_Q_BYTES, QR_V15_EC_M_BYTES, QR_V15_EC_Q_BYTES, QrErrorCorrectionLevel,
    QrSymbolVersion, RenderedCompanionSheet, RenderedEncryptedPaperQrKit,
};

fn admit_by_name<T: Copy>(all: &[T], name_of: fn(T) -> &'static str, candidate: &str) -> Option<T> {
    all.iter()
        .find(|&&variant| name_of(variant) == candidate)
        .copied()
}

impl OfflineKitKind {
    /// Complete ordered array of all closed [`OfflineKitKind`] variants.
    pub const ALL: [Self; 2] = [Self::CompanionSheet, Self::EncryptedPaperQr];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CompanionSheet => "companion_sheet",
            Self::EncryptedPaperQr => "encrypted_paper_qr",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CompanionSheet => 1_u8,
            Self::EncryptedPaperQr => 2_u8,
        }
    }

    /// Admits boundary text into [`OfflineKitKind`], failing closed on unrecognized spellings.
    pub fn try_from_name(name: &str) -> Result<Self, OfflineKitRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or(OfflineKitRefusal::InvalidBech32mEncoding)
    }
}

impl TryFrom<&str> for OfflineKitKind {
    type Error = OfflineKitRefusal;

    fn try_from(value: &str) -> Result<Self, OfflineKitRefusal> {
        Self::try_from_name(value)
    }
}

impl QrErrorCorrectionLevel {
    /// Complete ordered array of all closed [`QrErrorCorrectionLevel`] variants.
    pub const ALL: [Self; 2] = [Self::Medium, Self::Quartile];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::Quartile => "quartile",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Medium => 1_u8,
            Self::Quartile => 2_u8,
        }
    }

    /// Maximum ISO/IEC 18004 byte-mode capacity at QR version `16` under this error correction level (`450` or `322`).
    #[must_use]
    pub const fn max_v16_bytes(self) -> usize {
        match self {
            Self::Medium => MAX_QR_V16_EC_M_BYTES,
            Self::Quartile => MAX_QR_V16_EC_Q_BYTES,
        }
    }

    /// Admits boundary text into [`QrErrorCorrectionLevel`], failing closed on unrecognized spellings.
    pub fn try_from_name(name: &str) -> Result<Self, OfflineKitRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or(OfflineKitRefusal::InvalidBech32mEncoding)
    }
}

impl TryFrom<&str> for QrErrorCorrectionLevel {
    type Error = OfflineKitRefusal;

    fn try_from(value: &str) -> Result<Self, OfflineKitRefusal> {
        Self::try_from_name(value)
    }
}

impl QrSymbolVersion {
    /// Complete ordered array of all closed [`QrSymbolVersion`] variants (`v12`..=`v16`).
    pub const ALL: [Self; 5] = [
        Self::Twelve,
        Self::Thirteen,
        Self::Fourteen,
        Self::Fifteen,
        Self::Sixteen,
    ];

    /// Canonical lowercase snake-case spelling (`"v12"`..`"v16"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Twelve => "v12",
            Self::Thirteen => "v13",
            Self::Fourteen => "v14",
            Self::Fifteen => "v15",
            Self::Sixteen => "v16",
        }
    }

    /// Distinct nonzero `u8` wire code (`12_u8..=16_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Twelve => 12_u8,
            Self::Thirteen => 13_u8,
            Self::Fourteen => 14_u8,
            Self::Fifteen => 15_u8,
            Self::Sixteen => 16_u8,
        }
    }

    /// Exact ISO/IEC 18004 byte-mode capacity for `(self, ec_level)`.
    #[must_use]
    pub const fn capacity_bytes(self, ec_level: QrErrorCorrectionLevel) -> usize {
        match (self, ec_level) {
            (Self::Twelve, QrErrorCorrectionLevel::Medium) => QR_V12_EC_M_BYTES,
            (Self::Thirteen, QrErrorCorrectionLevel::Medium) => QR_V13_EC_M_BYTES,
            (Self::Fourteen, QrErrorCorrectionLevel::Medium) => QR_V14_EC_M_BYTES,
            (Self::Fifteen, QrErrorCorrectionLevel::Medium) => QR_V15_EC_M_BYTES,
            (Self::Sixteen, QrErrorCorrectionLevel::Medium) => MAX_QR_V16_EC_M_BYTES,
            (Self::Twelve, QrErrorCorrectionLevel::Quartile) => QR_V12_EC_Q_BYTES,
            (Self::Thirteen, QrErrorCorrectionLevel::Quartile) => QR_V13_EC_Q_BYTES,
            (Self::Fourteen, QrErrorCorrectionLevel::Quartile) => QR_V14_EC_Q_BYTES,
            (Self::Fifteen, QrErrorCorrectionLevel::Quartile) => QR_V15_EC_Q_BYTES,
            (Self::Sixteen, QrErrorCorrectionLevel::Quartile) => MAX_QR_V16_EC_Q_BYTES,
        }
    }

    /// Admits boundary text into [`QrSymbolVersion`], failing closed on unrecognized spellings.
    pub fn try_from_name(name: &str) -> Result<Self, OfflineKitRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or(OfflineKitRefusal::InvalidBech32mEncoding)
    }
}

impl TryFrom<&str> for QrSymbolVersion {
    type Error = OfflineKitRefusal;

    fn try_from(value: &str) -> Result<Self, OfflineKitRefusal> {
        Self::try_from_name(value)
    }
}

impl OfflineKitRenderFormat {
    /// Complete ordered array of all closed [`OfflineKitRenderFormat`] variants.
    pub const ALL: [Self; 2] = [Self::HtmlPrint, Self::Utf8Cli];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HtmlPrint => "html_print",
            Self::Utf8Cli => "utf8_cli",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HtmlPrint => 1_u8,
            Self::Utf8Cli => 2_u8,
        }
    }

    /// Admits boundary text into [`OfflineKitRenderFormat`], failing closed on unrecognized spellings.
    pub fn try_from_name(name: &str) -> Result<Self, OfflineKitRefusal> {
        admit_by_name(&Self::ALL, Self::name, name).ok_or(OfflineKitRefusal::InvalidBech32mEncoding)
    }
}

impl TryFrom<&str> for OfflineKitRenderFormat {
    type Error = OfflineKitRefusal;

    fn try_from(value: &str) -> Result<Self, OfflineKitRefusal> {
        Self::try_from_name(value)
    }
}

impl RenderedCompanionSheet {
    /// Returns the closed kit kind (`OfflineKitKind::CompanionSheet`).
    #[must_use]
    pub const fn kit_kind(&self) -> OfflineKitKind {
        self.kit_kind
    }

    /// Borrows the `128`-character lowercase hex `bytes64` bundle fingerprint.
    #[must_use]
    pub fn bundle_fingerprint_hex(&self) -> &str {
        &self.bundle_fingerprint_hex
    }

    /// Borrows the WCAG 2.2 AA printable semantic HTML5 companion sheet document.
    #[must_use]
    pub fn html_document(&self) -> &str {
        &self.html_document
    }

    /// Borrows the `NO_COLOR`-safe structured UTF-8 CLI companion sheet text (`IC-10` parity).
    #[must_use]
    pub fn utf8_cli_text(&self) -> &str {
        &self.utf8_cli_text
    }
}

impl EncodedEncryptedPaperQrRecord {
    /// Returns the selected ISO/IEC 18004 QR symbol version (`v12`–`v16`).
    #[must_use]
    pub const fn symbol_version(&self) -> QrSymbolVersion {
        self.symbol_version
    }

    /// Returns the ISO/IEC 18004 QR error correction level (`Medium` or `Quartile`).
    #[must_use]
    pub const fn ec_level(&self) -> QrErrorCorrectionLevel {
        self.ec_level
    }

    /// Borrows the deterministic binary encrypted paper QR record bytes.
    #[must_use]
    pub fn record_bytes(&self) -> &[u8] {
        &self.record_bytes
    }
}

impl RenderedEncryptedPaperQrKit {
    /// Returns the closed kit kind (`OfflineKitKind::EncryptedPaperQr`).
    #[must_use]
    pub const fn kit_kind(&self) -> OfflineKitKind {
        self.kit_kind
    }

    /// Borrows the embedded zero-secret companion sheet.
    #[must_use]
    pub const fn companion_sheet(&self) -> &RenderedCompanionSheet {
        &self.companion_sheet
    }

    /// Borrows the encoded encrypted paper QR binary record.
    #[must_use]
    pub const fn qr_record(&self) -> &EncodedEncryptedPaperQrRecord {
        &self.qr_record
    }

    /// Borrows the `<= 65`-char chunked BIP-350 Bech32m lines.
    #[must_use]
    pub fn bech32m_lines(&self) -> &[String] {
        &self.bech32m_lines
    }

    /// Borrows the WCAG 2.2 AA printable semantic HTML5 document embedding the `<pre>` Bech32m text alternative.
    #[must_use]
    pub fn html_document(&self) -> &str {
        &self.html_document
    }

    /// Borrows the `NO_COLOR`-safe structured UTF-8 CLI text (`IC-10` parity).
    #[must_use]
    pub fn utf8_cli_text(&self) -> &str {
        &self.utf8_cli_text
    }
}

/// Unconditionally refuses any [`SecretWrapper`] from being exported into an offline kit without reading secret bytes (`IW-05`, `CR-07`).
pub fn reject_plaintext_seed_export(secret: &SecretWrapper) -> OfflineKitPlaintextGuardReturn {
    let _descriptor = secret.form_descriptor();
    Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)
}

/// Selects the smallest ISO/IEC 18004 QR symbol version in `v12`..=`v16` whose byte-mode capacity covers `payload_bytes` under `ec_level` (`IW-05`, `XA-01`).
pub fn select_qr_version(
    payload_bytes: usize,
    ec_level: QrErrorCorrectionLevel,
) -> OfflineKitQrVersionReturn {
    let max_bytes = ec_level.max_v16_bytes();
    if payload_bytes > max_bytes {
        return Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: payload_bytes,
            max_bytes,
        });
    }
    QrSymbolVersion::ALL
        .iter()
        .copied()
        .find(|version| version.capacity_bytes(ec_level) >= payload_bytes)
        .ok_or(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: payload_bytes,
            max_bytes,
        })
}
