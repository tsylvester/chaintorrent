//! Implementations for [`PackageIntegrityDigest`], [`CanonicalRegistryHost`], [`CanonicalTarballUrl`], [`SignedAliasStatement`], [`CompetingAssetRoots`], and [`LoopbackRegistryRoute`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::CtMerkle512Root;

use super::interface::{
    CanonicalRegistryHost, CanonicalRegistryHostConstructorParams, CanonicalRegistryHostReturn,
    CanonicalTarballUrl, CanonicalTarballUrlConstructorParams, CanonicalTarballUrlFromAliasParams,
    CanonicalTarballUrlReturn, CompetingAssetRoots, CompetingAssetRootsConstructorParams,
    CompetingAssetRootsReturn, INTEGRITY_SHA512_BYTE_LENGTH, IntegrityAlgorithmIdentifier,
    LoopbackRegistryRoute, LoopbackRegistryRouteReturn, MAX_ALIAS_CANDIDATE_ENTRIES,
    MAX_ALIAS_SIGNATURE_BYTES, MAX_CANONICAL_REGISTRY_HOST_BYTES, MAX_CANONICAL_TARBALL_URL_BYTES,
    MAX_SRI_INTEGRITY_STRING_BYTES, MIN_CANONICAL_REGISTRY_HOST_BYTES, PackageAliasKey,
    PackageHostDeclarationError, PackageIntegrityDigest, PackageIntegrityDigestConstructorParams,
    PackageIntegrityDigestReturn, PackageName, PackageNameConstructorParams, PackageVersion,
    PackageVersionConstructorParams, SignedAliasStatement, SignedAliasStatementConstructorParams,
    SignedAliasStatementReturn, ValidatedPackageAliasKeyParams,
};
use super::interface_values::SignedAliasStatementInner;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const SHA512_BASE64_LEN: usize = 88;
const SHA512_SRI_PREFIX: &str = "sha512-";

fn decode_base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => byte.checked_sub(b'A'),
        b'a'..=b'z' => byte.checked_sub(b'a')?.checked_add(26),
        b'0'..=b'9' => byte.checked_sub(b'0')?.checked_add(52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn encode_sha512_base64(bytes: &[u8; INTEGRITY_SHA512_BYTE_LENGTH]) -> String {
    let mut out = String::with_capacity(SHA512_SRI_PREFIX.len().saturating_add(SHA512_BASE64_LEN));
    out.push_str(SHA512_SRI_PREFIX);
    let mut idx = 0_usize;
    while idx < 63 {
        let Some(idx1) = idx.checked_add(1) else {
            break;
        };
        let Some(idx2) = idx.checked_add(2) else {
            break;
        };
        let b0 = bytes[idx];
        let b1 = bytes[idx1];
        let b2 = bytes[idx2];
        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let i2 = usize::from(((b1 & 0x0F) << 2) | (b2 >> 6));
        let i3 = usize::from(b2 & 0x3F);
        out.push(char::from(BASE64_ALPHABET[i0]));
        out.push(char::from(BASE64_ALPHABET[i1]));
        out.push(char::from(BASE64_ALPHABET[i2]));
        out.push(char::from(BASE64_ALPHABET[i3]));
        let Some(next_idx) = idx.checked_add(3) else {
            break;
        };
        idx = next_idx;
    }
    let last = bytes[63];
    let i0 = usize::from(last >> 2);
    let i1 = usize::from((last & 0x03) << 4);
    out.push(char::from(BASE64_ALPHABET[i0]));
    out.push(char::from(BASE64_ALPHABET[i1]));
    out.push('=');
    out.push('=');
    out
}

fn decode_sha512_base64(b64: &str) -> Option<[u8; INTEGRITY_SHA512_BYTE_LENGTH]> {
    let raw = b64.as_bytes();
    if raw.len() != SHA512_BASE64_LEN || raw[86] != b'=' || raw[87] != b'=' {
        return None;
    }
    let mut out = [0_u8; INTEGRITY_SHA512_BYTE_LENGTH];
    let mut in_idx = 0_usize;
    let mut out_idx = 0_usize;
    while in_idx < 84 {
        let c0 = decode_base64_sextet(raw[in_idx])?;
        let c1 = decode_base64_sextet(raw[in_idx.checked_add(1)?])?;
        let c2 = decode_base64_sextet(raw[in_idx.checked_add(2)?])?;
        let c3 = decode_base64_sextet(raw[in_idx.checked_add(3)?])?;
        out[out_idx] = (c0 << 2) | (c1 >> 4);
        out[out_idx.checked_add(1)?] = ((c1 & 0x0F) << 4) | (c2 >> 2);
        out[out_idx.checked_add(2)?] = ((c2 & 0x03) << 6) | c3;
        in_idx = in_idx.checked_add(4)?;
        out_idx = out_idx.checked_add(3)?;
    }
    let c0 = decode_base64_sextet(raw[84])?;
    let c1 = decode_base64_sextet(raw[85])?;
    if (c1 & 0x0F) != 0 {
        return None;
    }
    out[63] = (c0 << 2) | (c1 >> 4);
    Some(out)
}

impl PackageIntegrityDigest {
    /// Validates and seals a non-zero `512`-bit W3C Subresource Integrity digest.
    pub fn try_new(
        params: PackageIntegrityDigestConstructorParams,
    ) -> PackageIntegrityDigestReturn {
        if params.digest_bytes == [0_u8; INTEGRITY_SHA512_BYTE_LENGTH] {
            return Err(PackageHostDeclarationError::AllZeroIntegrityDigest);
        }
        Ok(Self {
            algorithm: params.algorithm,
            digest_bytes: params.digest_bytes,
        })
    }

    /// Parses and validates a canonical `"sha512-<88-char-base64>"` W3C SRI string.
    pub fn try_from_sri_str(sri: &str) -> PackageIntegrityDigestReturn {
        let len = sri.len();
        if len == 0 || len > MAX_SRI_INTEGRITY_STRING_BYTES {
            return Err(PackageHostDeclarationError::InvalidSriIntegrity { byte_length: len });
        }
        let Some(b64) = sri.strip_prefix(SHA512_SRI_PREFIX) else {
            return Err(PackageHostDeclarationError::InvalidSriIntegrity { byte_length: len });
        };
        let Some(digest_bytes) = decode_sha512_base64(b64) else {
            return Err(PackageHostDeclarationError::InvalidSriIntegrity { byte_length: len });
        };
        Self::try_new(PackageIntegrityDigestConstructorParams {
            algorithm: IntegrityAlgorithmIdentifier::Sha512,
            digest_bytes,
        })
    }

    /// Returns the closed SRI algorithm identifier.
    #[must_use]
    pub const fn algorithm(&self) -> IntegrityAlgorithmIdentifier {
        self.algorithm
    }

    /// Borrows the fixed `64`-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; INTEGRITY_SHA512_BYTE_LENGTH] {
        &self.digest_bytes
    }

    /// Formats the canonical padded `"sha512-<88-char-base64>"` W3C SRI string.
    #[must_use]
    pub fn to_sri_string(&self) -> String {
        match self.algorithm {
            IntegrityAlgorithmIdentifier::Sha512 => encode_sha512_base64(&self.digest_bytes),
        }
    }
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes[0] == b'-' {
        return false;
    }
    let Some(last) = bytes.last().copied() else {
        return false;
    };
    if last == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl CanonicalRegistryHost {
    /// Validates and seals a portable `"https://<dns-host>"` registry origin refusing non-HTTPS, ports, loopback, and local TLDs.
    pub fn try_new(params: CanonicalRegistryHostConstructorParams) -> CanonicalRegistryHostReturn {
        let len = params.origin.len();
        if !(MIN_CANONICAL_REGISTRY_HOST_BYTES..=MAX_CANONICAL_REGISTRY_HOST_BYTES).contains(&len) {
            return Err(PackageHostDeclarationError::InvalidCanonicalRegistryHost {
                byte_length: len,
            });
        }
        let Some(host) = params.origin.strip_prefix("https://") else {
            return Err(PackageHostDeclarationError::InvalidCanonicalRegistryHost {
                byte_length: len,
            });
        };
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() < 2 || !labels.iter().all(|label| is_valid_dns_label(label)) {
            return Err(PackageHostDeclarationError::InvalidCanonicalRegistryHost {
                byte_length: len,
            });
        }
        let Some(&tld) = labels.last() else {
            return Err(PackageHostDeclarationError::InvalidCanonicalRegistryHost {
                byte_length: len,
            });
        };
        if tld == "localhost" || tld == "local" || !tld.bytes().any(|b| b.is_ascii_lowercase()) {
            return Err(PackageHostDeclarationError::InvalidCanonicalRegistryHost {
                byte_length: len,
            });
        }
        Ok(Self {
            origin: params.origin,
        })
    }

    /// Returns the canonical `"https://<dns-host>"` origin string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.origin
    }
}

impl CanonicalTarballUrl {
    /// Infallibly derives `"<canonical_host>/<package_name>/-/<unscoped_name>-<version>.tgz"` from validated inputs.
    #[must_use]
    pub fn from_host_and_alias(params: CanonicalTarballUrlFromAliasParams<'_>) -> Self {
        let url = format!(
            "{}/{}/-/{}-{}.tgz",
            params.canonical_host.as_str(),
            params.alias_key.package_name().as_str(),
            params.alias_key.package_name().unscoped_name(),
            params.alias_key.version().as_str(),
        );
        Self {
            canonical_host: params.canonical_host.clone(),
            alias_key: params.alias_key.clone(),
            url,
        }
    }

    /// Validates an untrusted canonical tarball URL against exact origin and tarball-path invariants.
    pub fn try_new(params: CanonicalTarballUrlConstructorParams) -> CanonicalTarballUrlReturn {
        let len = params.url.len();
        if len == 0 || len > MAX_CANONICAL_TARBALL_URL_BYTES {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        }
        let Some(after_scheme) = params.url.strip_prefix("https://") else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let Some(rel_slash) = after_scheme.find('/') else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let Some(origin_end) = "https://".len().checked_add(rel_slash) else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let Some(path_start) = origin_end.checked_add(1) else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let Ok(canonical_host) =
            CanonicalRegistryHost::try_new(CanonicalRegistryHostConstructorParams {
                origin: params.url[..origin_end].to_owned(),
            })
        else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let rest = &params.url[path_start..];
        let Some((pkg_part, file_part)) = rest.split_once("/-/") else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let Ok(package_name) = PackageName::try_new(PackageNameConstructorParams {
            name: pkg_part.to_owned(),
        }) else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let Some(without_tgz) = file_part.strip_suffix(".tgz") else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let expected_prefix = format!("{}-", package_name.unscoped_name());
        let Some(ver_str) = without_tgz.strip_prefix(&expected_prefix) else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let Ok(version) = PackageVersion::try_new(PackageVersionConstructorParams {
            version: ver_str.to_owned(),
        }) else {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        };
        let alias_key = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
            namespace: package_name.namespace(),
            package_name,
            version,
        });
        let canonical = Self::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
            canonical_host: &canonical_host,
            alias_key: &alias_key,
        });
        if canonical.as_str() != params.url {
            return Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
                byte_length: len,
            });
        }
        Ok(canonical)
    }

    /// Returns the full canonical portable tarball URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// Returns the validated canonical registry host origin.
    #[must_use]
    pub fn canonical_host(&self) -> &CanonicalRegistryHost {
        &self.canonical_host
    }

    /// Returns the validated `(namespace, package_name, version)` alias key.
    #[must_use]
    pub fn alias_key(&self) -> &PackageAliasKey {
        &self.alias_key
    }
}

impl SignedAliasStatement {
    /// Validates and seals a signed upstream release statement refusing all-zero source keys and out-of-bounds signatures.
    pub fn try_new(params: SignedAliasStatementConstructorParams) -> SignedAliasStatementReturn {
        if params.source_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(PackageHostDeclarationError::AllZeroSourceKeyId);
        }
        let sig_len = params.signature_bytes.len();
        if sig_len == 0 || sig_len > MAX_ALIAS_SIGNATURE_BYTES {
            return Err(PackageHostDeclarationError::InvalidAliasSignatureLength {
                actual_bytes: sig_len,
                max_bytes: MAX_ALIAS_SIGNATURE_BYTES,
            });
        }
        Ok(Self {
            inner: Box::new(SignedAliasStatementInner {
                source_key_id: params.source_key_id,
                covered_alias: params.covered_alias,
                covered_integrity: params.covered_integrity,
                signature_bytes: params.signature_bytes,
            }),
        })
    }

    /// Borrows the fixed non-zero `64`-byte `SourceKey` identifier.
    #[must_use]
    pub fn source_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.inner.source_key_id
    }

    /// Returns the covered alias key.
    #[must_use]
    pub fn covered_alias(&self) -> &PackageAliasKey {
        &self.inner.covered_alias
    }

    /// Returns the covered W3C SRI integrity digest.
    #[must_use]
    pub fn covered_integrity(&self) -> PackageIntegrityDigest {
        self.inner.covered_integrity
    }

    /// Borrows the release-statement signature bytes.
    #[must_use]
    pub fn signature_bytes(&self) -> &[u8] {
        &self.inner.signature_bytes
    }
}

impl CompetingAssetRoots {
    /// Validates and seals a non-empty canonical ordered set of `1..=MAX_ALIAS_CANDIDATE_ENTRIES` competing or unverified roots.
    pub fn try_new(params: CompetingAssetRootsConstructorParams) -> CompetingAssetRootsReturn {
        if params.roots.is_empty() {
            return Err(PackageHostDeclarationError::EmptyCompetingRoots);
        }
        if params.roots.len() > MAX_ALIAS_CANDIDATE_ENTRIES {
            return Err(PackageHostDeclarationError::TooManyAliasCandidates {
                actual_count: params.roots.len(),
                max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
            });
        }
        Ok(Self {
            roots: params.roots,
        })
    }

    /// Borrows the canonical ascending `CtMerkle512Root` set.
    #[must_use]
    pub fn roots(&self) -> &BTreeSet<CtMerkle512Root> {
        &self.roots
    }
}

fn decode_route_package_segment(raw_pkg: &str) -> Option<PackageName> {
    let normalized = if raw_pkg.starts_with('@') && !raw_pkg.contains('/') {
        let lower_pos = raw_pkg.find("%2f");
        let upper_pos = raw_pkg.find("%2F");
        let esc_pos = match (lower_pos, upper_pos) {
            (Some(l), Some(u)) => Some(l.min(u)),
            (Some(l), None) => Some(l),
            (None, Some(u)) => Some(u),
            (None, None) => None,
        };
        let pos = esc_pos?;
        let after_esc = pos.checked_add(3)?;
        let mut decoded = String::with_capacity(raw_pkg.len());
        decoded.push_str(&raw_pkg[..pos]);
        decoded.push('/');
        decoded.push_str(&raw_pkg[after_esc..]);
        if decoded.contains('%') {
            return None;
        }
        decoded
    } else if raw_pkg.contains('%') {
        return None;
    } else {
        raw_pkg.to_owned()
    };
    PackageName::try_new(PackageNameConstructorParams { name: normalized }).ok()
}

impl LoopbackRegistryRoute {
    /// Parses a read-only loopback HTTP request target into `ReadinessPing`, `Packument`, or `Tarball`.
    pub fn try_from_request_target(request_target: &str) -> LoopbackRegistryRouteReturn {
        let len = request_target.len();
        let Some(rest) = request_target.strip_prefix('/') else {
            return Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                byte_length: len,
            });
        };
        if request_target
            .bytes()
            .any(|b| matches!(b, b'?' | b'#' | b'\\') || b < 0x20 || b == 0x7F)
        {
            return Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                byte_length: len,
            });
        }
        if request_target == "/-/ping" {
            return Ok(Self::ReadinessPing);
        }
        if let Some((raw_pkg, file_part)) = rest.split_once("/-/") {
            if file_part.contains('/') || file_part.contains('%') {
                return Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                    byte_length: len,
                });
            }
            let Some(package_name) = decode_route_package_segment(raw_pkg) else {
                return Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                    byte_length: len,
                });
            };
            let Some(without_tgz) = file_part.strip_suffix(".tgz") else {
                return Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                    byte_length: len,
                });
            };
            let expected_prefix = format!("{}-", package_name.unscoped_name());
            let Some(ver_str) = without_tgz.strip_prefix(&expected_prefix) else {
                return Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                    byte_length: len,
                });
            };
            let Ok(version) = PackageVersion::try_new(PackageVersionConstructorParams {
                version: ver_str.to_owned(),
            }) else {
                return Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                    byte_length: len,
                });
            };
            let alias_key = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
                namespace: package_name.namespace(),
                package_name,
                version,
            });
            return Ok(Self::Tarball { alias_key });
        }
        let Some(package_name) = decode_route_package_segment(rest) else {
            return Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                byte_length: len,
            });
        };
        Ok(Self::Packument { package_name })
    }
}
