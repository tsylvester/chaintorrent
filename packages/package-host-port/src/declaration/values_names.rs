//! Implementations for [`PreParseRequestCeiling`], [`PackageName`], [`PackageVersion`], [`PackageAliasKey`], and [`DistTagName`].

use super::interface::{
    DistTagName, DistTagNameConstructorParams, DistTagNameReturn, MAX_DIST_TAG_BYTES,
    MAX_PACKAGE_NAME_BYTES, MAX_PACKAGE_VERSION_BYTES, MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
    MIN_DIST_TAG_BYTES, MIN_PACKAGE_NAME_BYTES, MIN_PACKAGE_VERSION_BYTES,
    MIN_PRE_PARSE_REQUEST_CEILING_BYTES, PackageAliasKey, PackageAliasKeyConstructorParams,
    PackageAliasKeyReturn, PackageHostDeclarationError, PackageName, PackageNameConstructorParams,
    PackageNameReturn, PackageNamespaceIdentifier, PackageVersion, PackageVersionConstructorParams,
    PackageVersionReleaseRank, PackageVersionReturn, PreParseRequestCeiling,
    PreParseRequestCeilingConstructorParams, PreParseRequestCeilingReturn,
    RawRequestBytesAdmissionReturn, SemverPreIdentifier, ValidatedPackageAliasKeyParams,
};
use super::interface_values::{PackageAliasKeyInner, PackageVersionInner};

impl PreParseRequestCeiling {
    /// Validates and seals a pre-parse loopback HTTP request byte ceiling within `MIN_PRE_PARSE_REQUEST_CEILING_BYTES..=MAX_PRE_PARSE_REQUEST_CEILING_BYTES`.
    pub fn try_new(
        params: PreParseRequestCeilingConstructorParams,
    ) -> PreParseRequestCeilingReturn {
        if params.max_bytes < MIN_PRE_PARSE_REQUEST_CEILING_BYTES
            || params.max_bytes > MAX_PRE_PARSE_REQUEST_CEILING_BYTES
        {
            return Err(PackageHostDeclarationError::PreParseCeilingOutOfBounds {
                attempted_bytes: params.max_bytes,
                min_bytes: MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
                max_bytes: MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
            });
        }
        Ok(Self {
            max_bytes: params.max_bytes,
        })
    }

    /// Returns the sealed pre-parse ceiling in bytes.
    #[must_use]
    pub const fn max_bytes(self) -> u32 {
        self.max_bytes
    }

    /// Admits a non-empty raw byte slice within `self.max_bytes` ahead of any UTF-8 or HTTP parsing.
    pub fn admit_raw_bytes<'a>(&self, raw_bytes: &'a [u8]) -> RawRequestBytesAdmissionReturn<'a> {
        if raw_bytes.is_empty() {
            return Err(PackageHostDeclarationError::EmptyRawRequest);
        }
        match u32::try_from(raw_bytes.len()) {
            Ok(len_u32) if len_u32 <= self.max_bytes => Ok(raw_bytes),
            Ok(_) | Err(_) => Err(
                PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
                    actual_bytes: raw_bytes.len(),
                    ceiling_bytes: self.max_bytes,
                },
            ),
        }
    }
}

fn is_valid_package_segment(segment: &str) -> bool {
    if segment.is_empty() || segment == "." || segment == ".." {
        return false;
    }
    let bytes = segment.as_bytes();
    if bytes[0] == b'.' || bytes[0] == b'_' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

impl PackageName {
    /// Validates and seals an unscoped `<name>` or scoped `@<scope>/<name>` canonical npm package name.
    pub fn try_new(params: PackageNameConstructorParams) -> PackageNameReturn {
        let len = params.name.len();
        if !(MIN_PACKAGE_NAME_BYTES..=MAX_PACKAGE_NAME_BYTES).contains(&len) {
            return Err(PackageHostDeclarationError::InvalidPackageName { byte_length: len });
        }
        if let Some(after_at) = params.name.strip_prefix('@') {
            let Some(rel_slash) = after_at.find('/') else {
                return Err(PackageHostDeclarationError::InvalidPackageName { byte_length: len });
            };
            let Some(slash_index) = rel_slash.checked_add(1) else {
                return Err(PackageHostDeclarationError::InvalidPackageName { byte_length: len });
            };
            let scope = &after_at[..rel_slash];
            let Some(after_slash_start) = rel_slash.checked_add(1) else {
                return Err(PackageHostDeclarationError::InvalidPackageName { byte_length: len });
            };
            let pkg = &after_at[after_slash_start..];
            if pkg.contains('/')
                || !is_valid_package_segment(scope)
                || !is_valid_package_segment(pkg)
            {
                return Err(PackageHostDeclarationError::InvalidPackageName { byte_length: len });
            }
            Ok(Self {
                name: params.name,
                slash_index: Some(slash_index),
            })
        } else {
            if !is_valid_package_segment(&params.name) {
                return Err(PackageHostDeclarationError::InvalidPackageName { byte_length: len });
            }
            Ok(Self {
                name: params.name,
                slash_index: None,
            })
        }
    }

    /// Returns the full canonical package name (`"lodash"` or `"@scope/name"`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// Returns the scope name without leading `@` for scoped packages, or `None` for unscoped packages.
    #[must_use]
    pub fn scope(&self) -> Option<&str> {
        self.slash_index.and_then(|slash| self.name.get(1..slash))
    }

    /// Returns the unscoped package name segment (`"name"` in `"@scope/name"`, or the full name when unscoped).
    #[must_use]
    pub fn unscoped_name(&self) -> &str {
        match self.slash_index.and_then(|slash| slash.checked_add(1)) {
            Some(start) => self.name.get(start..).unwrap_or(&self.name),
            None => &self.name,
        }
    }

    /// Returns the package namespace (`PackageNamespaceIdentifier::Npm`).
    #[must_use]
    pub const fn namespace(&self) -> PackageNamespaceIdentifier {
        PackageNamespaceIdentifier::Npm
    }
}

fn parse_semver_u64(token: &str) -> Option<u64> {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    let mut acc = 0_u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(b.checked_sub(b'0')?);
        acc = acc.checked_mul(10)?.checked_add(digit)?;
    }
    Some(acc)
}

fn is_valid_semver_alnum_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl PackageVersion {
    /// Validates and seals a canonical SemVer 2.0.0 version string within `MIN_PACKAGE_VERSION_BYTES..=MAX_PACKAGE_VERSION_BYTES`.
    pub fn try_new(params: PackageVersionConstructorParams) -> PackageVersionReturn {
        let len = params.version.len();
        if !(MIN_PACKAGE_VERSION_BYTES..=MAX_PACKAGE_VERSION_BYTES).contains(&len) {
            return Err(PackageHostDeclarationError::InvalidPackageVersion { byte_length: len });
        }
        let (before_build, build_metadata) = match params.version.split_once('+') {
            Some((left, build)) => {
                if build.is_empty() || !build.split('.').all(is_valid_semver_alnum_token) {
                    return Err(PackageHostDeclarationError::InvalidPackageVersion {
                        byte_length: len,
                    });
                }
                (left, Some(build.to_owned()))
            }
            None => (params.version.as_str(), None),
        };

        let (core, release_rank, prerelease_identifiers) = match before_build.split_once('-') {
            Some((core_part, pre_part)) => {
                if pre_part.is_empty() {
                    return Err(PackageHostDeclarationError::InvalidPackageVersion {
                        byte_length: len,
                    });
                }
                let mut identifiers = Vec::new();
                for token in pre_part.split('.') {
                    if !is_valid_semver_alnum_token(token) {
                        return Err(PackageHostDeclarationError::InvalidPackageVersion {
                            byte_length: len,
                        });
                    }
                    if token.bytes().all(|b| b.is_ascii_digit()) {
                        let Some(num) = parse_semver_u64(token) else {
                            return Err(PackageHostDeclarationError::InvalidPackageVersion {
                                byte_length: len,
                            });
                        };
                        identifiers.push(SemverPreIdentifier::Numeric(num));
                    } else {
                        identifiers.push(SemverPreIdentifier::Alphanumeric(token.to_owned()));
                    }
                }
                (
                    core_part,
                    PackageVersionReleaseRank::Prerelease,
                    identifiers,
                )
            }
            None => (before_build, PackageVersionReleaseRank::Stable, Vec::new()),
        };

        let mut core_parts = core.split('.');
        let (Some(maj_s), Some(min_s), Some(pat_s), None) = (
            core_parts.next(),
            core_parts.next(),
            core_parts.next(),
            core_parts.next(),
        ) else {
            return Err(PackageHostDeclarationError::InvalidPackageVersion { byte_length: len });
        };
        let (Some(major), Some(minor), Some(patch)) = (
            parse_semver_u64(maj_s),
            parse_semver_u64(min_s),
            parse_semver_u64(pat_s),
        ) else {
            return Err(PackageHostDeclarationError::InvalidPackageVersion { byte_length: len });
        };

        Ok(Self {
            inner: Box::new(PackageVersionInner {
                major,
                minor,
                patch,
                release_rank,
                prerelease_identifiers,
                build_metadata,
                canonical_text: params.version,
            }),
        })
    }

    /// Major version component.
    #[must_use]
    pub fn major(&self) -> u64 {
        self.inner.major
    }

    /// Minor version component.
    #[must_use]
    pub fn minor(&self) -> u64 {
        self.inner.minor
    }

    /// Patch version component.
    #[must_use]
    pub fn patch(&self) -> u64 {
        self.inner.patch
    }

    /// Returns `true` if the version carries prerelease identifiers.
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        match self.inner.release_rank {
            PackageVersionReleaseRank::Prerelease => true,
            PackageVersionReleaseRank::Stable => false,
        }
    }

    /// Returns the parsed SemVer 2.0.0 prerelease identifiers in order.
    #[must_use]
    pub fn prerelease_identifiers(&self) -> &[SemverPreIdentifier] {
        &self.inner.prerelease_identifiers
    }

    /// Returns the optional SemVer 2.0.0 build metadata without leading `+`.
    #[must_use]
    pub fn build_metadata(&self) -> Option<&str> {
        self.inner.build_metadata.as_deref()
    }

    /// Returns the canonical SemVer 2.0.0 string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.inner.canonical_text
    }
}

impl PackageAliasKey {
    /// Parses `<name>@<version>` or `@<scope>/<name>@<version>` at untrusted text boundaries.
    pub fn try_new(params: PackageAliasKeyConstructorParams) -> PackageAliasKeyReturn {
        let len = params.specifier.len();
        let Some(at_pos) = params.specifier.rfind('@') else {
            return Err(PackageHostDeclarationError::InvalidPackageAliasSpecifier {
                byte_length: len,
            });
        };
        if at_pos == 0 {
            return Err(PackageHostDeclarationError::InvalidPackageAliasSpecifier {
                byte_length: len,
            });
        }
        let Some(ver_start) = at_pos.checked_add(1) else {
            return Err(PackageHostDeclarationError::InvalidPackageAliasSpecifier {
                byte_length: len,
            });
        };
        let pkg_str = &params.specifier[..at_pos];
        let ver_str = &params.specifier[ver_start..];
        let package_name = PackageName::try_new(PackageNameConstructorParams {
            name: pkg_str.to_owned(),
        })?;
        let version = PackageVersion::try_new(PackageVersionConstructorParams {
            version: ver_str.to_owned(),
        })?;
        let namespace = package_name.namespace();
        Ok(Self {
            inner: Box::new(PackageAliasKeyInner {
                namespace,
                package_name,
                version,
            }),
        })
    }

    /// Infallibly seals already-validated `(namespace, package_name, version)` components.
    #[must_use]
    pub fn from_validated(params: ValidatedPackageAliasKeyParams) -> Self {
        Self {
            inner: Box::new(PackageAliasKeyInner {
                namespace: params.namespace,
                package_name: params.package_name,
                version: params.version,
            }),
        }
    }

    /// Returns the package namespace identifier.
    #[must_use]
    pub fn namespace(&self) -> PackageNamespaceIdentifier {
        self.inner.namespace
    }

    /// Returns the canonical package name.
    #[must_use]
    pub fn package_name(&self) -> &PackageName {
        &self.inner.package_name
    }

    /// Returns the canonical package version.
    #[must_use]
    pub fn version(&self) -> &PackageVersion {
        &self.inner.version
    }

    /// Formats the canonical `"<package_name>@<version>"` alias lookup string.
    #[must_use]
    pub fn opaque_key_string(&self) -> String {
        format!(
            "{}@{}",
            self.inner.package_name.as_str(),
            self.inner.version.as_str()
        )
    }
}

impl DistTagName {
    /// Validates and seals an npm dist-tag refusing malformed labels and valid SemVer version collisions.
    pub fn try_new(params: DistTagNameConstructorParams) -> DistTagNameReturn {
        let len = params.tag.len();
        if !(MIN_DIST_TAG_BYTES..=MAX_DIST_TAG_BYTES).contains(&len) {
            return Err(PackageHostDeclarationError::InvalidDistTagName { byte_length: len });
        }
        let bytes = params.tag.as_bytes();
        if bytes[0] == b'.' || bytes[0] == b'-' {
            return Err(PackageHostDeclarationError::InvalidDistTagName { byte_length: len });
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(PackageHostDeclarationError::InvalidDistTagName { byte_length: len });
        }
        if PackageVersion::try_new(PackageVersionConstructorParams {
            version: params.tag.clone(),
        })
        .is_ok()
        {
            return Err(PackageHostDeclarationError::InvalidDistTagName { byte_length: len });
        }
        Ok(Self { tag: params.tag })
    }

    /// Returns the canonical dist-tag string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.tag
    }
}
