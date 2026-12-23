//! Closed-set identifier spellings and boundary admissions for [`super`].

use super::interface::{
    RedbCrashRepetitionBehavior, RedbCrashRepetitionBehaviorAdmissionReturn,
    RedbCustodyStoragePolicy, RedbCustodyStoragePolicyAdmissionReturn, RedbDeclarationDomain,
    RedbDeclarationDomainAdmissionReturn, RedbDeclarationError, RedbDeclarationScopeKind,
    RedbDeclarationScopeKindAdmissionReturn, RedbFinalityMode, RedbFinalityModeAdmissionReturn,
    RedbInnerFamilyKind, RedbInnerFamilyKindAdmissionReturn,
};

impl RedbDeclarationDomain {
    /// Complete closed set of declaration identifier domains in canonical declaration order.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::InnerFamily,
        Self::ScopeKind,
        Self::Finality,
        Self::CrashBehavior,
        Self::CustodyPolicy,
    ];

    /// Total canonical lowercase snake-case boundary spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::InnerFamily => "inner_family",
            Self::ScopeKind => "scope_kind",
            Self::Finality => "finality",
            Self::CrashBehavior => "crash_behavior",
            Self::CustodyPolicy => "custody_policy",
        }
    }

    /// Admits a boundary spelling into its closed [`RedbDeclarationDomain`] variant or fails closed.
    pub fn try_from_name(name: &str) -> RedbDeclarationDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbDeclarationError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbDeclarationDomain {
    type Error = RedbDeclarationError;

    fn try_from(value: &str) -> RedbDeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RedbInnerFamilyKind {
    /// Complete closed set of fixed inner family selections in canonical declaration order.
    pub const ALL: [Self; 3] = [Self::Clock, Self::Filesystem, Self::AtRestCipher];

    /// Total canonical lowercase snake-case boundary spelling for this inner family.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clock => "clock_port",
            Self::Filesystem => "filesystem_port",
            Self::AtRestCipher => "at_rest_cipher_port",
        }
    }

    /// Admits a boundary spelling into its closed [`RedbInnerFamilyKind`] variant or fails closed.
    pub fn try_from_name(name: &str) -> RedbInnerFamilyKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbDeclarationError::UnknownIdentifierName {
            domain: RedbDeclarationDomain::InnerFamily,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbInnerFamilyKind {
    type Error = RedbDeclarationError;

    fn try_from(value: &str) -> RedbInnerFamilyKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RedbDeclarationScopeKind {
    /// Complete closed set of declaration scope kinds in canonical declaration order.
    pub const ALL: [Self; 2] = [Self::StaticFullCapability, Self::HolderScoped];

    /// Total canonical lowercase snake-case boundary spelling for this scope kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StaticFullCapability => "static_full_capability",
            Self::HolderScoped => "holder_scoped",
        }
    }

    /// Admits a boundary spelling into its closed [`RedbDeclarationScopeKind`] variant or fails closed.
    pub fn try_from_name(name: &str) -> RedbDeclarationScopeKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbDeclarationError::UnknownIdentifierName {
            domain: RedbDeclarationDomain::ScopeKind,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbDeclarationScopeKind {
    type Error = RedbDeclarationError;

    fn try_from(value: &str) -> RedbDeclarationScopeKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RedbFinalityMode {
    /// Complete closed set of adapter finality modes in canonical declaration order.
    pub const ALL: [Self; 1] = [Self::Resumable];

    /// Total canonical lowercase snake-case boundary spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Resumable => "resumable",
        }
    }

    /// Admits a boundary spelling into its closed [`RedbFinalityMode`] variant or fails closed.
    pub fn try_from_name(name: &str) -> RedbFinalityModeAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbDeclarationError::UnknownIdentifierName {
            domain: RedbDeclarationDomain::Finality,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbFinalityMode {
    type Error = RedbDeclarationError;

    fn try_from(value: &str) -> RedbFinalityModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RedbCrashRepetitionBehavior {
    /// Complete closed set of crash-repetition behaviors in canonical declaration order.
    pub const ALL: [Self; 1] = [Self::FencingTokenLeaseAndKeyReplay];

    /// Total canonical lowercase snake-case boundary spelling for this crash-repetition behavior.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FencingTokenLeaseAndKeyReplay => "fencing_token_lease_and_key_replay",
        }
    }

    /// Admits a boundary spelling into its closed [`RedbCrashRepetitionBehavior`] variant or fails closed.
    pub fn try_from_name(name: &str) -> RedbCrashRepetitionBehaviorAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbDeclarationError::UnknownIdentifierName {
            domain: RedbDeclarationDomain::CrashBehavior,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbCrashRepetitionBehavior {
    type Error = RedbDeclarationError;

    fn try_from(value: &str) -> RedbCrashRepetitionBehaviorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl RedbCustodyStoragePolicy {
    /// Complete closed set of custody storage policies in canonical declaration order.
    pub const ALL: [Self; 2] = [
        Self::AtRestEncryptedViaAes256Gcm,
        Self::CanonicalPublicBytes,
    ];

    /// Total canonical lowercase snake-case boundary spelling for this custody storage policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AtRestEncryptedViaAes256Gcm => "at_rest_encrypted_via_aes_256_gcm",
            Self::CanonicalPublicBytes => "canonical_public_bytes",
        }
    }

    /// Admits a boundary spelling into its closed [`RedbCustodyStoragePolicy`] variant or fails closed.
    pub fn try_from_name(name: &str) -> RedbCustodyStoragePolicyAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedbDeclarationError::UnknownIdentifierName {
            domain: RedbDeclarationDomain::CustodyPolicy,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbCustodyStoragePolicy {
    type Error = RedbDeclarationError;

    fn try_from(value: &str) -> RedbCustodyStoragePolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}
