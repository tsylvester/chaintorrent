//! Closed parameterless identifier mappings, strength-ordering policy, authority-posture bindings, and form-descriptor projections for [`super`].

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use super::interface::{
    MAX_MAINTAINER_OAUTH_EVIDENCE_ENCODED_BYTES, MAX_MAINTAINER_OAUTH_VERDICT_ENCODED_BYTES,
    MAX_PROVENANCE_EVIDENCE_ENCODED_BYTES, MAX_PROVENANCE_VERDICT_ENCODED_BYTES,
    OAuthProviderScope, OAuthProviderScopeAdmissionReturn, PackageProvenanceAvailability,
    PackageProvenanceAvailabilityAdmissionReturn, PublisherProofCrashRepetitionPolicy,
    PublisherProofCrashRepetitionPolicyAdmissionReturn, PublisherProofDomain,
    PublisherProofDomainAdmissionReturn, PublisherProofEncodingVersion,
    PublisherProofEncodingVersionAdmissionReturn, PublisherProofEvidenceFormDescriptor,
    PublisherProofFieldInheritance, PublisherProofFinalityMode,
    PublisherProofFinalityModeAdmissionReturn, PublisherProofIdentifier,
    PublisherProofIdentifierAdmissionReturn, PublisherProofInheritedField,
    PublisherProofInheritedFieldAdmissionReturn, PublisherProofInputSlot,
    PublisherProofInputSlotAdmissionReturn, PublisherProofPurpose,
    PublisherProofPurposeAdmissionReturn, PublisherProofUtf8Field,
    PublisherProofUtf8FieldAdmissionReturn, PublisherProofVerdictFormDescriptor,
    SigstoreTransparencyPolicy, SigstoreTransparencyPolicyAdmissionReturn,
};
use super::interface_error::PublisherProofDeclarationError;

const VERDICT_INHERITED_FIELDS: [PublisherProofFieldInheritance; 4] = [
    PublisherProofFieldInheritance {
        output_field: PublisherProofInheritedField::PrincipalForm,
        source_slot: PublisherProofInputSlot::Evidence,
    },
    PublisherProofFieldInheritance {
        output_field: PublisherProofInheritedField::ProofPurpose,
        source_slot: PublisherProofInputSlot::Evidence,
    },
    PublisherProofFieldInheritance {
        output_field: PublisherProofInheritedField::ProofClass,
        source_slot: PublisherProofInputSlot::Evidence,
    },
    PublisherProofFieldInheritance {
        output_field: PublisherProofInheritedField::UpstreamAttestationPresence,
        source_slot: PublisherProofInputSlot::Evidence,
    },
];

macro_rules! impl_closed_u8_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete strictly ascending array of every closed variant in canonical `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Distinct nonzero canonical `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Boundary text admission failing closed on unrecognized spellings.
            pub fn try_from_name(name: &str) -> $ret {
                match name {
                    $( $name => Ok(Self::$variant), )+
                    _ => Err(PublisherProofDeclarationError::UnknownIdentifierName {
                        domain: $domain,
                        unrecognized_name: name.to_owned(),
                    }),
                }
            }

            /// Boundary wire-code admission failing closed on `0_u8` or any unrecognized code.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                match wire_code {
                    $( $code => Ok(Self::$variant), )+
                    _ => Err(PublisherProofDeclarationError::UnknownU8WireCode {
                        domain: $domain,
                        wire_code,
                    }),
                }
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = PublisherProofDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = PublisherProofDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_u8_identifier!(
    PublisherProofDomain,
    PublisherProofDomainAdmissionReturn,
    PublisherProofDomain::Domain,
    14,
    [
        (Domain, "domain", 1_u8),
        (EncodingVersion, "encoding_version", 2_u8),
        (MemberIdentifier, "member_identifier", 3_u8),
        (ProofPurpose, "proof_purpose", 4_u8),
        (ProvenanceAvailability, "provenance_availability", 5_u8),
        (EvidenceForm, "evidence_form", 6_u8),
        (VerdictForm, "verdict_form", 7_u8),
        (InputSlot, "input_slot", 8_u8),
        (InheritedField, "inherited_field", 9_u8),
        (FinalityMode, "finality_mode", 10_u8),
        (CrashRepetitionPolicy, "crash_repetition_policy", 11_u8),
        (
            SigstoreTransparencyPolicy,
            "sigstore_transparency_policy",
            12_u8
        ),
        (OAuthProviderScope, "oauth_provider_scope", 13_u8),
        (Utf8Field, "utf8_field", 14_u8),
    ]
);

impl_closed_u8_identifier!(
    PublisherProofUtf8Field,
    PublisherProofUtf8FieldAdmissionReturn,
    PublisherProofDomain::Utf8Field,
    3,
    [
        (PackageNamespace, "package_namespace", 1_u8),
        (PackageName, "package_name", 2_u8),
        (RepositoryUri, "repository_uri", 3_u8),
    ]
);

impl_closed_u8_identifier!(
    PublisherProofEncodingVersion,
    PublisherProofEncodingVersionAdmissionReturn,
    PublisherProofDomain::EncodingVersion,
    1,
    [(V1, "v1", 1_u8)]
);

impl_closed_u8_identifier!(
    PublisherProofIdentifier,
    PublisherProofIdentifierAdmissionReturn,
    PublisherProofDomain::MemberIdentifier,
    2,
    [
        (Provenance, "provenance", 1_u8),
        (MaintainerOauth, "maintainer_oauth", 2_u8)
    ]
);

impl_closed_u8_identifier!(
    PublisherProofPurpose,
    PublisherProofPurposeAdmissionReturn,
    PublisherProofDomain::ProofPurpose,
    2,
    [
        (ExplicitPublishing, "explicit_publishing", 1_u8),
        (EscrowClaim, "escrow_claim", 2_u8)
    ]
);

impl_closed_u8_identifier!(
    PackageProvenanceAvailability,
    PackageProvenanceAvailabilityAdmissionReturn,
    PublisherProofDomain::ProvenanceAvailability,
    2,
    [
        (Available, "provenance_available", 1_u8),
        (Absent, "provenance_absent", 2_u8)
    ]
);

impl_closed_u8_identifier!(
    SigstoreTransparencyPolicy,
    SigstoreTransparencyPolicyAdmissionReturn,
    PublisherProofDomain::SigstoreTransparencyPolicy,
    1,
    [(FulcioAndRekorVerified, "fulcio_and_rekor_verified", 1_u8)]
);

impl_closed_u8_identifier!(
    OAuthProviderScope,
    OAuthProviderScopeAdmissionReturn,
    PublisherProofDomain::OAuthProviderScope,
    2,
    [
        (GithubRepositoryControl, "github_repository_control", 1_u8),
        (NpmMaintainerListing, "npm_maintainer_listing", 2_u8),
    ]
);

impl_closed_u8_identifier!(
    PublisherProofInputSlot,
    PublisherProofInputSlotAdmissionReturn,
    PublisherProofDomain::InputSlot,
    1,
    [(Evidence, "evidence", 1_u8)]
);

impl_closed_u8_identifier!(
    PublisherProofInheritedField,
    PublisherProofInheritedFieldAdmissionReturn,
    PublisherProofDomain::InheritedField,
    4,
    [
        (PrincipalForm, "principal_form", 1_u8),
        (ProofPurpose, "proof_purpose", 2_u8),
        (ProofClass, "proof_class", 3_u8),
        (
            UpstreamAttestationPresence,
            "upstream_attestation_presence",
            4_u8
        ),
    ]
);

impl_closed_u8_identifier!(
    PublisherProofFinalityMode,
    PublisherProofFinalityModeAdmissionReturn,
    PublisherProofDomain::FinalityMode,
    1,
    [(NonIrreversible, "non_irreversible", 1_u8)]
);

impl_closed_u8_identifier!(
    PublisherProofCrashRepetitionPolicy,
    PublisherProofCrashRepetitionPolicyAdmissionReturn,
    PublisherProofDomain::CrashRepetitionPolicy,
    1,
    [(SafeIdempotentRetry, "safe_idempotent_retry", 1_u8)]
);

impl PublisherProofIdentifier {
    /// Projects this family member to its [`ClaimProofClassIdentifier`] (`PC-03`).
    #[must_use]
    pub const fn proof_class(self) -> ClaimProofClassIdentifier {
        match self {
            Self::Provenance => ClaimProofClassIdentifier::Provenance,
            Self::MaintainerOauth => ClaimProofClassIdentifier::MaintainerOauth,
        }
    }

    /// Projects the canonical proof-class strength rank (`2` for `Provenance`, `1` for `MaintainerOauth`).
    #[must_use]
    pub const fn strength_rank(self) -> u8 {
        self.proof_class().strength_rank()
    }

    /// Returns `true` when this member meets or exceeds the required `minimum` proof class.
    #[must_use]
    pub const fn is_at_least_as_strong_as(self, minimum: ClaimProofClassIdentifier) -> bool {
        self.strength_rank() >= minimum.strength_rank()
    }

    /// Enforces provenance precedence by refusing `MaintainerOauth` whenever `availability` is `Available` (`PC-01`, `PC-03`).
    #[must_use]
    pub const fn satisfies_availability(self, availability: PackageProvenanceAvailability) -> bool {
        match (self.proof_class(), availability) {
            (ClaimProofClassIdentifier::Provenance, PackageProvenanceAvailability::Available)
            | (ClaimProofClassIdentifier::Provenance, PackageProvenanceAvailability::Absent)
            | (ClaimProofClassIdentifier::MaintainerOauth, PackageProvenanceAvailability::Absent) => {
                true
            }
            (
                ClaimProofClassIdentifier::MaintainerOauth,
                PackageProvenanceAvailability::Available,
            ) => false,
        }
    }
}

impl PublisherProofPurpose {
    /// Projects the exact [`DeploymentAuthorityPosture`] required for this verification purpose (`PC-01`, `PC-02`, `PC-03`).
    #[must_use]
    pub const fn required_authority_posture(self) -> DeploymentAuthorityPosture {
        match self {
            Self::ExplicitPublishing => DeploymentAuthorityPosture::ExplicitPublisher,
            Self::EscrowClaim => DeploymentAuthorityPosture::FirstFinderEscrow,
        }
    }
}

impl PublisherProofEvidenceFormDescriptor {
    /// Canonical lowercase snake-case variant name.
    #[must_use]
    pub const fn variant_name(self) -> &'static str {
        match self {
            Self::SigstoreProvenance { .. } => "sigstore_provenance",
            Self::NpmMaintainerOauth { .. } => "npm_maintainer_oauth",
        }
    }

    /// Distinct nonzero variant wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn variant_wire_code(self) -> u8 {
        match self {
            Self::SigstoreProvenance { .. } => 1_u8,
            Self::NpmMaintainerOauth { .. } => 2_u8,
        }
    }

    /// Claim proof class associated with this evidence form.
    #[must_use]
    pub const fn proof_class(self) -> ClaimProofClassIdentifier {
        match self {
            Self::SigstoreProvenance { .. } => ClaimProofClassIdentifier::Provenance,
            Self::NpmMaintainerOauth { .. } => ClaimProofClassIdentifier::MaintainerOauth,
        }
    }

    /// Proof-class strength rank (`2` for provenance, `1` for maintainer OAuth).
    #[must_use]
    pub const fn strength_rank(self) -> u8 {
        self.proof_class().strength_rank()
    }

    /// Verification purpose carried by this evidence form.
    #[must_use]
    pub const fn purpose(self) -> PublisherProofPurpose {
        match self {
            Self::SigstoreProvenance { purpose, .. } | Self::NpmMaintainerOauth { purpose, .. } => {
                purpose
            }
        }
    }

    /// Deployment authority posture required by this evidence form's purpose.
    #[must_use]
    pub const fn required_authority_posture(self) -> DeploymentAuthorityPosture {
        self.purpose().required_authority_posture()
    }

    /// Principal identifier form carried by this evidence form.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::SigstoreProvenance { principal_form, .. }
            | Self::NpmMaintainerOauth { principal_form, .. } => principal_form,
        }
    }

    /// OAuth provider scope paired with this evidence form.
    #[must_use]
    pub const fn oauth_provider_scope(self) -> OAuthProviderScope {
        match self {
            Self::SigstoreProvenance { .. } => OAuthProviderScope::GithubRepositoryControl,
            Self::NpmMaintainerOauth { .. } => OAuthProviderScope::NpmMaintainerListing,
        }
    }

    /// Exact inclusive maximum canonical encoded byte length for this evidence form.
    #[must_use]
    pub const fn max_encoded_bytes(self) -> usize {
        match self {
            Self::SigstoreProvenance { .. } => MAX_PROVENANCE_EVIDENCE_ENCODED_BYTES,
            Self::NpmMaintainerOauth { .. } => MAX_MAINTAINER_OAUTH_EVIDENCE_ENCODED_BYTES,
        }
    }

    /// Projects the paired [`PublisherProofVerdictFormDescriptor`] emitted on verification success.
    #[must_use]
    pub const fn emitted_verdict_form(self) -> PublisherProofVerdictFormDescriptor {
        match self {
            Self::SigstoreProvenance {
                purpose,
                principal_form,
                transparency_policy,
            } => PublisherProofVerdictFormDescriptor::Provenance {
                purpose,
                principal_form,
                transparency_policy,
            },
            Self::NpmMaintainerOauth {
                purpose,
                principal_form,
            } => PublisherProofVerdictFormDescriptor::MaintainerOauth {
                purpose,
                principal_form,
            },
        }
    }
}

impl PublisherProofVerdictFormDescriptor {
    /// Canonical lowercase snake-case variant name.
    #[must_use]
    pub const fn variant_name(self) -> &'static str {
        match self {
            Self::Provenance { .. } => "verified_provenance",
            Self::MaintainerOauth { .. } => "verified_maintainer_oauth",
        }
    }

    /// Distinct nonzero variant wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn variant_wire_code(self) -> u8 {
        match self {
            Self::Provenance { .. } => 1_u8,
            Self::MaintainerOauth { .. } => 2_u8,
        }
    }

    /// Claim proof class associated with this verdict form.
    #[must_use]
    pub const fn proof_class(self) -> ClaimProofClassIdentifier {
        match self {
            Self::Provenance { .. } => ClaimProofClassIdentifier::Provenance,
            Self::MaintainerOauth { .. } => ClaimProofClassIdentifier::MaintainerOauth,
        }
    }

    /// Proof-class strength rank (`2` for provenance, `1` for maintainer OAuth).
    #[must_use]
    pub const fn strength_rank(self) -> u8 {
        self.proof_class().strength_rank()
    }

    /// Verification purpose carried by this verdict form.
    #[must_use]
    pub const fn purpose(self) -> PublisherProofPurpose {
        match self {
            Self::Provenance { purpose, .. } | Self::MaintainerOauth { purpose, .. } => purpose,
        }
    }

    /// Deployment authority posture required by this verdict form's purpose.
    #[must_use]
    pub const fn required_authority_posture(self) -> DeploymentAuthorityPosture {
        self.purpose().required_authority_posture()
    }

    /// Principal identifier form carried by this verdict form.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::Provenance { principal_form, .. }
            | Self::MaintainerOauth { principal_form, .. } => principal_form,
        }
    }

    /// Exact inclusive maximum canonical encoded byte length for this verdict form.
    #[must_use]
    pub const fn max_encoded_bytes(self) -> usize {
        match self {
            Self::Provenance { .. } => MAX_PROVENANCE_VERDICT_ENCODED_BYTES,
            Self::MaintainerOauth { .. } => MAX_MAINTAINER_OAUTH_VERDICT_ENCODED_BYTES,
        }
    }

    /// Static output-verdict inheritance rules binding fields back to [`PublisherProofInputSlot::Evidence`].
    #[must_use]
    pub const fn inherited_fields(self) -> &'static [PublisherProofFieldInheritance] {
        match self {
            Self::Provenance { .. } | Self::MaintainerOauth { .. } => &VERDICT_INHERITED_FIELDS,
        }
    }
}
