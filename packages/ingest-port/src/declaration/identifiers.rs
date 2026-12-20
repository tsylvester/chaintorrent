//! Implementations for all closed identifiers and form descriptors in [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    AttestationPresenceKind, AttestationPresenceKindAdmissionReturn, EscrowAuthorityPosture,
    EscrowAuthorityPostureAdmissionReturn, EscrowProvenanceFormDescriptor,
    IngestAttestationSchemePolicy, IngestAttestationSchemePolicyAdmissionReturn,
    IngestCrashRepetition, IngestCrashRepetitionAdmissionReturn, IngestCrossSlotRelation,
    IngestCrossSlotRelationAdmissionReturn, IngestDeclarationError, IngestDomain,
    IngestDomainAdmissionReturn, IngestEffectPosture, IngestEffectPostureAdmissionReturn,
    IngestEncodingVersion, IngestEncodingVersionAdmissionReturn, IngestIdentifier,
    IngestIdentifierAdmissionReturn, IngestInheritedProperty,
    IngestInheritedPropertyAdmissionReturn, IngestInnerSelection,
    IngestInnerSelectionAdmissionReturn, IngestInputSlot, IngestInputSlotAdmissionReturn,
    IngestOperationKind, IngestOperationKindAdmissionReturn, IngestOutputSlot,
    IngestOutputSlotAdmissionReturn, IngestTransientFailureKind,
    IngestTransientFailureKindAdmissionReturn, ReleaseAttestationFormDescriptor,
    TarballMutabilityPosture, TarballMutabilityPostureAdmissionReturn,
    UpstreamTarballFormDescriptor,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: IngestDomain,
    candidate: &str,
) -> Result<T, IngestDeclarationError> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(IngestDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: IngestDomain,
    wire_code: u8,
) -> Result<T, IngestDeclarationError> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(IngestDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Boundary text admission mapping a canonical spelling onto its owning variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Boundary wire-code admission mapping a nonzero `u8` wire byte onto its owning variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = IngestDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = IngestDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_identifier!(
    IngestDomain,
    IngestDomainAdmissionReturn,
    IngestDomain::Domain,
    16,
    [
        (Domain, "domain", 1_u8),
        (MemberIdentifier, "member_identifier", 2_u8),
        (EncodingVersion, "encoding_version", 3_u8),
        (AttestationSchemePolicy, "attestation_scheme_policy", 4_u8),
        (AttestationPresenceKind, "attestation_presence_kind", 5_u8),
        (MutabilityPosture, "mutability_posture", 6_u8),
        (TransientFailureKind, "transient_failure_kind", 7_u8),
        (EscrowAuthorityPosture, "escrow_authority_posture", 8_u8),
        (OperationKind, "operation_kind", 9_u8),
        (InputSlot, "input_slot", 10_u8),
        (OutputSlot, "output_slot", 11_u8),
        (InheritedProperty, "inherited_property", 12_u8),
        (CrossSlotRelation, "cross_slot_relation", 13_u8),
        (InnerSelection, "inner_selection", 14_u8),
        (EffectPosture, "effect_posture", 15_u8),
        (CrashRepetition, "crash_repetition", 16_u8),
    ]
);

impl_closed_identifier!(
    IngestIdentifier,
    IngestIdentifierAdmissionReturn,
    IngestDomain::MemberIdentifier,
    1,
    [(Npm, "npm", 1_u8)]
);

impl IngestIdentifier {
    /// Projects this upstream ingest source identifier onto its owning [`PackageNamespaceIdentifier`].
    #[must_use]
    pub const fn namespace(self) -> PackageNamespaceIdentifier {
        match self {
            Self::Npm => PackageNamespaceIdentifier::Npm,
        }
    }
}

impl_closed_identifier!(
    IngestEncodingVersion,
    IngestEncodingVersionAdmissionReturn,
    IngestDomain::EncodingVersion,
    1,
    [(V1, "v1", 1_u8)]
);

impl_closed_identifier!(
    IngestAttestationSchemePolicy,
    IngestAttestationSchemePolicyAdmissionReturn,
    IngestDomain::AttestationSchemePolicy,
    2,
    [
        (EcdsaP256Only, "ecdsa_p256_only", 1_u8),
        (EcdsaP256OrP384, "ecdsa_p256_or_p384", 2_u8),
    ]
);

impl IngestAttestationSchemePolicy {
    /// Returns `true` if `scheme_id` is admitted for external upstream registry `SourceKey` attestation under this policy (`LC08`, `S30`).
    #[must_use]
    pub const fn admits_signature_scheme(self, scheme_id: SignatureSchemeId) -> bool {
        match (self, scheme_id) {
            (Self::EcdsaP256Only | Self::EcdsaP256OrP384, SignatureSchemeId::EcdsaP256)
            | (Self::EcdsaP256OrP384, SignatureSchemeId::EcdsaP384) => true,
            (
                Self::EcdsaP256Only,
                SignatureSchemeId::EcdsaP384
                | SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1,
            )
            | (
                Self::EcdsaP256OrP384,
                SignatureSchemeId::MlDsa87
                | SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1,
            ) => false,
        }
    }
}

impl_closed_identifier!(
    AttestationPresenceKind,
    AttestationPresenceKindAdmissionReturn,
    IngestDomain::AttestationPresenceKind,
    2,
    [
        (VerifiedSignature, "verified_signature", 1_u8),
        (RecordedAbsence, "recorded_absence", 2_u8),
    ]
);

impl_closed_identifier!(
    TarballMutabilityPosture,
    TarballMutabilityPostureAdmissionReturn,
    IngestDomain::MutabilityPosture,
    1,
    [(ImmutableBytesRequired, "immutable_bytes_required", 1_u8)]
);

impl_closed_identifier!(
    IngestTransientFailureKind,
    IngestTransientFailureKindAdmissionReturn,
    IngestDomain::TransientFailureKind,
    4,
    [
        (ConnectTimeout, "connect_timeout", 1_u8),
        (ReadDeadlineElapsed, "read_deadline_elapsed", 2_u8),
        (UpstreamRateLimited, "upstream_rate_limited", 3_u8),
        (
            UpstreamGatewayUnavailable,
            "upstream_gateway_unavailable",
            4_u8
        ),
    ]
);

impl_closed_identifier!(
    EscrowAuthorityPosture,
    EscrowAuthorityPostureAdmissionReturn,
    IngestDomain::EscrowAuthorityPosture,
    1,
    [(
        ZeroMaintainerCommitmentNoPublisherGrant,
        "zero_maintainer_commitment_no_publisher_grant",
        1_u8
    )]
);

impl_closed_identifier!(
    IngestOperationKind,
    IngestOperationKindAdmissionReturn,
    IngestDomain::OperationKind,
    3,
    [
        (FetchUpstreamTarball, "fetch_upstream_tarball", 1_u8),
        (VerifyReleaseAttestation, "verify_release_attestation", 2_u8),
        (BindEscrowProvenance, "bind_escrow_provenance", 3_u8),
    ]
);

impl_closed_identifier!(
    IngestInputSlot,
    IngestInputSlotAdmissionReturn,
    IngestDomain::InputSlot,
    3,
    [
        (TarballFetchRequest, "tarball_fetch_request", 1_u8),
        (
            AttestationVerificationQuery,
            "attestation_verification_query",
            2_u8
        ),
        (
            EscrowProvenanceBindingInput,
            "escrow_provenance_binding_input",
            3_u8
        ),
    ]
);

impl IngestInputSlot {
    /// Returns `None` because read-only upstream ingest carries zero single-use secret or deployment-custody slots.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::TarballFetchRequest
            | Self::AttestationVerificationQuery
            | Self::EscrowProvenanceBindingInput => None,
        }
    }
}

impl_closed_identifier!(
    IngestOutputSlot,
    IngestOutputSlotAdmissionReturn,
    IngestDomain::OutputSlot,
    3,
    [
        (VerifiedUpstreamTarball, "verified_upstream_tarball", 1_u8),
        (
            ValidatedReleaseAttestation,
            "validated_release_attestation",
            2_u8
        ),
        (EscrowProvenanceRecord, "escrow_provenance_record", 3_u8),
    ]
);

impl_closed_identifier!(
    IngestInheritedProperty,
    IngestInheritedPropertyAdmissionReturn,
    IngestDomain::InheritedProperty,
    11,
    [
        (SourceIdentifier, "source_identifier", 1_u8),
        (Namespace, "namespace", 2_u8),
        (AttestationSchemePolicy, "attestation_scheme_policy", 3_u8),
        (TarballCeiling, "tarball_ceiling", 4_u8),
        (DeadlineBudget, "deadline_budget", 5_u8),
        (MutabilityPosture, "mutability_posture", 6_u8),
        (TlsTransportProfile, "tls_transport_profile", 7_u8),
        (CommitmentScheme, "commitment_scheme", 8_u8),
        (DeploymentIdForm, "deployment_id_form", 9_u8),
        (ParameterSetForm, "parameter_set_form", 10_u8),
        (AuthorityPosture, "authority_posture", 11_u8),
    ]
);

impl_closed_identifier!(
    IngestCrossSlotRelation,
    IngestCrossSlotRelationAdmissionReturn,
    IngestDomain::CrossSlotRelation,
    7,
    [
        (
            SourceAndNamespaceAlignment,
            "source_and_namespace_alignment",
            1_u8
        ),
        (
            AttestationSchemePolicyAlignment,
            "attestation_scheme_policy_alignment",
            2_u8
        ),
        (
            PlaintextCtMerkle512CommitmentAlignment,
            "plaintext_ct_merkle_512_commitment_alignment",
            3_u8
        ),
        (
            TarballDigestToAttestationBinding,
            "tarball_digest_to_attestation_binding",
            4_u8
        ),
        (
            WebPkiZeroRttRejectingTlsBinding,
            "web_pki_zero_rtt_rejecting_tls_binding",
            5_u8
        ),
        (
            CanonicalDeploymentAndParameterSetForms,
            "canonical_deployment_and_parameter_set_forms",
            6_u8
        ),
        (
            ZeroMaintainerCommitmentEscrowPosture,
            "zero_maintainer_commitment_escrow_posture",
            7_u8
        ),
    ]
);

impl_closed_identifier!(
    IngestInnerSelection,
    IngestInnerSelectionAdmissionReturn,
    IngestDomain::InnerSelection,
    2,
    [(Hashing, "hashing", 1_u8), (Signature, "signature", 2_u8)]
);

impl_closed_identifier!(
    IngestEffectPosture,
    IngestEffectPostureAdmissionReturn,
    IngestDomain::EffectPosture,
    1,
    [(ReadOnlyNonIrreversible, "read_only_non_irreversible", 1_u8)]
);

impl IngestEffectPosture {
    /// Returns `false` because upstream ingest performs strictly read-only fetch and verification.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::ReadOnlyNonIrreversible => false,
        }
    }
}

impl_closed_identifier!(
    IngestCrashRepetition,
    IngestCrashRepetitionAdmissionReturn,
    IngestDomain::CrashRepetition,
    1,
    [(SafeReadOnlyRepeatable, "safe_read_only_repeatable", 1_u8)]
);

impl UpstreamTarballFormDescriptor {
    /// Distinct nonzero `u8` wire code (`1_u8` for `FetchRequest`, `2_u8` for `VerifiedTarball`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FetchRequest { .. } => 1_u8,
            Self::VerifiedTarball { .. } => 2_u8,
        }
    }

    /// Declared upstream ingest source identifier carried by this form.
    #[must_use]
    pub const fn source_id(self) -> IngestIdentifier {
        match self {
            Self::FetchRequest { source_id, .. } | Self::VerifiedTarball { source_id, .. } => {
                source_id
            }
        }
    }

    /// Declared target package namespace carried by this form.
    #[must_use]
    pub const fn namespace(self) -> PackageNamespaceIdentifier {
        match self {
            Self::FetchRequest { namespace, .. } | Self::VerifiedTarball { namespace, .. } => {
                namespace
            }
        }
    }

    /// Always returns `None` because upstream tarball products carry zero single-use secret custody.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::FetchRequest { .. } | Self::VerifiedTarball { .. } => None,
        }
    }
}

impl ReleaseAttestationFormDescriptor {
    /// Distinct nonzero `u8` wire code (`1_u8` for `VerificationQuery`, `2_u8` for `ValidatedAttestation`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::VerificationQuery { .. } => 1_u8,
            Self::ValidatedAttestation { .. } => 2_u8,
        }
    }

    /// Declared upstream ingest source identifier carried by this form.
    #[must_use]
    pub const fn source_id(self) -> IngestIdentifier {
        match self {
            Self::VerificationQuery { source_id, .. }
            | Self::ValidatedAttestation { source_id, .. } => source_id,
        }
    }

    /// Declared target package namespace carried by this form.
    #[must_use]
    pub const fn namespace(self) -> PackageNamespaceIdentifier {
        match self {
            Self::VerificationQuery { namespace, .. }
            | Self::ValidatedAttestation { namespace, .. } => namespace,
        }
    }

    /// Always returns `None` because release-attestation products carry zero single-use secret custody.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::VerificationQuery { .. } | Self::ValidatedAttestation { .. } => None,
        }
    }
}

impl EscrowProvenanceFormDescriptor {
    /// Distinct nonzero `u8` wire code (`1_u8` for `BindingInput`, `2_u8` for `EscrowRecord`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BindingInput { .. } => 1_u8,
            Self::EscrowRecord { .. } => 2_u8,
        }
    }

    /// Declared upstream ingest source identifier carried by this form.
    #[must_use]
    pub const fn source_id(self) -> IngestIdentifier {
        match self {
            Self::BindingInput { source_id, .. } | Self::EscrowRecord { source_id, .. } => {
                source_id
            }
        }
    }

    /// Declared target package namespace carried by this form.
    #[must_use]
    pub const fn namespace(self) -> PackageNamespaceIdentifier {
        match self {
            Self::BindingInput { namespace, .. } | Self::EscrowRecord { namespace, .. } => {
                namespace
            }
        }
    }

    /// Always returns `None` because escrow-provenance products carry zero single-use secret custody.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::BindingInput { .. } | Self::EscrowRecord { .. } => None,
        }
    }
}
