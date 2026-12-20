//! Closed identifier and form-descriptor `ALL`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `TryFrom`, and domain predicate implementations for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use super::interface::{
    ArtifactTargetArchitecture, ArtifactTargetArchitectureAdmissionReturn, ArtifactTargetOs,
    ArtifactTargetOsAdmissionReturn, ArtifactUpdateChannel, ArtifactUpdateChannelAdmissionReturn,
    ArtifactVerifierCrashRepetition, ArtifactVerifierCrashRepetitionAdmissionReturn,
    ArtifactVerifierCrossSlotRelation, ArtifactVerifierCrossSlotRelationAdmissionReturn,
    ArtifactVerifierDomain, ArtifactVerifierDomainAdmissionReturn, ArtifactVerifierEncodingVersion,
    ArtifactVerifierEncodingVersionAdmissionReturn, ArtifactVerifierIdentifier,
    ArtifactVerifierIdentifierAdmissionReturn, ArtifactVerifierInnerSelectionPolicy,
    ArtifactVerifierInnerSelectionPolicyAdmissionReturn, ArtifactVerifierInputSlot,
    ArtifactVerifierInputSlotAdmissionReturn, ArtifactVerifierRequiredSlotSet,
    ArtifactVerifierRequiredSlotSetAdmissionReturn, ArtifactVerifierSideEffectDeclaration,
    ArtifactVerifierSideEffectDeclarationAdmissionReturn, DowngradeComparisonPolicy,
    DowngradeComparisonPolicyAdmissionReturn, InternalAdmissionReturn, NativeArtifactRole,
    NativeArtifactRoleAdmissionReturn, RotationAnchorRequirement,
    RotationAnchorRequirementAdmissionReturn, SignerTimestampDecision,
    SignerTimestampDecisionAdmissionReturn, SigningKeyLifecycleState,
    SigningKeyLifecycleStateAdmissionReturn, SingleUseTicketRequirement,
    SingleUseTicketRequirementAdmissionReturn,
};
use super::interface_error::ArtifactVerifierDeclarationError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: ArtifactVerifierDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(ArtifactVerifierDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: ArtifactVerifierDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(ArtifactVerifierDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_wire_coded_closed_enum {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( $variant:ident => ($name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits boundary text into its owning closed variant.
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

            /// Admits a boundary `u8` wire code into its owning closed variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ArtifactVerifierDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ArtifactVerifierDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_wire_coded_closed_enum!(
    ArtifactVerifierDomain,
    ArtifactVerifierDomainAdmissionReturn,
    ArtifactVerifierDomain::Domain,
    21,
    [
        Domain => ("domain", 1_u8),
        EncodingVersion => ("encoding_version", 2_u8),
        MemberIdentifier => ("member_identifier", 3_u8),
        TargetOs => ("target_os", 4_u8),
        TargetArchitecture => ("target_architecture", 5_u8),
        ArtifactRole => ("artifact_role", 6_u8),
        UpdateChannel => ("update_channel", 7_u8),
        SigningKeyLifecycle => ("signing_key_lifecycle", 8_u8),
        TimestampDecision => ("timestamp_decision", 9_u8),
        DowngradePolicy => ("downgrade_policy", 10_u8),
        RotationAnchorPolicy => ("rotation_anchor_policy", 11_u8),
        SingleUseTicketPolicy => ("single_use_ticket_policy", 12_u8),
        InputSlot => ("input_slot", 13_u8),
        RequiredSlotSet => ("required_slot_set", 14_u8),
        CrossSlotRelation => ("cross_slot_relation", 15_u8),
        CrashRepetition => ("crash_repetition", 16_u8),
        SideEffectProfile => ("side_effect_profile", 17_u8),
        InnerSelectionPolicy => ("inner_selection_policy", 18_u8),
        SignedBundleForm => ("signed_bundle_form", 19_u8),
        ProvenanceForm => ("provenance_form", 20_u8),
        VerifiedAttestationForm => ("verified_attestation_form", 21_u8),
    ]
);

impl_wire_coded_closed_enum!(
    ArtifactVerifierEncodingVersion,
    ArtifactVerifierEncodingVersionAdmissionReturn,
    ArtifactVerifierDomain::EncodingVersion,
    1,
    [V1 => ("v1", 1_u8)]
);

impl_wire_coded_closed_enum!(
    ArtifactVerifierIdentifier,
    ArtifactVerifierIdentifierAdmissionReturn,
    ArtifactVerifierDomain::MemberIdentifier,
    3,
    [
        Sigstore => ("sigstore", 1_u8),
        Authenticode => ("authenticode", 2_u8),
        AppleNotarization => ("apple_notarization", 3_u8),
    ]
);

impl ArtifactVerifierIdentifier {
    /// Returns `true` when this verifier member supports `target_os` (`IC-02`, `S30`).
    #[must_use]
    pub const fn admits_target_os(self, target_os: ArtifactTargetOs) -> bool {
        match (self, target_os) {
            (
                Self::Sigstore,
                ArtifactTargetOs::Linux | ArtifactTargetOs::Macos | ArtifactTargetOs::Windows,
            )
            | (Self::Authenticode, ArtifactTargetOs::Windows)
            | (Self::AppleNotarization, ArtifactTargetOs::Macos) => true,
            (Self::Authenticode, ArtifactTargetOs::Linux | ArtifactTargetOs::Macos)
            | (Self::AppleNotarization, ArtifactTargetOs::Linux | ArtifactTargetOs::Windows) => {
                false
            }
        }
    }
}

impl_wire_coded_closed_enum!(
    ArtifactTargetOs,
    ArtifactTargetOsAdmissionReturn,
    ArtifactVerifierDomain::TargetOs,
    3,
    [
        Linux => ("linux", 1_u8),
        Macos => ("macos", 2_u8),
        Windows => ("windows", 3_u8),
    ]
);

impl_wire_coded_closed_enum!(
    ArtifactTargetArchitecture,
    ArtifactTargetArchitectureAdmissionReturn,
    ArtifactVerifierDomain::TargetArchitecture,
    2,
    [
        X86_64 => ("x86_64", 1_u8),
        Aarch64 => ("aarch64", 2_u8),
    ]
);

impl_wire_coded_closed_enum!(
    NativeArtifactRole,
    NativeArtifactRoleAdmissionReturn,
    ArtifactVerifierDomain::ArtifactRole,
    3,
    [
        StandaloneExecutable => ("standalone_executable", 1_u8),
        SystemInstaller => ("system_installer", 2_u8),
        AtomicUpdatePackage => ("atomic_update_package", 3_u8),
    ]
);

impl_wire_coded_closed_enum!(
    ArtifactUpdateChannel,
    ArtifactUpdateChannelAdmissionReturn,
    ArtifactVerifierDomain::UpdateChannel,
    3,
    [
        Stable => ("stable", 1_u8),
        Candidate => ("candidate", 2_u8),
        Rehearsal => ("rehearsal", 3_u8),
    ]
);

impl_wire_coded_closed_enum!(
    SigningKeyLifecycleState,
    SigningKeyLifecycleStateAdmissionReturn,
    ArtifactVerifierDomain::SigningKeyLifecycle,
    3,
    [
        Active => ("active", 1_u8),
        RetiredHistorical => ("retired_historical", 2_u8),
        Revoked => ("revoked", 3_u8),
    ]
);

impl SigningKeyLifecycleState {
    /// Returns `true` for `Active` and `RetiredHistorical` and `false` for `Revoked` (`XA-08`).
    #[must_use]
    pub const fn is_admitted_in_verified_attestation(self) -> bool {
        match self {
            Self::Active | Self::RetiredHistorical => true,
            Self::Revoked => false,
        }
    }
}

impl_wire_coded_closed_enum!(
    SignerTimestampDecision,
    SignerTimestampDecisionAdmissionReturn,
    ArtifactVerifierDomain::TimestampDecision,
    6,
    [
        ActiveWindowAdmitted => ("active_window_admitted", 1_u8),
        HistoricalWindowAdmitted => ("historical_window_admitted", 2_u8),
        SignerRevoked => ("signer_revoked", 3_u8),
        PrecedesKeyValidity => ("precedes_key_validity", 4_u8),
        ExceedsKeyRetirement => ("exceeds_key_retirement", 5_u8),
        ZeroSigningTimestamp => ("zero_signing_timestamp", 6_u8),
    ]
);

impl_wire_coded_closed_enum!(
    DowngradeComparisonPolicy,
    DowngradeComparisonPolicyAdmissionReturn,
    ArtifactVerifierDomain::DowngradePolicy,
    2,
    [
        AllowSameVersionReinstall => ("allow_same_version_reinstall", 1_u8),
        RequireStrictUpgrade => ("require_strict_upgrade", 2_u8),
    ]
);

impl_wire_coded_closed_enum!(
    RotationAnchorRequirement,
    RotationAnchorRequirementAdmissionReturn,
    ArtifactVerifierDomain::RotationAnchorPolicy,
    3,
    [
        NotRequired => ("not_required", 1_u8),
        RequireInitialOrRotatedMlDsa87 => ("require_initial_or_rotated_ml_dsa_87", 2_u8),
        RequireRotationGuardedMlDsa87 => ("require_rotation_guarded_ml_dsa_87", 3_u8),
    ]
);

impl RotationAnchorRequirement {
    /// Returns `true` when `form` satisfies the required post-quantum `ML-DSA-87` rotation governance level (`XA-08`).
    #[must_use]
    pub const fn admits_form(self, form: Option<PqKeyCommitmentFormDescriptor>) -> bool {
        match (self, form) {
            (
                Self::NotRequired,
                None
                | Some(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
                    | PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                ),
            )
            | (
                Self::RequireInitialOrRotatedMlDsa87,
                Some(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
                    | PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                ),
            )
            | (
                Self::RequireRotationGuardedMlDsa87,
                Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            ) => true,
            (Self::RequireInitialOrRotatedMlDsa87, None)
            | (
                Self::RequireRotationGuardedMlDsa87,
                None | Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            ) => false,
        }
    }
}

impl_wire_coded_closed_enum!(
    SingleUseTicketRequirement,
    SingleUseTicketRequirementAdmissionReturn,
    ArtifactVerifierDomain::SingleUseTicketPolicy,
    3,
    [
        NotRequired => ("not_required", 1_u8),
        RequirePresenceConfirmationNonce => ("require_presence_confirmation_nonce", 2_u8),
        RequireVerificationSecret => ("require_verification_secret", 3_u8),
    ]
);

const fn is_presence_confirmation_nonce(form: SingleUseFormDescriptor) -> bool {
    match form.scope() {
        SingleUseScope::Unscoped => match form.public_material_kind() {
            Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) => true,
            Some(
                PublicSingleUseMaterialKind::DeploymentId
                | PublicSingleUseMaterialKind::PayloadCipherIv
                | PublicSingleUseMaterialKind::SignedIntent
                | PublicSingleUseMaterialKind::ClaimVoucher,
            )
            | None => false,
        },
        SingleUseScope::AssetScope | SingleUseScope::EntitlementScope => false,
    }
}

const fn is_unscoped_verification_secret(form: SingleUseFormDescriptor) -> bool {
    match form.scope() {
        SingleUseScope::Unscoped => match form.material_kind() {
            Some(SecretMaterialKind::VerificationSecret) => true,
            Some(
                SecretMaterialKind::IdentitySigningKey
                | SecretMaterialKind::PostQuantumAnchorKey
                | SecretMaterialKind::RecipientEnvelopeSecret
                | SecretMaterialKind::IssuanceSecret
                | SecretMaterialKind::HolderSeed
                | SecretMaterialKind::PublisherDerivationSeed
                | SecretMaterialKind::WrappingKey
                | SecretMaterialKind::DecryptedCredential
                | SecretMaterialKind::PieceGroupKey
                | SecretMaterialKind::CipherState
                | SecretMaterialKind::EphemeralPairingSecret
                | SecretMaterialKind::TrapdoorSetupIntermediate
                | SecretMaterialKind::ProtocolWitness
                | SecretMaterialKind::DerivedKeyMaterial
                | SecretMaterialKind::EntropyDraw,
            )
            | None => false,
        },
        SingleUseScope::AssetScope | SingleUseScope::EntitlementScope => false,
    }
}

impl SingleUseTicketRequirement {
    /// Returns `true` when `form` satisfies the single-use authorization ticket policy.
    #[must_use]
    pub fn admits_form(self, form: Option<SingleUseFormDescriptor>) -> bool {
        match (self, form) {
            (Self::NotRequired, None) => true,
            (Self::NotRequired, Some(descriptor)) => {
                is_presence_confirmation_nonce(descriptor)
                    || is_unscoped_verification_secret(descriptor)
            }
            (Self::RequirePresenceConfirmationNonce, Some(descriptor)) => {
                is_presence_confirmation_nonce(descriptor)
            }
            (Self::RequireVerificationSecret, Some(descriptor)) => {
                is_unscoped_verification_secret(descriptor)
            }
            (Self::RequirePresenceConfirmationNonce | Self::RequireVerificationSecret, None) => {
                false
            }
        }
    }
}

impl_wire_coded_closed_enum!(
    ArtifactVerifierInputSlot,
    ArtifactVerifierInputSlotAdmissionReturn,
    ArtifactVerifierDomain::InputSlot,
    6,
    [
        SignedBundle => ("signed_bundle", 1_u8),
        ProvenanceBundle => ("provenance_bundle", 2_u8),
        CompatibilitySuite => ("compatibility_suite", 3_u8),
        SignerKeyCommitment => ("signer_key_commitment", 4_u8),
        RotationAnchor => ("rotation_anchor", 5_u8),
        SingleUseTicket => ("single_use_ticket", 6_u8),
    ]
);

impl_wire_coded_closed_enum!(
    ArtifactVerifierRequiredSlotSet,
    ArtifactVerifierRequiredSlotSetAdmissionReturn,
    ArtifactVerifierDomain::RequiredSlotSet,
    10,
    [
        AcceptedBundleForms => ("accepted_bundle_forms", 1_u8),
        AcceptedProvenanceForms => ("accepted_provenance_forms", 2_u8),
        AcceptedTargetOses => ("accepted_target_oses", 3_u8),
        AcceptedTargetArchitectures => ("accepted_target_architectures", 4_u8),
        AcceptedArtifactRoles => ("accepted_artifact_roles", 5_u8),
        AcceptedUpdateChannels => ("accepted_update_channels", 6_u8),
        AcceptedCompatibilitySuiteForms => ("accepted_compatibility_suite_forms", 7_u8),
        AcceptedSignerCommitmentForms => ("accepted_signer_commitment_forms", 8_u8),
        EmittedAttestationForms => ("emitted_attestation_forms", 9_u8),
        RequiredCrossSlotRelations => ("required_cross_slot_relations", 10_u8),
    ]
);

impl_wire_coded_closed_enum!(
    ArtifactVerifierCrossSlotRelation,
    ArtifactVerifierCrossSlotRelationAdmissionReturn,
    ArtifactVerifierDomain::CrossSlotRelation,
    4,
    [
        ProvenanceMatchesBundleDigestAndForm => ("provenance_matches_bundle_digest_and_form", 1_u8),
        BundleSignerMatchesHandshakeCommitment => ("bundle_signer_matches_handshake_commitment", 2_u8),
        ProvenanceSuiteMatchesCompatibilitySuite => ("provenance_suite_matches_compatibility_suite", 3_u8),
        BundleTargetMatchesPlanMatrixAndFloor => ("bundle_target_matches_plan_matrix_and_floor", 4_u8),
    ]
);

impl_wire_coded_closed_enum!(
    ArtifactVerifierCrashRepetition,
    ArtifactVerifierCrashRepetitionAdmissionReturn,
    ArtifactVerifierDomain::CrashRepetition,
    1,
    [StatelessIdempotentVerification => ("stateless_idempotent_verification", 1_u8)]
);

impl_wire_coded_closed_enum!(
    ArtifactVerifierSideEffectDeclaration,
    ArtifactVerifierSideEffectDeclarationAdmissionReturn,
    ArtifactVerifierDomain::SideEffectProfile,
    1,
    [NonIrreversiblePreExecutionCheck => ("non_irreversible_pre_execution_check", 1_u8)]
);

impl ArtifactVerifierSideEffectDeclaration {
    /// Returns `false`: artifact verification performs zero irreversible external effects.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::NonIrreversiblePreExecutionCheck => false,
        }
    }

    /// Returns [`ArtifactVerifierCrashRepetition::StatelessIdempotentVerification`].
    #[must_use]
    pub const fn crash_repetition(self) -> ArtifactVerifierCrashRepetition {
        match self {
            Self::NonIrreversiblePreExecutionCheck => {
                ArtifactVerifierCrashRepetition::StatelessIdempotentVerification
            }
        }
    }

    /// Returns `true`: pre-execution signature checks can refuse invalid artifacts after admission.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::NonIrreversiblePreExecutionCheck => true,
        }
    }

    /// Returns `false`: no irreversible effect precedes any refusal.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        match self {
            Self::NonIrreversiblePreExecutionCheck => false,
        }
    }
}

impl_wire_coded_closed_enum!(
    ArtifactVerifierInnerSelectionPolicy,
    ArtifactVerifierInnerSelectionPolicyAdmissionReturn,
    ArtifactVerifierDomain::InnerSelectionPolicy,
    1,
    [ZeroInnerFamilies => ("zero_inner_families", 1_u8)]
);
