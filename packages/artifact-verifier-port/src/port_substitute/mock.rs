//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`InMemoryArtifactVerifierPortSubstitute`], snapshots, minting parameters, and [`ArtifactVerifierSubstituteMemberError`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierDeclaration,
    ArtifactVerifierDeclarationConstructorParamsOverrides, ArtifactVerifierIdentifier,
    NativeArtifactRole, SignedArtifactBundle, SignedArtifactBundleFormDescriptor,
    TrustedSignerKeyId, build_artifact_release_version, build_artifact_verifier_declaration,
};

use super::interface::{
    ArtifactVerifierSubstituteConstructorParams, ArtifactVerifierSubstituteServiceMode,
    ArtifactVerifierSubstituteStateSnapshot, InMemoryArtifactVerifierPortSubstitute,
    MintSignedArtifactParams, MintedSignedArtifact,
};
use super::interface_error::{
    ArtifactVerifierSubstituteMemberError, ArtifactVerifierSubstituteMemberErrorParams,
    ArtifactVerifierSubstituteMemberReason,
};

pub(super) const DEFAULT_AUTHORITY_SECRET_LEN: usize = 32;
pub(super) const DEFAULT_AUTHORITY_SECRET_FILL: u8 = 0x5A;
pub(super) const DEFAULT_MINIMUM_TRANSPARENCY_SEQUENCE: u64 = 1;
pub(super) const DEFAULT_INITIAL_VERIFICATION_UNIX_MILLIS: u64 = 1_700_000_020_000;
pub(super) const DEFAULT_VERIFICATION_TICK_STEP_MILLIS: u64 = 10;
pub(super) const DEFAULT_MAX_TRACKED_EXECUTION_KEYS: usize = 128;
pub(super) const DEFAULT_MINT_ARTIFACT_BYTE_LENGTH: u64 = 65_536;
pub(super) const DEFAULT_MINT_ARTIFACT_DIGEST_BYTE: u8 = 0x11;
pub(super) const DEFAULT_MINT_SIGNER_COMMITMENT_BYTE: u8 = 0x22;
pub(super) const DEFAULT_MINT_SUITE_DIGEST_BYTE: u8 = 0x44;
pub(super) const DEFAULT_MINT_SIGNED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;
pub(super) const DEFAULT_MINT_SIGNATURE_BUNDLE_LEN: usize = 64;
pub(super) const DEFAULT_MINT_PROVENANCE_PAYLOAD_LEN: usize = 48;

pub(super) fn default_authority_secret() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: DEFAULT_AUTHORITY_SECRET_LEN,
        }),
        secret_bytes: Some(vec![
            DEFAULT_AUTHORITY_SECRET_FILL;
            DEFAULT_AUTHORITY_SECRET_LEN
        ]),
    })
}

/// Optional field overrides for [`build_artifact_verifier_substitute_state_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierSubstituteStateSnapshotOverrides {
    /// Optional replacement verifier identifier.
    pub verifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement service mode.
    pub service_mode: Option<ArtifactVerifierSubstituteServiceMode>,
    /// Optional replacement authority-revoked signer set.
    pub revoked_signers: Option<BTreeSet<TrustedSignerKeyId>>,
    /// Optional replacement authority-revoked artifact digest set.
    pub revoked_artifact_digests: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement minimum transparency sequence floor.
    pub minimum_transparency_sequence: Option<u64>,
    /// Optional replacement next verification timestamp in Unix milliseconds.
    pub next_verification_unix_millis: Option<u64>,
    /// Optional replacement observed execution-key count.
    pub observed_execution_key_count: Option<usize>,
    /// Optional replacement verified call count.
    pub verified_call_count: Option<u64>,
    /// Optional replacement refused call count.
    pub refused_call_count: Option<u64>,
}

/// Builds a valid [`ArtifactVerifierSubstituteStateSnapshot`].
#[must_use]
pub fn build_artifact_verifier_substitute_state_snapshot(
    overrides: ArtifactVerifierSubstituteStateSnapshotOverrides,
) -> ArtifactVerifierSubstituteStateSnapshot {
    ArtifactVerifierSubstituteStateSnapshot {
        verifier: overrides
            .verifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
        service_mode: overrides
            .service_mode
            .unwrap_or(ArtifactVerifierSubstituteServiceMode::Operational),
        revoked_signers: overrides.revoked_signers.unwrap_or_default(),
        revoked_artifact_digests: overrides.revoked_artifact_digests.unwrap_or_default(),
        minimum_transparency_sequence: overrides
            .minimum_transparency_sequence
            .unwrap_or(DEFAULT_MINIMUM_TRANSPARENCY_SEQUENCE),
        next_verification_unix_millis: overrides
            .next_verification_unix_millis
            .unwrap_or(DEFAULT_INITIAL_VERIFICATION_UNIX_MILLIS),
        observed_execution_key_count: overrides.observed_execution_key_count.unwrap_or(0),
        verified_call_count: overrides.verified_call_count.unwrap_or(0),
        refused_call_count: overrides.refused_call_count.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_mint_signed_artifact_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MintSignedArtifactParamsOverrides {
    /// Optional replacement bundle form descriptor.
    pub bundle_form: Option<SignedArtifactBundleFormDescriptor>,
    /// Optional replacement provenance form descriptor.
    pub provenance_form: Option<ArtifactProvenanceFormDescriptor>,
    /// Optional replacement target host operating system.
    pub target_os: Option<ArtifactTargetOs>,
    /// Optional replacement target host CPU architecture.
    pub target_arch: Option<ArtifactTargetArchitecture>,
    /// Optional replacement native artifact role.
    pub artifact_role: Option<NativeArtifactRole>,
    /// Optional replacement update channel.
    pub update_channel: Option<ArtifactUpdateChannel>,
    /// Optional replacement release version.
    pub release_version: Option<ArtifactReleaseVersion>,
    /// Optional replacement candidate artifact byte length.
    pub artifact_byte_length: Option<u64>,
    /// Optional replacement `64`-byte artifact `SHA-512` digest.
    pub artifact_sha512_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement signer signature scheme.
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte signer key commitment.
    pub signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte compatibility-suite digest.
    pub compatibility_suite_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement signing timestamp in Unix milliseconds.
    pub signed_at_unix_millis: Option<u64>,
    /// Optional replacement transparency-log or ticket sequence number.
    pub transparency_or_ticket_sequence: Option<u64>,
    /// Optional replacement signature-bundle payload length in bytes.
    pub signature_bundle_byte_length: Option<usize>,
    /// Optional replacement provenance payload length in bytes.
    pub provenance_payload_byte_length: Option<usize>,
}

fn default_provenance_for_bundle_form(
    bundle_form: SignedArtifactBundleFormDescriptor,
) -> ArtifactProvenanceFormDescriptor {
    match bundle_form {
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle => {
            ArtifactProvenanceFormDescriptor::TransparencyLogAttestation
        }
        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary => {
            ArtifactProvenanceFormDescriptor::TimestampedCounterSignature
        }
        SignedArtifactBundleFormDescriptor::AppleNotarizedTicket => {
            ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt
        }
    }
}

fn default_os_for_bundle_form(bundle_form: SignedArtifactBundleFormDescriptor) -> ArtifactTargetOs {
    match bundle_form {
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle => ArtifactTargetOs::Linux,
        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary => ArtifactTargetOs::Windows,
        SignedArtifactBundleFormDescriptor::AppleNotarizedTicket => ArtifactTargetOs::Macos,
    }
}

/// Builds valid [`MintSignedArtifactParams`] keeping `provenance_form` and `target_os` coherent with `bundle_form` when unspecified.
#[must_use]
pub fn build_mint_signed_artifact_params(
    overrides: MintSignedArtifactParamsOverrides,
) -> MintSignedArtifactParams {
    let bundle_form = overrides
        .bundle_form
        .unwrap_or(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle);
    MintSignedArtifactParams {
        bundle_form,
        provenance_form: overrides
            .provenance_form
            .unwrap_or_else(|| default_provenance_for_bundle_form(bundle_form)),
        target_os: overrides
            .target_os
            .unwrap_or_else(|| default_os_for_bundle_form(bundle_form)),
        target_arch: overrides
            .target_arch
            .unwrap_or(ArtifactTargetArchitecture::X86_64),
        artifact_role: overrides
            .artifact_role
            .unwrap_or(NativeArtifactRole::StandaloneExecutable),
        update_channel: overrides
            .update_channel
            .unwrap_or(ArtifactUpdateChannel::Stable),
        release_version: overrides.release_version.unwrap_or_else(|| {
            build_artifact_release_version(
                ArtifactReleaseVersionConstructorParamsOverrides::default(),
            )
        }),
        artifact_byte_length: overrides
            .artifact_byte_length
            .unwrap_or(DEFAULT_MINT_ARTIFACT_BYTE_LENGTH),
        artifact_sha512_digest: overrides
            .artifact_sha512_digest
            .unwrap_or([DEFAULT_MINT_ARTIFACT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        signer_scheme: overrides
            .signer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or([DEFAULT_MINT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        compatibility_suite_digest: overrides
            .compatibility_suite_digest
            .unwrap_or([DEFAULT_MINT_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        signed_at_unix_millis: overrides
            .signed_at_unix_millis
            .unwrap_or(DEFAULT_MINT_SIGNED_AT_UNIX_MILLIS),
        transparency_or_ticket_sequence: overrides
            .transparency_or_ticket_sequence
            .unwrap_or(DEFAULT_MINIMUM_TRANSPARENCY_SEQUENCE),
        signature_bundle_byte_length: overrides
            .signature_bundle_byte_length
            .unwrap_or(DEFAULT_MINT_SIGNATURE_BUNDLE_LEN),
        provenance_payload_byte_length: overrides
            .provenance_payload_byte_length
            .unwrap_or(DEFAULT_MINT_PROVENANCE_PAYLOAD_LEN),
    }
}

/// Optional field overrides for [`build_minted_signed_artifact`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MintedSignedArtifactOverrides {
    /// Optional replacement [`SignedArtifactBundle`].
    pub signed_bundle: Option<SignedArtifactBundle>,
    /// Optional replacement [`ArtifactProvenanceBundle`].
    pub provenance_bundle: Option<ArtifactProvenanceBundle>,
}

/// Builds a valid [`MintedSignedArtifact`], minting an authentic sealed pair from the default `Sigstore` substitute for omitted fields.
#[must_use]
pub fn build_minted_signed_artifact(
    overrides: MintedSignedArtifactOverrides,
) -> MintedSignedArtifact {
    let default_minted = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    )
    .mint_signed_artifact(build_mint_signed_artifact_params(
        MintSignedArtifactParamsOverrides::default(),
    ))
    .expect("default MintSignedArtifactParams mint a valid sealed artifact pair");
    MintedSignedArtifact {
        signed_bundle: overrides
            .signed_bundle
            .unwrap_or(default_minted.signed_bundle),
        provenance_bundle: overrides
            .provenance_bundle
            .unwrap_or(default_minted.provenance_bundle),
    }
}

/// Optional field overrides for [`build_artifact_verifier_substitute_constructor_params`] and [`build_in_memory_artifact_verifier_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierSubstituteConstructorParamsOverrides {
    /// Optional replacement [`ArtifactVerifierDeclaration`].
    pub declaration: Option<ArtifactVerifierDeclaration>,
    /// Optional replacement `VerificationSecret` authority [`SecretWrapper`].
    pub authority_secret: Option<SecretWrapper>,
    /// Optional replacement initial service mode.
    pub initial_service_mode: Option<ArtifactVerifierSubstituteServiceMode>,
    /// Optional replacement initial authority-revoked signers.
    pub initial_revoked_signers: Option<BTreeSet<TrustedSignerKeyId>>,
    /// Optional replacement initial authority-revoked artifact digests.
    pub initial_revoked_artifact_digests: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement initial minimum transparency sequence floor.
    pub minimum_transparency_sequence: Option<u64>,
    /// Optional replacement initial verification timestamp in Unix milliseconds.
    pub initial_verification_unix_millis: Option<u64>,
    /// Optional replacement verification clock tick step in milliseconds.
    pub verification_tick_step_millis: Option<u64>,
    /// Optional replacement maximum tracked execution-key capacity.
    pub max_tracked_execution_keys: Option<usize>,
}

/// Builds valid [`ArtifactVerifierSubstituteConstructorParams`] defaulting to an operational `Sigstore` substitute with a `VerificationSecret` authority secret.
#[must_use]
pub fn build_artifact_verifier_substitute_constructor_params(
    overrides: ArtifactVerifierSubstituteConstructorParamsOverrides,
) -> ArtifactVerifierSubstituteConstructorParams {
    ArtifactVerifierSubstituteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides::default(),
            )
        }),
        authority_secret: overrides
            .authority_secret
            .unwrap_or_else(default_authority_secret),
        initial_service_mode: overrides
            .initial_service_mode
            .unwrap_or(ArtifactVerifierSubstituteServiceMode::Operational),
        initial_revoked_signers: overrides.initial_revoked_signers.unwrap_or_default(),
        initial_revoked_artifact_digests: overrides
            .initial_revoked_artifact_digests
            .unwrap_or_default(),
        minimum_transparency_sequence: overrides
            .minimum_transparency_sequence
            .unwrap_or(DEFAULT_MINIMUM_TRANSPARENCY_SEQUENCE),
        initial_verification_unix_millis: overrides
            .initial_verification_unix_millis
            .unwrap_or(DEFAULT_INITIAL_VERIFICATION_UNIX_MILLIS),
        verification_tick_step_millis: overrides
            .verification_tick_step_millis
            .unwrap_or(DEFAULT_VERIFICATION_TICK_STEP_MILLIS),
        max_tracked_execution_keys: overrides
            .max_tracked_execution_keys
            .unwrap_or(DEFAULT_MAX_TRACKED_EXECUTION_KEYS),
    }
}

/// Builds a real [`InMemoryArtifactVerifierPortSubstitute`] via [`InMemoryArtifactVerifierPortSubstitute::try_new`].
#[must_use]
pub fn build_in_memory_artifact_verifier_port_substitute(
    overrides: ArtifactVerifierSubstituteConstructorParamsOverrides,
) -> InMemoryArtifactVerifierPortSubstitute {
    InMemoryArtifactVerifierPortSubstitute::try_new(
        build_artifact_verifier_substitute_constructor_params(overrides),
    )
    .expect("built ArtifactVerifierSubstituteConstructorParams satisfy substitute invariants")
}

/// Optional field overrides for [`build_artifact_verifier_substitute_member_error_params`] and [`build_artifact_verifier_substitute_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierSubstituteMemberErrorParamsOverrides {
    /// Optional replacement verifier member identifier.
    pub verifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement structured substitute refusal reason.
    pub reason: Option<ArtifactVerifierSubstituteMemberReason>,
}

/// Builds valid [`ArtifactVerifierSubstituteMemberErrorParams`] defaulting to `Sigstore` and `ForgedSignatureBundle`.
#[must_use]
pub fn build_artifact_verifier_substitute_member_error_params(
    overrides: ArtifactVerifierSubstituteMemberErrorParamsOverrides,
) -> ArtifactVerifierSubstituteMemberErrorParams {
    ArtifactVerifierSubstituteMemberErrorParams {
        verifier: overrides
            .verifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
        reason: overrides
            .reason
            .unwrap_or(ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle),
    }
}

/// Builds a real [`ArtifactVerifierSubstituteMemberError`] via [`ArtifactVerifierSubstituteMemberError::new`].
#[must_use]
pub fn build_artifact_verifier_substitute_member_error(
    overrides: ArtifactVerifierSubstituteMemberErrorParamsOverrides,
) -> ArtifactVerifierSubstituteMemberError {
    ArtifactVerifierSubstituteMemberError::new(
        build_artifact_verifier_substitute_member_error_params(overrides),
    )
}
