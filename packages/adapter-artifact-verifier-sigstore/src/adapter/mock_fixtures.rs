//! Deterministic Sigstore `cosign` bundle and Rekor transparency-log fixture parameters and builders for [`super`].

use std::collections::BTreeMap;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierExecutionContext,
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierInput,
    ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParams,
    DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundle,
    SignedArtifactBundleConstructorParams, SignedArtifactBundleFormDescriptor,
    SignedArtifactBundleView, SignerKeyTrustRule, SignerKeyTrustRuleConstructorParamsOverrides,
    SigningKeyLifecycleState, SingleUseTicketRequirement, TrustedSignerKeyId,
    TrustedSignerKeyIdConstructorParams, build_artifact_release_version,
    build_artifact_verifier_execution_context, build_signer_key_trust_rule,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use fips204::ml_dsa_87::KG as MlDsa87Kg;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use p256::ecdsa::Signature as P256Signature;
use p256::ecdsa::signature::Signer as _;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
};
use serde_json::json;

use crate::error::{CosignBundleDefect, SigstoreVerifierError, SigstoreVerifierErrorKind};
use crate::settings::{
    DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
    DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES, DEFAULT_TRUSTED_ROOT_ID,
};

pub use super::mock_crypto::build_sigstore_rotation_anchor;
use super::mock_crypto::{
    COSIGN_MEDIA_TYPE, CosignMessageFields, build_cosign_signing_message, build_rekor_payload,
    compute_signer_commitment, encode_hex, fixture_error, mint_p256_key, sha512_bytes,
};

/// Closed cryptographic signer scheme selector for deterministic Sigstore test fixtures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigstoreFixtureSignerKind {
    /// Deterministic `ECDSA-P256` signer fixture.
    #[default]
    EcdsaP256,
    /// Deterministic `FIPS 204` `ML-DSA-87` signer fixture.
    MlDsa87,
}

/// Closed mutation mode for deterministic Sigstore `cosign` and Rekor test fixtures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigstoreFixtureMutation {
    /// Authentic `cosign` bundle and Rekor transparency-log attestation.
    #[default]
    Valid,
    /// Tampered artifact `SHA-512` digest inside the `cosign` bundle.
    TamperedArtifactDigest,
    /// Corrupted `cosign` cryptographic signature byte.
    BadCosignSignature,
    /// Non-JSON malformed `cosign` bundle bytes.
    MalformedCosignJson,
    /// `cosign` bundle JSON omitting the required `signatureHex` field.
    MalformedCosignMissingSignature,
    /// `cosign` bundle JSON carrying an unsupported `mediaType`.
    MalformedCosignUnsupportedMediaType,
    /// `cosign` bundle JSON carrying an empty `certificateChain`.
    MalformedCosignInvalidCertChain,
    /// Non-JSON malformed Rekor checkpoint bytes.
    MalformedRekorCheckpoint,
    /// Rekor attestation with a tampered Merkle inclusion path hash.
    MalformedRekorInclusionPath,
    /// Rekor attestation with a corrupted witness checkpoint signature.
    MalformedRekorCheckpointSignature,
    /// Rekor attestation whose `logIndex` disagrees with `provenance_view.transparency_or_ticket_sequence`.
    MalformedRekorLogIndex,
}

/// Full configuration parameters for [`build_sigstore_verification_fixture`].
#[derive(Debug)]
pub struct SigstoreFixtureParams {
    /// Trusted root identifier embedded in the `cosign` bundle and Rekor checkpoint.
    pub trusted_root_id: String,
    /// Signer cryptographic scheme (`EcdsaP256` or `MlDsa87`).
    pub signer_kind: SigstoreFixtureSignerKind,
    /// Non-zero deterministic seed byte deriving the signer keypair.
    pub signer_seed_byte: u8,
    /// Target host operating system.
    pub target_os: ArtifactTargetOs,
    /// Target host CPU architecture.
    pub target_arch: ArtifactTargetArchitecture,
    /// Native artifact role.
    pub artifact_role: NativeArtifactRole,
    /// Artifact update channel.
    pub update_channel: ArtifactUpdateChannel,
    /// Monotonic release version.
    pub release_version: ArtifactReleaseVersion,
    /// Candidate artifact byte length.
    pub artifact_byte_length: u64,
    /// Candidate artifact `SHA-512` digest.
    pub artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Compatibility-suite digest bound across slots.
    pub compatibility_suite_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero signing timestamp in Unix milliseconds.
    pub signed_at_unix_millis: u64,
    /// Non-zero Rekor transparency-log index.
    pub transparency_log_index: u64,
    /// Number of distinct valid Rekor witness checkpoint signatures to mint (`1..=8`).
    pub rekor_witness_count: u8,
    /// Signer trust rule inserted into `plan_params.trusted_signers()`.
    pub signer_trust_rule: SignerKeyTrustRule,
    /// Optional installed version floor.
    pub installed_version_floor: Option<ArtifactReleaseVersion>,
    /// Downgrade comparison policy.
    pub downgrade_policy: DowngradeComparisonPolicy,
    /// Post-quantum rotation-anchor policy.
    pub rotation_anchor_policy: RotationAnchorRequirement,
    /// Single-use ticket policy.
    pub single_use_ticket_policy: SingleUseTicketRequirement,
    /// Whether to attach a valid rotation-guarded `ML-DSA-87` rotation anchor.
    pub include_valid_rotation_anchor: bool,
    /// Whether to corrupt the `ML-DSA-87` self-signature inside the rotation anchor.
    pub tamper_rotation_anchor_signature: bool,
    /// Optional move-only single-use verification ticket.
    pub single_use_ticket: Option<SingleUseWrapper>,
    /// Optional execution context override.
    pub execution_context: ArtifactVerifierExecutionContext,
    /// Mutation applied to the generated `cosign` or Rekor payloads.
    pub mutation: SigstoreFixtureMutation,
}

/// Optional overrides for [`build_sigstore_fixture_params`].
#[derive(Debug, Default)]
pub struct SigstoreFixtureParamsOverrides {
    /// Optional replacement `trusted_root_id`.
    pub trusted_root_id: Option<String>,
    /// Optional replacement `signer_kind`.
    pub signer_kind: Option<SigstoreFixtureSignerKind>,
    /// Optional replacement `signer_seed_byte`.
    pub signer_seed_byte: Option<u8>,
    /// Optional replacement `target_os`.
    pub target_os: Option<ArtifactTargetOs>,
    /// Optional replacement `target_arch`.
    pub target_arch: Option<ArtifactTargetArchitecture>,
    /// Optional replacement `artifact_role`.
    pub artifact_role: Option<NativeArtifactRole>,
    /// Optional replacement `update_channel`.
    pub update_channel: Option<ArtifactUpdateChannel>,
    /// Optional replacement `release_version`.
    pub release_version: Option<ArtifactReleaseVersion>,
    /// Optional replacement `artifact_byte_length`.
    pub artifact_byte_length: Option<u64>,
    /// Optional replacement `artifact_sha512_digest`.
    pub artifact_sha512_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `compatibility_suite_digest`.
    pub compatibility_suite_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `signed_at_unix_millis`.
    pub signed_at_unix_millis: Option<u64>,
    /// Optional replacement `transparency_log_index`.
    pub transparency_log_index: Option<u64>,
    /// Optional replacement `rekor_witness_count`.
    pub rekor_witness_count: Option<u8>,
    /// Optional replacement `signer_trust_rule`.
    pub signer_trust_rule: Option<SignerKeyTrustRule>,
    /// Optional replacement `installed_version_floor`.
    pub installed_version_floor: Option<Option<ArtifactReleaseVersion>>,
    /// Optional replacement `downgrade_policy`.
    pub downgrade_policy: Option<DowngradeComparisonPolicy>,
    /// Optional replacement `rotation_anchor_policy`.
    pub rotation_anchor_policy: Option<RotationAnchorRequirement>,
    /// Optional replacement `single_use_ticket_policy`.
    pub single_use_ticket_policy: Option<SingleUseTicketRequirement>,
    /// Optional replacement `include_valid_rotation_anchor`.
    pub include_valid_rotation_anchor: Option<bool>,
    /// Optional replacement `tamper_rotation_anchor_signature`.
    pub tamper_rotation_anchor_signature: Option<bool>,
    /// Optional replacement `single_use_ticket`.
    pub single_use_ticket: Option<Option<SingleUseWrapper>>,
    /// Optional replacement `execution_context`.
    pub execution_context: Option<ArtifactVerifierExecutionContext>,
    /// Optional replacement `mutation`.
    pub mutation: Option<SigstoreFixtureMutation>,
}

/// Complete deterministic verification fixture pairing plan parameters, execution context, and move-only input.
#[derive(Debug)]
pub struct SigstoreVerificationFixture {
    /// Fold-admitted stage verification plan parameters.
    pub plan_params: ArtifactVerifierPlanParams,
    /// Stage execution context carrying deterministic `issued_at_unix_millis`.
    pub execution_context: ArtifactVerifierExecutionContext,
    /// Move-only verification input bundle.
    pub input: ArtifactVerifierInput,
    /// Trusted signer key identifier minted for this fixture.
    pub signer_key_id: TrustedSignerKeyId,
}

/// Builds deterministic [`SigstoreFixtureParams`] with valid defaults.
#[must_use]
pub fn build_sigstore_fixture_params(
    overrides: SigstoreFixtureParamsOverrides,
) -> SigstoreFixtureParams {
    SigstoreFixtureParams {
        trusted_root_id: overrides
            .trusted_root_id
            .unwrap_or_else(|| DEFAULT_TRUSTED_ROOT_ID.to_owned()),
        signer_kind: overrides
            .signer_kind
            .unwrap_or(SigstoreFixtureSignerKind::EcdsaP256),
        signer_seed_byte: overrides.signer_seed_byte.unwrap_or(0x31_u8),
        target_os: overrides.target_os.unwrap_or(ArtifactTargetOs::Linux),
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
        artifact_byte_length: overrides.artifact_byte_length.unwrap_or(4_096_u64),
        artifact_sha512_digest: overrides
            .artifact_sha512_digest
            .unwrap_or([0x4A_u8; BYTES64_IDENTIFIER_BYTES]),
        compatibility_suite_digest: overrides
            .compatibility_suite_digest
            .unwrap_or([0x7C_u8; BYTES64_IDENTIFIER_BYTES]),
        signed_at_unix_millis: overrides
            .signed_at_unix_millis
            .unwrap_or(1_700_000_010_000_u64),
        transparency_log_index: overrides.transparency_log_index.unwrap_or(1_u64),
        rekor_witness_count: overrides.rekor_witness_count.unwrap_or(1_u8),
        signer_trust_rule: overrides.signer_trust_rule.unwrap_or_else(|| {
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default())
        }),
        installed_version_floor: overrides.installed_version_floor.unwrap_or(None),
        downgrade_policy: overrides
            .downgrade_policy
            .unwrap_or(DowngradeComparisonPolicy::AllowSameVersionReinstall),
        rotation_anchor_policy: overrides
            .rotation_anchor_policy
            .unwrap_or(RotationAnchorRequirement::NotRequired),
        single_use_ticket_policy: overrides
            .single_use_ticket_policy
            .unwrap_or(SingleUseTicketRequirement::NotRequired),
        include_valid_rotation_anchor: overrides.include_valid_rotation_anchor.unwrap_or(false),
        tamper_rotation_anchor_signature: overrides
            .tamper_rotation_anchor_signature
            .unwrap_or(false),
        single_use_ticket: overrides.single_use_ticket.unwrap_or(None),
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        mutation: overrides.mutation.unwrap_or(SigstoreFixtureMutation::Valid),
    }
}

/// Builds a complete deterministic [`SigstoreVerificationFixture`] for unit, contract, and telemetry tests.
pub fn build_sigstore_verification_fixture(
    params: SigstoreFixtureParams,
) -> Result<SigstoreVerificationFixture, SigstoreVerifierError> {
    let signing_msg = build_cosign_signing_message(&CosignMessageFields {
        target_os: params.target_os,
        target_arch: params.target_arch,
        artifact_role: params.artifact_role,
        update_channel: params.update_channel,
        release_version: params.release_version,
        artifact_byte_length: params.artifact_byte_length,
        artifact_sha512_digest: params.artifact_sha512_digest,
    });
    let (signer_scheme, commitment_form, public_key_bytes, mut sig_bytes) = match params.signer_kind
    {
        SigstoreFixtureSignerKind::EcdsaP256 => {
            let key = mint_p256_key(params.signer_seed_byte)?;
            let pk = key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
            let sig: P256Signature = key.sign(&signing_msg);
            (
                SignatureSchemeId::EcdsaP256,
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                pk,
                sig.to_bytes().to_vec(),
            )
        }
        SigstoreFixtureSignerKind::MlDsa87 => {
            let seed = [if params.signer_seed_byte == 0 {
                0x29_u8
            } else {
                params.signer_seed_byte
            }; 32];
            let (pk, sk) = MlDsa87Kg::keygen_from_seed(&seed);
            let rnd = [0x33_u8; 32];
            let sig = sk
                .try_sign_with_seed(&rnd, &signing_msg, b"")
                .map_err(|_| {
                    fixture_error(SigstoreVerifierErrorKind::CosignSignatureVerificationFailed)
                })?
                .to_vec();
            (
                SignatureSchemeId::MlDsa87,
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pk.into_bytes().to_vec(),
                sig,
            )
        }
    };

    if params.mutation == SigstoreFixtureMutation::BadCosignSignature
        && let Some(first) = sig_bytes.first_mut()
    {
        *first ^= 0xFF_u8;
    }

    let signer_key_commitment = compute_signer_commitment(signer_scheme, &public_key_bytes)?;
    let mut bundle_digest_field = params.artifact_sha512_digest;
    if params.mutation == SigstoreFixtureMutation::TamperedArtifactDigest {
        bundle_digest_field[0] ^= 0xFF_u8;
    }

    let cosign_bytes = match params.mutation {
        SigstoreFixtureMutation::MalformedCosignJson => Ok(b"{malformed-cosign".to_vec()),
        SigstoreFixtureMutation::MalformedCosignMissingSignature => serde_json::to_vec(&json!({
            "mediaType": COSIGN_MEDIA_TYPE,
            "trustedRootId": params.trusted_root_id,
            "artifactDigestHex": encode_hex(&bundle_digest_field),
            "certificateChain": [encode_hex(&public_key_bytes)],
        })),
        SigstoreFixtureMutation::MalformedCosignUnsupportedMediaType => {
            serde_json::to_vec(&json!({
                "mediaType": "application/vnd.example.unsupported+json",
                "trustedRootId": params.trusted_root_id,
                "artifactDigestHex": encode_hex(&bundle_digest_field),
                "signatureHex": encode_hex(&sig_bytes),
                "certificateChain": [encode_hex(&public_key_bytes)],
            }))
        }
        SigstoreFixtureMutation::MalformedCosignInvalidCertChain => serde_json::to_vec(&json!({
            "mediaType": COSIGN_MEDIA_TYPE,
            "trustedRootId": params.trusted_root_id,
            "artifactDigestHex": encode_hex(&bundle_digest_field),
            "signatureHex": encode_hex(&sig_bytes),
            "certificateChain": [],
        })),
        SigstoreFixtureMutation::Valid
        | SigstoreFixtureMutation::TamperedArtifactDigest
        | SigstoreFixtureMutation::BadCosignSignature
        | SigstoreFixtureMutation::MalformedRekorCheckpoint
        | SigstoreFixtureMutation::MalformedRekorInclusionPath
        | SigstoreFixtureMutation::MalformedRekorCheckpointSignature
        | SigstoreFixtureMutation::MalformedRekorLogIndex => serde_json::to_vec(&json!({
            "mediaType": COSIGN_MEDIA_TYPE,
            "trustedRootId": params.trusted_root_id,
            "artifactDigestHex": encode_hex(&bundle_digest_field),
            "signatureHex": encode_hex(&sig_bytes),
            "certificateChain": [encode_hex(&public_key_bytes)],
        })),
    };
    let cosign_bytes = match cosign_bytes {
        Ok(bytes) => bytes,
        Err(_) => {
            return Err(fixture_error(
                SigstoreVerifierErrorKind::MalformedCosignBundle {
                    detail: CosignBundleDefect::InvalidJsonStructure,
                },
            ));
        }
    };

    let bundle_digest = sha512_bytes(&cosign_bytes);
    let rekor_bytes = build_rekor_payload(&params, bundle_digest)?;

    let signed_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
        form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
        view: SignedArtifactBundleView {
            target_os: params.target_os,
            target_arch: params.target_arch,
            artifact_role: params.artifact_role,
            update_channel: params.update_channel,
            release_version: params.release_version,
            artifact_byte_length: params.artifact_byte_length,
            artifact_sha512_digest: params.artifact_sha512_digest,
            signer_scheme,
            signer_key_commitment,
            signature_bundle_bytes: cosign_bytes,
        },
    })
    .map_err(|err| fixture_error(SigstoreVerifierErrorKind::PortDeclarationRefusal(err)))?;

    let provenance_bundle =
        ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
            form_descriptor: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
            view: ArtifactProvenanceBundleView {
                bundle_digest,
                compatibility_suite_digest: params.compatibility_suite_digest,
                signed_at_unix_millis: params.signed_at_unix_millis,
                transparency_or_ticket_sequence: params.transparency_log_index,
                provenance_payload_bytes: rekor_bytes,
            },
        })
        .map_err(|err| fixture_error(SigstoreVerifierErrorKind::PortDeclarationRefusal(err)))?;

    let compatibility_suite =
        CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            view: CompatibilitySuiteIdView {
                bytes: params.compatibility_suite_digest,
            },
        })
        .map_err(|_| fixture_error(SigstoreVerifierErrorKind::CompatibilitySuiteDigestMismatch))?;

    let handshake_commitment =
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: commitment_form,
            view: HandshakeKeyCommitmentView {
                scheme_id: signer_scheme,
                commitment: signer_key_commitment,
            },
        })
        .map_err(|_| fixture_error(SigstoreVerifierErrorKind::UntrustedSignerCommitment))?;

    let rotation_anchor = if params.include_valid_rotation_anchor {
        Some(build_sigstore_rotation_anchor(
            params.signer_seed_byte,
            params.tamper_rotation_anchor_signature,
        )?)
    } else {
        None
    };

    let signer_key_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: signer_scheme,
        key_commitment: signer_key_commitment,
    })
    .map_err(|err| fixture_error(SigstoreVerifierErrorKind::PortDeclarationRefusal(err)))?;

    let mut trusted_signers = BTreeMap::from([(signer_key_id, params.signer_trust_rule)]);
    if params.signer_trust_rule.lifecycle_state() == SigningKeyLifecycleState::Revoked {
        let mut companion_commitment = signer_key_commitment;
        companion_commitment[0] ^= 0xFF_u8;
        let companion_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
            scheme_id: signer_scheme,
            key_commitment: companion_commitment,
        })
        .map_err(|err| fixture_error(SigstoreVerifierErrorKind::PortDeclarationRefusal(err)))?;
        let companion_rule =
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default());
        trusted_signers.insert(companion_id, companion_rule);
    }

    let plan_params =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: params.target_os,
            target_arch: params.target_arch,
            expected_artifact_role: params.artifact_role,
            required_update_channel: params.update_channel,
            installed_version_floor: params.installed_version_floor,
            downgrade_policy: params.downgrade_policy,
            rotation_anchor_policy: params.rotation_anchor_policy,
            single_use_ticket_policy: params.single_use_ticket_policy,
            trusted_signers,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            max_signature_bundle_bytes: DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
            max_provenance_payload_bytes: DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
        })
        .map_err(|err| fixture_error(SigstoreVerifierErrorKind::PortDeclarationRefusal(err)))?;

    Ok(SigstoreVerificationFixture {
        plan_params,
        execution_context: params.execution_context,
        input: ArtifactVerifierInput {
            signed_bundle,
            provenance_bundle,
            compatibility_suite,
            signer_key_commitment: handshake_commitment,
            rotation_anchor,
            single_use_ticket: params.single_use_ticket,
        },
        signer_key_id,
    })
}
