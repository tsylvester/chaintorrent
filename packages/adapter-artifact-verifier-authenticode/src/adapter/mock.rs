//! Test-support `Overrides`, `build_*` builders, outer-edge `PreEffectFailure` constructors, and deterministic Authenticode fixture minters for [`super`].

use std::sync::atomic::AtomicU8;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, NativeArtifactRole, SignedArtifactBundle,
    SignedArtifactBundleConstructorParams, SignedArtifactBundleFormDescriptor,
    SignedArtifactBundleView, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use p256::ecdsa::{SigningKey, VerifyingKey, signature::Signer as P256Signer};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
};

use crate::declaration::{
    AuthenticodeVerifierDeclaration, AuthenticodeVerifierDeclarationOverrides,
    build_authenticode_verifier_declaration,
};
use crate::settings::DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH;

use super::interface::{
    AuthenticodeArtifactVerifierAdapter, AuthenticodeArtifactVerifierAdapterParams,
    AuthenticodeEngineMode, AuthenticodeVerificationEngine,
};
use super::wire::{
    AUTHENTICODE_SPC_SIGNING_CONTEXT, PKCS7_DIGEST_ALG_SHA512, PKCS7_EKU_CODE_SIGNING_BIT,
    PKCS7_ENVELOPE_MAGIC, PKCS7_STATUS_GOOD, RFC3161_MISSING_MAGIC, RFC3161_TOKEN_MAGIC,
    RFC3161_TSA_TRUSTED_BIT, SpcTranscriptParams, build_spc_signing_transcript,
    compute_canonical_bundle_digest, compute_public_key_commitment, compute_rfc3161_imprint_digest,
};

/// Test-support override struct for [`AuthenticodeArtifactVerifierAdapterParams`] and [`AuthenticodeArtifactVerifierAdapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthenticodeArtifactVerifierAdapterParamsOverrides {
    /// Optional replacement validated [`AuthenticodeVerifierDeclaration`].
    pub declaration: Option<AuthenticodeVerifierDeclaration>,
}

/// Builds a valid [`AuthenticodeArtifactVerifierAdapterParams`] reusing [`build_authenticode_verifier_declaration`].
#[must_use]
pub fn build_authenticode_verifier_adapter_params(
    overrides: AuthenticodeArtifactVerifierAdapterParamsOverrides,
) -> AuthenticodeArtifactVerifierAdapterParams {
    AuthenticodeArtifactVerifierAdapterParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_authenticode_verifier_declaration(
                AuthenticodeVerifierDeclarationOverrides::default(),
            )
        }),
    }
}

/// Builds an operational [`AuthenticodeArtifactVerifierAdapter`] via [`AuthenticodeArtifactVerifierAdapter::new`].
#[must_use]
pub fn build_authenticode_verifier_adapter(
    overrides: AuthenticodeArtifactVerifierAdapterParamsOverrides,
) -> AuthenticodeArtifactVerifierAdapter {
    AuthenticodeArtifactVerifierAdapter::new(build_authenticode_verifier_adapter_params(overrides))
}

/// Builds a `test-support` [`AuthenticodeArtifactVerifierAdapter`] configured to refuse with `HostPlatformNotWindows` (`PreEffectFailure`).
#[must_use]
pub fn build_non_windows_authenticode_verifier_adapter(
    overrides: AuthenticodeArtifactVerifierAdapterParamsOverrides,
) -> AuthenticodeArtifactVerifierAdapter {
    let params = build_authenticode_verifier_adapter_params(overrides);
    AuthenticodeArtifactVerifierAdapter {
        declaration: params.declaration,
        engine: AuthenticodeVerificationEngine::with_mode(
            AuthenticodeEngineMode::HostPlatformNotWindows,
        ),
    }
}

/// Builds a `test-support` [`AuthenticodeArtifactVerifierAdapter`] configured to refuse with `TrustProviderUnavailable` for `fail_attempts` attempts (`u8::MAX` fails permanently).
#[must_use]
pub fn build_trust_provider_unavailable_authenticode_adapter(
    overrides: AuthenticodeArtifactVerifierAdapterParamsOverrides,
    os_error_code: u32,
    fail_attempts: u8,
) -> AuthenticodeArtifactVerifierAdapter {
    let params = build_authenticode_verifier_adapter_params(overrides);
    AuthenticodeArtifactVerifierAdapter {
        declaration: params.declaration,
        engine: AuthenticodeVerificationEngine::with_mode(
            AuthenticodeEngineMode::TrustProviderUnavailable {
                os_error_code,
                remaining_failures: AtomicU8::new(fail_attempts),
            },
        ),
    }
}

/// Builds a `test-support` [`AuthenticodeArtifactVerifierAdapter`] configured to exceed `call_deadline_millis` (`VerificationDeadlineExceeded`).
#[must_use]
pub fn build_deadline_exceeded_authenticode_adapter(
    overrides: AuthenticodeArtifactVerifierAdapterParamsOverrides,
) -> AuthenticodeArtifactVerifierAdapter {
    let params = build_authenticode_verifier_adapter_params(overrides);
    AuthenticodeArtifactVerifierAdapter {
        declaration: params.declaration,
        engine: AuthenticodeVerificationEngine::with_mode(
            AuthenticodeEngineMode::VerificationDeadlineExceeded,
        ),
    }
}

/// Builds a `test-support` [`AuthenticodeArtifactVerifierAdapter`] configured to refuse with `RevocationCheckUnavailable` for `fail_attempts` attempts (`u8::MAX` fails permanently).
#[must_use]
pub fn build_revocation_unavailable_authenticode_adapter(
    overrides: AuthenticodeArtifactVerifierAdapterParamsOverrides,
    os_error_code: u32,
    fail_attempts: u8,
) -> AuthenticodeArtifactVerifierAdapter {
    let params = build_authenticode_verifier_adapter_params(overrides);
    AuthenticodeArtifactVerifierAdapter {
        declaration: params.declaration,
        engine: AuthenticodeVerificationEngine::with_mode(
            AuthenticodeEngineMode::RevocationCheckUnavailable {
                os_error_code,
                remaining_failures: AtomicU8::new(fail_attempts),
            },
        ),
    }
}

/// Deterministic `test-support` Authenticode signer key material supporting `ECDSA P-256` and `ML-DSA-87`.
#[derive(Clone)]
pub struct AuthenticodeTestSigner {
    scheme_id: SignatureSchemeId,
    public_key_bytes: Vec<u8>,
    key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    seed: [u8; 32],
}

impl std::fmt::Debug for AuthenticodeTestSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticodeTestSigner")
            .field("scheme_id", &self.scheme_id.name())
            .field("public_key_bytes_len", &self.public_key_bytes.len())
            .finish()
    }
}

impl AuthenticodeTestSigner {
    /// Derives a deterministic `ECDSA P-256` test signer from a non-zero 32-byte seed.
    #[must_use]
    pub fn from_p256_seed(seed: [u8; 32]) -> Option<Self> {
        let signing_key = SigningKey::from_slice(&seed).ok()?;
        let verifying_key = VerifyingKey::from(&signing_key);
        let public_key_bytes = verifying_key.to_sec1_point(true).as_bytes().to_vec();
        let key_commitment =
            compute_public_key_commitment(SignatureSchemeId::EcdsaP256, &public_key_bytes)?;
        Some(Self {
            scheme_id: SignatureSchemeId::EcdsaP256,
            public_key_bytes,
            key_commitment,
            seed,
        })
    }

    /// Derives a deterministic `FIPS 204 ML-DSA-87` test signer from a 32-byte seed.
    #[must_use]
    pub fn from_ml_dsa_87_seed(seed: [u8; 32]) -> Option<Self> {
        let (pk, _sk) = ml_dsa_87::KG::keygen_from_seed(&seed);
        let public_key_bytes = pk.into_bytes().to_vec();
        let key_commitment =
            compute_public_key_commitment(SignatureSchemeId::MlDsa87, &public_key_bytes)?;
        Some(Self {
            scheme_id: SignatureSchemeId::MlDsa87,
            public_key_bytes,
            key_commitment,
            seed,
        })
    }

    /// Returns the closed [`SignatureSchemeId`] of this test signer.
    #[must_use]
    pub const fn scheme_id(&self) -> SignatureSchemeId {
        self.scheme_id
    }

    /// Returns the `64`-byte `SHA-512` public-key commitment of this test signer.
    #[must_use]
    pub const fn key_commitment(&self) -> [u8; BYTES64_IDENTIFIER_BYTES] {
        self.key_commitment
    }

    /// Constructs the matching [`TrustedSignerKeyId`].
    #[must_use]
    pub fn trusted_signer_key_id(&self) -> Option<TrustedSignerKeyId> {
        TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
            scheme_id: self.scheme_id,
            key_commitment: self.key_commitment,
        })
        .ok()
    }

    /// Constructs the matching [`HandshakeKeyCommitment`] under its canonical form descriptor.
    #[must_use]
    pub fn handshake_key_commitment(&self) -> Option<HandshakeKeyCommitment> {
        let form_descriptor = match self.scheme_id {
            SignatureSchemeId::MlDsa87
            | SignatureSchemeId::MlDsa65
            | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            }
            SignatureSchemeId::Ed25519
            | SignatureSchemeId::Secp256k1
            | SignatureSchemeId::EcdsaP256
            | SignatureSchemeId::EcdsaP384 => HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        };
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor,
            view: HandshakeKeyCommitmentView {
                scheme_id: self.scheme_id,
                commitment: self.key_commitment,
            },
        })
        .ok()
    }

    fn sign_transcript(&self, transcript: &[u8]) -> Option<Vec<u8>> {
        match self.scheme_id {
            SignatureSchemeId::EcdsaP256 => {
                let signing_key = SigningKey::from_slice(&self.seed).ok()?;
                let signature: p256::ecdsa::Signature = signing_key.sign(transcript);
                Some(signature.to_bytes().to_vec())
            }
            SignatureSchemeId::MlDsa87 => {
                let (_pk, sk) = ml_dsa_87::KG::keygen_from_seed(&self.seed);
                let sig = sk
                    .try_sign_with_seed(&[0_u8; 32], transcript, AUTHENTICODE_SPC_SIGNING_CONTEXT)
                    .ok()?;
                Some(sig.to_vec())
            }
            SignatureSchemeId::MlDsa65
            | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
            | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
            | SignatureSchemeId::Ed25519
            | SignatureSchemeId::Secp256k1
            | SignatureSchemeId::EcdsaP384 => None,
        }
    }
}

/// Deterministic Authenticode fixture minting parameters supporting valid and tampered test cases.
#[derive(Clone, Debug)]
pub struct AuthenticodeFixtureMintParams {
    /// Target host OS (defaults to `Windows`).
    pub target_os: ArtifactTargetOs,
    /// Target CPU architecture (defaults to `X86_64`).
    pub target_arch: ArtifactTargetArchitecture,
    /// Native artifact role (defaults to `StandaloneExecutable`).
    pub artifact_role: NativeArtifactRole,
    /// Release update channel (defaults to `Stable`).
    pub update_channel: ArtifactUpdateChannel,
    /// Candidate release version (defaults to `1.2.0+10`).
    pub release_version: ArtifactReleaseVersion,
    /// Candidate binary byte length (defaults to `65_536`).
    pub artifact_byte_length: u64,
    /// Candidate binary `SHA-512` digest.
    pub artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Compatibility-suite digest bound into provenance.
    pub compatibility_suite_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Nonzero signing timestamp in Unix milliseconds.
    pub signed_at_unix_millis: u64,
    /// Nonzero countersignature sequence number.
    pub transparency_or_ticket_sequence: u64,
    /// Signer key material used to sign the `SpcIndirectDataContent` transcript.
    pub signer: AuthenticodeTestSigner,
    /// PKCS#7 digest algorithm byte (`1_u8` = `SHA-512`).
    pub pkcs7_digest_alg: u8,
    /// PKCS#7 leaf EKU bitflags (`0x01` = `id-kp-codeSigning`).
    pub eku_flags: u8,
    /// X.509 certificate chain depth.
    pub chain_depth: u8,
    /// Simulated `WinVerifyTrust` status byte (`0_u8` = good).
    pub revocation_status: u8,
    /// Optional mismatched embedded digest inside `SpcIndirectDataContent`.
    pub embedded_digest_override: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// RFC 3161 TSA trust flags (`0x01` = trusted TSA with `id-kp-timeStamping`).
    pub tsa_trust_flags: u8,
    /// Optional replacement RFC 3161 token timestamp in Unix milliseconds.
    pub token_signed_at_override: Option<u64>,
    /// Flips a bit in the signature bytes when `true`.
    pub corrupt_signature: bool,
    /// Flips a bit in the RFC 3161 imprint digest when `true`.
    pub corrupt_imprint: bool,
    /// Emits a missing-countersignature sentinel when `true`.
    pub omit_countersignature: bool,
}

/// Optional field overrides for [`build_authenticode_fixture_mint_params`].
#[derive(Clone, Debug, Default)]
pub struct AuthenticodeFixtureMintOverrides {
    /// Optional target host OS override.
    pub target_os: Option<ArtifactTargetOs>,
    /// Optional target CPU architecture override.
    pub target_arch: Option<ArtifactTargetArchitecture>,
    /// Optional native artifact role override.
    pub artifact_role: Option<NativeArtifactRole>,
    /// Optional update channel override.
    pub update_channel: Option<ArtifactUpdateChannel>,
    /// Optional release version override.
    pub release_version: Option<ArtifactReleaseVersion>,
    /// Optional candidate artifact byte length override.
    pub artifact_byte_length: Option<u64>,
    /// Optional candidate artifact `SHA-512` digest override.
    pub artifact_sha512_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional compatibility-suite digest override.
    pub compatibility_suite_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional signing timestamp override.
    pub signed_at_unix_millis: Option<u64>,
    /// Optional countersignature sequence override.
    pub transparency_or_ticket_sequence: Option<u64>,
    /// Optional test signer override.
    pub signer: Option<AuthenticodeTestSigner>,
    /// Optional PKCS#7 digest algorithm override.
    pub pkcs7_digest_alg: Option<u8>,
    /// Optional leaf EKU flags override.
    pub eku_flags: Option<u8>,
    /// Optional certificate chain depth override.
    pub chain_depth: Option<u8>,
    /// Optional `WinVerifyTrust` status override.
    pub revocation_status: Option<u8>,
    /// Optional embedded digest mismatch override.
    pub embedded_digest_override: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional TSA trust flags override.
    pub tsa_trust_flags: Option<u8>,
    /// Optional token timestamp override.
    pub token_signed_at_override: Option<u64>,
    /// Optional signature corruption flag.
    pub corrupt_signature: Option<bool>,
    /// Optional imprint corruption flag.
    pub corrupt_imprint: Option<bool>,
    /// Optional missing-countersignature sentinel flag.
    pub omit_countersignature: Option<bool>,
}

/// Deterministic Authenticode bundle, provenance, suite, and signer commitment tuple minted by [`mint_authenticode_fixture`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticodeMintedFixture {
    /// Minted [`SignedArtifactBundle`] under `AuthenticodeSignedBinary`.
    pub signed_bundle: SignedArtifactBundle,
    /// Minted [`ArtifactProvenanceBundle`] under `TimestampedCounterSignature`.
    pub provenance_bundle: ArtifactProvenanceBundle,
    /// Matching [`CompatibilitySuiteId`].
    pub compatibility_suite: CompatibilitySuiteId,
    /// Matching [`HandshakeKeyCommitment`].
    pub signer_key_commitment: HandshakeKeyCommitment,
}

/// Builds a valid [`AuthenticodeFixtureMintParams`] defaulting to an `ECDSA P-256` Windows `x86_64` `StandaloneExecutable` fixture.
#[must_use]
pub fn build_authenticode_fixture_mint_params(
    overrides: AuthenticodeFixtureMintOverrides,
) -> Option<AuthenticodeFixtureMintParams> {
    let default_version =
        ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
            major: 1,
            minor: 2,
            patch: 0,
            build_sequence: 10,
        })
        .ok()?;
    let signer = match overrides.signer {
        Some(s) => s,
        None => AuthenticodeTestSigner::from_p256_seed([0x2A_u8; 32])?,
    };
    Some(AuthenticodeFixtureMintParams {
        target_os: overrides.target_os.unwrap_or(ArtifactTargetOs::Windows),
        target_arch: overrides
            .target_arch
            .unwrap_or(ArtifactTargetArchitecture::X86_64),
        artifact_role: overrides
            .artifact_role
            .unwrap_or(NativeArtifactRole::StandaloneExecutable),
        update_channel: overrides
            .update_channel
            .unwrap_or(ArtifactUpdateChannel::Stable),
        release_version: overrides.release_version.unwrap_or(default_version),
        artifact_byte_length: overrides.artifact_byte_length.unwrap_or(65_536),
        artifact_sha512_digest: overrides
            .artifact_sha512_digest
            .unwrap_or([0x41_u8; BYTES64_IDENTIFIER_BYTES]),
        compatibility_suite_digest: overrides
            .compatibility_suite_digest
            .unwrap_or([0x52_u8; BYTES64_IDENTIFIER_BYTES]),
        signed_at_unix_millis: overrides.signed_at_unix_millis.unwrap_or(1_700_000_010_000),
        transparency_or_ticket_sequence: overrides.transparency_or_ticket_sequence.unwrap_or(1),
        signer,
        pkcs7_digest_alg: overrides
            .pkcs7_digest_alg
            .unwrap_or(PKCS7_DIGEST_ALG_SHA512),
        eku_flags: overrides.eku_flags.unwrap_or(PKCS7_EKU_CODE_SIGNING_BIT),
        chain_depth: overrides
            .chain_depth
            .unwrap_or(DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH),
        revocation_status: overrides.revocation_status.unwrap_or(PKCS7_STATUS_GOOD),
        embedded_digest_override: overrides.embedded_digest_override,
        tsa_trust_flags: overrides.tsa_trust_flags.unwrap_or(RFC3161_TSA_TRUSTED_BIT),
        token_signed_at_override: overrides.token_signed_at_override,
        corrupt_signature: overrides.corrupt_signature.unwrap_or(false),
        corrupt_imprint: overrides.corrupt_imprint.unwrap_or(false),
        omit_countersignature: overrides.omit_countersignature.unwrap_or(false),
    })
}

/// Mints a deterministic Authenticode [`AuthenticodeMintedFixture`] with valid PKCS#7 signature and RFC 3161 countersignature (or explicit tampering per `params`).
#[must_use]
pub fn mint_authenticode_fixture(
    params: &AuthenticodeFixtureMintParams,
) -> Option<AuthenticodeMintedFixture> {
    let transcript = build_spc_signing_transcript(&SpcTranscriptParams {
        target_os: params.target_os,
        target_arch: params.target_arch,
        artifact_role: params.artifact_role,
        update_channel: params.update_channel,
        release_version: params.release_version,
        artifact_byte_length: params.artifact_byte_length,
        artifact_sha512_digest: params.artifact_sha512_digest,
        signer_scheme: params.signer.scheme_id(),
        signer_key_commitment: params.signer.key_commitment(),
    });
    let mut sig_bytes = params.signer.sign_transcript(&transcript)?;
    if params.corrupt_signature
        && let Some(first) = sig_bytes.first_mut()
    {
        *first ^= 0x01_u8;
    }
    let pk_len = u16::try_from(params.signer.public_key_bytes.len()).ok()?;
    let sig_len = u16::try_from(sig_bytes.len()).ok()?;
    let embedded_digest = params
        .embedded_digest_override
        .unwrap_or(params.artifact_sha512_digest);

    let mut pkcs7 = Vec::with_capacity(
        80_usize
            .checked_add(params.signer.public_key_bytes.len())?
            .checked_add(sig_bytes.len())?,
    );
    pkcs7.extend_from_slice(PKCS7_ENVELOPE_MAGIC);
    pkcs7.push(params.pkcs7_digest_alg);
    pkcs7.push(params.eku_flags);
    pkcs7.push(params.chain_depth);
    pkcs7.push(params.revocation_status);
    pkcs7.extend_from_slice(&embedded_digest);
    pkcs7.extend_from_slice(&params.signer.scheme_id().wire_code().to_be_bytes());
    pkcs7.extend_from_slice(&pk_len.to_be_bytes());
    pkcs7.extend_from_slice(&params.signer.public_key_bytes);
    pkcs7.extend_from_slice(&sig_len.to_be_bytes());
    pkcs7.extend_from_slice(&sig_bytes);

    let bundle_view = SignedArtifactBundleView {
        target_os: params.target_os,
        target_arch: params.target_arch,
        artifact_role: params.artifact_role,
        update_channel: params.update_channel,
        release_version: params.release_version,
        artifact_byte_length: params.artifact_byte_length,
        artifact_sha512_digest: params.artifact_sha512_digest,
        signer_scheme: params.signer.scheme_id(),
        signer_key_commitment: params.signer.key_commitment(),
        signature_bundle_bytes: pkcs7,
    };
    let bundle_digest = compute_canonical_bundle_digest(&bundle_view)?;
    let signed_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
        form_descriptor: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
        view: bundle_view,
    })
    .ok()?;

    let provenance_payload_bytes = if params.omit_countersignature {
        RFC3161_MISSING_MAGIC.to_vec()
    } else {
        let mut imprint = compute_rfc3161_imprint_digest(&sig_bytes);
        if params.corrupt_imprint {
            imprint[0] ^= 0x01_u8;
        }
        let token_ts = params
            .token_signed_at_override
            .unwrap_or(params.signed_at_unix_millis);
        let mut token = Vec::with_capacity(79);
        token.extend_from_slice(RFC3161_TOKEN_MAGIC);
        token.push(params.tsa_trust_flags);
        token.extend_from_slice(&token_ts.to_be_bytes());
        token.extend_from_slice(&imprint);
        token
    };
    let provenance_bundle =
        ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
            form_descriptor: ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
            view: ArtifactProvenanceBundleView {
                bundle_digest,
                compatibility_suite_digest: params.compatibility_suite_digest,
                signed_at_unix_millis: params.signed_at_unix_millis,
                transparency_or_ticket_sequence: params.transparency_or_ticket_sequence,
                provenance_payload_bytes,
            },
        })
        .ok()?;
    let compatibility_suite =
        CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            view: CompatibilitySuiteIdView {
                bytes: params.compatibility_suite_digest,
            },
        })
        .ok()?;
    let signer_key_commitment = params.signer.handshake_key_commitment()?;

    Some(AuthenticodeMintedFixture {
        signed_bundle,
        provenance_bundle,
        compatibility_suite,
        signer_key_commitment,
    })
}
