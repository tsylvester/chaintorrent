//! Closed identifier `ALL`/`name` tables, [`ArtifactVerifierSubstituteMemberError`] constructor/accessors, and [`InMemoryArtifactVerifierPortSubstitute`] lifecycle, authority transitions, and `KMAC256` artifact minting/sealing helpers for [`super`].

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretMaterialKind,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierDeclaration, ArtifactVerifierIdentifier, MAX_PROVENANCE_PAYLOAD_BYTES,
    MAX_SIGNATURE_BUNDLE_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES,
    NativeArtifactRole, SignedArtifactBundle, SignedArtifactBundleConstructorParams,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleView,
};
use crate::error::{
    ArtifactVerifierError, PreEffectArtifactVerifierDisposition, PreEffectMemberSourceErrorParams,
    ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
};

use super::interface::{
    ArtifactVerifierPortContractCaseGroup, ArtifactVerifierSubstituteConstructorParams,
    ArtifactVerifierSubstituteReturn, ArtifactVerifierSubstituteServiceMode,
    ArtifactVerifierSubstituteStateSnapshot, ArtifactVerifierSubstituteTransition,
    ArtifactVerifierSubstituteTransitionReturn, InMemoryArtifactVerifierPortSubstitute,
    KeyFingerprintTrackingExpectation, MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS,
    MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS, MintSignedArtifactParams, MintSignedArtifactReturn,
    MintedSignedArtifact, SUBSTITUTE_BUNDLE_DIGEST_CONTEXT,
    SUBSTITUTE_PROVENANCE_PAYLOAD_CUSTOMIZATION, SUBSTITUTE_PROVENANCE_SEAL_CUSTOMIZATION,
    SUBSTITUTE_SIGNATURE_SEAL_CUSTOMIZATION, SubstituteAuthorityState,
};
use super::interface_error::{
    ArtifactVerifierSubstituteError, ArtifactVerifierSubstituteMemberError,
    ArtifactVerifierSubstituteMemberErrorParams, ArtifactVerifierSubstituteMemberReason,
};

const SIGNATURE_TRANSCRIPT_FIXED_BYTES: usize = 172;
const PROVENANCE_PAYLOAD_TRANSCRIPT_FIXED_BYTES: usize = 154;
const PROVENANCE_SEAL_HEADER_BYTES: usize = 150;

impl ArtifactVerifierSubstituteServiceMode {
    /// Complete ordered list of service modes in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::Operational,
        Self::VerifierRuntimeUnavailable,
        Self::ProcessBoundaryDeadlineElapsed,
    ];

    /// Total canonical snake-case spelling for this closed service mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Operational => "operational",
            Self::VerifierRuntimeUnavailable => "verifier_runtime_unavailable",
            Self::ProcessBoundaryDeadlineElapsed => "process_boundary_deadline_elapsed",
        }
    }
}

impl KeyFingerprintTrackingExpectation {
    /// Complete ordered list of execution-key tracking expectations in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::TracksSeenExecutionKeys, Self::StatelessAcrossCalls];

    /// Total canonical snake-case spelling for this closed tracking expectation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TracksSeenExecutionKeys => "tracks_seen_execution_keys",
            Self::StatelessAcrossCalls => "stateless_across_calls",
        }
    }
}

impl ArtifactVerifierPortContractCaseGroup {
    /// Complete ordered list of port-contract case groups in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::HistoricalRotatedKey,
        Self::RevokedOrExpiredSigner,
        Self::ForgedOrTamperedArtifact,
        Self::IdempotentKeyReplay,
        Self::OuterEdgePreEffectFailure,
    ];

    /// Total canonical snake-case spelling for this closed port-contract case group.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HistoricalRotatedKey => "historical_rotated_key",
            Self::RevokedOrExpiredSigner => "revoked_or_expired_signer",
            Self::ForgedOrTamperedArtifact => "forged_or_tampered_artifact",
            Self::IdempotentKeyReplay => "idempotent_key_replay",
            Self::OuterEdgePreEffectFailure => "outer_edge_pre_effect_failure",
        }
    }
}

impl ArtifactVerifierSubstituteMemberError {
    /// Infallibly binds `params.verifier` and `params.reason` into private fields with zero panics (`S30`, `XA-04`).
    #[must_use]
    pub fn new(params: ArtifactVerifierSubstituteMemberErrorParams) -> Self {
        Self {
            verifier: params.verifier,
            reason: params.reason,
        }
    }

    /// Returns the closed verifier identifier owning this member refusal.
    #[must_use]
    pub const fn verifier(&self) -> ArtifactVerifierIdentifier {
        self.verifier
    }

    /// Borrows the structured secret-free refusal reason carried by this error.
    #[must_use]
    pub const fn reason(&self) -> &ArtifactVerifierSubstituteMemberReason {
        &self.reason
    }
}

pub(super) fn checked_stream_block_count(
    byte_length: usize,
) -> Result<u32, ArtifactVerifierSubstituteError> {
    let pad = KEYED_DIGEST_BYTE_LENGTH.saturating_sub(1);
    let padded = byte_length
        .checked_add(pad)
        .ok_or(ArtifactVerifierSubstituteError::MintTranscriptOverflow)?;
    let blocks = padded
        .checked_div(KEYED_DIGEST_BYTE_LENGTH)
        .ok_or(ArtifactVerifierSubstituteError::MintTranscriptOverflow)?;
    u32::try_from(blocks).map_err(|_| ArtifactVerifierSubstituteError::MintTranscriptOverflow)
}

pub(super) fn admit_nonzero_provenance_seal(
    seal: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], ArtifactVerifierSubstituteError> {
    if seal == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(ArtifactVerifierSubstituteError::ZeroDerivedProvenanceSeal);
    }
    Ok(seal)
}

pub(super) fn build_seal_evaluation_pre_effect_error(
    verifier: ArtifactVerifierIdentifier,
    seal_err: ArtifactVerifierSubstituteError,
    unconsumed_single_use_ticket: Option<boundary_wrappers::single_use_wrapper::SingleUseWrapper>,
) -> ArtifactVerifierError {
    ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
        spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
            PreEffectMemberSourceErrorParams {
                disposition: PreEffectArtifactVerifierDisposition::PreEffectFailure,
                verifier,
                source: Box::new(ArtifactVerifierSubstituteMemberError::new(
                    ArtifactVerifierSubstituteMemberErrorParams {
                        verifier,
                        reason: ArtifactVerifierSubstituteMemberReason::VerificationSealEvaluation(
                            seal_err,
                        ),
                    },
                )),
                unconsumed_single_use_ticket,
            },
        ),
    })
}

pub(super) struct SignatureSealInput<'a> {
    pub(super) bundle_form: SignedArtifactBundleFormDescriptor,
    pub(super) target_os: ArtifactTargetOs,
    pub(super) target_arch: ArtifactTargetArchitecture,
    pub(super) artifact_role: NativeArtifactRole,
    pub(super) update_channel: ArtifactUpdateChannel,
    pub(super) release_version: ArtifactReleaseVersion,
    pub(super) artifact_byte_length: u64,
    pub(super) artifact_sha512_digest: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) signer_scheme: SignatureSchemeId,
    pub(super) signer_key_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) signature_bundle_byte_length: usize,
}

pub(super) struct ProvenanceSealInput<'a> {
    pub(super) provenance_form: ArtifactProvenanceFormDescriptor,
    pub(super) signed_bundle_digest: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) compatibility_suite_digest: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) signed_at_unix_millis: u64,
    pub(super) transparency_or_ticket_sequence: u64,
    pub(super) provenance_payload_byte_length: usize,
}

impl InMemoryArtifactVerifierPortSubstitute {
    pub(super) fn lock_state(&self) -> MutexGuard<'_, SubstituteAuthorityState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn snapshot_from_guard(
        &self,
        state: &SubstituteAuthorityState,
    ) -> ArtifactVerifierSubstituteStateSnapshot {
        ArtifactVerifierSubstituteStateSnapshot {
            verifier: self.declaration.identifier(),
            service_mode: state.service_mode,
            revoked_signers: state.revoked_signers.clone(),
            revoked_artifact_digests: state.revoked_artifact_digests.clone(),
            minimum_transparency_sequence: state.minimum_transparency_sequence,
            next_verification_unix_millis: state.next_verification_unix_millis,
            observed_execution_key_count: state.observed_execution_fingerprints.len(),
            verified_call_count: state.verified_call_count,
            refused_call_count: state.refused_call_count,
        }
    }

    pub(super) fn digest_key(&self) -> &'static [u8] {
        self.declaration.identifier().name().as_bytes()
    }

    /// Validates all constructor invariants and constructs a stateful in-memory [`InMemoryArtifactVerifierPortSubstitute`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
    pub fn try_new(
        params: ArtifactVerifierSubstituteConstructorParams,
    ) -> ArtifactVerifierSubstituteReturn {
        let actual_material = params.authority_secret.form_descriptor().material_kind();
        if actual_material != SecretMaterialKind::VerificationSecret {
            drop(params.authority_secret);
            return Err(
                ArtifactVerifierSubstituteError::AuthoritySecretMaterialMismatch {
                    actual_material,
                },
            );
        }
        if params.minimum_transparency_sequence == 0 {
            return Err(ArtifactVerifierSubstituteError::ZeroMinimumTransparencySequence);
        }
        if params.initial_verification_unix_millis == 0 {
            return Err(ArtifactVerifierSubstituteError::ZeroInitialVerificationTimestamp);
        }
        if params.verification_tick_step_millis == 0 {
            return Err(ArtifactVerifierSubstituteError::ZeroVerificationTickStep);
        }
        if params.max_tracked_execution_keys < MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS
            || params.max_tracked_execution_keys > MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS
        {
            return Err(
                ArtifactVerifierSubstituteError::TrackedExecutionKeyBoundOutOfRange {
                    min_keys: MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS,
                    max_keys: MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS,
                    actual_keys: params.max_tracked_execution_keys,
                },
            );
        }
        if params
            .initial_revoked_artifact_digests
            .contains(&[0_u8; BYTES64_IDENTIFIER_BYTES])
        {
            return Err(ArtifactVerifierSubstituteError::ZeroArtifactDigestInRevocation);
        }
        Ok(Self {
            declaration: params.declaration,
            authority_secret: params.authority_secret,
            verification_tick_step_millis: params.verification_tick_step_millis,
            max_tracked_execution_keys: params.max_tracked_execution_keys,
            state: Mutex::new(SubstituteAuthorityState {
                service_mode: params.initial_service_mode,
                revoked_signers: params.initial_revoked_signers,
                revoked_artifact_digests: params.initial_revoked_artifact_digests,
                minimum_transparency_sequence: params.minimum_transparency_sequence,
                next_verification_unix_millis: params.initial_verification_unix_millis,
                observed_execution_fingerprints: BTreeMap::new(),
                verified_call_count: 0,
                refused_call_count: 0,
            }),
        })
    }

    /// Returns the closed [`ArtifactVerifierIdentifier`] declared on this substitute.
    #[must_use]
    pub fn identifier(&self) -> ArtifactVerifierIdentifier {
        self.declaration.identifier()
    }

    /// Borrows this substitute's validated [`ArtifactVerifierDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &ArtifactVerifierDeclaration {
        &self.declaration
    }

    /// Captures a consistent point-in-time [`ArtifactVerifierSubstituteStateSnapshot`] of mutable authority state.
    #[must_use]
    pub fn snapshot(&self) -> ArtifactVerifierSubstituteStateSnapshot {
        let state = self.lock_state();
        self.snapshot_from_guard(&state)
    }

    /// Applies an in-memory authority state transition without requiring `&mut self` across `Arc<dyn IArtifactVerifierPort>` wiring (`XA-08`, `S30`).
    pub fn apply_transition(
        &self,
        params: ArtifactVerifierSubstituteTransition,
    ) -> ArtifactVerifierSubstituteTransitionReturn {
        if let ArtifactVerifierSubstituteTransition::RevokeArtifactDigest {
            artifact_sha512_digest,
        } = params
            && artifact_sha512_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
        {
            return Err(ArtifactVerifierSubstituteError::ZeroArtifactDigestInRevocation);
        }
        let mut state = self.lock_state();
        match params {
            ArtifactVerifierSubstituteTransition::SetServiceMode { service_mode } => {
                state.service_mode = service_mode;
            }
            ArtifactVerifierSubstituteTransition::RevokeSignerKey { signer_key_id } => {
                state.revoked_signers.insert(signer_key_id);
            }
            ArtifactVerifierSubstituteTransition::RevokeArtifactDigest {
                artifact_sha512_digest,
            } => {
                state
                    .revoked_artifact_digests
                    .insert(artifact_sha512_digest);
            }
            ArtifactVerifierSubstituteTransition::AdvanceMinimumTransparencySequence {
                minimum_sequence,
            } => {
                if minimum_sequence == 0 {
                    return Err(ArtifactVerifierSubstituteError::ZeroMinimumTransparencySequence);
                }
                if minimum_sequence < state.minimum_transparency_sequence {
                    return Err(
                        ArtifactVerifierSubstituteError::NonMonotonicTransparencySequenceFloor {
                            current_minimum: state.minimum_transparency_sequence,
                            attempted_minimum: minimum_sequence,
                        },
                    );
                }
                state.minimum_transparency_sequence = minimum_sequence;
            }
            ArtifactVerifierSubstituteTransition::ClearTrackedExecutionKeys => {
                state.observed_execution_fingerprints.clear();
            }
        }
        Ok(self.snapshot_from_guard(&state))
    }

    pub(super) fn derive_kmac_stream(
        &self,
        customization: &[u8],
        prefix_transcript: &[u8],
        byte_length: usize,
    ) -> Result<Vec<u8>, ArtifactVerifierSubstituteError> {
        let block_count = checked_stream_block_count(byte_length)?;
        let transcript_capacity = prefix_transcript
            .len()
            .checked_add(4)
            .ok_or(ArtifactVerifierSubstituteError::MintTranscriptOverflow)?;
        let mut transcript = Vec::with_capacity(transcript_capacity);
        transcript.extend_from_slice(prefix_transcript);
        transcript.extend_from_slice(&0_u32.to_be_bytes());
        let counter_offset = prefix_transcript.len();
        let mut out = Vec::with_capacity(byte_length);
        for block_index in 0..block_count {
            transcript[counter_offset..].copy_from_slice(&block_index.to_be_bytes());
            let digest = self
                .authority_secret
                .keyed_digest(KeyedDigestParams {
                    digest_key: self.digest_key(),
                    customization,
                    context: &transcript,
                })
                .map_err(ArtifactVerifierSubstituteError::SecretWrapper)?;
            let remaining = byte_length.saturating_sub(out.len());
            let take_len = remaining.min(KEYED_DIGEST_BYTE_LENGTH);
            out.extend_from_slice(&digest.bytes[..take_len]);
        }
        Ok(out)
    }

    pub(super) fn derive_signature_bundle_bytes(
        &self,
        input: &SignatureSealInput<'_>,
    ) -> Result<Vec<u8>, ArtifactVerifierSubstituteError> {
        let sig_len_u32 = u32::try_from(input.signature_bundle_byte_length)
            .map_err(|_| ArtifactVerifierSubstituteError::MintTranscriptOverflow)?;
        let mut prefix = Vec::with_capacity(SIGNATURE_TRANSCRIPT_FIXED_BYTES);
        prefix.push(self.identifier().wire_code());
        prefix.push(input.bundle_form.wire_code());
        prefix.push(input.target_os.wire_code());
        prefix.push(input.target_arch.wire_code());
        prefix.push(input.artifact_role.wire_code());
        prefix.push(input.update_channel.wire_code());
        prefix.extend_from_slice(&input.release_version.major().to_be_bytes());
        prefix.extend_from_slice(&input.release_version.minor().to_be_bytes());
        prefix.extend_from_slice(&input.release_version.patch().to_be_bytes());
        prefix.extend_from_slice(&input.release_version.build_sequence().to_be_bytes());
        prefix.extend_from_slice(&input.artifact_byte_length.to_be_bytes());
        prefix.extend_from_slice(input.artifact_sha512_digest);
        prefix.extend_from_slice(&input.signer_scheme.wire_code().to_be_bytes());
        prefix.extend_from_slice(input.signer_key_commitment);
        prefix.extend_from_slice(&sig_len_u32.to_be_bytes());
        self.derive_kmac_stream(
            SUBSTITUTE_SIGNATURE_SEAL_CUSTOMIZATION,
            &prefix,
            input.signature_bundle_byte_length,
        )
    }

    pub(super) fn derive_provenance_payload_bytes(
        &self,
        input: &ProvenanceSealInput<'_>,
    ) -> Result<Vec<u8>, ArtifactVerifierSubstituteError> {
        let prov_len_u32 = u32::try_from(input.provenance_payload_byte_length)
            .map_err(|_| ArtifactVerifierSubstituteError::MintTranscriptOverflow)?;
        let mut prefix = Vec::with_capacity(PROVENANCE_PAYLOAD_TRANSCRIPT_FIXED_BYTES);
        prefix.push(self.identifier().wire_code());
        prefix.push(input.provenance_form.wire_code());
        prefix.extend_from_slice(input.signed_bundle_digest);
        prefix.extend_from_slice(input.compatibility_suite_digest);
        prefix.extend_from_slice(&input.signed_at_unix_millis.to_be_bytes());
        prefix.extend_from_slice(&input.transparency_or_ticket_sequence.to_be_bytes());
        prefix.extend_from_slice(&prov_len_u32.to_be_bytes());
        self.derive_kmac_stream(
            SUBSTITUTE_PROVENANCE_PAYLOAD_CUSTOMIZATION,
            &prefix,
            input.provenance_payload_byte_length,
        )
    }

    pub(super) fn derive_provenance_seal(
        &self,
        input: &ProvenanceSealInput<'_>,
        provenance_payload_bytes: &[u8],
    ) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], ArtifactVerifierSubstituteError> {
        let prov_len_u32 = u32::try_from(provenance_payload_bytes.len())
            .map_err(|_| ArtifactVerifierSubstituteError::MintTranscriptOverflow)?;
        let capacity = PROVENANCE_SEAL_HEADER_BYTES
            .checked_add(provenance_payload_bytes.len())
            .ok_or(ArtifactVerifierSubstituteError::MintTranscriptOverflow)?;
        let mut transcript = Vec::with_capacity(capacity);
        transcript.push(self.identifier().wire_code());
        transcript.push(input.provenance_form.wire_code());
        transcript.extend_from_slice(input.signed_bundle_digest);
        transcript.extend_from_slice(input.compatibility_suite_digest);
        transcript.extend_from_slice(&input.signed_at_unix_millis.to_be_bytes());
        transcript.extend_from_slice(&input.transparency_or_ticket_sequence.to_be_bytes());
        transcript.extend_from_slice(&prov_len_u32.to_be_bytes());
        transcript.extend_from_slice(provenance_payload_bytes);
        let seal = self
            .authority_secret
            .keyed_digest(KeyedDigestParams {
                digest_key: self.digest_key(),
                customization: SUBSTITUTE_PROVENANCE_SEAL_CUSTOMIZATION,
                context: &transcript,
            })
            .map_err(ArtifactVerifierSubstituteError::SecretWrapper)?;
        admit_nonzero_provenance_seal(seal.bytes)
    }

    /// Mints a deterministically `KMAC256`-authenticated `(SignedArtifactBundle, ArtifactProvenanceBundle)` pair verifiable by this substitute (`SI-04`, `IC-02`, `XA-08`, `S30`).
    pub fn mint_signed_artifact(
        &self,
        params: MintSignedArtifactParams,
    ) -> MintSignedArtifactReturn {
        if params.signer_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ArtifactVerifierSubstituteError::ZeroMintSignerKeyCommitment);
        }
        if params.signature_bundle_byte_length < MIN_SIGNATURE_BUNDLE_BYTES
            || params.signature_bundle_byte_length > MAX_SIGNATURE_BUNDLE_BYTES
        {
            return Err(
                ArtifactVerifierSubstituteError::SignatureBundleLengthOutOfRange {
                    min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
                    max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
                    actual_bytes: params.signature_bundle_byte_length,
                },
            );
        }
        if params.provenance_payload_byte_length < MIN_PROVENANCE_PAYLOAD_BYTES
            || params.provenance_payload_byte_length > MAX_PROVENANCE_PAYLOAD_BYTES
        {
            return Err(
                ArtifactVerifierSubstituteError::ProvenancePayloadLengthOutOfRange {
                    min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
                    max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
                    actual_bytes: params.provenance_payload_byte_length,
                },
            );
        }

        let signature_bundle_bytes = self.derive_signature_bundle_bytes(&SignatureSealInput {
            bundle_form: params.bundle_form,
            target_os: params.target_os,
            target_arch: params.target_arch,
            artifact_role: params.artifact_role,
            update_channel: params.update_channel,
            release_version: params.release_version,
            artifact_byte_length: params.artifact_byte_length,
            artifact_sha512_digest: &params.artifact_sha512_digest,
            signer_scheme: params.signer_scheme,
            signer_key_commitment: &params.signer_key_commitment,
            signature_bundle_byte_length: params.signature_bundle_byte_length,
        })?;
        let signed_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
            form_descriptor: params.bundle_form,
            view: SignedArtifactBundleView {
                target_os: params.target_os,
                target_arch: params.target_arch,
                artifact_role: params.artifact_role,
                update_channel: params.update_channel,
                release_version: params.release_version,
                artifact_byte_length: params.artifact_byte_length,
                artifact_sha512_digest: params.artifact_sha512_digest,
                signer_scheme: params.signer_scheme,
                signer_key_commitment: params.signer_key_commitment,
                signature_bundle_bytes,
            },
        })
        .map_err(ArtifactVerifierSubstituteError::Declaration)?;

        let signed_bundle_digest = signed_bundle
            .keyed_digest(ProductKeyedDigestParams {
                secret: &self.authority_secret,
                digest_key: self.digest_key(),
                context: SUBSTITUTE_BUNDLE_DIGEST_CONTEXT,
            })
            .map_err(ArtifactVerifierSubstituteError::Declaration)?;

        let prov_input = ProvenanceSealInput {
            provenance_form: params.provenance_form,
            signed_bundle_digest: &signed_bundle_digest.bytes,
            compatibility_suite_digest: &params.compatibility_suite_digest,
            signed_at_unix_millis: params.signed_at_unix_millis,
            transparency_or_ticket_sequence: params.transparency_or_ticket_sequence,
            provenance_payload_byte_length: params.provenance_payload_byte_length,
        };
        let provenance_payload_bytes = self.derive_provenance_payload_bytes(&prov_input)?;
        let bundle_digest = self.derive_provenance_seal(&prov_input, &provenance_payload_bytes)?;

        let provenance_bundle =
            ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
                form_descriptor: params.provenance_form,
                view: ArtifactProvenanceBundleView {
                    bundle_digest,
                    compatibility_suite_digest: params.compatibility_suite_digest,
                    signed_at_unix_millis: params.signed_at_unix_millis,
                    transparency_or_ticket_sequence: params.transparency_or_ticket_sequence,
                    provenance_payload_bytes,
                },
            })
            .map_err(ArtifactVerifierSubstituteError::Declaration)?;

        Ok(MintedSignedArtifact {
            signed_bundle,
            provenance_bundle,
        })
    }
}
