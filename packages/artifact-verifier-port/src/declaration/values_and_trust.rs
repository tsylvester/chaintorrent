//! Implementations of `ArtifactReleaseVersion`, `TrustedSignerKeyId`, `SignerKeyTrustRule`, `ArtifactVerifierExecutionContext`, and `VerifiedAttestationSlotInheritance` for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
    StageIdempotencyKeyNarrowing,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    ArtifactVerifierInputSlot, DowngradeComparisonPolicy, SignerTimestampDecision,
    SigningKeyLifecycleState,
};
use super::interface_envelopes::{
    ArtifactVerifierExecutionContext, ArtifactVerifierExecutionContextConstructorParams,
    ArtifactVerifierExecutionContextReturn, ValidatedArtifactExecutionContextParams,
    VerifiedAttestationSlotInheritance,
};
use super::interface_error::ArtifactVerifierDeclarationError;
use super::interface_products::{
    ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams, ArtifactReleaseVersionReturn,
    SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleReturn,
    SignerKeyTrustRuleSpec, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
    TrustedSignerKeyIdReturn,
};

impl ArtifactReleaseVersion {
    /// Validates that at least one version component is nonzero and constructs [`ArtifactReleaseVersion`].
    pub fn try_new(
        params: ArtifactReleaseVersionConstructorParams,
    ) -> ArtifactReleaseVersionReturn {
        if params.major == 0 && params.minor == 0 && params.patch == 0 && params.build_sequence == 0
        {
            return Err(ArtifactVerifierDeclarationError::ZeroReleaseVersion);
        }
        Ok(Self {
            major: params.major,
            minor: params.minor,
            patch: params.patch,
            build_sequence: params.build_sequence,
        })
    }

    /// Major release component.
    #[must_use]
    pub const fn major(self) -> u32 {
        self.major
    }

    /// Minor release component.
    #[must_use]
    pub const fn minor(self) -> u32 {
        self.minor
    }

    /// Patch release component.
    #[must_use]
    pub const fn patch(self) -> u32 {
        self.patch
    }

    /// Monotonic build-sequence tie-breaker component.
    #[must_use]
    pub const fn build_sequence(self) -> u64 {
        self.build_sequence
    }

    /// Evaluates `self` against `floor` under `policy` (`IC-02`).
    #[must_use]
    pub fn satisfies_floor(
        self,
        floor: ArtifactReleaseVersion,
        policy: DowngradeComparisonPolicy,
    ) -> bool {
        match policy {
            DowngradeComparisonPolicy::AllowSameVersionReinstall => self >= floor,
            DowngradeComparisonPolicy::RequireStrictUpgrade => self > floor,
        }
    }
}

impl TrustedSignerKeyId {
    /// Validates a non-zero `64`-byte key commitment and constructs [`TrustedSignerKeyId`].
    pub fn try_new(params: TrustedSignerKeyIdConstructorParams) -> TrustedSignerKeyIdReturn {
        if params.key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ArtifactVerifierDeclarationError::ZeroTrustedSignerKeyCommitment);
        }
        Ok(Self {
            scheme_id: params.scheme_id,
            key_commitment: params.key_commitment,
        })
    }

    /// Closed signature scheme owning this signer key commitment.
    #[must_use]
    pub const fn scheme_id(&self) -> SignatureSchemeId {
        self.scheme_id
    }

    /// Non-zero `64`-byte signer key commitment bytes.
    #[must_use]
    pub const fn key_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.key_commitment
    }
}

impl SignerKeyTrustRule {
    /// Validates nonzero lifecycle timestamps and monotonic retirement windows and constructs [`SignerKeyTrustRule`].
    pub fn try_new(params: SignerKeyTrustRuleConstructorParams) -> SignerKeyTrustRuleReturn {
        match params.spec {
            SignerKeyTrustRuleSpec::Active {
                valid_from_unix_millis,
            } => {
                if valid_from_unix_millis == 0 {
                    return Err(ArtifactVerifierDeclarationError::ZeroKeyValidityTimestamp);
                }
            }
            SignerKeyTrustRuleSpec::RetiredHistorical {
                valid_from_unix_millis,
                retired_at_unix_millis,
            } => {
                if valid_from_unix_millis == 0 || retired_at_unix_millis == 0 {
                    return Err(ArtifactVerifierDeclarationError::ZeroKeyValidityTimestamp);
                }
                if retired_at_unix_millis < valid_from_unix_millis {
                    return Err(
                        ArtifactVerifierDeclarationError::KeyRetirementPrecedesValidity {
                            valid_from_unix_millis,
                            retired_at_unix_millis,
                        },
                    );
                }
            }
            SignerKeyTrustRuleSpec::Revoked {
                revoked_at_unix_millis,
            } => {
                if revoked_at_unix_millis == 0 {
                    return Err(ArtifactVerifierDeclarationError::ZeroKeyValidityTimestamp);
                }
            }
        }
        Ok(Self { spec: params.spec })
    }

    /// Validated [`SignerKeyTrustRuleSpec`] held by this rule.
    #[must_use]
    pub const fn spec(&self) -> SignerKeyTrustRuleSpec {
        self.spec
    }

    /// Projects the closed [`SigningKeyLifecycleState`] of this trust rule.
    #[must_use]
    pub const fn lifecycle_state(&self) -> SigningKeyLifecycleState {
        match self.spec {
            SignerKeyTrustRuleSpec::Active { .. } => SigningKeyLifecycleState::Active,
            SignerKeyTrustRuleSpec::RetiredHistorical { .. } => {
                SigningKeyLifecycleState::RetiredHistorical
            }
            SignerKeyTrustRuleSpec::Revoked { .. } => SigningKeyLifecycleState::Revoked,
        }
    }

    /// Evaluates a candidate signing timestamp against this key's lifecycle window (`XA-08`).
    #[must_use]
    pub const fn evaluate_signing_time(
        &self,
        signed_at_unix_millis: u64,
    ) -> SignerTimestampDecision {
        if signed_at_unix_millis == 0 {
            return SignerTimestampDecision::ZeroSigningTimestamp;
        }
        match self.spec {
            SignerKeyTrustRuleSpec::Active {
                valid_from_unix_millis,
            } => {
                if signed_at_unix_millis < valid_from_unix_millis {
                    SignerTimestampDecision::PrecedesKeyValidity
                } else {
                    SignerTimestampDecision::ActiveWindowAdmitted
                }
            }
            SignerKeyTrustRuleSpec::RetiredHistorical {
                valid_from_unix_millis,
                retired_at_unix_millis,
            } => {
                if signed_at_unix_millis < valid_from_unix_millis {
                    SignerTimestampDecision::PrecedesKeyValidity
                } else if signed_at_unix_millis > retired_at_unix_millis {
                    SignerTimestampDecision::ExceedsKeyRetirement
                } else {
                    SignerTimestampDecision::HistoricalWindowAdmitted
                }
            }
            SignerKeyTrustRuleSpec::Revoked { .. } => SignerTimestampDecision::SignerRevoked,
        }
    }
}

impl ArtifactVerifierExecutionContext {
    /// Narrows `params.idempotency_key` into an [`ExecutionStageIdempotencyKey`], refusing `SagaRun`-scoped keys.
    pub fn try_new(
        params: ArtifactVerifierExecutionContextConstructorParams,
    ) -> ArtifactVerifierExecutionContextReturn {
        match params.idempotency_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::SagaRun(_) => {
                Err(ArtifactVerifierDeclarationError::SagaRunScopeKeyRefused)
            }
            StageIdempotencyKeyNarrowing::Execution(execution_key) => Ok(Self {
                execution_key,
                input_fingerprint: params.input_fingerprint,
            }),
        }
    }

    /// Infallibly wraps an already-narrowed [`ExecutionStageIdempotencyKey`] and [`InputFingerprint`].
    #[must_use]
    pub const fn from_execution_key(params: ValidatedArtifactExecutionContextParams) -> Self {
        Self {
            execution_key: params.execution_key,
            input_fingerprint: params.input_fingerprint,
        }
    }

    /// Narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`].
    #[must_use]
    pub const fn execution_idempotency_key(&self) -> ExecutionStageIdempotencyKey {
        self.execution_key
    }

    /// Widened [`StageIdempotencyKey`] view of [`Self::execution_idempotency_key`].
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> StageIdempotencyKey {
        self.execution_key.into_stage_idempotency_key()
    }

    /// Deterministic stage [`InputFingerprint`].
    #[must_use]
    pub const fn input_fingerprint(&self) -> InputFingerprint {
        self.input_fingerprint
    }
}

impl VerifiedAttestationSlotInheritance {
    /// Canonical slot-inheritance mapping binding `(SignedBundle, ProvenanceBundle, SignerKeyCommitment, CompatibilitySuite)`.
    #[must_use]
    pub const fn canonical() -> Self {
        Self {
            bundle_geometry_and_digest_slot: ArtifactVerifierInputSlot::SignedBundle,
            provenance_timestamp_slot: ArtifactVerifierInputSlot::ProvenanceBundle,
            signer_commitment_slot: ArtifactVerifierInputSlot::SignerKeyCommitment,
            compatibility_suite_slot: ArtifactVerifierInputSlot::CompatibilitySuite,
        }
    }
}
