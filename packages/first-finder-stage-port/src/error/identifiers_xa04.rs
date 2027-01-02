//! Closed `XA-04` [`FirstFinderFailedCapability`] and [`FirstFinderRecoveryAction`] tables, canonical spellings, wire-code admissions, and secret-free safe recovery guidance for [`super`].

use super::interface_identifiers::{
    FirstFinderFailedCapability, FirstFinderFailedCapabilityAdmissionReturn,
    FirstFinderRecoveryAction, FirstFinderRecoveryActionAdmissionReturn,
    FirstFinderStageErrorDomain,
};
use super::interface_refusal::FirstFinderStageErrorValidationError;

impl FirstFinderFailedCapability {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=10_u8`).
    pub const ALL: [Self; 10] = [
        Self::StageAdmission,
        Self::UpstreamIngest,
        Self::ForegroundCasCommit,
        Self::DurableJobCustody,
        Self::EntropyAndKeyGeneration,
        Self::PayloadEncryptionAndSidecar,
        Self::EscrowRaceRegistration,
        Self::EscrowKeyCustody,
        Self::SeedingAndSelfGrant,
        Self::DependencyClosureBootstrap,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StageAdmission => "stage_admission",
            Self::UpstreamIngest => "upstream_ingest",
            Self::ForegroundCasCommit => "foreground_cas_commit",
            Self::DurableJobCustody => "durable_job_custody",
            Self::EntropyAndKeyGeneration => "entropy_and_key_generation",
            Self::PayloadEncryptionAndSidecar => "payload_encryption_and_sidecar",
            Self::EscrowRaceRegistration => "escrow_race_registration",
            Self::EscrowKeyCustody => "escrow_key_custody",
            Self::SeedingAndSelfGrant => "seeding_and_self_grant",
            Self::DependencyClosureBootstrap => "dependency_closure_bootstrap",
        }
    }

    /// Admits a canonical boundary text spelling or returns [`FirstFinderStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> FirstFinderFailedCapabilityAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            FirstFinderStageErrorValidationError::UnknownIdentifierName {
                domain: FirstFinderStageErrorDomain::FailedCapability,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StageAdmission => 1_u8,
            Self::UpstreamIngest => 2_u8,
            Self::ForegroundCasCommit => 3_u8,
            Self::DurableJobCustody => 4_u8,
            Self::EntropyAndKeyGeneration => 5_u8,
            Self::PayloadEncryptionAndSidecar => 6_u8,
            Self::EscrowRaceRegistration => 7_u8,
            Self::EscrowKeyCustody => 8_u8,
            Self::SeedingAndSelfGrant => 9_u8,
            Self::DependencyClosureBootstrap => 10_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code or returns [`FirstFinderStageErrorValidationError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderFailedCapabilityAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::StageAdmission),
            2_u8 => Ok(Self::UpstreamIngest),
            3_u8 => Ok(Self::ForegroundCasCommit),
            4_u8 => Ok(Self::DurableJobCustody),
            5_u8 => Ok(Self::EntropyAndKeyGeneration),
            6_u8 => Ok(Self::PayloadEncryptionAndSidecar),
            7_u8 => Ok(Self::EscrowRaceRegistration),
            8_u8 => Ok(Self::EscrowKeyCustody),
            9_u8 => Ok(Self::SeedingAndSelfGrant),
            10_u8 => Ok(Self::DependencyClosureBootstrap),
            _ => Err(FirstFinderStageErrorValidationError::UnknownWireCode {
                domain: FirstFinderStageErrorDomain::FailedCapability,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderFailedCapability {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: &str) -> FirstFinderFailedCapabilityAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderFailedCapability {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: u8) -> FirstFinderFailedCapabilityAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderRecoveryAction {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=9_u8`).
    pub const ALL: [Self; 9] = [
        Self::RetryWithFreshInputs,
        Self::ReconcileUnderExistingKey,
        Self::WaitForActiveLeaseOrInspectStore,
        Self::InspectSettledOutcomeRecord,
        Self::ZeroizeLoserAndResolveCanonicalWinner,
        Self::RestoreCustodyOrVerifyAuthorizedGrant,
        Self::VerifyUpstreamAndRetryIngest,
        Self::CorrectPlanOrFormDeclaration,
        Self::DoNotReclaimConsumedOutput,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RetryWithFreshInputs => "retry_with_fresh_inputs",
            Self::ReconcileUnderExistingKey => "reconcile_under_existing_key",
            Self::WaitForActiveLeaseOrInspectStore => "wait_for_active_lease_or_inspect_store",
            Self::InspectSettledOutcomeRecord => "inspect_settled_outcome_record",
            Self::ZeroizeLoserAndResolveCanonicalWinner => {
                "zeroize_loser_and_resolve_canonical_winner"
            }
            Self::RestoreCustodyOrVerifyAuthorizedGrant => {
                "restore_custody_or_verify_authorized_grant"
            }
            Self::VerifyUpstreamAndRetryIngest => "verify_upstream_and_retry_ingest",
            Self::CorrectPlanOrFormDeclaration => "correct_plan_or_form_declaration",
            Self::DoNotReclaimConsumedOutput => "do_not_reclaim_consumed_output",
        }
    }

    /// Admits a canonical boundary text spelling or returns [`FirstFinderStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> FirstFinderRecoveryActionAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            FirstFinderStageErrorValidationError::UnknownIdentifierName {
                domain: FirstFinderStageErrorDomain::RecoveryAction,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RetryWithFreshInputs => 1_u8,
            Self::ReconcileUnderExistingKey => 2_u8,
            Self::WaitForActiveLeaseOrInspectStore => 3_u8,
            Self::InspectSettledOutcomeRecord => 4_u8,
            Self::ZeroizeLoserAndResolveCanonicalWinner => 5_u8,
            Self::RestoreCustodyOrVerifyAuthorizedGrant => 6_u8,
            Self::VerifyUpstreamAndRetryIngest => 7_u8,
            Self::CorrectPlanOrFormDeclaration => 8_u8,
            Self::DoNotReclaimConsumedOutput => 9_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code or returns [`FirstFinderStageErrorValidationError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderRecoveryActionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::RetryWithFreshInputs),
            2_u8 => Ok(Self::ReconcileUnderExistingKey),
            3_u8 => Ok(Self::WaitForActiveLeaseOrInspectStore),
            4_u8 => Ok(Self::InspectSettledOutcomeRecord),
            5_u8 => Ok(Self::ZeroizeLoserAndResolveCanonicalWinner),
            6_u8 => Ok(Self::RestoreCustodyOrVerifyAuthorizedGrant),
            7_u8 => Ok(Self::VerifyUpstreamAndRetryIngest),
            8_u8 => Ok(Self::CorrectPlanOrFormDeclaration),
            9_u8 => Ok(Self::DoNotReclaimConsumedOutput),
            _ => Err(FirstFinderStageErrorValidationError::UnknownWireCode {
                domain: FirstFinderStageErrorDomain::RecoveryAction,
                wire_code,
            }),
        }
    }

    /// Returns a non-empty, secret-free `XA-04` safe recovery instruction naming zero insecure bypasses.
    #[must_use]
    pub const fn guidance_message(self) -> &'static str {
        match self {
            Self::RetryWithFreshInputs => {
                "Retry the pre-effect First Finder operation using recovered or freshly generated CSPRNG single-use inputs."
            }
            Self::ReconcileUnderExistingKey => {
                "Run lease-fenced reconciliation under the existing durable idempotency key after confirming lease expiry."
            }
            Self::WaitForActiveLeaseOrInspectStore => {
                "Wait for the active lease holder to finish or inspect the durable idempotency store record before retrying."
            }
            Self::InspectSettledOutcomeRecord => {
                "Inspect the recorded data-only settlement outcome in durable custody rather than re-submitting single-use inputs."
            }
            Self::ZeroizeLoserAndResolveCanonicalWinner => {
                "Zeroize local race-loser artifacts and resolve the canonical winning deployment registered on chain."
            }
            Self::RestoreCustodyOrVerifyAuthorizedGrant => {
                "Restore protected escrow custody availability or verify the authorized claimant handover grant before retrying."
            }
            Self::VerifyUpstreamAndRetryIngest => {
                "Verify upstream Content Object integrity and attestation policy, then retry verified streaming ingest."
            }
            Self::CorrectPlanOrFormDeclaration => {
                "Correct the plan parameters, member selection, or declared slot form descriptors before invoking the stage."
            }
            Self::DoNotReclaimConsumedOutput => {
                "Do not reclaim a settled single-use output slot that was already delivered once; read the caller's retained state."
            }
        }
    }
}

impl TryFrom<&str> for FirstFinderRecoveryAction {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: &str) -> FirstFinderRecoveryActionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderRecoveryAction {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: u8) -> FirstFinderRecoveryActionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
