//! Validated `SettlementReference`, `AttemptContext`, `QuorumViewPolicy`, `PendingSettlementBackoffBounds`, `HardZeroizationPolicy`, `ConsumptionStageExecutionContext`, and `UnverifiedAbsentPlaintextSlice` implementations for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, EntitlementIdFormDescriptor, IntervalIndex, ParameterSetDigest,
    PrincipalId, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::key_commitment::HandshakeKeyCommitment;
use protocol_products::merkle_commitment::{MAX_VERIFIED_SLICE_BYTES, MerkleRoot};
use protocol_products::piece_geometry::GroupIndex;

use super::interface::{
    AttemptContext, AttemptContextConstructorParams, AttemptContextFormSummary,
    AttemptContextReturn, ConsumptionDeclarationError, ConsumptionStageExecutionContext,
    ConsumptionStageExecutionContextParams, HardZeroizationPolicy,
    HardZeroizationPolicyConstructorParams, HardZeroizationPolicyReturn, IntervalTransitionParams,
    IntervalZeroizationAction, MAX_BACKOFF_CEILING_DELAY_MILLIS, MAX_BACKOFF_INITIAL_DELAY_MILLIS,
    MAX_JITTER_BASIS_POINTS, MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS,
    MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS, MAX_QUORUM_CONFIGURED_NODES,
    MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS, MIN_BACKOFF_DELAY_MILLIS, MIN_JITTER_BASIS_POINTS,
    MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, MIN_QUORUM_CONFIGURED_NODES,
    MIN_QUORUM_REQUIRED_AGREEMENTS, MIN_SETTLEMENT_REFERENCE_ORDINAL,
    PendingSettlementBackoffBounds, PendingSettlementBackoffParams, PendingSettlementBackoffReturn,
    QuorumAgreementOutcome, QuorumNodeTallyParams, QuorumTallyEvaluationReturn, QuorumViewPolicy,
    QuorumViewPolicyConstructorParams, QuorumViewPolicyReturn, RetryDelayCeilingReturn,
    SETTLEMENT_REFERENCE_DIGEST_BYTES, SettlementReference, SettlementReferenceConstructorParams,
    SettlementReferenceReturn, UnverifiedAbsentPlaintextSlice,
    UnverifiedAbsentPlaintextSliceConstructorParams, UnverifiedAbsentPlaintextSliceReturn,
};

impl SettlementReference {
    /// Validates non-zero ordinal (`>= 1`) and non-zero `64`-byte opaque digest (`XA-06`).
    pub fn try_new(params: SettlementReferenceConstructorParams) -> SettlementReferenceReturn {
        if params.ordinal < MIN_SETTLEMENT_REFERENCE_ORDINAL {
            return Err(ConsumptionDeclarationError::ZeroSettlementReferenceOrdinal);
        }
        if params.opaque_digest == [0_u8; SETTLEMENT_REFERENCE_DIGEST_BYTES] {
            return Err(ConsumptionDeclarationError::AllZeroSettlementReferenceDigest);
        }
        Ok(Self {
            ordinal: params.ordinal,
            opaque_digest: params.opaque_digest,
        })
    }

    /// Returns the monotonic non-zero settlement reference ordinal.
    #[must_use]
    pub const fn ordinal(&self) -> u64 {
        self.ordinal
    }

    /// Returns the opaque `64`-byte settlement reference digest.
    #[must_use]
    pub const fn opaque_digest(&self) -> &[u8; SETTLEMENT_REFERENCE_DIGEST_BYTES] {
        &self.opaque_digest
    }
}

impl AttemptContext {
    /// Validates principal/entitlement form alignment and `holder_identity != entitlement_contract` (`EC-03`, `EC-04`, `EC-05`, `XA-06`).
    pub fn try_new(params: AttemptContextConstructorParams) -> AttemptContextReturn {
        let contract_form = params.entitlement_contract.form_descriptor();
        let holder_form = params.holder_identity.form_descriptor();
        if holder_form != contract_form {
            return Err(ConsumptionDeclarationError::PrincipalFormMismatch {
                expected_form: contract_form,
                actual_form: holder_form,
            });
        }
        let expected_entitlement_form = match contract_form {
            PrincipalIdFormDescriptor::EvmBytes20 => EntitlementIdFormDescriptor::EvmUint256,
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                EntitlementIdFormDescriptor::ProtocolBytes64
            }
        };
        let actual_entitlement_form = params.entitlement_id.form_descriptor();
        if actual_entitlement_form != expected_entitlement_form {
            return Err(ConsumptionDeclarationError::EntitlementFormMismatch {
                expected_form: expected_entitlement_form,
                actual_form: actual_entitlement_form,
            });
        }
        if params.holder_identity == params.entitlement_contract {
            return Err(ConsumptionDeclarationError::HolderIdentityEqualsEntitlementContract);
        }
        Ok(Self {
            asset_root: params.asset_root,
            deployment_id: params.deployment_id,
            parameter_set_digest: params.parameter_set_digest,
            group_index: params.group_index,
            entitlement_contract: params.entitlement_contract,
            entitlement_id: params.entitlement_id,
            holder_identity: params.holder_identity,
            bound_handshake_key: params.bound_handshake_key,
            device_key_commitment: params.device_key_commitment,
            interval_index: params.interval_index,
            declared_tier: params.declared_tier,
            settlement_reference: params.settlement_reference,
        })
    }

    /// Returns the authenticated asset root.
    #[must_use]
    pub const fn asset_root(&self) -> MerkleRoot {
        self.asset_root
    }

    /// Returns the deployment identifier.
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    /// Returns the active parameter-set digest.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }

    /// Returns the target piece-group index.
    #[must_use]
    pub const fn group_index(&self) -> GroupIndex {
        self.group_index
    }

    /// Returns the entitlement contract principal.
    #[must_use]
    pub const fn entitlement_contract(&self) -> &PrincipalId {
        &self.entitlement_contract
    }

    /// Returns the entitlement identifier.
    #[must_use]
    pub const fn entitlement_id(&self) -> &EntitlementId {
        &self.entitlement_id
    }

    /// Returns the consuming holder identity principal.
    #[must_use]
    pub const fn holder_identity(&self) -> &PrincipalId {
        &self.holder_identity
    }

    /// Returns the bound handshake-key commitment.
    #[must_use]
    pub const fn bound_handshake_key(&self) -> &HandshakeKeyCommitment {
        &self.bound_handshake_key
    }

    /// Returns the device-key commitment.
    #[must_use]
    pub const fn device_key_commitment(&self) -> &HandshakeKeyCommitment {
        &self.device_key_commitment
    }

    /// Returns the active entitlement interval index.
    #[must_use]
    pub const fn interval_index(&self) -> &IntervalIndex {
        &self.interval_index
    }

    /// Returns the declared minimum settlement tier.
    #[must_use]
    pub const fn declared_tier(&self) -> SettlementTierIdentifier {
        self.declared_tier
    }

    /// Returns the opaque common settlement reference.
    #[must_use]
    pub const fn settlement_reference(&self) -> SettlementReference {
        self.settlement_reference
    }

    /// Projects closed form descriptors alone without exposing runtime payload bytes.
    #[must_use]
    pub const fn form_summary(&self) -> AttemptContextFormSummary {
        AttemptContextFormSummary {
            asset_root_scheme: self.asset_root.scheme_id(),
            deployment_id_form: self.deployment_id.form_descriptor(),
            parameter_set_digest_form: self.parameter_set_digest.form_descriptor(),
            entitlement_contract_form: self.entitlement_contract.form_descriptor(),
            entitlement_id_form: self.entitlement_id.form_descriptor(),
            holder_identity_form: self.holder_identity.form_descriptor(),
            bound_handshake_key_form: self.bound_handshake_key.form_descriptor(),
            device_key_commitment_form: self.device_key_commitment.form_descriptor(),
            interval_index_form: self.interval_index.form_descriptor(),
            declared_tier: self.declared_tier,
        }
    }
}

impl QuorumViewPolicy {
    /// Validates configured node count (`3..=64`), required agreement threshold (`2..=configured_node_count`), and `τ_soft`/`τ_wallet` windows (`1..=86_400`, `XA-06`, `EC-04`).
    pub fn try_new(params: QuorumViewPolicyConstructorParams) -> QuorumViewPolicyReturn {
        if params.configured_node_count < MIN_QUORUM_CONFIGURED_NODES
            || params.configured_node_count > MAX_QUORUM_CONFIGURED_NODES
        {
            return Err(ConsumptionDeclarationError::QuorumNodeCountOutOfBounds {
                actual_nodes: params.configured_node_count,
                min_nodes: MIN_QUORUM_CONFIGURED_NODES,
                max_nodes: MAX_QUORUM_CONFIGURED_NODES,
            });
        }
        if params.required_agreement_count < MIN_QUORUM_REQUIRED_AGREEMENTS
            || params.required_agreement_count > params.configured_node_count
        {
            return Err(
                ConsumptionDeclarationError::QuorumAgreementCountOutOfBounds {
                    actual_agreements: params.required_agreement_count,
                    min_agreements: MIN_QUORUM_REQUIRED_AGREEMENTS,
                    configured_nodes: params.configured_node_count,
                },
            );
        }
        if params.tau_soft_seconds < MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS
            || params.tau_soft_seconds > MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS
        {
            return Err(ConsumptionDeclarationError::FreshnessWindowOutOfBounds {
                window_seconds: params.tau_soft_seconds,
                min_seconds: MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
                max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
            });
        }
        if params.tau_wallet_seconds < MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS
            || params.tau_wallet_seconds > MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS
        {
            return Err(ConsumptionDeclarationError::FreshnessWindowOutOfBounds {
                window_seconds: params.tau_wallet_seconds,
                min_seconds: MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
                max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
            });
        }
        Ok(Self {
            configured_node_count: params.configured_node_count,
            required_agreement_count: params.required_agreement_count,
            tau_soft_seconds: params.tau_soft_seconds,
            tau_wallet_seconds: params.tau_wallet_seconds,
            require_chain_pq_proofs: params.require_chain_pq_proofs,
        })
    }

    /// Returns the configured quorum node count.
    #[must_use]
    pub const fn configured_node_count(&self) -> u8 {
        self.configured_node_count
    }

    /// Returns the required agreeing node count.
    #[must_use]
    pub const fn required_agreement_count(&self) -> u8 {
        self.required_agreement_count
    }

    /// Returns the maximum `τ_soft` state-view freshness window in seconds.
    #[must_use]
    pub const fn tau_soft_seconds(&self) -> u32 {
        self.tau_soft_seconds
    }

    /// Returns the maximum `τ_wallet` device-assertion freshness window in seconds.
    #[must_use]
    pub const fn tau_wallet_seconds(&self) -> u32 {
        self.tau_wallet_seconds
    }

    /// Returns whether `Chain_PQ` `ct_getProof` and `receipts_root_64B` proofs are required.
    #[must_use]
    pub const fn require_chain_pq_proofs(&self) -> bool {
        self.require_chain_pq_proofs
    }

    /// Evaluates per-attempt quorum node tallies under the `XA-06` 2-of-3 fail-closed decision table using checked integer arithmetic.
    pub fn evaluate_node_tallies(
        &self,
        params: QuorumNodeTallyParams,
    ) -> QuorumTallyEvaluationReturn {
        let total_reported_nodes = u16::from(params.agreeing_nodes)
            .checked_add(u16::from(params.divergent_nodes))
            .and_then(|sum| sum.checked_add(u16::from(params.stale_or_unreachable_nodes)))
            .ok_or(ConsumptionDeclarationError::ArithmeticOverflow)?;
        if total_reported_nodes > u16::from(self.configured_node_count) {
            return Err(
                ConsumptionDeclarationError::QuorumTallyExceedsConfiguredNodes {
                    total_reported_nodes,
                    configured_nodes: self.configured_node_count,
                },
            );
        }
        if params.divergent_nodes > 0_u8 {
            return Ok(QuorumAgreementOutcome::DivergentStateAtCommonReference);
        }
        if self.require_chain_pq_proofs && !params.chain_pq_proofs_valid {
            return Ok(QuorumAgreementOutcome::InvalidChainPqProof);
        }
        if params.view_age_seconds > self.tau_soft_seconds {
            return Ok(QuorumAgreementOutcome::StaleViewExceedsTauSoft);
        }
        if params.agreeing_nodes < self.required_agreement_count {
            return Ok(QuorumAgreementOutcome::InsufficientFreshReachableNodes);
        }
        Ok(QuorumAgreementOutcome::QuorumAgreed)
    }
}

impl PendingSettlementBackoffBounds {
    /// Validates bounded retry attempts (`1..=64`), delay/deadline ordering and ceilings, and non-zero jitter (`1..=10_000`, `EC-05`, `XA-10`).
    pub fn try_new(params: PendingSettlementBackoffParams) -> PendingSettlementBackoffReturn {
        if params.max_attempts < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS
            || params.max_attempts > MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS
        {
            return Err(ConsumptionDeclarationError::RetryAttemptBoundOutOfBounds {
                actual_attempts: params.max_attempts,
                min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                max_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
            });
        }
        let delays_valid = params.initial_delay_millis >= MIN_BACKOFF_DELAY_MILLIS
            && params.initial_delay_millis <= MAX_BACKOFF_INITIAL_DELAY_MILLIS
            && params.max_delay_millis >= params.initial_delay_millis
            && params.max_delay_millis <= MAX_BACKOFF_CEILING_DELAY_MILLIS
            && params.total_deadline_millis >= params.max_delay_millis
            && params.total_deadline_millis <= MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS;
        if !delays_valid {
            return Err(ConsumptionDeclarationError::BackoffDelayBoundsInvalid {
                initial_delay_millis: params.initial_delay_millis,
                max_delay_millis: params.max_delay_millis,
                total_deadline_millis: params.total_deadline_millis,
            });
        }
        if params.jitter_basis_points < MIN_JITTER_BASIS_POINTS
            || params.jitter_basis_points > MAX_JITTER_BASIS_POINTS
        {
            return Err(ConsumptionDeclarationError::JitterBasisPointsOutOfBounds {
                actual_basis_points: params.jitter_basis_points,
            });
        }
        Ok(Self {
            max_attempts: params.max_attempts,
            initial_delay_millis: params.initial_delay_millis,
            max_delay_millis: params.max_delay_millis,
            total_deadline_millis: params.total_deadline_millis,
            jitter_basis_points: params.jitter_basis_points,
        })
    }

    /// Returns the maximum bounded retry attempt count.
    #[must_use]
    pub const fn max_attempts(&self) -> u16 {
        self.max_attempts
    }

    /// Returns the initial retry delay in milliseconds.
    #[must_use]
    pub const fn initial_delay_millis(&self) -> u64 {
        self.initial_delay_millis
    }

    /// Returns the per-retry maximum delay ceiling in milliseconds.
    #[must_use]
    pub const fn max_delay_millis(&self) -> u64 {
        self.max_delay_millis
    }

    /// Returns the total `PENDING_SETTLEMENT` retry deadline in milliseconds.
    #[must_use]
    pub const fn total_deadline_millis(&self) -> u64 {
        self.total_deadline_millis
    }

    /// Returns the non-zero jitter in basis points.
    #[must_use]
    pub const fn jitter_basis_points(&self) -> u16 {
        self.jitter_basis_points
    }

    /// Computes the checked exponential retry delay ceiling for zero-based `attempt_index`, clamping at `max_delay_millis` and refusing `attempt_index >= max_attempts` (`XA-10`).
    pub fn compute_retry_delay_ceiling_millis(
        &self,
        attempt_index: u16,
    ) -> RetryDelayCeilingReturn {
        if attempt_index >= self.max_attempts {
            return Err(ConsumptionDeclarationError::RetryBudgetExhausted {
                attempt_index,
                max_attempts: self.max_attempts,
            });
        }
        let exponential = 1_u64
            .checked_shl(u32::from(attempt_index))
            .and_then(|factor| self.initial_delay_millis.checked_mul(factor));
        match exponential {
            Some(delay) if delay < self.max_delay_millis => Ok(delay),
            Some(_) | None => Ok(self.max_delay_millis),
        }
    }
}

impl HardZeroizationPolicy {
    /// Validates `HARD`-tier destruction, `<= Hard` stop tier, persistent custody retention, revoked-device purge, and strictly `MemoryOnly` decrypt material kinds (`EC-04`, `EC-08`, `CR-07`).
    pub fn try_new(params: HardZeroizationPolicyConstructorParams) -> HardZeroizationPolicyReturn {
        if params.destroy_decrypt_material_tier != SettlementTierIdentifier::Hard {
            return Err(ConsumptionDeclarationError::ZeroizationTierMustBeHard {
                actual_tier: params.destroy_decrypt_material_tier,
            });
        }
        if params.stop_attempts_tier > SettlementTierIdentifier::Hard {
            return Err(ConsumptionDeclarationError::StopAttemptsTierExceedsHard {
                actual_tier: params.stop_attempts_tier,
            });
        }
        if !params.retain_persistent_custody_on_interval_end {
            return Err(ConsumptionDeclarationError::PersistentCustodyMustBeRetainedOnIntervalEnd);
        }
        if !params.purge_envelopes_on_device_revocation {
            return Err(ConsumptionDeclarationError::RevokedDevicePurgeMustBeEnabled);
        }
        let required = [
            SecretMaterialKind::DecryptedCredential,
            SecretMaterialKind::PieceGroupKey,
            SecretMaterialKind::CipherState,
            SecretMaterialKind::DerivedKeyMaterial,
        ];
        let has_all_required = required
            .iter()
            .all(|kind| params.memory_only_material_kinds.contains(kind));
        let all_memory_only = params
            .memory_only_material_kinds
            .iter()
            .all(|kind| kind.custody_class() == SecretCustodyClass::MemoryOnly);
        if !has_all_required || !all_memory_only {
            return Err(ConsumptionDeclarationError::MemoryOnlyMaterialSetInvalid);
        }
        Ok(Self {
            stop_attempts_tier: params.stop_attempts_tier,
            destroy_decrypt_material_tier: params.destroy_decrypt_material_tier,
            retain_persistent_custody_on_interval_end: params
                .retain_persistent_custody_on_interval_end,
            purge_envelopes_on_device_revocation: params.purge_envelopes_on_device_revocation,
            memory_only_material_kinds: params.memory_only_material_kinds,
        })
    }

    /// Returns the attempt-stop settlement tier (`<= Hard`).
    #[must_use]
    pub const fn stop_attempts_tier(&self) -> SettlementTierIdentifier {
        self.stop_attempts_tier
    }

    /// Returns the decrypt-material destruction settlement tier (`Hard`).
    #[must_use]
    pub const fn destroy_decrypt_material_tier(&self) -> SettlementTierIdentifier {
        self.destroy_decrypt_material_tier
    }

    /// Returns whether persistent custody is retained on normal interval end (`true`).
    #[must_use]
    pub const fn retain_persistent_custody_on_interval_end(&self) -> bool {
        self.retain_persistent_custody_on_interval_end
    }

    /// Returns whether local envelopes and envelope secrets are purged on device revocation (`true`).
    #[must_use]
    pub const fn purge_envelopes_on_device_revocation(&self) -> bool {
        self.purge_envelopes_on_device_revocation
    }

    /// Returns the validated set of strictly `MemoryOnly` decrypt material kinds.
    #[must_use]
    pub const fn memory_only_material_kinds(&self) -> &BTreeSet<SecretMaterialKind> {
        &self.memory_only_material_kinds
    }

    /// Evaluates the interval transition deterministically via [`IntervalZeroizationAction::resolve_for_transfer_tier`].
    #[must_use]
    pub const fn evaluate_transition(
        &self,
        params: IntervalTransitionParams,
    ) -> IntervalZeroizationAction {
        IntervalZeroizationAction::resolve_for_transfer_tier(
            params.observed_transfer_out_tier,
            self.stop_attempts_tier,
            params.device_status,
        )
    }
}

impl ConsumptionStageExecutionContext {
    /// Constructs a per-run correlation context infallibly from already-validated [`ExecutionStageIdempotencyKey`] and [`InputFingerprint`].
    #[must_use]
    pub const fn new(params: ConsumptionStageExecutionContextParams) -> Self {
        Self {
            run_key: params.run_key,
            input_fingerprint: params.input_fingerprint,
        }
    }

    /// Returns the per-run non-`SagaRun` execution-stage idempotency key.
    #[must_use]
    pub const fn run_key(&self) -> &ExecutionStageIdempotencyKey {
        &self.run_key
    }

    /// Returns the secret-safe `KMAC256` input fingerprint.
    #[must_use]
    pub const fn input_fingerprint(&self) -> &InputFingerprint {
        &self.input_fingerprint
    }
}

impl UnverifiedAbsentPlaintextSlice {
    /// Validates Option C1 `Absent`-mode plaintext slice bounds (`0`-byte root leaf or `1..=MAX_VERIFIED_SLICE_BYTES` within `total_byte_length`, `EC-07`).
    pub fn try_new(
        params: UnverifiedAbsentPlaintextSliceConstructorParams,
    ) -> UnverifiedAbsentPlaintextSliceReturn {
        let slice_byte_length = params.plaintext_bytes.len();
        let valid = if params.total_byte_length == 0_u64 {
            params.slice_start == 0_u64 && params.plaintext_bytes.is_empty()
        } else {
            let len_in_bounds =
                !params.plaintext_bytes.is_empty() && slice_byte_length <= MAX_VERIFIED_SLICE_BYTES;
            let end_in_bounds = u64::try_from(slice_byte_length)
                .ok()
                .and_then(|len_u64| params.slice_start.checked_add(len_u64))
                .is_some_and(|slice_end| slice_end <= params.total_byte_length);
            len_in_bounds && end_in_bounds
        };
        if !valid {
            return Err(
                ConsumptionDeclarationError::UnverifiedPlaintextSliceOutOfBounds {
                    total_byte_length: params.total_byte_length,
                    slice_start: params.slice_start,
                    slice_byte_length,
                },
            );
        }
        Ok(Self {
            total_byte_length: params.total_byte_length,
            slice_start: params.slice_start,
            plaintext_bytes: params.plaintext_bytes,
        })
    }

    /// Returns the total byte length of the decrypted object.
    #[must_use]
    pub const fn total_byte_length(&self) -> u64 {
        self.total_byte_length
    }

    /// Returns the zero-based starting byte offset of this slice.
    #[must_use]
    pub const fn slice_start(&self) -> u64 {
        self.slice_start
    }

    /// Borrows the decrypted `Absent`-mode plaintext bytes.
    #[must_use]
    pub fn plaintext_bytes(&self) -> &[u8] {
        self.plaintext_bytes.as_slice()
    }
}
