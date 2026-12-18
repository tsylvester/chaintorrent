//! Stage-payload comparison and `KeyPayloadMismatch` witness implementations for [`super`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};

use super::interface::{
    ClassifiedStagePayload, IdempotencyNamespace, IdempotencyStoreDeclarationError,
    NamespacedStageKey, NamespacedStageKeyConstructorParams, ServiceDeduplicationIdentity,
    StagePayloadComparison, StagePayloadComparisonConstructorParams, StagePayloadComparisonReturn,
    StagePayloadFromStageKeyParams, StagePayloadMismatchWitness,
    StagePayloadMismatchWitnessConstructorParams, StagePayloadMismatchWitnessReturn,
};

impl StagePayloadComparison {
    /// Constructs a [`StagePayloadComparison`] infallibly from a validated [`NamespacedStageKey`].
    #[must_use]
    pub fn from_stage_key(params: StagePayloadFromStageKeyParams) -> Self {
        Self {
            stage_key: params.stage_key,
            recorded_fingerprint: params.recorded_fingerprint,
            presented_fingerprint: params.presented_fingerprint,
            recorded_deduplication: params.recorded_deduplication,
            presented_deduplication: params.presented_deduplication,
        }
    }

    /// Validates `(namespace, stage_key)` via [`NamespacedStageKey::try_new`].
    pub fn try_new(
        params: StagePayloadComparisonConstructorParams,
    ) -> StagePayloadComparisonReturn {
        let stage_key = NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
            namespace: params.namespace,
            stage_key: params.stage_key,
        })?;
        Ok(Self {
            stage_key,
            recorded_fingerprint: params.recorded_fingerprint,
            presented_fingerprint: params.presented_fingerprint,
            recorded_deduplication: params.recorded_deduplication,
            presented_deduplication: params.presented_deduplication,
        })
    }

    /// Borrows the validated [`NamespacedStageKey`].
    #[must_use]
    pub const fn namespaced_stage_key(&self) -> &NamespacedStageKey {
        &self.stage_key
    }

    /// Borrows the holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        self.stage_key.namespace()
    }

    /// Returns the stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key.stage_key()
    }

    /// Returns the recorded [`InputFingerprint`].
    #[must_use]
    pub const fn recorded_fingerprint(&self) -> InputFingerprint {
        self.recorded_fingerprint
    }

    /// Returns the presented [`InputFingerprint`].
    #[must_use]
    pub const fn presented_fingerprint(&self) -> InputFingerprint {
        self.presented_fingerprint
    }

    /// Borrows the recorded optional [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub const fn recorded_deduplication(&self) -> Option<&ServiceDeduplicationIdentity> {
        self.recorded_deduplication.as_ref()
    }

    /// Borrows the presented optional [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub const fn presented_deduplication(&self) -> Option<&ServiceDeduplicationIdentity> {
        self.presented_deduplication.as_ref()
    }
}

impl StagePayloadMismatchWitness {
    /// Partitions a [`StagePayloadComparison`] into `Matched` or `Mismatched` without re-validating key scopes.
    #[must_use]
    pub fn classify(comparison: StagePayloadComparison) -> ClassifiedStagePayload {
        if comparison.recorded_fingerprint == comparison.presented_fingerprint
            && comparison.recorded_deduplication == comparison.presented_deduplication
        {
            ClassifiedStagePayload::Matched {
                stage_key: Box::new(comparison.stage_key),
                input_fingerprint: comparison.recorded_fingerprint,
                deduplication_identity: comparison.recorded_deduplication.map(Box::new),
            }
        } else {
            ClassifiedStagePayload::Mismatched(Box::new(Self {
                stage_key: comparison.stage_key,
                recorded_fingerprint: comparison.recorded_fingerprint,
                presented_fingerprint: comparison.presented_fingerprint,
                recorded_deduplication: comparison.recorded_deduplication,
                presented_deduplication: comparison.presented_deduplication,
            }))
        }
    }

    /// Validates payload divergence, refusing identical `(fingerprint, deduplication)` pairs with `IdenticalKeyPayloadNotMismatched`.
    pub fn try_new(
        params: StagePayloadMismatchWitnessConstructorParams,
    ) -> StagePayloadMismatchWitnessReturn {
        if params.recorded_fingerprint == params.presented_fingerprint
            && params.recorded_deduplication == params.presented_deduplication
        {
            return Err(IdempotencyStoreDeclarationError::IdenticalKeyPayloadNotMismatched);
        }
        Ok(Self {
            stage_key: params.stage_key,
            recorded_fingerprint: params.recorded_fingerprint,
            presented_fingerprint: params.presented_fingerprint,
            recorded_deduplication: params.recorded_deduplication,
            presented_deduplication: params.presented_deduplication,
        })
    }

    /// Borrows the validated [`NamespacedStageKey`].
    #[must_use]
    pub const fn namespaced_stage_key(&self) -> &NamespacedStageKey {
        &self.stage_key
    }

    /// Borrows the holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        self.stage_key.namespace()
    }

    /// Returns the stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key.stage_key()
    }

    /// Returns the recorded [`InputFingerprint`].
    #[must_use]
    pub const fn recorded_fingerprint(&self) -> InputFingerprint {
        self.recorded_fingerprint
    }

    /// Returns the presented [`InputFingerprint`].
    #[must_use]
    pub const fn presented_fingerprint(&self) -> InputFingerprint {
        self.presented_fingerprint
    }

    /// Borrows the recorded optional [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub const fn recorded_deduplication(&self) -> Option<&ServiceDeduplicationIdentity> {
        self.recorded_deduplication.as_ref()
    }

    /// Borrows the presented optional [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub const fn presented_deduplication(&self) -> Option<&ServiceDeduplicationIdentity> {
        self.presented_deduplication.as_ref()
    }

    /// Reports whether `recorded_fingerprint` and `presented_fingerprint` differ.
    #[must_use]
    pub fn fingerprints_differ(&self) -> bool {
        self.recorded_fingerprint != self.presented_fingerprint
    }

    /// Reports whether `recorded_deduplication` and `presented_deduplication` differ.
    #[must_use]
    pub fn deduplication_identities_differ(&self) -> bool {
        self.recorded_deduplication != self.presented_deduplication
    }

    /// Consumes this witness into owned [`StagePayloadMismatchWitnessConstructorParams`].
    #[must_use]
    pub fn into_parts(self) -> StagePayloadMismatchWitnessConstructorParams {
        StagePayloadMismatchWitnessConstructorParams {
            stage_key: self.stage_key,
            recorded_fingerprint: self.recorded_fingerprint,
            presented_fingerprint: self.presented_fingerprint,
            recorded_deduplication: self.recorded_deduplication,
            presented_deduplication: self.presented_deduplication,
        }
    }
}
