//! Additive-versioned, strictly data-only `V1` encoding and decoding for [`CasObservedFactFrame`] in [`super`].

use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
};

use crate::declaration::{CasOperationKind, CasReadOnlyOperationKind};
use crate::error::CasIrreversibleOperationTarget;

use super::interface::{
    CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1, CasEncodedObservedFactBytes, CasObservedFactFrame,
    CasObservedFactFrameConstructorParams, CasObservedFactFrameTryNewReturn,
    CasReconcileOutcomeCodecError, CasReconcileOutcomeEncodingVersion,
    CasRootTargetedOperationKind, CasValidObservedFactParams,
    MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES,
};

impl CasObservedFactFrame {
    /// Constructs a data-only [`CasObservedFactFrame`] infallibly from validated [`CasValidObservedFactParams`] with zero runtime checks.
    #[must_use]
    pub const fn from_valid(params: CasValidObservedFactParams) -> Self {
        match params {
            CasValidObservedFactParams::RootTargeted {
                operation,
                target_root,
            } => Self {
                operation: operation.into_irreversible_target(),
                target_root,
            },
            CasValidObservedFactParams::EnforceQuotaEviction => Self {
                operation: CasIrreversibleOperationTarget::EnforceQuotaEviction,
                target_root: None,
            },
        }
    }

    /// Validates and decodes persisted `3`- or `67`-byte `V1` observed-fact bytes fail-closed (`XA-03`, `PR-04`, `PR-05`).
    pub fn try_new(
        params: CasObservedFactFrameConstructorParams<'_>,
    ) -> CasObservedFactFrameTryNewReturn {
        let bytes = params.encoded_bytes;
        if bytes.is_empty() {
            return Err(CasReconcileOutcomeCodecError::EmptyOutcomeSlotPayload);
        }
        if bytes.len() > MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES {
            return Err(
                CasReconcileOutcomeCodecError::OutcomeSlotPayloadExceedsMaximum {
                    actual_bytes: bytes.len(),
                    max_bytes: MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES,
                },
            );
        }
        let version_byte = bytes[0];
        let _version = CasReconcileOutcomeEncodingVersion::try_from_wire_code(version_byte)
            .map_err(
                |_| CasReconcileOutcomeCodecError::UnsupportedOutcomeEncodingVersion {
                    unsupported_wire_code: version_byte,
                },
            )?;
        let op_code = *bytes
            .get(1)
            .ok_or(CasReconcileOutcomeCodecError::TruncatedOutcomeFrame)?;
        let op_kind = CasOperationKind::try_from_wire_code(op_code)
            .map_err(|err| CasReconcileOutcomeCodecError::Declaration(Box::new(err)))?;
        let root_op_or_evict = match op_kind {
            CasOperationKind::CommitArtifact => Some(CasRootTargetedOperationKind::CommitArtifact),
            CasOperationKind::FinalizeCommit => Some(CasRootTargetedOperationKind::FinalizeCommit),
            CasOperationKind::CompensateCommit => {
                Some(CasRootTargetedOperationKind::CompensateCommit)
            }
            CasOperationKind::PinProject => Some(CasRootTargetedOperationKind::PinProject),
            CasOperationKind::UnpinProject => Some(CasRootTargetedOperationKind::UnpinProject),
            CasOperationKind::EnforceQuotaEviction => None,
            CasOperationKind::ServeHit => {
                return Err(
                    CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                        operation: CasReadOnlyOperationKind::ServeHit,
                    },
                );
            }
            CasOperationKind::InspectCachePolicy => {
                return Err(
                    CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                        operation: CasReadOnlyOperationKind::InspectCachePolicy,
                    },
                );
            }
        };
        let flag_byte = *bytes
            .get(2)
            .ok_or(CasReconcileOutcomeCodecError::TruncatedOutcomeFrame)?;
        let has_target_root = match flag_byte {
            0 => false,
            1 => true,
            raw_byte => {
                return Err(CasReconcileOutcomeCodecError::InvalidBooleanFlag { raw_byte });
            }
        };
        let (frame, consumed) = match root_op_or_evict {
            None => {
                if has_target_root {
                    return Err(
                        CasReconcileOutcomeCodecError::UnexpectedTargetRootOnRootlessOperation,
                    );
                }
                (
                    Self::from_valid(CasValidObservedFactParams::EnforceQuotaEviction),
                    3_usize,
                )
            }
            Some(operation) => {
                if has_target_root {
                    let root_slice = bytes
                        .get(3..MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES)
                        .ok_or(CasReconcileOutcomeCodecError::TruncatedOutcomeFrame)?;
                    let mut root_buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
                    root_buf.copy_from_slice(root_slice);
                    let root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
                        bytes: root_buf,
                    })
                    .map_err(|err| {
                        CasReconcileOutcomeCodecError::MerkleCommitment(Box::new(err))
                    })?;
                    (
                        Self::from_valid(CasValidObservedFactParams::RootTargeted {
                            operation,
                            target_root: Some(root),
                        }),
                        MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES,
                    )
                } else {
                    (
                        Self::from_valid(CasValidObservedFactParams::RootTargeted {
                            operation,
                            target_root: None,
                        }),
                        3_usize,
                    )
                }
            }
        };
        let remaining_bytes = bytes.len().saturating_sub(consumed);
        if remaining_bytes > 0 {
            return Err(CasReconcileOutcomeCodecError::TrailingOutcomeBytes { remaining_bytes });
        }
        Ok(frame)
    }

    /// Returns the narrowed mutating [`CasIrreversibleOperationTarget`].
    #[must_use]
    pub const fn irreversible_target(self) -> CasIrreversibleOperationTarget {
        self.operation
    }

    /// Returns the widened mutating [`CasOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> CasOperationKind {
        self.operation.into_operation_kind()
    }

    /// Returns the optional verified `CT-MERKLE-512-4K-V1` target root.
    #[must_use]
    pub const fn target_root(self) -> Option<CtMerkle512Root> {
        self.target_root
    }

    /// Encodes objective target identity facts into `3` (rootless) or `67` (root-bearing) bytes reading zero error or secret bytes (`XA-03`).
    #[must_use]
    pub fn encode_fact_bytes(self) -> CasEncodedObservedFactBytes {
        let mut bytes = Vec::with_capacity(MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES);
        bytes.push(CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1);
        bytes.push(self.operation.into_operation_kind().wire_code());
        match self.target_root {
            None => bytes.push(0),
            Some(root) => {
                bytes.push(1);
                bytes.extend_from_slice(&root.to_bytes());
            }
        }
        bytes
    }
}
