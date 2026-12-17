//! Fourteen infallible [`TransportError`] constructors over dedicated typed `*Params` structs for [`super`].

use super::interface::{
    TransportDisposition, TransportError, TransportErrorCause, TransportReceiptFormMismatch,
    TransportRefusalDetail,
};
use super::interface_narrowings_and_params::{
    TransportAlreadyClaimedOutputErrorParams, TransportDeclarationValidationRefusalParams,
    TransportHolderScopeRefusalParams, TransportInputEnvelopeFormRefusalParams,
    TransportInputSlotCapabilityRefusalParams, TransportKeyPayloadMismatchErrorParams,
    TransportLiveLeaseConflictErrorParams, TransportMemberSourceErrorParams,
    TransportOutputEnvelopeFormRefusalParams, TransportPieceMerkleVerificationRefusalParams,
    TransportReplayedFailureErrorParams, TransportResumableTransferInterruptedParams,
    TransportSlotRelationRefusalParams, TransportUnselectedIdentifierErrorParams,
};

impl TransportError {
    /// Wraps a uniquely owned thread-safe opaque adapter member error infallibly (`SW-01@v2`, `SW-06@v3`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-INFALLIBLE-MEMBER-SOURCE
    /// // Contract: TransportError::from_member_source wraps a uniquely owned thread-safe adapter error infallibly and preserves shared-reference downcasting via downcast_member_source_ref.
    /// // Arrange: a thread-safe std::io::Error wrapped in TransportMemberSourceErrorParams under PreEffectFailure and AcquireVerifiedPieces.
    /// // Act: construct TransportError via TransportError::from_member_source and downcast the opaque member error.
    /// // Assert: disposition, member_identifier, and operation_kind match, and downcast_member_source_ref::<std::io::Error>() recovers ConnectionReset.
    /// use std::io::{Error, ErrorKind};
    /// use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
    /// use transport_port::error::{
    ///     TransportDisposition, TransportError, TransportMemberSourceErrorParams,
    /// };
    ///
    /// // Arrange
    /// let io_err = Error::new(ErrorKind::ConnectionReset, "peer stream closed");
    ///
    /// // Act
    /// let err = TransportError::from_member_source(TransportMemberSourceErrorParams {
    ///     disposition: TransportDisposition::PreEffectFailure,
    ///     member_identifier: TransportIdentifier::Rqbit,
    ///     operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
    ///     idempotency_key: None,
    ///     source: Box::new(io_err),
    /// });
    /// let recovered = err.downcast_member_source_ref::<Error>();
    ///
    /// // Assert
    /// assert_eq!(err.disposition(), TransportDisposition::PreEffectFailure);
    /// assert_eq!(err.member_identifier(), Some(TransportIdentifier::Rqbit));
    /// assert_eq!(
    ///     err.operation_kind(),
    ///     Some(TransportOperationKind::AcquireVerifiedPieces)
    /// );
    /// assert_eq!(recovered.map(Error::kind), Some(ErrorKind::ConnectionReset));
    /// ```
    #[must_use]
    pub fn from_member_source(params: TransportMemberSourceErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            operation_kind: params.operation_kind,
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::MemberSource {
                member_identifier: params.member_identifier,
                source: params.source,
            },
        }
    }

    /// Constructs an unselected-identifier dispatch refusal infallibly.
    #[must_use]
    pub fn unselected_identifier(params: TransportUnselectedIdentifierErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation_kind: params.operation_kind,
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(TransportRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                }),
            },
        }
    }

    /// Constructs a pre-decode input envelope form refusal infallibly (`SW-01@v2`).
    #[must_use]
    pub fn input_envelope_form_refusal(params: TransportInputEnvelopeFormRefusalParams) -> Self {
        let expected_form = params.forms.expected_form();
        let actual_form = params.forms.actual_form();
        Self {
            disposition: TransportDisposition::ValueRefusal,
            operation_kind: Some(expected_form.operation_kind()),
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::InputEnvelopeForm {
                        expected_form,
                        actual_form,
                    },
                }),
            },
        }
    }

    /// Constructs a post-call emitted output envelope form refusal infallibly (`SW-01@v2`).
    #[must_use]
    pub fn output_envelope_form_refusal(params: TransportOutputEnvelopeFormRefusalParams) -> Self {
        let expected_form = params.forms.expected_form();
        let actual_form = params.forms.actual_form();
        Self {
            disposition: TransportDisposition::ValueRefusal,
            operation_kind: Some(expected_form.operation_kind()),
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::OutputEnvelopeForm {
                        expected_form,
                        actual_form,
                    },
                }),
            },
        }
    }

    /// Constructs an input-slot capability refusal infallibly.
    #[must_use]
    pub fn input_slot_capability_refusal(
        params: TransportInputSlotCapabilityRefusalParams,
    ) -> Self {
        Self {
            disposition: TransportDisposition::ValueRefusal,
            operation_kind: params.operation_kind,
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::InputSlotCapability {
                        slot: params.slot,
                        capability_field: params.capability_field,
                    },
                }),
            },
        }
    }

    /// Constructs a cross-slot relation refusal infallibly.
    #[must_use]
    pub fn slot_relation_refusal(params: TransportSlotRelationRefusalParams) -> Self {
        Self {
            disposition: TransportDisposition::ValueRefusal,
            operation_kind: params.operation_kind,
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::SlotRelation {
                        violated_relation: params.violated_relation,
                    },
                }),
            },
        }
    }

    /// Constructs a least-authority holder-scope capability refusal infallibly.
    #[must_use]
    pub fn holder_scope_refusal(params: TransportHolderScopeRefusalParams) -> Self {
        Self {
            disposition: TransportDisposition::ValueRefusal,
            operation_kind: Some(params.operation_kind),
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::HolderScopeRefusal {
                    violated_field: params.violated_field,
                    operation_kind: params.operation_kind,
                    object_kind: params.object_kind,
                    locator_kind: params.locator_kind,
                    peer_dial_policy: params.peer_dial_policy,
                }),
            },
        }
    }

    /// Constructs a declaration or receipt-conformance validation refusal infallibly.
    #[must_use]
    pub fn declaration_validation_refusal(
        params: TransportDeclarationValidationRefusalParams,
    ) -> Self {
        Self {
            disposition: TransportDisposition::ValueRefusal,
            operation_kind: params.operation_kind,
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::DeclarationValidation {
                    boundary: params.boundary,
                    error: params.error,
                }),
            },
        }
    }

    /// Constructs a streaming Merkle piece-verification refusal infallibly, deriving `commitment_scheme_id` from `params.object_scope.object_root().scheme_id()` (`SW-01@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-INFALLIBLE-REFUSAL-CONSTRUCTORS@v2
    /// // Contract: TransportError::piece_merkle_verification_refusal derives commitment_scheme_id directly from object_scope.object_root().scheme_id() under ValueRefusal with zero runtime checks.
    /// // Arrange: a RootScopedCiphertext CtMerkle512_4kV1 MerkleRoot and TransportPieceMerkleVerificationRefusalParams.
    /// // Act: construct TransportError via TransportError::piece_merkle_verification_refusal.
    /// // Assert: disposition equals ValueRefusal and refusal_detail carries CommitmentSchemeId::CtMerkle512_4kV1.
    /// use protocol_products::merkle_commitment::{
    ///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCommitmentError,
    ///     MerkleRoot, MerkleRootConstructorParams,
    /// };
    /// use protocol_products::swarm_locators::SwarmCodecKind;
    /// use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
    /// use transport_port::error::{
    ///     TransportDisposition, TransportError, TransportObjectErrorScope,
    ///     TransportPieceMerkleVerificationRefusalParams, TransportPieceVerificationFailureReason,
    ///     TransportRefusalDetail,
    /// };
    ///
    /// // Arrange
    /// let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
    ///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    ///     bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
    /// })?;
    /// let object_scope = TransportObjectErrorScope::RootScopedCiphertext { object_root };
    ///
    /// // Act
    /// let err = TransportError::piece_merkle_verification_refusal(
    ///     TransportPieceMerkleVerificationRefusalParams {
    ///         member_identifier: Some(TransportIdentifier::Rqbit),
    ///         operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
    ///         idempotency_key: None,
    ///         object_scope: object_scope.clone(),
    ///         merkle_codec_kind: MerkleCodecKind::FieldFrame,
    ///         swarm_codec_kind: SwarmCodecKind::FieldFrame,
    ///         offending_piece_index: None,
    ///         reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
    ///     },
    /// );
    ///
    /// // Assert
    /// assert_eq!(err.disposition(), TransportDisposition::ValueRefusal);
    /// assert_eq!(
    ///     err.refusal_detail(),
    ///     Some(&TransportRefusalDetail::PieceMerkleVerificationRefusal {
    ///         object_scope,
    ///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    ///         merkle_codec_kind: MerkleCodecKind::FieldFrame,
    ///         swarm_codec_kind: SwarmCodecKind::FieldFrame,
    ///         offending_piece_index: None,
    ///         reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
    ///     })
    /// );
    /// # Ok::<(), MerkleCommitmentError>(())
    /// ```
    #[must_use]
    pub fn piece_merkle_verification_refusal(
        params: TransportPieceMerkleVerificationRefusalParams,
    ) -> Self {
        let commitment_scheme_id = params.object_scope.object_root().scheme_id();
        Self {
            disposition: TransportDisposition::ValueRefusal,
            operation_kind: params.operation_kind,
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::PieceMerkleVerificationRefusal {
                    object_scope: params.object_scope,
                    commitment_scheme_id,
                    merkle_codec_kind: params.merkle_codec_kind,
                    swarm_codec_kind: params.swarm_codec_kind,
                    offending_piece_index: params.offending_piece_index,
                    reason: params.reason,
                }),
            },
        }
    }

    /// Constructs a resumable network transfer interruption infallibly (`SW-06@v3`).
    #[must_use]
    pub fn resumable_transfer_interrupted(
        params: TransportResumableTransferInterruptedParams,
    ) -> Self {
        let operation_kind = params.network_operation_kind.into_operation_kind();
        Self {
            disposition: TransportDisposition::PreEffectFailure,
            operation_kind: Some(operation_kind),
            idempotency_key: params.idempotency_key,
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ResumableTransferInterrupted {
                    operation_kind,
                    object_scope: params.object_scope,
                    locator_kind: params.locator_kind,
                    reason: params.reason,
                    progress: params.progress,
                }),
            },
        }
    }

    /// Constructs an active in-flight lease conflict refusal infallibly.
    #[must_use]
    pub fn live_lease_conflict(params: TransportLiveLeaseConflictErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation_kind: params.operation_kind,
            idempotency_key: Some(params.idempotency_key),
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::LiveLeaseConflict {
                    idempotency_key: params.idempotency_key,
                    active_fencing_token: params.active_fencing_token,
                }),
            },
        }
    }

    /// Constructs an idempotency-key payload-fingerprint mismatch refusal infallibly.
    #[must_use]
    pub fn key_payload_mismatch(params: TransportKeyPayloadMismatchErrorParams) -> Self {
        let expected_fingerprint = params.fingerprints.expected_fingerprint();
        let actual_fingerprint = params.fingerprints.actual_fingerprint();
        Self {
            disposition: TransportDisposition::ValueRefusal,
            operation_kind: params.operation_kind,
            idempotency_key: Some(params.idempotency_key),
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::KeyPayloadMismatch {
                    idempotency_key: params.idempotency_key,
                    expected_fingerprint,
                    actual_fingerprint,
                }),
            },
        }
    }

    /// Constructs a repeat-claim single-use output refusal infallibly.
    #[must_use]
    pub fn already_claimed_single_use_output(
        params: TransportAlreadyClaimedOutputErrorParams,
    ) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation_kind: params.operation_kind,
            idempotency_key: Some(params.idempotency_key),
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::AlreadyClaimedSingleUseOutput {
                    idempotency_key: params.idempotency_key,
                }),
            },
        }
    }

    /// Constructs a settled-failure replay refusal infallibly from [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-06@v3, BRANCH-TRANSPORT-ERROR-INFALLIBLE-REFUSAL-CONSTRUCTORS@v2
    /// // Contract: TransportError::replayed_failure embeds a narrowed ObservedSettlementOutcome under TransportReplayedFailureDisposition with zero runtime checks.
    /// // Arrange: a StageIdempotencyKey and an ObservedSettlementOutcome recording DeadlineElapsedUnfulfilled.
    /// // Act: construct TransportError via TransportError::replayed_failure and inspect disposition, idempotency_key, and refusal_detail.
    /// // Assert: disposition equals SettledPostEffectFailure, idempotency_key equals Some(key), and refusal_detail exposes TransportRefusalDetail::ReplayedFailure over the exact ObservedSettlementOutcome.
    /// use boundary_wrappers::idempotency_primitives::{
    ///     CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyPrimitiveError,
    ///     IdempotencyScopeKind, ObservedServiceSettlement,
    ///     ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ///     ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    ///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
    ///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
    /// };
    /// use transport_port::error::{
    ///     TransportDisposition, TransportError, TransportRefusalDetail,
    ///     TransportReplayedFailureDisposition, TransportReplayedFailureErrorParams,
    /// };
    ///
    /// // Arrange
    /// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
    ///     scope_kind: IdempotencyScopeKind::InnerFamilyCall,
    ///     correlation_id: [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
    ///     stage_identity_digest: [0x34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    ///     issued_at_unix_millis: 1_700_000_000_000,
    /// })?;
    /// let observation = ObservedServiceSettlement::try_new(
    ///     ObservedServiceSettlementConstructorParams {
    ///         fact_kind: ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
    ///         observed_at_unix_millis: 1_700_000_001_000,
    ///         observed_fact_bytes: Vec::new(),
    ///     },
    /// )?;
    /// let outcome = ObservedSettlementOutcome::try_new(
    ///     ObservedSettlementOutcomeConstructorParams {
    ///         record_version: SettlementOutcomeRecordVersion::V1,
    ///         fencing_token: FencingToken::initial(),
    ///         settled_at_unix_millis: 1_700_000_002_000,
    ///         observation,
    ///     },
    /// )?;
    ///
    /// // Act
    /// let err = TransportError::replayed_failure(TransportReplayedFailureErrorParams {
    ///     disposition: TransportReplayedFailureDisposition::SettledPostEffectFailure,
    ///     member_identifier: None,
    ///     operation_kind: None,
    ///     idempotency_key: key,
    ///     outcome: outcome.clone(),
    /// });
    ///
    /// // Assert
    /// assert_eq!(err.disposition(), TransportDisposition::SettledPostEffectFailure);
    /// assert_eq!(err.idempotency_key(), Some(key));
    /// assert_eq!(
    ///     err.refusal_detail(),
    ///     Some(&TransportRefusalDetail::ReplayedFailure {
    ///         idempotency_key: key,
    ///         outcome,
    ///     })
    /// );
    /// # Ok::<(), IdempotencyPrimitiveError>(())
    /// ```
    #[must_use]
    pub fn replayed_failure(params: TransportReplayedFailureErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            operation_kind: params.operation_kind,
            idempotency_key: Some(params.idempotency_key),
            cause: TransportErrorCause::RefusalDetail {
                member_identifier: params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReplayedFailure {
                    idempotency_key: params.idempotency_key,
                    outcome: params.outcome,
                }),
            },
        }
    }
}
