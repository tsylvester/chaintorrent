# Primary-Source Capture: ChainTorrent `chain-port` 2-of-3 Quorum, Account State, Proof, and Archive Contracts

- **Source type:** Committed local repository primary contracts (ChainTorrent workspace)
- **Evidence level:** **reviewed** (all cited source files read directly from disk on 2026-12-26)
- **Purpose:** Grounds the `XA-06` 2-of-3 quorum decision matrix, `Chain_PQ` `< 4 KiB` proof verification, `τ_soft` freshness enforcement, archive `E_n` recovery, device-signer views (`LC-13`), and pre-binding unbound-account contract findings for `Q-RESTORE-STATE-MACHINE-AND-QUORUM`.

## 1. `packages/chain-port/src/quorum_view/{mod.rs, fanout_head.rs, fanout.rs}`

- **Requirements declared:** `XA-06@v3`, `BS36`
- **Quorum floor constants:**
  - `MIN_QUORUM_ENDPOINT_COUNT = 3_u8` (fewer than 3 configured endpoints fails closed pre-fanout with `ChainQuorumFailureKind::InsufficientReachableAgreement` and `ZeroReachableQuorumParams`, issuing zero RPC calls).
  - `REQUIRED_QUORUM_AGREEMENT_COUNT = 2_u8`.
  - `MAX_CONFIGURED_ENDPOINTS_PER_CHAIN = 16_u8`.
  - `MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS = 86_400_u32`.
- **`QuorumEndpointDisposition` (6 closed variants):**
  - `AgreedAtReference` (`1`), `LaggingBehindReference` (`2`), `TransportUnreachable` (`3`), `SupersededByReorg` (`4`), `InvalidHeaderProof` (`5`), `DissentingViewAtReference` (`6`).
- **`QuorumQueryKind::requires_chain_pq_proof_companion(self, chain: ChainIdentifier) -> bool`:**
  - Returns `true` on `ChainIdentifier::ChainPq` for all 8 state, authorization, and archive view queries outside `SettlementHead`, `ReferenceTierInspection`, and `StateAndEventProofs` — specifically INCLUDING `AccountAndEnvelopeKeys` and `ArchiveEnvelopeRecovery`.
  - `ChainPqProofCompanion` verifies `< 4 KiB` (`1..=MAX_CT_PROOF_PACKET_BYTES` = `4_095` B, strictly `< CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES` = `4_096` B) `CT-JMT-512` `ct_getProof` state proofs and/or `receipts_root_64B` event-log proofs against `SettlementHeaderRoots`.
- **Head discovery & convergence (`fanout_head.rs`):**
  1. Polls concurrent lock-free `CurrentSettlementReference` across all configured endpoints.
  2. Checks same-height equivocation (`fanout_head.rs:131-161`): if ANY two reachable endpoints report the same `block_height()` with different `header_roots()`, fails closed immediately with `ChainQuorumFailureKind::DivergentStateAtReference` (`EscalateDivergentOrUnprovedQuorum`).
  3. If `< 2` reachable heads satisfy `target_tier`, fails closed with `InsufficientReachableAgreement` (`PreEffectFailure` if transport prevented quorum, `ValueRefusal` if lagging prevented quorum).
  4. Honest heads at different heights converge onto the highest candidate `SettlementReference` whose `block_height()` is at or below `>= 2` reachable endpoints; lower-height honest endpoints are marked `LaggingBehindReference` (tolerated without denying the read).
  5. Runs concurrent `InspectReferenceTier` at `candidate_reference` across non-lagging endpoints:
     - Any endpoint returning `replacement_reference: Some(r)` or `ReferenceSupersededByReorg` marks `SupersededByReorg` and fails closed with `ChainQuorumFailureKind::ReferenceSupersededByReorg` (`RefreshHealthyQuorumEndpoints`).
     - Any endpoint returning `inspection.read_reference() != candidate_reference` marks `DissentingViewAtReference` and fails closed with `DivergentStateAtReference`.
     - Mixed confirmed vs. `ValueRefusal` fails closed with `DivergentStateAtReference` (`fanout_head.rs:344-367`).
- **Primary query & proof comparison (`fanout.rs`):**
  1. On `Chain_PQ`, validates companion `VerifyStateAndEventProofs` (`< 4 KiB` `CtJmtStateProofPacket` / `ChainReceiptEventProofPacket` against `state_root_64b` / `receipts_root_64b`). Any invalid proof marks `InvalidHeaderProof` and fails closed with `ChainQuorumFailureKind::InvalidProofAgainstHeader` (`EscalateDivergentOrUnprovedQuorum`).
  2. Mixed `Ok` vs. `ValueRefusal` across confirming endpoints fails closed with `DivergentStateAtReference` even if 2 nodes returned `Ok` and 1 returned `ValueRefusal` (`fanout.rs:306-326`).
  3. Any disagreement in `QuorumVerifiedOutput` or companion `VerifiedChainProofBundle` across confirming endpoints fails closed with `DivergentStateAtReference` (`fanout.rs:335-355`).
  4. **Unbound-account seam observed in `fanout.rs:357-368`:** If ALL confirming endpoints return `ValueRefusal` (e.g., `ChainSubstituteMemberError::UnseededLedgerResource` in `port_impl_extended.rs:317-326` when an account is not yet bound on-chain), `ok_views` is empty (`0 < 2`), so `read_quorum_view` returns `InsufficientReachableAgreement { highest_agreement_count: 0 }` — collapsing "quorum agrees account is unbound" into "insufficient quorum agreement" on `ReadAccountAndEnvelopeKeys`. By contrast, `QuorumReadQuery::StateAndEventProofs` on `Chain_PQ` returns `Ok(VerifyStateAndEventProofsOutput)` with `CtJmtStateProofPacket { is_inclusion: false, proved_leaf_value_64b: None }`, which achieves positive 2-of-3 quorum agreement on non-existence.
- **Freshness & wall-clock verification (`quorum_view/mod.rs`):**
  - Invokes synchronous no-deadline `clock_port::call::read_clock` (`FreshnessWindowCheck`).
  - Backward wall-clock regression (`evaluated_unix_millis < anchor_millis` or `ClockRegressionDetected`) fails closed with `QuorumViewError::BackwardClockRegression` (`RefreshHealthyQuorumEndpoints`).
  - Stale reference (`observed_age_millis > effective_window_millis`, rounding sub-second overruns upward via `checked_div`/`checked_rem`/`checked_add(1)` to whole ceiling seconds) fails closed with `ChainQuorumFailureKind::StaleBeyondTauSoft` (`RefreshHealthyQuorumEndpoints`).

## 2. `packages/chain-port/src/error/mod.rs`

- **`ChainQuorumFailureKind` & `ChainSafeRecoveryAction` (`XA-04`, `XA-06`):**
  - `InsufficientReachableAgreement` -> `RefreshHealthyQuorumEndpoints`
  - `DivergentStateAtReference` -> `EscalateDivergentOrUnprovedQuorum`
  - `InvalidProofAgainstHeader` -> `EscalateDivergentOrUnprovedQuorum`
  - `StaleBeyondTauSoft` -> `RefreshHealthyQuorumEndpoints`
  - `ReferenceSupersededByReorg` -> `RefreshHealthyQuorumEndpoints`
  - `InsufficientSettlementTier` -> `AwaitRequiredSettlementFinality`
  - Zero recovery-action variant ever suggests skipping 2-of-3 quorum, weakening `τ_soft`, lowering `minimum_read_tier`, disabling `0-RTT`-rejecting TLS 1.3, or bypassing `HARD` zeroization (`ST-08`, `XA-04`).

## 3. `packages/chain-port/src/ledger_views/mod.rs` and `port/mod.rs`

- **`ChainAccountStateView` (`ledger_views/mod.rs:116-117`):**
  - Holds `account_principal: PrincipalId` (`20` B on `Base`, `64` B on `ChainPq`), `primary_handshake_key: HandshakeKeyCommitment`, mandatory `pq_key_commitment: PqKeyCommitment` (`ML-DSA-87` initial or rotation-guarded), `did_document_anchor: DidDocumentAnchor`, `next_intent_nonce: IntentNonce`, `b_freeze_continuity: BFreezeContinuityPosture` (`PreCutoverBaseLive` vs `ImportedHardBFreezeSnapshot`), non-empty `device_signers: Vec<AccountDeviceSignerEntry>` (`1..=MAX_ACCOUNT_DEVICE_SIGNERS` = `64`, distinct commitments, **at least one active control-branch signer**), and `registered_envelope_keys: Vec<RegisteredEnvelopeKeyRecordView>` (`0..=32`).
- **`AccountDeviceSignerEntry` (`ledger_views/mod.rs:112-113`):**
  - Keyed by `(scheme_id: SignatureSchemeId, handshake_key_commitment: HandshakeKeyCommitment)` with `role_wire_code: u8`, `permissions_mask: [u8; 32]`, `has_control_branch_permission: bool`, `has_pq_rotation_authority: bool` (`== scheme_id.has_pq_rotation_and_migration_authority() && has_control_branch_permission`), `admitted_at_unix_seconds: u64`, `revoked_at_unix_seconds: Option<u64>`, and `const fn is_currently_active(&self) -> bool`.
- **`CtJmtStateProofPacket` (`ledger_views/mod.rs:119-120`):**
  - `Chain_PQ` `ct_getProof` inclusion/non-inclusion packet carrying `is_inclusion: bool` and `proved_leaf_value_64b: Option<[u8; 64]>` (`Some` non-zero iff `is_inclusion`, `None` on non-inclusion), bounded to `< 4_096` B total (`jmt_proof_bytes + ancestry_mmr_peak_bytes`).
- **`RecoveredArchiveEnvelope` (`ledger_views/mod.rs:125-128`, `port/mod.rs:101-103`):**
  - Recovers settled interval `E_n` (`EnvelopeProduct`, recipient-delivery only, refusing `Q17g` pairwise) verified against non-zero `64`-byte `recorded_envelope_digest` from `BaseCalldataOrEventLog` (`Base`) or `ChainPqSegregatedTxEnvelopeTree` (`Chain_PQ`, with `< 4 KiB` `tx_envelope_inclusion_proof_bytes` under `tx_envelope_root_64b`, decoupled from pruned `witness_root_64b`, `CD-04`).
- **Revoked-device authorization denial (`port_substitute/port_impl_auth_and_catalog.rs:84-137`):**
  - If `AccountDeviceSignerEntry` has `!is_currently_active() || revoked_at_unix_seconds().is_some()`, per-attempt authorization returns `AuthorizationEvaluationOutcome::Denied { reason: AuthorizationDenialReason::HandshakeKeyNotAdmitted, active_interval: None }`, triggering `EC-04` local purge on the revoked device.
