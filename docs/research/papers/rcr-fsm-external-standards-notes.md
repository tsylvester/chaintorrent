# Primary-Source Capture Notes: External Cryptographic Lifecycle and Light-Client Fail-Closed References

- **Evidence level:** **abstract** (grounded via web-search summaries of authoritative NIST and CometBFT specifications on 2026-12-26; full normative PDFs / spec repository text were not fetched verbatim, so no claim in ChainTorrent's normative design depends solely on these notes — all normative rules rest on the **reviewed** local ChainTorrent contracts captured in `rcr-fsm-custody-and-identity-stage-contracts.md` and `rcr-fsm-chain-port-quorum-and-account-contracts.md`).
- **Purpose:** External standards cross-check for post-recovery compromise/revocation/replacement discipline (`LC-13`, `ExplicitRotation`) and fail-closed light-client conflicting-header handling (`XA-06`).

## 1. NIST Special Publication 800-57 Part 1, Revision 5 — Key Lifecycle (Compromise, Revocation, Replacement, Recovery)

- **Source identity:** NIST SP 800-57 Part 1, Revision 5, *Recommendation for Key Management: Part 1 – General* (NIST CSRC, May 2020).
- **Evidence level:** **abstract** (web summary examined; exact section text not fetched verbatim).
- **Relevant lifecycle principles summarized:**
  1. **Key Compromise:** Once unauthorized disclosure or use of a key is known or suspected, the key transitions immediately to the *Compromised* state and must never be used for new cryptographic operations (new signatures or new encryption).
  2. **Key Revocation:** Publishes notice removing a key from operational use prior to the end of its cryptoperiod when compromise is suspected/confirmed or device privileges change.
  3. **Key Replacement:** A revoked or compromised operational key is replaced by a freshly generated key pair conforming to approved algorithms to restore operational security.
  4. **Key Recovery vs. Compromise:** Recovering key material from backup/archive must distinguish non-compromised device-loss recovery (preserving bindings) from suspected compromise (where operational signing/encryption keys must be revoked and replaced rather than silently trusted for ongoing operations).
- **Alignment with ChainTorrent Step 5:** Directly corroborates separating `CustodyRecoveryMode::PreserveBindings` (clean device replacement / migration) from `CustodyRecoveryMode::ExplicitRotation` (`ML-DSA-87` `RotationGuardedMlDsa87`) + immediate post-recovery `LC-13` stale/lost device signer revocation audit.

## 2. CometBFT Light Client Verification & Attack Detection Specification

- **Source identity:** CometBFT (successor to Tendermint) Light Client Verification & Fork Detection / Attack Detection specification (GitHub `cometbft/cometbft` specs).
- **Evidence level:** **abstract** (web summary examined; exact markdown specification files not fetched verbatim).
- **Relevant fail-closed principles summarized:**
  1. **Primary + Witness Cross-Check:** A light client cross-checks headers obtained from a primary node against independent witness full nodes at the same height.
  2. **Conflicting Headers / Fork Detection:** When a witness returns a distinct block hash at the same height, the client flags a fork/equivocation conflict and initiates attack-detection trace comparison rather than guessing which history is canonical.
  3. **Fail-Closed Halt:** Under ambiguity, conflicting headers, or failure to verify within the trusting period, the light client halts state progression, refuses to advance trusted state, and surfaces the error to the application layer (preventing downstream consumers from acting on poisoned or forked state).
- **Alignment with ChainTorrent Step 5 (`XA-06`, `Chain_PQ`):** Directly corroborates `chain-port/quorum_view`'s fail-closed halt on same-height header equivocation, same-reference state divergence (`DivergentStateAtReference`), invalid `< 4 KiB` header proofs (`InvalidProofAgainstHeader`), and trusting-window / `τ_soft` expiry (`StaleBeyondTauSoft`), without offering any "pick majority" or "proceed offline" bypass.
