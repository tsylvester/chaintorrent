# The MVP Execution Trace

When a package manager requests `somePackage` from the host adapter:

```mermaid
flowchart TD
    START([Package request]) --> LOCAL_CACHE{LOCAL_CACHE<br/>Plaintext in CAS?}
    LOCAL_CACHE -- Hit --> SERVE_RETAINED([SERVE_RETAINED<br/>Serve retained plaintext])
    LOCAL_CACHE -- Miss --> MODE_CHECK{MODE_CHECK<br/>Cache-only mode?}
    MODE_CHECK -- Yes --> UPSTREAM_FETCH[UPSTREAM_FETCH<br/>Fetch exact NPM tgz]
    MODE_CHECK -- No --> LEDGER_LOOKUP{LEDGER_LOOKUP<br/>Canonical asset present?}

    LEDGER_LOOKUP -- Absent --> FF_FETCH[FF_FETCH<br/>Fetch exact NPM tgz]
    FF_FETCH --> FF_VERIFY{FF_VERIFY<br/>Release attestation valid or absent?}
    FF_VERIFY -- No --> HALT([HALT<br/>Hard failure])
    FF_VERIFY -- Yes --> UPSTREAM_READY[UPSTREAM_READY<br/>Verified NPM plaintext available]
    UPSTREAM_READY --> CAS_COMMIT_UPSTREAM[CAS_COMMIT_UPSTREAM<br/>Persist upstream plaintext in global CAS]
    CAS_COMMIT_UPSTREAM --> SERVE_UPSTREAM([SERVE_UPSTREAM<br/>Serve initiating install])
    UPSTREAM_READY -. Start asynchronous bootstrap .-> FF_BUILD[FF_BUILD<br/>Allocate deployment identity, generate issuance secret,<br/>parameter set, piece-group keys, capsule coins, and IV,<br/>encrypt per piece group, build sidecar and hash-card]
    FF_BUILD --> REGISTRATION_RACE{REGISTRATION_RACE<br/>State-locked registration result}
    REGISTRATION_RACE -- Lost --> RACE_LOSS_DESTROY[RACE_LOSS_DESTROY<br/>Destroy local ciphertext, sidecar,<br/>issuance secret, and decrypt-capable state]
    RACE_LOSS_DESTROY --> REQUEST_REGISTER
    REGISTRATION_RACE -- Won --> PARAMSET_REGISTER[PARAMSET_REGISTER<br/>Parameter set marked live, sidecar root registered]
    PARAMSET_REGISTER --> ESCROW_CUSTODY[ESCROW_CUSTODY<br/>First Finder retains issuance secret as escrow custodian]
    ESCROW_CUSTODY --> FF_SEED[FF_SEED<br/>Hand ciphertext and sidecar to seed host]
    FF_SEED --> FIRST_GRANT[FIRST_GRANT<br/>Author the first grant to self under the escrow set]
    FIRST_GRANT --> INDEPENDENT

    LEDGER_LOOKUP -- Present --> LOAD_DEPLOYMENT[LOAD_DEPLOYMENT<br/>Load authenticated descriptor, hash-card, and live parameter sets]
    LOAD_DEPLOYMENT --> MANIFEST_GATE{MANIFEST_GATE<br/>Compatibility statement admitted, manifest valid, sidecar authenticated?}
    MANIFEST_GATE -- No --> HALT
    MANIFEST_GATE -- Yes --> ENTITLEMENT_CHECK{ENTITLEMENT_CHECK<br/>Asset-bound entitlement held?}
    ENTITLEMENT_CHECK -- Yes --> CIPHERTEXT_ACQUIRE[CIPHERTEXT_ACQUIRE<br/>Use local ciphertext and sidecar or fetch from peers]
    ENTITLEMENT_CHECK -- No --> ENVELOPE_KEYS{ENVELOPE_KEYS<br/>Identity PQ anchor & envelope keys registered?}
    ENVELOPE_KEYS -- No --> KEY_REGISTER[KEY_REGISTER<br/>Bind handshake & Day-1 pq_key_commitment if unbound,<br/>register recipient envelope keys with PoP]
    KEY_REGISTER --> REQUEST_REGISTER
    ENVELOPE_KEYS -- Yes --> REQUEST_REGISTER[REQUEST_REGISTER<br/>Register a durable grant request,<br/>batched per install, queued until submittable]
    REQUEST_REGISTER --> UPSTREAM_CHECK{UPSTREAM_CHECK<br/>Ingest source available?}
    UPSTREAM_CHECK -- Yes --> UPSTREAM_FETCH
    UPSTREAM_FETCH --> UPSTREAM_VERIFY{UPSTREAM_VERIFY<br/>Release attestation valid or absent,<br/>CT-MERKLE-512-4K-V1 plaintext root matches record?}
    UPSTREAM_VERIFY -- Attestation forged --> HALT
    UPSTREAM_VERIFY -- Valid --> CAS_COMMIT_UPSTREAM
    UPSTREAM_VERIFY -- Root mismatch --> DEPLOYMENT_DEAD[DEPLOYMENT_DEAD<br/>Mark root dead, withdraw request against its set, bootstrap correct bytes as a further alias entry under a different root]
    DEPLOYMENT_DEAD --> CAS_COMMIT_UPSTREAM
    DEPLOYMENT_DEAD -. Start asynchronous bootstrap .-> FF_BUILD
    UPSTREAM_CHECK -- No --> GRANT_WAIT{GRANT_WAIT<br/>Grant fulfilled within the declared budget?}
    GRANT_WAIT -- Yes --> CIPHERTEXT_ACQUIRE
    GRANT_WAIT -- No --> FAIL_PENDING([FAIL_PENDING<br/>Actionable failure, request stays pending,<br/>acquisition continues in background])

    REQUEST_REGISTER -. Background .-> PREFETCH[PREFETCH<br/>Fetch and Merkle-verify ciphertext and sidecar,<br/>pin until the grant lands, seed blindly]
    PREFETCH --> ENTITLEMENT_ACQUIRE[ENTITLEMENT_ACQUIRE<br/>A holder or the issuance policy authors the credential<br/>and posts envelope and delivery proof, purchase is user-initiated]
    ENTITLEMENT_ACQUIRE --> DELIVERY_VERIFY{DELIVERY_VERIFY<br/>Bound verifier checks proof, records interval, transfers}
    DELIVERY_VERIFY -- Rejected --> ENTITLEMENT_ACQUIRE
    DELIVERY_VERIFY -- Settled --> GRANT_LANDED[GRANT_LANDED<br/>Mint observed in chain events, envelope recovered,<br/>credential loaded, on this run or the next]
    GRANT_LANDED --> SET_MATCH{SET_MATCH<br/>Held deployment carries the granted set?}
    SET_MATCH -- No --> PREFETCH
    SET_MATCH -- Yes --> INDEPENDENT([INDEPENDENT<br/>Plaintext, ciphertext, and credential held])

    CIPHERTEXT_ACQUIRE --> CIPHERTEXT_VERIFY{CIPHERTEXT_VERIFY<br/>Streaming Merkle paths match ciphertext and sidecar roots?}
    CIPHERTEXT_VERIFY -- No --> HALT
    CIPHERTEXT_VERIFY -- Yes --> SEED_CIPHERTEXT[SEED_CIPHERTEXT<br/>Persist ciphertext and sidecar in seed host]
    SEED_CIPHERTEXT --> CREDENTIAL_LOAD[CREDENTIAL_LOAD<br/>Unwrap envelope into memory, check credential validity]
    CREDENTIAL_LOAD --> ATTEMPT_CONTEXT[ATTEMPT_CONTEXT<br/>Construct AttemptContext for this piece group]
    ATTEMPT_CONTEXT --> STATE_VIEW{STATE_VIEW<br/>Quorum view at declared tier, age within τ_soft?}
    STATE_VIEW -- PENDING_SETTLEMENT --> SETTLEMENT_WAIT[SETTLEMENT_WAIT<br/>Wait, then re-read]
    SETTLEMENT_WAIT --> STATE_VIEW
    STATE_VIEW -- DENIED --> HALT
    STATE_VIEW -- AUTHORIZED --> DECAPSULATE[DECAPSULATE<br/>Check & decapsulate this group's capsule, derive wrapping key, unwrap piece-group key]
    DECAPSULATE --> DECRYPT_GROUP[DECRYPT_GROUP<br/>Decrypt and verify the group's pieces]
    DECRYPT_GROUP -- More groups --> ATTEMPT_CONTEXT
    DECRYPT_GROUP -- Asset complete --> PLAINTEXT_VERIFY{PLAINTEXT_VERIFY<br/>CT-MERKLE-512-4K-V1 plaintext root valid?}
    PLAINTEXT_VERIFY -- No --> HALT
    PLAINTEXT_VERIFY -- Yes --> CAS_COMMIT[CAS_COMMIT<br/>Persist plaintext in global CAS]
    CAS_COMMIT --> SERVE_DECRYPTED([SERVE_DECRYPTED<br/>Serve newly decrypted plaintext])
    SERVE_DECRYPTED -. Transfer out observed later .-> INTERVAL_END[INTERVAL_END<br/>Stop attempts at declared tier,<br/>destroy decrypt-capable state at HARD]

    ESCROW_CUSTODY -. Maintainer claim presented later .-> CLAIM_VERIFY{CLAIM_VERIFY<br/>Claim valid and settled?}
    CLAIM_VERIFY -- No --> ESCROW_CUSTODY
    CLAIM_VERIFY -- Yes --> AUTHORITY_TRANSFER[AUTHORITY_TRANSFER<br/>Transfer administration, issuance,<br/>and standing to supersede, register claimant parameter set]
    AUTHORITY_TRANSFER --> ESCROW_ERA_CONTINUES[ESCROW_ERA_CONTINUES<br/>Escrow-era credentials keep working,<br/>live deployments gain the claimant's sidecar by addition,<br/>later bodies carry a sidecar per live set, handover optional]
```

The graph's state identifiers define the execution trace; the descriptions below specify what each state does:

* **`LOCAL_CACHE` / `SERVE_RETAINED`.** If the plaintext CAS (keyed universally by the 64-byte `CT-MERKLE-512-4K-V1` `asset_root` under Option C1) contains the asset, serve it without network access or authorization. Retained plaintext is outside the authorization boundary.
* **`MODE_CHECK`.** In cache-only mode there is no chain identity, no request, and no prefetch; a miss goes straight to the ingest source and the install is the registry's own with a shared local cache in front of it. In the default mode a miss consults the ledger.
* **`LEDGER_LOOKUP` / `LOAD_DEPLOYMENT`.** Resolve the request's name, for npm `name@version`, to the canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` through the alias entry the client's evidence selects in the alias list the package-host adapter's declared namespace holds: a signed statement checked against the client's lockfile `integrity` or the source, or, for an unsigned entry, decrypting its root and comparing the computed `integrity`; an alias without evidence fails closed naming the competing roots. An absent alias leads to the First Finder path. The root keys the canonical asset record, and an existing record supplies the authenticated deployment descriptor, hash-card, live parameter sets (`bytes64` digests) with their sidecar roots, and transport locator set.
* **`FF_FETCH` / `FF_VERIFY` / `UPSTREAM_READY`.** If the asset is absent, require only that the supported NPM adapter can retrieve it. Fetch the exact `.tgz` and verify its release attestation, the registry signature and the digest it covers, as provenance rather than a safety attestation, or record its absence where the source provides none. Successful verification makes the upstream plaintext available simultaneously to the foreground install and the asynchronous First Finder bootstrap.
* **`CAS_COMMIT_UPSTREAM` / `SERVE_UPSTREAM`.** Persist the verified NPM plaintext in the global CAS under its `CT-MERKLE-512-4K-V1` `asset_root` and serve the initiating installation. This foreground path waits only for the NPM response and its verification; it does not wait for encryption, registration, seeding, request registration, prefetch, credential delivery, grant pickup, or decryption.
* **`FF_BUILD`.** Asynchronous to the initiating install, obtain a registry-assigned deployment identity under state lock, generate a random issuance secret and parameter set via `ICredentialKemAdapter.setup` if none is live for the asset, a random piece-group key and random capsule coins per piece group and a random IV, encrypt with `AesCtrAdapter` keyed per piece group, wrap each piece-group key under every live set via Option H1 `KMAC256` (`BLAKE3` in legacy classical suites), compute the universal `CT-MERKLE-512-4K-V1` `asset_root` plus the per-deployment `commitment_scheme_id` `ciphertext_root` and `sidecar_root` (Option C1), and construct the header sidecars and authenticated hash-card.
* **`REGISTRATION_RACE` / `RACE_LOSS_DESTROY`.** The first state-locked escrow registration wins the asset record. A loser destroys its local ciphertext, sidecar, issuance secret, expanded cipher state, buffered keystream, and other decrypt-capable derivatives, then registers a grant request against the winner's asset like any new identity. Neither result affects the plaintext already supplied to the initiating install.
* **`PARAMSET_REGISTER` / `ESCROW_CUSTODY` / `FF_SEED` / `FIRST_GRANT`.** The winner registers the `CT-MERKLE-512-4K-V1` `asset_root` and the alias entry together (upstream `P-256` attestation verified via `Base` `RIP-7212` or `Chain_PQ` `0x0B`, or absence recorded); the race resolves on the root, so finders holding the same bytes reach one asset. The winner's parameter set (`bytes64` digest) is marked live for the asset and the sidecar root is registered under it. The First Finder retains the issuance secret under `IKeyCustodyAdapter` as escrow custodian, hands ciphertext and sidecar to `ISeedHostAdapter`, and authors the first grant, to itself, which makes it a holder and leaves it independent for the asset. The First Finder never obtains publisher authority, nobody contacts it to read or transfer, and none of these states block the initiating install.
* **`MANIFEST_GATE`.** Authenticate the canonical record and hash-card, run selection and composition admission across every composed family (including `<Family>CollaboratorSet` matching) to admit the compatibility statement before any side effect, validate piece geometry, piece-group size, addressable extent, and index bounds, and authenticate the header sidecar for the relevant set against its `bytes64` root. Any failure reaches `HALT` before acquisition or any credential is exercised.
* **`ENTITLEMENT_CHECK` / `ENVELOPE_KEYS` / `KEY_REGISTER` / `REQUEST_REGISTER`.** Check for an asset-bound entitlement; a holder proceeds to acquire ciphertext and decrypt.
  - An identity without an entitlement completes its one-time relayer-paid binding (`(scheme_id, key_commitment: bytes64)`, `bytes64` JCS `DID Document` anchor, and on classical `Base` its Day-1 `bytes64` `pq_key_commitment` `ML-DSA-87` anchor guarded on rotation by a self-signed `ML-DSA-87` calldata signature) and registers its recipient envelope keys once with proofs of possession (`0x09` `ctMlwePopVerify` for `MlweEnvelopeAdapter`; Schnorr PoP with identity-element rejection for `PairingElGamalAdapter`).
  - It then registers a durable grant request on chain, batched per install into one sponsored operation, queued behind binding and key registration and while the chain, relayer, or budget is unavailable, and fulfillable while the requester is offline. No request is made for an asset already held, for an asset absent from the ledger, or for a priced asset (whose request becomes a notice); on classical `Base`, explicit-publisher assets are restricted strictly to already-public plaintext (plus the public project dogfood package), holding confidential paid catalogs until `Chain_PQ`.
* **`UPSTREAM_CHECK` / `UPSTREAM_FETCH` / `UPSTREAM_VERIFY`.** With the request registered, an identity without a credential is served by the ingest source whenever it is available, because a grant is a chain transaction and waiting for it would make the install slower than the registry. Fetch the exact `.tgz`, verify its release attestation, and check it against the alias entry the source's digest selects, verifying the bytes against that entry's digest and its universal `CT-MERKLE-512-4K-V1` `asset_root` against the canonical record: a valid or absent attestation with a matching digest and root commits and serves; a forged attestation halts.
* **`DEPLOYMENT_DEAD`.** A valid attestation whose bytes do not match the record's plaintext root, or an entry's digest, proves that root dead. Mark it so with an advisory, withdraw the request against its set, serve the verified upstream bytes, and bootstrap the correct bytes through `FF_BUILD` as a further alias entry under a different root; the dead root's entry is never rebound or removed, resolution passes to the next entry the evidence selects, and the alias is never poisoned.
* **`GRANT_WAIT` / `FAIL_PENDING`.** With the ingest source unavailable, an alias that offers no digest evidence the client holds independently fails closed with an actionable result naming the competing roots; otherwise wait a bounded time, within the declared budget, for a holder to fulfil the request; a fulfilled grant proceeds to acquire ciphertext and decrypt. Otherwise fail the install with an actionable result: the request stays pending, prefetch and pickup continue in the background, and a retry succeeds the moment a holder appears, without the registry.
* **`PREFETCH`.** In the background, at low priority, under the bandwidth, metered, and battery settings and the ciphertext store's quota, fetch and streaming-Merkle-verify the deployment's ciphertext and sidecar under its declared `commitment_scheme_id`, pin them until the grant lands, and seed them meanwhile, so the machine is a seeder before it is a holder.
* **`ENTITLEMENT_ACQUIRE` / `DELIVERY_VERIFY`.** The credential author — any holder via `ICredentialKemAdapter.reissue` under an asset-scope suite or the issuance policy via `issue` — wraps the credential's canonical field sequence through `IKeyAgreementAdapter.wrap` and posts the envelope with `IDeliveryProofAdapter.proveMint` / `proveTransfer`; the contract verifies the proof through the `AdapterRegistry`-bound delivery verifier (`Chain_PQ` `0x0A` `ctMlweDeliverVerify` for 1-step unchained `Lnp22Ve`; `Base` pairing precompiles for chained `SchnorrFs`), records the interval, recipient keys, and `bytes64` envelope digest (keying replay strictly on explicit nonces/counters, `X33`), emits the envelope, and transfers the entitlement in one settlement, sponsored by the relayer for the free path.
* **`GRANT_LANDED` / `SET_MATCH` / `INDEPENDENT`.** The daemon watches chain events for mints to its identity, recovers the envelope from chain history if it was offline when the grant was authored, and loads the credential. If the deployment it holds carries the granted set the asset is independent: plaintext, ciphertext, and credential are all local, and every later action against it needs neither the registry nor any other participant, and nothing at all while plaintext is retained. If the grant is under another live set, prefetch a deployment carrying it first.
* **`CIPHERTEXT_ACQUIRE` / `CIPHERTEXT_VERIFY` / `SEED_CIPHERTEXT`.** Use locally held ciphertext and sidecar or fetch them through the active transport and discovery adapters, verify streaming Merkle authentication paths (including `u64le(i)` leaf indices, `u64le(total_len)` in `is_root`, and `0`-byte root checks) against the deployment's `ciphertext_root` and `sidecar_root` under its declared `commitment_scheme_id`, and persist the verified objects in the seed host.
* **`CREDENTIAL_LOAD`.** Unwrap the envelope under the identity's own recipient envelope keys into memory via `IKeyAgreementAdapter.unwrap`, rebuild and validate the credential via `ICredentialKemAdapter.checkCredential`, and keep the envelope, keys, and interval index as the persistent credential. A missing envelope is recovered from chain history.
* **`ATTEMPT_CONTEXT` / `STATE_VIEW` / `SETTLEMENT_WAIT`.** For each piece group construct the `AttemptContext` and read `evaluateAuthorization` or its semantics-preserving paginated batch form at the deployment's declared tier from a quorum of configured nodes at a common reference, requiring a view no older than `τ_soft` and a wallet-control assertion no older than `τ_wallet` by a device key the identity's account admits in that view. `PENDING_SETTLEMENT` waits and re-reads, `DENIED` reaches `HALT`, and only `AUTHORIZED` reaches decapsulation; a device key the view shows revoked is `DENIED`, and the client purges its envelopes and envelope secrets as at interval end.
* **`DECAPSULATE` / `DECRYPT_GROUP`.** Check and decapsulate the group's capsule under the credential's set via `ICredentialKemAdapter.checkCapsule` and `decapsulate` (public check in `bb1_depth_one`; 0-byte `FO` re-encryption check in `c12_mp`), derive that set's wrapping key via Option H1 `KMAC256` (`BLAKE3` in legacy classical suites), unwrap the piece-group key, decrypt the group's pieces at their continuous-stream offsets, and verify them. More groups cycle back through a fresh attempt; completing the asset moves to plaintext verification.
* **`PLAINTEXT_VERIFY` / `CAS_COMMIT` / `SERVE_DECRYPTED`.** Verify the universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (`Public` mode, or `Keyed` root where applicable), store the plaintext in the global CAS, and serve it. Ciphertext and sidecar remain separately in the seed host.
* **`INTERVAL_END`.** When a transfer out of the identity is observed at the declared tier, stop new attempts; when it reaches `HARD`, destroy the decrypted credential, piece-group keys, expanded cipher state, buffered keystream, and every live context. The persistent envelope and keys may remain, since the ledger authorizes nothing they decrypt.
* **`CLAIM_VERIFY` / `AUTHORITY_TRANSFER` / `ESCROW_ERA_CONTINUES`.** A later valid, settled maintainer claim (`CT-CLAIM-VOUCHER-V1`, spending `voucher_nonce` explicitly on chain and carrying a dual classical + `ML-DSA-87` signature with `claimant_pq_commitment` on `Base` for `Chain_PQ` `B_freeze` migration) transfers administration, issuance control, and standing to supersede, and registers the claimant's own parameter set as live; the First Finder need not be present. Escrow-era credentials keep working, live escrow deployments gain the claimant's sidecar by addition, every later body carries a sidecar for each live set, escrow-era holders may voluntarily migrate to the claimant's set, and handover of the escrow issuance secret is an optional encrypted shortcut after which the First Finder erases its copy.
