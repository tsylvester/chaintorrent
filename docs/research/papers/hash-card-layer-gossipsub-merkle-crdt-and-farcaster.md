# Primary-Source Evidence Capture: GossipSub v1.1, Merkle-CRDTs, and Farcaster Hub / Snapchain CRDTs

- **Evidence ID:** `E-HC-LAY-01`
- **Research Area / Question:** `hash-card` / `Q-LAYER-PARTITION-AND-SOCIAL-INTERACTIONS` (Step 5)
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (official protocol specifications, peer-reviewed / arXiv full-text constructions, and reference protocol repositories examined via `search_web`)

---

## 1. libp2p GossipSub v1.0 & v1.1 (`/meshsub/1.0.0` and `/meshsub/1.1.0`)

- **Source Identity & Version:**
  - Protocol Labs / libp2p Specifications: *GossipSub: An Extensible PubSub Protocol Based on Gossip* (`gossipsub-v1.0.md` and `gossipsub-v1.1.md`, protocol IDs `/meshsub/1.0.0` and `/meshsub/1.1.0`).
  - Canonical URLs:
    - `https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.0.md`
    - `https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.1.md`
  - Companion Evaluation Paper: Dimitris Vyzovitis, Yusef Napora, Dirk McCormick, David Dias, and Yiannis Psaras, *"GossipSub: Attack-Resilient Message Propagation in the Filecoin and ETH2.0 Networks"*, `arXiv:2007.02754` (2020).
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Parameters (Primary-Source Claims):**
  1. **Hybrid Eager-Mesh Push + Lazy-Gossip Pull Topology (`v1.0` Baseline):**
     - Each subscribed topic maintains a bounded full-message overlay mesh targeting degree `D` (reference default `D = 6`), bounded below by `D_low` (default `4`, below which the router `GRAFT`s additional subscribed peers) and above by `D_high` (default `12`, above which the router `PRUNE`s excess peers back to `D`).
     - Heartbeat maintenance executes every `heartbeat_interval` (default `1 s`).
     - Outside the eager mesh, every heartbeat emits `IHAVE(topicID, messageIDs[])` metadata advertisements to at least `D_lazy` (default `D_lazy = D = 6`) or `gossip_factor = 0.25` (Adaptive Gossip in `v1.1`, selecting `max(D_lazy, 0.25 * non_mesh_peers)`) randomly chosen non-mesh peers.
     - Receiving peers inspect advertised `messageIDs` against their deduplication `seen` cache (`seen_ttl`, default `120 s` = `2 minutes`) and reply with `IWANT(messageIDs[])` to pull unseen payloads from the sender's sliding-window message cache `mcache` (`mcache_len = 5` heartbeat windows retained; `mcache_gossip = 3` most recent windows advertised in `IHAVE`).
  2. **Message-ID Deduplication (`msg_id` Customization):**
     - Default `v1.0` `msg_id` concatenates `(from_peer_id, seqno_u64be)`.
     - The specification explicitly supports custom deterministic content-addressed `message-id` functions `msg_id = H(message.data)` so identical immutable payloads arriving via independent publishers or relays deduplicate prior to mesh forwarding.
  3. **GossipSub v1.1 Hardening Extensions (`/meshsub/1.1.0`):**
     - **Flood Publishing:** Locally originated messages are pushed directly to *all* connected topic peers with score `>= publishThreshold` (not solely mesh members), defeating local eclipse attempts on first-hop publication.
     - **Outbound Mesh Quotas (`D_out`):** Requires at least `D_out` (`D_out < D_low` and `D_out <= D / 2`, e.g., `D_out = 2` when `D = 6`) mesh peers to be outbound connections initiated by the local node, preventing inbound Sybil connection floods from filling all `D` mesh slots.
     - **Score-Retaining Pruning (`D_score`) & Opportunistic Grafting:** When pruning an oversubscribed mesh (`> D_high`), the router retains the top `D_score` (e.g., `4`) peers by score before randomly selecting the remaining `D - D_score` slots (always preserving `D_out` outbound peers). Every `60` heartbeats, if the median score of current mesh peers falls below `opportunisticGraftThreshold`, the router grafts `2` higher-scoring peers above the median.
     - **`PRUNE` Backoff & Signed Peer Exchange (`PX`):** `PRUNE` control frames carry an explicit `backoff` duration (default `60 s`) during which premature `GRAFT` attempts are rejected and penalized, plus an optional `peers[]` Peer Exchange (`PX`) list carrying signed peer records; receivers ingest `PX` records only when the pruning peer's score satisfies `Score(p) >= acceptPXThreshold` (protecting against Sybil poisoning via `PX`).
  4. **Continuous Per-Peer Scoring Function (`P1`–`P7`) & Action Thresholds:**
     - Router score for peer $p$ across subscribed topics $t$ with topic weights $t_i$:
       $$\text{Score}(p) = \text{TopicCap}\left(\sum_{t} t_i \cdot \bigl(w_1 P_1(t) + w_2 P_2(t) + w_3 P_3(t) + w_{3b} P_{3b}(t) + w_4 P_4(t)\bigr)\right) + w_5 P_5 + w_6 P_6 + w_7 P_7$$
     - *Per-Topic Components:*
       - `P1` (*Time in Mesh*, $w_1 > 0$): capped linear tenure score rewarding stable mesh membership;
       - `P2` (*First Message Deliveries*, $w_2 > 0$): decaying counter rewarding peers that deliver valid unseen messages first;
       - `P3` (*Mesh Message Delivery Rate*, $w_3 < 0$) & `P3b` (*Mesh Message Delivery Failures*, $w_{3b} < 0$): quadratic deficit penalty (`deficit^2`) when a mesh peer delivers below the expected rate threshold after an activation window (`P3b` persists across prunes to prevent prune-reset evasion);
       - `P4` (*Invalid Message Deliveries*, $w_4 < 0$): decaying quadratic penalty (`invalid_count^2`) against peers forwarding messages rejected by extended application validators (`REJECT`).
     - *Global Router Components:*
       - `P5` (*Application-Specific Score*, $w_5 > 0$): arbitrary signed score injected by the upper-layer protocol/indexer;
       - `P6` (*IP Colocation Factor*, $w_6 < 0$): quadratic excess penalty (`(n_ip - IPColocationFactorThreshold)^2`) when multiple peers share an IPv4 address or `/64` IPv6 prefix;
       - `P7` (*Behavioral Penalty*, $w_7 < 0$): quadratic penalty for protocol violations (e.g., `GRAFT` during active `PRUNE` backoff or broken `IWANT` promises).
     - *Ordered Enforcement Thresholds (`graylistThreshold < publishThreshold <= gossipThreshold <= 0 <= opportunisticGraftThreshold, acceptPXThreshold`):*
       - `Score(p) < 0`: excluded from mesh `GRAFT` selection and pruned on heartbeat;
       - `Score(p) < gossipThreshold`: router halts `IHAVE` emission to and ignores `IHAVE`/`IWANT` from $p$;
       - `Score(p) < publishThreshold`: excluded from Flood Publishing;
       - `Score(p) < graylistThreshold`: all RPC frames from $p$ are dropped silently.

---

## 2. Merkle-CRDTs: Merkle-DAGs Meet CRDTs (`arXiv:2004.00107v2`)

- **Source Identity & Version:**
  - Héctor Sanjuán (Protocol Labs), Samuli Pöyhtäri (Haja Networks), Pedro Teixeira (Protocol Labs), and Ioannis Psaras (Protocol Labs / University College London), *"Merkle-CRDTs: Merkle-DAGs meet CRDTs"*, `arXiv:2004.00107v2` (2020), alongside reference Go implementation `ipfs/go-ds-crdt`.
  - Canonical URLs:
    - `https://arxiv.org/abs/2004.00107`
    - `https://arxiv.org/html/2004.00107v2`
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Formal Properties (Primary-Source Claims):**
  1. **Merkle-Clocks (`(M, \sqcup)` as a Join-Semilattice Logical Clock):**
     - Classical causality trackers (Vector Clocks, Version Vectors, Dotted Version Vectors) require maintaining one slot per participating replica ID (`O(N_replicas)` state per event), which breaks down in open, dynamic, ad-hoc P2P networks with millions of intermittent churned peers and zero membership registry.
     - A **Merkle-Clock** replaces replica-indexed vector clocks with an immutable, content-addressed **Merkle-DAG** $M = (V, E)$ where each event node $v = (\text{payload}, \text{parents} \subseteq V)$ is identified by its cryptographic hash `CID(v) = H(v)`.
     - Causal ordering is directly encoded in DAG reachability: $u < v$ iff $u$ is an ancestor of $v$; $u \parallel v$ (concurrent) iff neither is an ancestor of the other.
     - Merging two replicas' clocks $M_1$ and $M_2$ is simply DAG union $M_1 \sqcup M_2 = (V_1 \cup V_2, E_1 \cup E_2)$, which is **idempotent**, **commutative**, and **associative** (a join-semilattice) with `O(|heads|)` active root-set representation and zero global replica directory.
  2. **Embedding `CvRDT`, `CmRDT`, and `δ-CRDT` Payloads Inside Merkle-DAGs:**
     - **State-based / Delta-state (`CvRDT` / `δ-CRDT`):** Each DAG node embeds an atomic delta-mutation $\delta_v$ belonging to a join-semilattice $(S, \sqcup_S)$ (such as `G-Set`, `2P-Set`, `OR-Set`, or `LWW-Element-Set`). Because $\sqcup_S$ is commutative, associative, and idempotent, a replica can apply any newly discovered DAG delta $\delta_v$ in **arbitrary arrival order** ($s' = s \sqcup_S \delta_v$) without blocking on missing causal ancestors when payload merges do not require causal delivery, while still fetching missing ancestor CIDs asynchronously to heal history.
     - **Operation-based (`CmRDT`):** When operations only commute for *concurrent* events and require causal order ($u < v \implies u$ applied before $v$), the Merkle-Clock DAG explicitly supplies the exact topological causal barrier before applying $v$.
  3. **Decoupled Two-Component Transport (`Broadcaster` + `DAGSyncer`) & Strong Eventual Consistency (`SEC`):**
     - Synchronization splits cleanly across two transport abstractions:
       - **`Broadcaster` (e.g., GossipSub PubSub):** Broadcasts lightweight current DAG head hashes (`CID`s or small inline delta frames) to online topic subscribers.
       - **`DAGSyncer` (e.g., content-addressed swarm / DHT / Bitswap):** Pulls any missing ancestor or child DAG nodes by cryptographic hash on demand whenever a dropped PubSub packet, late join, or network-partition heal reveals unseen parent `CID`s.
     - **Strong Eventual Consistency (`SEC`):** Any two replicas that have observed the same set of root `CID`s (and resolved their transitive Merkle-DAG closures) hold the **exact same DAG** and therefore converge deterministically to the **exact same CRDT state**, surviving arbitrary packet loss, duplication, reordering, and multi-day offline partitions.
  4. **Self-Verifying Integrity Over Untrusted Peers:**
     - Because every node's identifier is its cryptographic digest (paired with author digital signatures inside payloads where write authorization applies), untrusted storage/relay peers can host, cache, and serve DAG branches without being able to forge or reorder causal history.

---

## 3. Farcaster Protocol Hub CRDTs (`SPECIFICATION.md`) and Snapchain

- **Source Identity & Version:**
  - Farcaster Protocol Specification (`farcasterxyz/protocol`, `docs/SPECIFICATION.md`) and Farcaster Snapchain Storage & Consensus Specification (`farcasterxyz/snapchain`, `src/storage/store/stores.rs` & architecture docs).
  - Canonical URLs:
    - `https://github.com/farcasterxyz/protocol/blob/main/docs/SPECIFICATION.md`
    - `https://github.com/farcasterxyz/snapchain`
    - `https://docs.farcaster.xyz/reference/contracts/reference/storage-registry`
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Parameters (Primary-Source Claims):**
  1. **Per-FID `LWW-Element-Set` CRDT Stores (`Reaction CRDT`, `Link CRDT`, `Cast CRDT`, `UserData CRDT`):**
     - Farcaster partitions social state strictly by author identity (`m.data.fid`, the user's Farcaster ID) across specialized CRDT sets so different users' writes never contend on the same CRDT slot.
     - **`Reaction CRDT` (`ReactionAdd` / `ReactionRemove`):**
       - Slot/conflict key: `(m.data.fid, m.data.body.target [target_cast_id | target_url], m.data.body.type [LIKE | RECAST])`.
       - Two messages sharing the same `(fid, target, reaction_type)` conflict and are resolved into a single active `Add` or `Remove` tombstone entry via a deterministic 3-tier total order:
         1. *Timestamp LWW:* Higher `m.data.timestamp` (Farcaster epoch seconds) wins; lower timestamp is discarded;
         2. *Remove-Wins Tie-Breaker:* If `m1.data.timestamp == m2.data.timestamp` and one message is `ReactionRemove` while the other is `ReactionAdd`, **`ReactionRemove` wins** and `ReactionAdd` is discarded;
         3. *Lexicographical Hash Tie-Breaker:* If both timestamp and message type (`Add` vs `Add` or `Remove` vs `Remove`) are identical, the message with the higher lexicographical `hash` byte array wins.
     - **`Link CRDT` (`LinkAdd` / `LinkRemove`):** Applies the identical `(fid, link_type, target_fid)` `LWW-Element-Set` with `Timestamp -> Remove-Wins -> Hash` total ordering for social follow/relationship graphs.
     - **`Cast CRDT` (`CastAdd` / `CastRemove`):** Keyed by `(fid, target_hash)`, where `CastRemove` permanently tombstones a user's earlier `CastAdd` (remove-wins permanently once tombstoned for that cast hash).
  2. **On-Chain `StorageRegistry` Quotas vs. FIFO Pruning:**
     - Accounts rent **1-year expiring storage units** from Farcaster's `StorageRegistry` contract on Optimism (non-refundable annual rental fee rather than a refundable state-slot deposit).
     - Each rented storage unit grants fixed per-store message allowances per FID (standard store configuration in `SPECIFICATION.md` and `snapchain` `stores.rs`: `5,000` Casts, `2,500` Reactions, `2,500` Links, `50` UserData records, and `25`–`50` Verifications).
     - When a user exceeds their rented message allowance in a store, the message with the lowest `(timestamp, hash)` order in that store is **FIFO-pruned** (scheduled hourly on Hubble hubs to reduce sync thrash).
  3. **Why Farcaster Transitioned From Pure Hubble Delta-Graph Gossip to `Snapchain`:**
     - Under pure Hubble wall-clock `LWW` CRDT gossip without causal sequence numbers or block ordering, client clock skew, future-timestamped messages, and asynchronous hourly pruning caused temporary state divergence across hubs.
     - `Snapchain` (`farcasterxyz/snapchain`) introduces sharded BFT block ordering (**Malachite** BFT consensus in Rust across `Shard 0` chain/registry metadata and FID-partitioned data shards `Shard 1..K` backed by RocksDB) while retaining the per-FID store validation rules (`CastStore`, `ReactionStore`, `LinkStore`, `UserDataStore`) and per-unit storage caps.
