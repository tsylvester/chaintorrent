# Primary-Source Evidence Capture: EigenTrust, Local Personalized PageRank, and SybilRank Graph Aggregation

- **Evidence ID:** `E-HC-LAY-03`
- **Research Area / Question:** `hash-card` / `Q-LAYER-PARTITION-AND-SOCIAL-INTERACTIONS` (Step 5)
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (peer-reviewed WWW 2003, FOCS 2006 / *Internet Mathematics* 2007, and USENIX NSDI 2012 algorithmic specifications, equations, and complexity/Sybil bounds examined via `search_web`)

---

## 1. EigenTrust (`Kamvar, Schlosser, Garcia-Molina — WWW 2003`)

- **Source Identity & Version:**
  - Sepandar D. Kamvar, Mario T. Schlosser, and Hector Garcia-Molina (Stanford University), *"The EigenTrust Algorithm for Reputation Management in P2P Networks"*, Proceedings of the 12th International World Wide Web Conference (`WWW 2003`), Budapest, Hungary, May 2003, pp. 640–651 (`DOI: 10.1145/775152.775242`).
  - Canonical URL: `https://nlp.stanford.edu/pubs/eigentrust.pdf`
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Mathematical Properties (Primary-Source Claims):**
  1. **Local Net Satisfaction & Non-Negative Row Normalization ($s_{ij} \to c_{ij}$):**
     - Each peer $i$ records direct local interaction satisfaction with peer $j$ as $s_{ij} = \text{sat}(i, j) - \text{unsat}(i, j)$.
     - Before transitive aggregation, EigenTrust clamps negative local trust to zero and row-normalizes across all peers:
       $$c_{ij} = \frac{\max(s_{ij}, 0)}{\sum_{k} \max(s_{ik}, 0)}$$
       (falling back to a pre-trusted seed distribution $\vec{p}$ if $\sum_k \max(s_{ik}, 0) = 0$).
     - *Why Non-Negative Clamping Is Required:* Clamping $\max(s_{ij}, 0)$ guarantees $c_{ij} \ge 0$ and $\sum_j c_{ij} = 1$ (making $C$ a row-stochastic Markov matrix), preventing two structural attacks: (a) "enemy-of-my-enemy" sign inversion where negative trust multiplied across two hops turns malicious peers positive, and (b) ego-inflation where a peer assigns large negative scores to competitors to boost its own relative share.
  2. **Transitive Trust & Pre-Trusted Seed Vector ($\vec{p}$) Against Malicious Collectives:**
     - Raw transitive aggregation $\vec{t} = C^T \vec{t}$ fails when a disconnected or absorbing **malicious collective** forms a closed mutual-praise ring ($c_{ab} = 1, c_{ba} = 1$ with zero outbound edges to honest peers), capturing stationary eigenvector mass.
     - EigenTrust breaks malicious collectives and guarantees a unique, convergent stationary vector via a teleportation/restart distribution $\vec{p}$ ($p_i \ge 0, \sum_i p_i = 1$) concentrated on trusted seed peers, iterating:
       $$\vec{t}^{(k+1)} = (1 - a)\, C^T \vec{t}^{(k)} + a\, \vec{p}, \qquad a \in (0, 1)$$
     - Setting $\vec{p} = \vec{e}_v$ (or viewer $v$'s own explicit 1-hop trust set) specializes EigenTrust directly from a global pre-trusted anchor into **viewer-personalized subjective transitive trust**!

---

## 2. Personalized PageRank and Local Sublinear `ApproximatePageRank` (`Andersen, Chung, Lang — FOCS 2006`)

- **Source Identity & Version:**
  - Reid Andersen (UC San Diego), Fan Chung (UC San Diego), and Kevin Lang (Yahoo! Research), *"Local Graph Partitioning using PageRank Vectors"*, Proceedings of the 47th Annual IEEE Symposium on Foundations of Computer Science (`FOCS 2006`), pp. 475–486 (`DOI: 10.1109/FOCS.2006.44`; journal version *"Using PageRank to Locally Partition a Graph"*, *Internet Mathematics* 4(1), 2007, pp. 35–64).
  - Canonical URLs:
    - `https://ieeexplore.ieee.org/document/4031383`
    - `https://mathweb.ucsd.edu/~fan/wp/localpartition.pdf`
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Complexity Bounds (Primary-Source Claims):**
  1. **Personalized PageRank (`PPR`) Equation:**
     - Given a graph $G = (V, E)$ with random-walk transition matrix $W$ and a personalized seed distribution $s$ (e.g., $s(v) = 1$ for viewer $v$) with teleportation/restart probability $\alpha \in (0, 1)$, the Personalized PageRank vector $\text{pr}(\alpha, s)$ is the unique solution to:
       $$\text{pr}(\alpha, s) = \alpha\, s + (1 - \alpha)\, \text{pr}(\alpha, s)\, W$$
     - Unlike global PageRank ($s = \frac{1}{|V|} \mathbf{1}$), $\text{pr}(\alpha, s)$ decays geometrically by $(1 - \alpha)^d$ with social-graph distance $d$ from viewer $v$ (`1`-hop follows receive $O(\alpha (1-\alpha) / \deg^+(v))$, `2`-hop friends-of-friends receive $O(\alpha (1-\alpha)^2)$, while unreached Sybil islands receive exact `0`).
  2. **The `ApproximatePageRank` ("ACL Local Push") Algorithm Over Partial Local Graphs:**
     - Maintains two sparse hash-map vectors initialized locally at the viewer: approximate PageRank $p \leftarrow \mathbf{0}$ and residual mass $r \leftarrow s$.
     - While there exists any vertex $u$ whose residual exceeds $\epsilon \cdot d(u)$ (where $d(u) = \max(\deg^+(u), 1)$ and $\epsilon > 0$ is the truncation tolerance), executes `push(u)`:
       1. Adds $\alpha \cdot r(u)$ into $p(u)$;
       2. Distributes $(1 - \alpha) \cdot r(u)$ across $u$'s outgoing neighbors (in the lazy walk convention of ACL 2006, keeps $\frac{1-\alpha}{2} r(u)$ in $r(u)$ and adds $\frac{1-\alpha}{2 d(u)} r(u)$ to $r(w)$ for each $(u, w) \in E$; in standard directed random-walk push, sets $r(u) \leftarrow 0$ and adds $\frac{1-\alpha}{d(u)} r(u)$ to each neighbor $r(w)$).
     - **Loop Invariant & Sublinear Complexity Bound:**
       - Every `push` preserves the exact linear invariant $p + \text{pr}(\alpha, r) = \text{pr}(\alpha, s)$.
       - Because each push on $u$ removes at least $\alpha \epsilon d(u)$ total mass from $\|r\|_1$ (starting from $\|s\|_1 = 1$), the total sum of vertex degrees across all push operations—and therefore the **total runtime and active support volume**—is strictly bounded by:
         $$\sum_{\text{pushes}} d(u) \le O\!\left(\frac{1}{\alpha \epsilon}\right)$$
       - Crucially, $O\bigl(\frac{1}{\alpha \epsilon}\bigr)$ is **completely independent of global graph size $|V|$ and $|E|$**! Consequently, a local client or `AppView` holding only a **partial, non-exhaustive gossip view** of the social graph around viewer $v$ computes $p$ deterministically in milliseconds (`~10^4` arithmetic ops for $\alpha = 0.25, \epsilon = 4 \times 10^{-4}$).

---

## 3. SybilRank (`Cao, Sirivianos, Yang, Pregueiro — USENIX NSDI 2012`)

- **Source Identity & Version:**
  - Qiang Cao (Duke University), Michael Sirivianos (Cyprus University of Technology / Duke), Xiaowei Yang (Duke University), and Tiago Pregueiro (Tuenti Technologies), *"Aiding the Detection of Fake Accounts in Large Scale Social Online Services"*, Proceedings of the 9th USENIX Symposium on Networked Systems Design and Implementation (`NSDI 2012`), San Jose, CA, April 2012, pp. 197–210.
  - Canonical URL: `https://www.usenix.org/conference/nsdi12/technical-sessions/presentation/cao`
- **Evidence Level:** `reviewed`.
- **Examined Mechanisms & Sybil Bounds (Primary-Source Claims):**
  1. **Fast-Mixing Honest Region vs. Sparse-Cut Attack Edges ($g$):**
     - Models a social graph $G = (V, E)$ partitioned into a fast-mixing honest region $H$ (mixing time $O(\log n)$) and an arbitrarily large attacker-controlled Sybil region $S$ connected to $H$ across only $g$ **attack edges** (social-engineering links where an honest user mistakenly follows/vouches for a Sybil).
     - Within $S$, an adversary can freely fabricate millions of Sybil identities and arbitrarily dense internal edges at zero cost.
  2. **Early-Terminated Power Iteration ($w = O(\log n)$) + Degree Normalization:**
     - Initializes total trust $T^{(0)}$ equally across trusted seed nodes ($v \in S_{\text{seeds}}$) and propagates trust iteratively across edges:
       $$T^{(i)}(v) = \sum_{(u, v) \in E} \frac{T^{(i-1)}(u)}{\deg(u)}$$
     - **Early Termination:** Terminates after $w = \lceil \log_2 n \rceil$ iterations rather than iterating to the global stationary distribution $\pi(v) = \frac{\deg(v)}{2|E|}$ (which would leak trust proportionally to total fabricated Sybil degree!).
     - **Degree Normalization:** Ranks each node $v$ by degree-normalized trust:
       $$\hat{T}(v) = \frac{T^{(w)}(v)}{\deg(v)}$$
       so a Sybil hub that inflates its internal degree $\deg(v)$ inside $S$ simultaneously divides its score by $\deg(v)$, gaining zero net ranking advantage.
  3. **Formal $O(g \log n)$ Sybil Influence Bound:**
     - Because each power iteration leaks at most $O(g)$ units of trust across the $g$ attack edges into $S$, terminating after $w = O(\log n)$ steps strictly bounds the **aggregate trust captured by the entire Sybil region $S$** (regardless of whether the attacker creates $10^3$ or $10^9$ Sybil accounts!) to $O(g \log n)$, forcing the average per-Sybil degree-normalized rank $\hat{T}(s)$ toward zero as $|S|$ grows.
