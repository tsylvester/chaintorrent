# Post-quantum credential KEM: the two derivations

The derivations behind candidate C12 of the [research notebook](cryptography-research-notebook.md), written out so a reader can check them. The notebook holds their provenance and the [critical path](cryptography-critical-path.md) their current standing; this file holds the mathematics.

## Standing of this document

Current as of ledger log 57 (2026-12-04). Both derivations are written out in full mathematical detail and have been independently re-derived, confirmed, and reconciled by a blind second-agent pass (`Log 57`, `S45`, `E94`: [PQ Rederivation Summary Conclusion.md](<PQ Rederivation Summary Conclusion.md>)).

In Logs 50, 55, and 57, full-text scrutiny of `E55`, `E56`, `E58`, and `E78` (`[MP12]`), execution of [pq_params_and_hash_benchmarks.py](scripts/pq_params_and_hash_benchmarks.py) (`E93`), and blind second-agent verification (`E94`) discharged all four unstructured proof steps (`S35`), excluded rank-2 NTRU (`X30`) and code/isogeny alternatives (`X34`), derived `Module-LWE` `C12-MP` (including optional Planted-Bézout `(1 + fg, f)` hint columns) with exact integer coset invariants and 0-byte `FO` capsule checks (`S36`), proved `k = 2` attribution-stripping and `k = 0` `U_1 = G` breaks in Derivation Two (`S27`, `S45`), and confirmed NIST Category 3 and Category 5 parameter tables within `< 5.1%` (`S44`, `S45`). Each step that leans on a source names it by its evidence ID in the notebook; each step that is ours says so.

The question they answer is the notebook's Q12: does a credential KEM exist that is secure against a quantum adversary and still meets the credential interface of [cryptography.md](cryptography.md), namely constant-size credentials across any number of sales, a capsule whose cost does not depend on the number of entitlements, a public validity check, authorship at sale without the master secret, non-convertibility under the entitlement scope, and holder authorship under the asset scope.

## Common setting

Integers `n`, `m`, a prime modulus `q`. A uniformly random matrix `A` over `Z_q` with `n` rows and `m` columns. The kernel lattice of `A` is `K(A) = { z in Z^m : A·z = 0 mod q }`. A short basis of `K(A)` is the master secret; with it the issuer samples short vectors in any coset of `K(A)` from a discrete Gaussian (E56).

The base scheme is the dual of Regev's encryption (E56), proved secure with a quantum-accessible identity oracle in E57:

- A **target** is a vector `u` in `Z_q^n`.
- A **credential** for `u` is a short vector `e` with `A·e = u mod q`.
- A **capsule** for `u` encapsulating a message `mu` is `(c0, c1) = (A^T·s + x, u^T·s + x' + encode(mu))` for a uniform `s` and short noise `x`, `x'`.
- **Decapsulation** computes `c1 − e^T·c0 = encode(mu) + (x' − e^T·x)`, and the bracket is small because `e`, `x` and `x'` are short.

Two facts are read straight off this shape and both derivations use them. Every short preimage of `u` recovers the same `mu` from the same capsule, so one capsule serves every holder. And whether a vector is a credential is checkable from public values: `A·e = u` and a norm bound.

## Derivation one: the asset scope

### Construction

One target `u` per parameter set, as the asset scope fixes one identity per parameter set.

- **Issuance.** The issuer samples a short preimage of `u` for each minted entitlement. This is the scheme of E55 read as a credential KEM: each user holds a distinct short vector in one shared lattice and one common ciphertext serves them all.
- **Published hints.** At setup the issuer samples short preimages `x_0, x_1, …, x_k` of `u`, publishes the differences `z_i = x_i − x_0` for `i = 1 … k` as part of the parameter set, and does not publish `x_0`. Each `z_i` is a short vector of `K(A)`. Write `L(Z)` for the lattice they generate.
- **Authorship at sale.** A holder of a credential `e` samples `e'` from a discrete Gaussian over the coset `e + L(Z)`, at a width fixed by the `z_i` alone, and delivers `e'`.

### What authorship at sale achieves

`e'` is a short preimage of `u`, since it differs from `e` by a kernel vector. The Gaussian over a coset depends on the coset and not on the representative the holder started from (E56's sampler), so the width never grows: after any number of sales a credential is one short vector of the same norm bound. No master secret is used. This is the property C11 has through rerandomization along the public direction `(F_I, g2)`; here the public directions are the `z_i`.

Two limits against C11, both ours. A rerandomized credential is fresh only inside its coset of the rank-`k` lattice `L(Z)`, so its entropy is bounded by `k` and the width. And two credentials derived from one another are publicly linkable, because their difference lies in `L(Z)`; C11's tuples of one identity are likewise linkable through the pairing.

### The claim

A party that holds `A`, `u` and `z_1 … z_k`, and no preimage of `u`, cannot distinguish the message of a capsule.

### The problem it reduces to

E55's Definition 15, with its centre matrix set to zero. Given `A`, `u` and `k'` short preimages of the target as hints, distinguish a noisy LWE sample under the augmented matrix, the row `u` stacked on `A`, from a noisy uniform point of the orthogonal complement of the span of the augmented hints `(1 ∥ x_i)`. The complement replaces the full space because each hint does decrypt: the inner product of an augmented hint with a real sample is small. E55's Theorem 18 reduces LWE to this problem, with example parameters `k' = m/10`, `σ = Θ(n)`, `σ′ = Θ(n^5)`, `q = Θ(n^5)`, `m = Θ(n log n)`.

Note the orientation: E55 writes its preimages for the target's negation and its matrices transposed relative to this file. Nothing below depends on the convention.

### Sketch of the argument

Write `W_X` for the orthogonal complement of the span of all `k + 1` augmented hints `(1 ∥ x_0), …, (1 ∥ x_k)`, and `W_Z` for the orthogonal complement of the span of the augmented differences `(0 ∥ z_1), …, (0 ∥ z_k)`. Since the differences lie in the span of the hints, `W_X` is contained in `W_Z`, and `W_X` is `W_Z` cut by the single further equation that `(1 ∥ x_0)` imposes.

**Step 1, computational.** Take the E55 problem with `k' = k + 1` hints. Its hardness says a capsule is indistinguishable from a noisy uniform point of `W_X`, even to a party that holds `x_0 … x_k`. A reduction that holds the hints computes the differences and gives the adversary `A`, `u` and the `z_i`, which is less than the reduction holds. So to the adversary of the claim, a capsule is indistinguishable from a noisy uniform point of `W_X` with `encode(mu)` added to its first coordinate.

**Step 2, statistical.** Write a point as `(y_0 ∥ y)`. Membership of `W_Z` constrains only `y`: it requires `z_i^T·y = 0` for every `i`, and leaves `y_0` free. Membership of `W_X` adds `y_0 = −x_0^T·y`. So a uniform point of `W_X` is a uniform `y` of the constrained set together with `y_0 = −x_0^T·y`, and a uniform point of `W_Z` is the same `y` together with an independent uniform `y_0`.

The adversary does not hold `x_0`. For a fixed `x_0`, the map `y ↦ x_0^T·y` over the constrained set depends on `x_0` only modulo the span of the `z_i`, and for two inputs that differ outside that span the outputs collide with probability `1/q` over a uniform `y`. That is a universal hash family keyed by `y`. By the leftover hash lemma, if `x_0` retains enough min-entropy modulo the span of the `z_i`, conditioned on everything the adversary sees, then `x_0^T·y` is statistically close to uniform given `y`, and the two distributions of Step 2 are statistically close.

**Step 3.** In a noisy uniform point of `W_Z` the first coordinate is uniform and independent of the rest, so adding `encode(mu)` to it leaves a distribution that does not depend on `mu`.

### The entropy condition (discharged in full text, Log 50, `S35`)

Step 2's conditional distribution, torus noise propagation, zero-centre reduction, and target-independence all resolve cleanly from the full texts of `E55` (`Definition 15`, `Theorem 18`, `Lemma 22`) and `E56` (`Lemmas 2.7, 2.10, 5.1, 5.2`):

1. **Zero-centred hints (`E55` Theorem 18 + Lemma 22).** `E55` Theorem 18 already composes its unit-centre reduction with `Lemma 22` (`Rényi` divergence `R ≤ exp(k'·(2^{-n+3} + 2π‖C‖^2/σ^2)) = O(1)` for `‖c_i‖ = 1`, `σ = Θ(n)`, `k' ≤ n`) to establish hardness of zero-centred `(k', S)-LWE` over total dimension `M = m_base + k' + n` with **anisotropic** covariance `S = diag(σ·I_{M-n}, σ'·I_n)`, `σ' = Θ(n^5)`, and prime `q ≥ Ω(σ'·√log M)`.
2. **Exact conditional Gaussian & mod-`q` injectivity.** For any fixed solution `A·t_u = u mod q`, each `x_i ∼ t_u + D_{Λ^⊥(A), S, -t_u}` (`E56` Lemma 5.2). Given `z_i = x_i − x_0` (`i = 1 … k`), completing the square in `∏_{i=0}^k exp(-π‖S^{-1}(x_0 + z_i)‖^2)` shows `x_0 | (A, u, Z)` is **identically distributed** to `D_{t_u + Λ^⊥(A), S/√(k+1), c_Z}` with `c_Z = -(1/(k+1))∑_{i=1}^k z_i`. Since `q ≥ Ω(σ'·√log M)` (`E55` Theorem 18), `‖x_0‖_∞ < q/2` with probability `1 − 2^{-Ω(n)}`, so `x_0 ↦ x_0 mod q` is injective on the support of `x_0`. When `σ/√(k+1) ≥ 2·η_ε(Λ^⊥(A))` and `A` has full rank mod `q` (`1 − q^{-n}`, `E56` Lemma 5.1), `E56` Lemma 2.10 bounds the point mass by `(1/(1-ε))·q^n / det(S/√(k+1))`, yielding:

   `H_∞([x_0] | A, u, Z) ≥ (M − n)·log2(σ/√(k+1)) − n·log2(q·√(k+1)/σ') − k·log2(q) − 1`

   Accounting for `E55`'s wide `σ'` block (`q/σ' = Θ(√log M)`) removes the apparent `5n·log n` deficit: on `M = C_m·n·log2 q` and `σ = Θ(n)`, the positive term is `Θ(n·log q·log n)` while `(k + 1)·log2 q + 2λ` is satisfied whenever `k ≤ (C_m/2)·n`.
3. **2-universal hash across torus noise (`E55` Definition 15).** Because `q` is prime, `F_q` is a field and the dual of `F_q^M / span(Z)` is canonically `Z^⊥`, so `{ y ↦ -x_0^T·y mod q }_{y ∈ Z^⊥}` has collision probability **exactly `1/q`** on distinct cosets `[x_0] ≠ [x'_0]`. Because `E55` Definition 15 adds independent continuous torus noise `ν_α^{M+1}` *after* sampling `(1/q)·U(W_X)`, statistical distance `≤ (1/2)√(q · 2^{-H_∞([x_0]|A,u,Z)})` is preserved with zero loss by the data-processing inequality.
4. **Target-independence of `Z`.** Under asset scope (`Alternative B`) each parameter set fixes a single target `u`, so hints are never reused across targets; moreover, factoring `∑_{x_0 ∈ t_u + Λ^⊥(A)} ∏_{i=0}^k ρ_S(x_0 + z_i) = ρ_joint(Z) · ρ_{S/√(k+1)}(t_u − c_Z + Λ^⊥(A))` shows by `E56` Lemma 2.7 that when `σ/√(k+1) ≥ η_ε(Λ^⊥(A))`, the joint law of `(z_1, …, z_k)` is within statistical distance `O(k·ε) = 2^{-Ω(n)}` of zero-coset kernel differences, independent of `u`.

### Structured-module instantiation `C12-MP`, rank-2 NTRU exclusion (`X30`), and `FO` capsule check (`S36`)

Unstructured `Z_q` matrices carry `O(n^2 log^2 q)` public keys. Moving to cyclotomic rings `R = Z[X]/(X^d + 1)` (`d` a power of 2, so `Q[X]/(X^d+1)` is a field) reveals a sharp structural split:

- **Rank-2 NTRU (`E58` `2014/794`) is excluded (`X30`).** In `E58`, `A = [1 | h] ∈ R_q^{1 × 2}` has a rank-1 kernel `R_q`-module. Full-text inspection of `E58` `Algorithm 2` (`lines 870–915`) shows that *any* single short kernel vector `(z_1, z_2)` (`z_1 + h * z_2 = 0 mod q`) lets any non-holder run Extended-Euclidean NTRU basis completion to recover a full short trapdoor basis of `Λ_{h,q}` and open every capsule.
- **`C12-MP` over `[MP12]` (`E78`) gadget-trapdoor modules reduces directly to plain `Module-LWE`.** Take prime `p`, generate `(A_0, T_0) ← MP.GenTrap` (`A_0 ∈ R_p^{ν × μ_0}`, `ν ≥ 3`, `μ_0 = μ_bar + ν·τ`), sample short `R_Z ← D_{R^{μ_0 × 2}, σ_Z}` and ternary `m_2 ← D_{R, 1}`, set `A_1 := -A_0·R_Z mod p ∈ R_p^{ν × 2}` and `z_top := R_Z·[2; m_2] ∈ R^{μ_0}` (over `R`, unreduced), publish `(A = [A_0 | A_1], u, z_pub = (z_top, 2, m_2))`, and **erase `R_Z`**.
  - *Issuance:* sample `b_1, b_2 ← D_{R, σ_sale}`, sample `a ← MP.SampleD(T_0, A_0, u − A_1·[b_1; b_2], s_0)`, output `e = (a, b_1, b_2) ∈ R^{μ_0+2}`.
  - *1D holder rerandomization & exact integer invariants (`R09`, `S19`, `S37`):* any holder of `(a, b_1, b_2)` samples `r ← D_{Z^d, σ_sale/2, -b_1/2}` over `Z^d` (no lattice-basis sampler needed) and outputs `e' = e + r·z_pub = (a + r·z_top, b_1 + 2r, b_2 + r·m_2)`. Then `b'_1 ∼ D_{(b_1 mod 2)+2Z^d, σ_sale, 0}` is history-independent (`S19`) with fixed norm `‖b'_1‖_2 ≤ B_{b1}`, while the public integer ring-linear invariants `Φ_1(e) = 2a − z_top·b_1` and `Φ_2(e) = m_2·b_1 − 2b_2` are **identically unchanged** across `∞` resales! Proving `A·e = u mod p`, `‖b_1‖_2 ≤ B_{b1}`, `‖Φ_1(e)‖_2 ≤ B_1`, and `‖Φ_2(e)‖_2 ≤ B_2` with `E77` (`2022/284`, `c_bar = 1`, `α_slack = 1`) guarantees bounded `(a, b_1, b_2)` and eternal resalability even against a malicious prover.
  - *Direct `Module-LWE` KEM confidentiality (no `k`-LWE SVD needed):* encapsulate `μ ← {0,1}^d` as `(c_{0,0} = A_0^T·s + x_0, c_{0,1} = A_1^T·s + x_1, c_1 = u^T·s + x' + ⌊p/2⌋·μ)` and `K = H'(ctx ‖ μ)`. Replacing `x_1` with `x̃_1 − R_Z^T·x_0` incurs `O(1)` order-2 Rényi loss on search-KEM (`E55` Lemmas 13–14) for polynomial `σ_{x1} ≥ √(2π)·B_shift`, after which `MP.GenTrap` pseudorandomness and one plain `Module-LWE` hybrid replace `(c_{0,0}, c_1)` with uniform `U(R_p^{μ_0} × R_p)`, hiding `μ` information-theoretically (and `K` in QROM via `O2H`).
  - *0-byte `FO` holder capsule well-formedness:* derandomizing `(s, x_0, x_1, x') := G_FO(ctx ‖ μ)` into a noise box where every valid `(a, b_1, b_2)` satisfies `‖x' − a^T·x_0 − b^T·x_1‖_∞ < ⌊p/4⌋` (`E78` Lemma 6.2) ensures that if *any* valid credential accepts `c == Encaps(pp, μ_hat; G_FO(ctx ‖ μ_hat))`, `c` lies in the zero-error box so *every* valid credential recovers the exact same `μ_hat` and `K`.
  - *`I_ν`-prefix reconstruction & verified Core-SVP BKZ parameter sets (`S44`, `E93`, `d = 256`, `m_2 = 1 + 2X`):* because `A_0 = [I_ν | A'_{bar} | A_{gad}]` begins with `I_ν` and `‖a‖_∞ ≤ B_a ≪ p/2`, the first `ν` polynomials `a_head ∈ R^ν` are uniquely reconstructed from `e_{rest} = (a_{tail}, b_1, b_2)` as `a_head = (u − A_{rest}·e_{rest}) mod^± p`, omitting `ν` polynomials from stored credentials and `T3` envelopes. Because `[MP12]` decryption correctness requires `p / σ_{x0} ≥ 34·‖a‖_2 ≈ 2^{28.7}–2^{30.9}`, primal-uSVP BKZ (`β ≥ 625` Cat 3; `β ≥ 874` Cat 5) fixes:

| Profile (`d = 256`, `σ_{R0} = 1.5`, `σ_{x0} = 2.0`) | `ν` | `log2 p` | `b_{gad}` (`τ`) | `μ = μ_0 + 2` | Core-SVP `β` (cls / q-sieve) | Credential `sk` | Capsule (raw / rounded) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Cat 3 Floor (`2^{-260}` subgaussian `FO`)** | `7` | `30` | `64` (`5`) | `51` | `625` (`182.5b` / `165.6b`) | `26.88 KiB` | `48.75` / **`45.56 KiB`** |
| **Cat 3 Floor (Strict Cauchy–Schwarz `0`-error)** | `8` | `34` | `128` (`5`) | `58` | `631` (`184.3b` / `167.2b`) | `32.12 KiB` | `62.69` / **`53.66 KiB`** |
| **Cat 5 Target (`2^{-260}` subgaussian `FO`)** | `10` | `32` | `256` (`4`) | `62` | `906` (`264.6b` / `240.1b`) | `35.00 KiB` | `63.00` / **`61.16 KiB`** |
| **Cat 5 Target (Strict Cauchy–Schwarz `0`-error)** | `11` | `35` | `128` (`5`) | `79` | `915` (`267.2b` / `242.5b`) | `43.94 KiB` | `87.50` / **`75.75 KiB`** |

### Reconciliation & closure of derivation one (`Log 57`, `S45`, `E94`)

- Blind second-agent re-derivation (`E94`) independently confirmed every step of Derivation One and `C12-MP` within `< 5.1%` (`32.31` vs. `32.12 KiB` Cat 3 `sk`, `44.56` vs. `43.94 KiB` Cat 5 `sk`), adding an optional Planted-Bézout `(1 + fg, f)` tail (`a_{m_0+1} = -A_0·d̃ + f·z_{rand}`, `a_{m_0+2} = g·A_0·d̃ - (1+fg)·z_{rand}`) that makes the two hint columns exact uniform mod `p` subject to `A·d = 0` (`‖d‖_2 ≈ 40`, `CBD_2` capsule noise across all coordinates, and `DLP14` Lemma 2 negacyclic Euclidean isometry for memoryless coset resampling over `w_⊥(x) = g_d·x - d·⟨d, x⟩_R`), plus explicit `p ≡ 5 (mod 8)` primes (`1073741789`, `17179869053`, `4294967197`, `34359737917`) matching `E77` `Lemma 2.6`. No open research items remain in Derivation One.

## Derivation two: the entitlement scope

### What the entitlement scope requires

Each entitlement has its own cryptographic identity `I`, a leaked credential attributes to its entitlement, and a credential for one entitlement cannot be converted into one for another. At the same time one common capsule must be opened by every entitlement of the asset. In C11a this is the all-wildcard pattern: the capsule `(U, V, W)` names no identity, and a holder combines `V` and `W` with its own `I`.

### The lattice form of the wildcard pattern

In the shape of the standard identity-matrix lattice constructions, take public matrices `A`, `B_0`, `B_1` and a target `u`, and let the identity `I` be small, so that multiplying by it does not destroy shortness.

- A **credential** for `I` is a short pair `(e1, e2)` with `A·e1 + (B_0 + I·B_1)·e2 = u`.
- A **capsule** carries LWE samples under each matrix separately: `c0 = A^T·s + x0`, `cB0 = B_0^T·s + x1`, `cB1 = B_1^T·s + x2`, and `c1 = u^T·s + x3 + encode(mu)`.
- **Decapsulation** by the holder of `I` computes `c1 − e1^T·c0 − e2^T·(cB0 + I·cB1)`.

The capsule must carry `cB0` and `cB1` separately because it cannot name `I`; that is what makes it a wildcard.

### The observation

Rewrite the credential equation as `A·e1 + B_0·e2 + B_1·(I·e2) = u`. So `(e1, e2, I·e2)` is a short preimage of the one target `u` under the one wide matrix `M = [A | B_0 | B_1]`, for every entitlement of the asset, whatever its identity. And decapsulation is the inner product of that long vector with `(c0, cB0, cB1)`.

Three consequences.

**Unattributable material exists.** Any short preimage `(f1, f2, f3)` of `u` under `M` opens every capsule, by the same inner product, whether or not `f3` is a multiple of `f2`. Such a vector passes no credential validity check for any identity and opens capsules all the same.

**Coalitions reach it.** Two credentials for different entitlements give two short preimages of `u` under `M`, and their difference is a short vector of the kernel lattice of `M`. A coalition of about as many holders as that lattice has dimensions holds a full-rank set of short kernel vectors, converts it to a short basis by the standard procedure, and can then sample short preimages of `u` under `M` at will. So master hiding and attribution hold only against coalitions below about the dimension of the wide lattice.

**Rerandomization hints make it worse.** Hints that let the holder of `I` rerandomize are short kernel vectors of `[A | B_0 + I·B_1]`, and each lifts to a short kernel vector of `M` in the same way. Published per entitlement, they accumulate across all entitlements and bound the total number that may ever be minted before the public material alone yields a short basis, which contradicts unbounded issuance. Held privately and passed along each ownership chain, they accumulate across a coalition and lower the bound of the previous paragraph by a factor of the hints per entitlement.

### Why C11a does not have this limit

In C11a a credential is `(g1^alpha · F_I^r, g2^r)`. The credentials of different entitlements also satisfy linear relations, but in the exponents, with coefficients that are discrete logarithms nobody knows; a coalition cannot do the linear algebra, and recovering the master element is a co-CDH instance for every coalition size. In the lattice scheme the linear relations hold over the integers in the clear. The only barrier is shortness, and enough samples defeat it.

### Structured lattices sharpen the limit

Over the ring-structured lattices that give kilobyte keys and capsules (E58), a short vector multiplied by the ring's monomials yields as many independent short vectors as the ring has dimensions. One credential difference then contributes a whole block of kernel vectors, and the coalition needed falls from about the integer dimension to about the module's rank, which is a handful of holders. Compactness and coalition resistance trade directly against each other in this family.

### What follows

Under the entitlement scope, non-convertibility and master hiding against every coalition are not available in this family as derived. A bounded-coalition form is available, with the bound set by the wide lattice's dimension, as in E55's own bound of `m/c` traitors. This agrees with the reason E55 gives in its open problems: each user owns part of one shared secret.

What would bend to carry the entitlement scope across is its attribution: either to a published coalition bound, or by using the asset scope for every suite. The notebook records non-convertibility as a stronger and non-mandatory property (S15), and the choice is held for its Q16.

### Reconciled bounds & boundary of derivation two (`Log 57`, `S27`, `S45`, `X34`, `E94`)

- **Confirmed sharp bounds (`E94` Theorem 2.1):** (1) Setting `B_1 = G` (`[MP12]` public gadget) fails at **`k = 0` (outsider break)** because `c_{B1} = G^T·s + x_2` is publicly invertible via `E78` Theorem 4.1; (2) for pseudorandom `B_1`, **`k = 2` colluding holders already strip `tokenId` attribution** via the affine combination `2·v̄_{I_1} - v̄_{I_2}`, while `k ≥ rank(M) - ν` captures a full short kernel basis; (3) non-rank-metric code-based IBE (`Wave`-IBE over `F_3`) hits the same `F_q`-linear subspace bound (`X34`), while post-SIDH `QFESTA` non-linear torsion masking destroys `R09` seller rerandomization (`X34`).
- **Scope boundary:** The theorem covers schemes whose decapsulation is linear in the credential over a shared module; whether a full-rank coalition can also forge a *well-formed* `(e_1, e_2, I^*·e_2)` for a specific unissued `I^*` (stronger than unattributable decryption, which holds at `k = 2` for Case A syndrome-linear encodings) is unneeded because `k = 2` unattributable decryption already breaks attribution.

## Sources

By evidence ID in the notebook's register, inspected at the passages recorded there.

- E55, Ling, Phan, Stehlé, Steinfeld, Hardness of k-LWE and Applications in Traitor Tracing: Lemmas 4–5, 13–14, Definition 15, Lemma 16, Theorems 17–18, Lemma 22, introduction and open problems (full supplied text).
- E56, Gentry, Peikert, Vaikuntanathan, Trapdoors for Hard Lattices and New Cryptographic Constructions: Lemmas 2.7, 2.10, Theorem 4.1, Lemmas 5.1–5.2, Section 5.3 (full supplied text).
- E57, Zhandry, Secure Identity-Based Encryption in the Quantum Random Oracle Model: Theorem 5.1 at statement level.
- E58, Ducas, Lyubashevsky, Prest, Efficient Identity-Based Encryption over NTRU Lattices: Tables 1–3, Section 4, Section 5.1 Algorithm 2, Section 5.2 (full supplied text; excludes rank-2 NTRU via `X30` and supplies Lemma 2 negacyclic GS bound).
- E59, Cash, Hofheinz, Kiltz, Peikert, Bonsai Trees, or How to Delegate a Lattice Basis: section 3.4 and Lemma 3.3, for the excluded delegation route.
- E77, Lyubashevsky, Nguyen, Plancon, Lattice-Based Zero-Knowledge Proofs and Applications (CRYPTO 2022): Section 5.2, Sections 6.2–6.4, Appendix B Theorem B.7 (full supplied text; proves exact `c_bar = 1, α_slack = 1` verifiable encryption on `C12-MP`'s integer invariants, `S37`).
- E78, Micciancio, Peikert, Trapdoors for Lattices: Simpler, Tighter, Faster, Smaller (EUROCRYPT 2012): Section 5 (`GenTrap`, `SampleD`) and Section 6.2 (`Lemma 6.2` zero-error bound, `Theorem 6.3` CCA1), instantiating `C12-MP` (`S36`, full supplied text).
- E93, Reproducible parameter and benchmark suite [pq_params_and_hash_benchmarks.py](scripts/pq_params_and_hash_benchmarks.py): Core-SVP BKZ verification of `C12-MP` and `E77`+`E84` parameter tables (`S44`).
- E94, Blind second-agent independent re-derivation [PQ Rederivation Summary Conclusion.md](<PQ Rederivation Summary Conclusion.md>) and [PQ Rederivation Full Report.md](<PQ Rederivation Full Report.md>): independent verification and reconciliation of Derivations One and Two (`S45`, `X34`).
