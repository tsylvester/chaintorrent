# Primary-Source Evidence Capture: Differential Geo-Privacy (Planar Laplace) and Subgroup-Private MLS + PQ-STARK Geo-Tags

- **Evidence ID:** `E-HC-XYZT-02`
- **Research Area / Question:** `hash-card` / `Q-XYZT-GEO-AND-CALENDAR-INTENT` (Step 4)
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (Andrés, Bordenabe, Chatzikokolakis, & Palamidessi ACM CCS 2013 / `arXiv:1212.1984` Planar Laplace & grid-remapping theorems; IETF `RFC 9420` MLS §§6, 8.5, 11.3, 16.4.1; IETF `draft-ietf-mls-pq-ciphersuites-08` `0x0022`; and `Plonky3/keccak-air` `KeccakAir` 16-bit-limb `Keccak-f[1600]` arithmetization examined via `search_web`)

---

## 1. Metric Differential Geo-Privacy: Andrés et al. (`ACM CCS 2013` / `arXiv:1212.1984`)

### 1.1 Source Identity and Examined Sections
- **Primary Publication:** Miguel E. Andrés, Nicolás E. Bordenabe, Konstantinos Chatzikokolakis, and Catuscia Palamidessi, *"Geo-Indistinguishability: Differential Privacy for Location-Based Systems"*, Proceedings of the 2013 ACM SIGSAC Conference on Computer & Communications Security (`CCS '13`), pp. 901–914, Nov 2013; extended full proofs in `arXiv:1212.1984` (`https://arxiv.org/abs/1212.1984`).

### 1.2 Formal `ε`-Geo-Indistinguishability Definition and Prior Independence
- **Metric Differential Privacy Bound:** Let $\mathcal{X}$ be a domain of locations equipped with Euclidean/geodesic metric $d(\cdot, \cdot)$, and $\mathcal{Z}$ be the space of reported spatial observables. A randomized mechanism $K : \mathcal{X} \to \mathcal{P}(\mathcal{Z})$ satisfies **`ε`-geo-indistinguishability** if and only if for all true locations $x, x' \in \mathcal{X}$ and every measurable output set $S \subseteq \mathcal{Z}$:
  $$K(x)(S) \le e^{\epsilon \, d(x, x')} \, K(x')(S)$$
- **Radius-Scaled Privacy Level ($\ell = \epsilon r$):** Within any radius $r > 0$, any two points $x, x'$ with $d(x, x') \le r$ enjoy $\ell$-differential indistinguishability with $\ell = \epsilon r$ (for instance, setting $\ell = \ln 4 \approx 1.386$ within $r = 1\text{ km}$ yields $\epsilon \approx 0.001386\text{ m}^{-1}$), bounding the multiplicative change in an adversary's posterior odds $\frac{P(x \mid z)}{P(x' \mid z)} \le e^{\epsilon d(x, x')} \frac{\pi(x)}{\pi(x')}$ **independently of the adversary's arbitrary prior distribution $\pi$** (home/work map knowledge, road networks, or population density).
- **Failure of Naive Uniform-Circle Cloaking & Independent 1D Laplace:**
  - *Uniform-circle fuzzing* (reporting a random circle or uniform point of radius $R$ around $x$) has bounded support: points outside the intersection of two reported circles have zero likelihood, allowing repeated observations or boundary intersections to collapse the true center $x$ exactly.
  - *Independent 1D Laplace noise* on `(x_coord, y_coord)` yields density $\propto e^{-\epsilon(|x_1 - z_1| + |x_2 - z_2|)}$ ($L_1$ Manhattan norm rather than $L_2$ Euclidean distance), violating rotational invariance and leaking $\sqrt{2}\times$ weaker privacy along diagonal axes.

### 1.3 Continuous Planar Laplace Distribution and Polar Lambert $W_{-1}$ Sampling
- **2D Planar Laplace Density:** On $\mathbb{R}^2$, the rotationally symmetric Planar Laplace PDF centered at true location $x_0$ is:
  $$D_\epsilon(x_0)(z) = \frac{\epsilon^2}{2\pi} e^{-\epsilon \, d(x_0, z)}$$
- **Factorized Polar Coordinates & Exact Inverse-CDF Sampling:** Expressing $z - x_0$ in polar coordinates $(r, \theta)$ around $x_0$ decouples $\theta$ and $r$ into two independent draws:
  1. **Angle:** $\theta \sim \text{Uniform}[0, 2\pi)$ (`f_Theta(theta) = 1 / (2*pi)`).
  2. **Radial Distance:** Marginal density $f_R(r) = \epsilon^2 r e^{-\epsilon r}$ ($\text{Gamma}(k=2, \text{scale}=1/\epsilon)$), with CDF $C_\epsilon(r) = 1 - (1 + \epsilon r) e^{-\epsilon r}$. Drawing $p \sim \text{Uniform}[0, 1)$, inverse-transform sampling yields closed-form radius:
     $$r = C_\epsilon^{-1}(p) = -\frac{1}{\epsilon} \left( W_{-1}\!\left(\frac{p - 1}{e}\right) + 1 \right)$$
     where $W_{-1} : [-1/e, 0) \to (-\infty, -1]$ is the negative real branch of the Lambert $W$ function ($w e^w = y$).

### 1.4 Discretization, Nearest-Cell Remapping, and Multi-Report Trace Composition
- **Finite-Precision Discretization & Post-Processing Remapping:**
  - Section 4 of Andrés et al. (`arXiv:1212.1984`) addresses finite machine precision on discrete grids $G$ ( adjusting $\epsilon'$ slightly to account for sub-grid rounding step $\delta$, and proving that deterministic post-processing / **remapping** a perturbed sample $z \in \mathbb{R}^2$ to the closest discrete cell or point of interest $g = \text{argmin}_{u \in G} d(z, u)$ **preserves differential geo-indistinguishability** under the post-processing inequality!).
  - Consequently, applying local Planar Laplace perturbation on the client and then indexing/truncating the perturbed point into a coarse Uber H3 hexagonal cell (`res 4..=6`, average edge `26.1 km` down to `3.72 km`) strictly preserves $\epsilon$-geo-indistinguishability while eliminating raw sub-meter coordinate leakage.
- **Sequential Composition Across Repeated Publications:**
  - Publishing $k$ independent perturbed reports from the same stationary true location (e.g., an author's home desk) degrades the effective privacy parameter linearly to $k \epsilon$ unless reports share a cached perturbed coarse cell per epoch/locality or clamp directly to a coarse regional H3 cell (`res 0..=6`) rather than emitting fresh fine-grained perturbed points on every post.

---

## 2. Subgroup-Private MLS Exporter Keying (`RFC 9420` + `0x0022`) and `Plonky3` `keccak-air` Spatial ZKPs

### 2.1 IETF `RFC 9420` (*The Messaging Layer Security (MLS) Protocol*, Jul 2023)
- **Source Identity & Version:** IETF Proposed Standard `RFC 9420` (Barnes, Beurdouche, Robert, Millican, Omara, & Cohn-Gordon, Jul 2023, `https://www.rfc-editor.org/rfc/rfc9420`).
- **Examined Sections:**
  - **§6 (*Message Framing — `PrivateMessage`*) & §16.4.1 (*Metadata Confidentiality: `GroupID`, `Epoch`, and Message Frequency*):**
    - While `PrivateMessage` encrypts `AuthenticatedContent` (sender identity and application ciphertext) under per-epoch secret-tree keys, **`RFC 9420` §16.4.1 explicitly warns that MLS provides NO mechanism to hide `group_id` or `epoch` from an untrusted Delivery Service or gossip network** (`struct PrivateMessage { opaque group_id<V>; uint64 epoch; ContentType content_type; opaque authenticated_data<V>; opaque encrypted_sender_data<V>; opaque ciphertext<V>; }`).
    - Broadcasting standard `PrivateMessage` frames on a public P2P gossip overlay or anchoring them on-chain would allow any observer to link messages to the exact social `group_id` and track its `epoch` churn.
  - **§8.5 (*Exporters — `MLS-Exporter`*):**
    - Every MLS epoch key schedule derives an `exporter_secret` supporting domain-separated external key derivation:
      `MLS-Exporter(Label, Context, Length) = ExpandWithLabel(DeriveSecret(exporter_secret, Label), "exported", Hash(Context), Length)`.
    - Keys derived via `MLS-Exporter` enjoy the full forward secrecy (`FS`) and post-compromise security (`PCS`) of the MLS ratchet tree without requiring wire transmission of `PrivateMessage` headers.
  - **§11.3 (*Subgroup Branching*):**
    - Allows a subset of an existing MLS group to spin off an authenticated subgroup tree bound cryptographically to the parent group's epoch state via a `resumption` Pre-Shared Key (`psk_type = resumption`, `usage = branch`) in `O(log G)` steps.

### 2.2 IETF `draft-ietf-mls-pq-ciphersuites` (*ML-KEM and Hybrid Cipher Suites for MLS*, `0x0022`)
- **Source Identity & Version:** IETF MLS Working Group Internet-Draft `draft-ietf-mls-pq-ciphersuites` (Mahy & Barnes, `-08` / Proposed Standard evaluation track, `https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/`).
- **Examined Cipher Suite Specification (`0x0022` & `0x0021`):**
  - **`0x0022` `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`** (pure Post-Quantum NIST Category 5):
    - HPKE KEM: `ML-KEM-1024` (`FIPS 203`, code point `0x0042`);
    - HPKE KDF: `HKDF-SHA384` (`0x0002`, selected because two-stage `Extract`/`Expand` HPKE KDFs are standardized over SHA-2 `SHA-384` rather than single-stage `SHAKE`);
    - HPKE AEAD: `AES-256-GCM` (`0x0002`);
    - MLS Hash: `SHA-384`;
    - Signature Scheme: `mldsa87` (`FIPS 204` `ML-DSA-87`, raw `2,592`-byte public key, `4,627`-byte signature, empty signature context `ctx = ""`).
  - **`0x0021` `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65`** defines the corresponding pure Post-Quantum NIST Category 3 suite (`ML-KEM-768` + `ML-DSA-65`), while classical-signature hybrid suites (`0x0010`–`0x0017`) lack post-quantum active `KeyPackage` authenticity.

### 2.3 `Plonky3` `keccak-air` (`KeccakAir` FRI-STARK Arithmetization)
- **Source Identity & Version:** `Plonky3/Plonky3` (`https://github.com/Plonky3/Plonky3`, `keccak-air/src/lib.rs`, `keccak-air/src/air.rs`, and `keccak-air/src/columns.rs`).
- **Examined Circuit Properties:**
  - `KeccakAir` arithmetizes the 24-round `Keccak-f[1600]` sponge permutation (`cSHAKE256-512` underlying primitive, rate `r = 1088 bits = 136 bytes` at 256-bit capacity `c = 512 bits`) using `16`-bit limb decomposition (`U64_LIMBS = 4` limbs per 64-bit state lane, `NUM_KECCAK_COLS = size_of::<KeccakCols<u8>>()`).
  - Any `cSHAKE256-512` commitment whose absorbed domain prefix + message fits strictly below the `136`-byte rate—such as an `86`-byte preimage `("CT-GEO-CMT-V1" || u64be(h3_fine) || r_blind_64B)`—executes in **a single `24`-round `Keccak-f[1600]` permutation** inside `KeccakAir`, and `H3Index` validity + `cellToParent(h3_fine, r_coarse) == h3_coarse` reduces purely to 16-bit limb bit-mask and range constraints over the 64-bit `h3_fine` input (`0` floating-point gates, `0` elliptic-curve assumptions).
