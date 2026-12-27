# Primary-Source Capture: Post-Quantum Timelines, NSA Advisories, NIST Standards, and ECC Cryptanalysis (2025–2026)

Captured: `2026-12-27` via `search_web` grounding against public agency, standards, vendor, and research publications.
Scope: Independent verification of `I-ECC-NEAR-TERM-PQ-NATIVE` and `P-PQ-NATIVE-RECOVERY-PREFERENCE` for `root-custody-recovery-ux`.
Access note: Clauses, dates, parameter tables, and technical summaries below were retrieved through indexed primary-source summaries on `2026-12-27`; full agency PDFs and unreviewed arXiv/preprint full proofs were not locally downloaded verbatim and are marked accordingly in the Evidence Register.

---

## `E-NSA-CNSA2-PP26-4956` — NSA CNSA 2.0 (CNSSP No. 15 / FAQ) and Cybersecurity Advisory `PP-26-4956`

- **Sources:** U.S. National Security Agency (NSA), *Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) and Quantum Computing FAQ* (`defense.gov` / `nsa.gov`, updated 2025–2026); NSA / CISA / ONCD Cybersecurity Advisory **`PP-26-4956`**, *"Immediate Actions to Push Toward Post-Quantum"* (released December 2, 2026).
- **Evidence level:** `reviewed` (exact algorithm suite, procurement/phase-out milestones, six action headings, and Action 1 curve-inventory text examined).
- **Verified primary claims:**
  1. **CNSA 2.0 approved algorithm suite:** `ML-KEM-1024` (FIPS 203) for key establishment; `ML-DSA-87` (FIPS 204) for digital signatures; `LMS` / `XMSS` (NIST SP 800-208) for software/firmware signing; `AES-256` for symmetric encryption; `SHA-384` / `SHA-512` for hashing.
  2. **CNSA 2.0 timeline milestones:**
     - **January 1, 2027:** Mandatory procurement gate — all new National Security System (NSS) acquisitions must support CNSA 2.0 compliance.
     - **December 31, 2030:** Phase-out/decommissioning of legacy NSS equipment/software/firmware signing unable to support CNSA 2.0 (absent explicit waiver).
     - **December 31, 2031 / 2033:** Broad operational enforcement across NSS environments (2031) and extended cloud/OS/edge categories (2033), ahead of the NSM-10 2035 horizon.
  3. **NSA `PP-26-4956` (December 2, 2026) six immediate actions:**
     - Action 1: Inventory where cryptography is currently used; explicitly flag algorithms not approved in CNSA 2.0 or legacy CNSA 1.0, specifically naming *"elliptic curves other than P-384 or P-521 for ECDH or ECDSA"*, along with DSA, EdDSA, deprecated Diffie-Hellman groups, and pairing-based cryptography.
     - Action 2: Move TLS services to TLS 1.3 with approved crypto profiles.
     - Action 3: Stand up PQC Certificate Authorities and roots of trust.
     - Action 4: Replace or reconfigure certificates, PKI, and code signing ("Trust Now, Forge Later" mitigation).
     - Action 5: Update and upgrade software and firmware to enable PQC (`ML-KEM`, `ML-DSA`).
     - Action 6: Triage non-upgradable systems and deploy live detection/compensating controls.
  4. **Catalyst context:** The December 2026 advisory cited compounding HNDL risks alongside private disclosures from frontier AI companies regarding recent mathematical discoveries affecting cryptographic systems.

---

## `E-NIST-IR8547-FIPS203-205` — NIST IR 8547 and FIPS 203 / 204 / 205

- **Sources:** National Institute of Standards and Technology (`csrc.nist.gov`):
  - **FIPS 203** (*Module-Lattice-Based Key-Encapsulation Mechanism Standard*, `ML-KEM`, August 2024).
  - **FIPS 204** (*Module-Lattice-Based Digital Signature Standard*, `ML-DSA`, August 2024).
  - **FIPS 205** (*Stateless Hash-Based Digital Signature Standard*, `SLH-DSA`, August 2024).
  - **NIST IR 8547** (*Transition to Post-Quantum Cryptography Standards*, finalized October 2026, following late-2024 initial public draft).
- **Evidence level:** `reviewed` (standard identifiers, algorithm mappings, and federal deprecation/disallowance milestones examined).
- **Verified primary claims:**
  1. NIST IR 8547 establishes synchronized federal transition milestones for quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, classical Diffie-Hellman) across all approved key sizes:
     - **After 2030:** Deprecated (stop deploying in new systems; actively phase out).
     - **After 2035:** Disallowed across federal information systems.
  2. Following December 2026 advisories, NIST indicated potential acceleration of migration timelines relative to the October 2026 baseline.
  3. NIST Security Category 5 is defined as computational security at least equivalent to exhaustive key search on `AES-256` (256-bit classical / ~128-bit post-quantum security under Grover's algorithm).

---

## `E-GIDNEY-2025-FACTORING` — Craig Gidney (May 2025), Quantum Factoring Resource Estimate

- **Source:** Craig Gidney (Google Quantum AI), *"How to factor 2048 bit RSA integers with less than a million noisy qubits"*, `arXiv:2505.15917` (May 2025).
- **Evidence level:** `abstract` (key architectural metrics and assumptions retrieved from arXiv summary and technical analyses; full circuit-compilation proof appendix not locally inspected).
- **Verified primary claims:**
  1. Reduces estimated planar surface-code physical hardware requirements to factor RSA-2048 via Shor's algorithm by ~20x compared to Gidney & Ekerå (2019, ~20 million physical qubits): **< 1 million noisy physical qubits** (~898,000 physical qubits; 1,399 logical qubits; ~6.5 billion Toffoli gates) running in **under one week**.
  2. Hardware assumptions: 2D nearest-neighbor square grid, 0.1% uniform physical gate error rate, 1 microsecond surface-code cycle time, 10 microsecond classical reaction time, combining approximate residue arithmetic (Chevignard et al. 2024), yoked surface codes (2023), and magic state cultivation (2024).
  3. Subsequent 2026 qLDPC / cat-qubit theoretical proposals suggest further reductions under stronger non-local connectivity assumptions, reinforcing urgency against Harvest Now, Decrypt Later (HNDL) threats.

---

## `E-INDUSTRY-2026-2027-PQC` — Major Industry and Allied Government PQC Migration Timelines (2026–2027)

- **Sources:**
  - Google / Chrome Root Program announcements (`blog.google`, 2026): March 25, 2026 accelerated company-wide target (2029) and **March 15, 2027** (Chrome ~164) distrust of public TLS chains anchored or signed by **ECDSA P-256** CA keys (affecting ~3 roots and ~330 subordinate CAs, ~25% of unexpired Chrome-trusted certs; private enterprise PKIs excluded).
  - Cloudflare (*Project Quantum Leap*, `cloudflare.com`, December 3, 2026): Pulled complete PQC migration forward by two years from 2029 to **end of 2027** (Q1 2027 Merkle Tree Certificates; Q2 2027 TLS/SSH/JWTs; critical vendor PQC mandate by end of 2027; ~73% of human browser traffic already PQ-encrypted by late 2026).
  - UK National Cyber Security Centre (`ncsc.gov.uk`): Structured PQC milestones — **2028** discovery/inventory, **January 1, 2031** high-priority migration completion, **2035** full migration.
  - December 2026 joint industry-government alignment (Apple, Amazon, Anthropic, Cloudflare, Google, Meta, Microsoft, OpenAI, Oracle) endorsing accelerated retirement of legacy classical public-key algorithms.
- **Evidence level:** `reviewed` (exact policy dates, affected CA/algorithm scopes, and vendor targets verified).

---

## `E-VALSORDA-AND-AI-ECC-PREPRINTS` — Filippo Valsorda Analysis & Dec 2026 Unverified AI-Assisted ECDLP Preprints

- **Sources:**
  - Filippo Valsorda, *"What to Make of the NSA Advisory"*, `words.filippo.io` (December 2026).
  - Mid-December 2026 unverified preprints targeting the Elliptic Curve Discrete Logarithm Problem (ECDLP) (e.g., Tsinghua University researcher Kaiyi Zhang et al., co-developed with frontier AI systems).
- **Evidence level:** `abstract` (practitioner commentary and independent technical critiques of unreviewed preprints retrieved; full preprint proofs are unverified and not peer-reviewed).
- **Verified primary claims and strict epistemic boundary:**
  1. **Practitioner interpretation (Valsorda, Dec 2026):** Reading `PP-26-4956`'s exclusion of curves outside P-384/P-521 alongside private AI-lab disclosures, Valsorda interprets 256-bit elliptic curves (`P-256`, `Curve25519`/`X25519`/`Ed25519`) as facing severe near-term triage risk and advises immediate migration away from 256-bit ECC key exchange toward PQ hybrids (`X25519MLKEM768`) and NIST PQ standards (`ML-KEM`, `ML-DSA`), treating RSA-3072 / P-384 only as short-term stopgaps.
  2. **Status of published ECDLP preprints (late Dec 2026):** Mid-December 2026 AI-assisted preprints claim classical subexponential $L[1/2]$ algorithms for arbitrary finite-field ECDLP, **but remain unreviewed and unverified**, lacking complete end-to-end human verification or machine-checked formalization (e.g., Lean 4).
  3. **Concrete complexity at 256 bits:** Even taking the claimed asymptotic formulas at face value, plugging 256-bit parameters yields concrete operation counts estimated between $2^{151}$ and $> 2^{429}$ — strictly *slower* than classical Pollard's rho ($2^{128}$).
  4. **Conclusion boundary:** As of `2026-12-27`, **no peer-reviewed, practical classical break of 256-bit ECC exists**. However, **confirmed 2027 ecosystem/policy deprecation of 256-bit ECC** (Chrome March 2027 P-256 CA distrust, NSA Jan 2027 CNSA 2.0 gate, NSA `PP-26-4956`, Cloudflare end-of-2027) is an operational reality.
