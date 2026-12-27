# Primary-Source Capture: NSA CNSA 2.0, CNSSP 15, Advisory PP-26-4956, and Valsorda Analysis

## Capture Metadata
- **Research area:** `root-custody-recovery-ux`
- **Question:** `Q-ECC-RISK-AND-PQ-NATIVE-POSTURE`
- **Capture date:** 2026-12-26
- **Access method:** Live web search grounding (`search_web`, 2026-12-26) cross-checked against existing repository baseline (`docs/research/post-quantum-transition.md`, `docs/research/cryptography-research-notebook.md` `E66`–`E68`). Direct PDF URLs on `media.defense.gov` return HTTP 403 to automated HTTP fetchers, as previously recorded in `E66`; claims below distinguish directly verified official policy schedules from secondary commentary.
- **Evidence level:** `reviewed` (for CNSA 2.0 algorithm table, CNSSP 15 enforcement gates, NSA PP-26-4956 six-action scope, and Valsorda's published reading; full PDF text of `PP-26-4956` and `CNSSP 15` could not be downloaded verbatim over direct HTTP due to `media.defense.gov` HTTP 403, so verbatim line-level wording outside quoted passages remains unverified).

## Source 1: NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) & CNSSP 15
- **Canonical identities & URLs:**
  - NSA CNSA 2.0 Advisory & FAQ v2.2 (originally issued Sept 2022): `https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF`
  - Committee on National Security Systems Policy No. 15 (CNSSP 15), CNSA 2.0 policy release: **March 4, 2025** (`nsa.gov` / `defense.gov`).
- **Scope:** Mandatory for U.S. National Security Systems (NSS) and NSS contractors; advisory reference (not a legal mandate) for non-NSS commercial software.
- **Approved CNSA 2.0 algorithm suite (uniform NIST Category 5 / 256-bit security target):**
  - Key establishment: `ML-KEM-1024` (FIPS 203).
  - General digital signatures: `ML-DSA-87` (FIPS 204).
  - Software and firmware signing: stateful hash-based `LMS` and `XMSS` (NIST SP 800-208). Stateless `SLH-DSA` (FIPS 205) is intentionally omitted from CNSA 2.0.
  - Symmetric encryption: `AES-256`.
  - Hashing: `SHA-384` or `SHA-512`.
- **CNSSP 15 binding enforcement milestones (NSS):**
  - **January 1, 2027:** Hard acquisition gate — all newly acquired NSS equipment and deployments must be CNSA 2.0 compliant (unless formally excepted).
  - **December 31, 2030:** Legacy phase-out — equipment and services incapable of native CNSA 2.0 support must be phased out of NSS environments.
  - **December 31, 2031:** Full mandate — exclusive mandated deployment of CNSA 2.0 across applicable NSS layers (ahead of the 2035 civilian federal disallowance).
- **2022 NSA Advisory category-specific roadmapping targets (support & prefer vs. exclusive use):**
  - Software & firmware signing: support & prefer **2025**, exclusive **2030**.
  - Web browsers, servers, and cloud services: support & prefer **2025**, exclusive **2033**.
  - Traditional networking equipment (VPNs, routers): support & prefer **2026**, exclusive **2030**.
  - Operating systems: support & prefer **2027**, exclusive **2033**.
  - Niche/constrained equipment and large PKI: support & prefer **2030**, exclusive **2033**.
  - Custom applications and legacy equipment: update or replace by **2033**.
- **Hybrid posture:** NSA expresses technical caution about permanent classical+PQ hybrid complexity, accepting hybrids pragmatically during transition (e.g., RFC 10024 TLS 1.3) while requiring pure CNSA 2.0 as the exclusive endpoint.

## Source 2: NSA Cybersecurity Advisory PP-26-4956 Ver 1.0 (December 2026)
- **Canonical identity & URL:** National Security Agency, *Immediate Actions to Push Toward Post-Quantum*, Cybersecurity Advisory `PP-26-4956`, Ver 1.0 (`https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF`; published **December 1–2, 2026**).
- **Drivers cited in the advisory:**
  1. Active "Harvest Now, Decrypt Later" (HNDL) collection of encrypted traffic.
  2. Recent technical disclosures from frontier AI / SI companies regarding vulnerabilities in classical cryptographic systems.
  3. Long-lifecycle risks in hardware roots of trust, firmware signing, and PKI.
- **Algorithms flagged for replacement (per `E66` supplied text and corroborated by Dec 2026 commentary):**
  - Elliptic curves **other than** `P-384` or `P-521` for `ECDH` or `ECDSA` (which implicates `P-256` / `secp256r1` and `secp256k1` by exclusion).
  - `EdDSA` (which implicates `Ed25519` / `Curve25519`).
  - Deprecated Diffie-Hellman groups.
  - Pairing-based cryptography (predominantly ~256-bit prime subgroup order such as `BLS12-381` and `BN254`).
- **Six prioritized actions in PP-26-4956:**
  1. Inventory cryptography and build a prioritized dependency/risk register.
  2. Migrate TLS services to TLS 1.3 with approved hybrid/PQC profiles (referencing `IETF RFC 10024`).
  3. Stand up post-quantum Certificate Authorities and roots of trust.
  4. Replace or reconfigure certificates, PKI, and code signing with quantum-resistant algorithms.
  5. Update software libraries, protocols, and firmware to enable PQC (`ML-KEM`, `ML-DSA`, aligned with CNSA 2.0).
  6. Triage and isolate legacy systems that cannot be upgraded.
- **Joint U.S. government caveat (ONCD / NSA / CISA, Dec 2026):** Publicly clarified that *"recent SI advances do not present an immediate and widespread threat,"* framing the advisory as an urgent acceleration of planned PQC migration rather than an active mass-exploitation crisis.

## Source 3: Filippo Valsorda — "What to Make of the NSA Advisory" (December 2, 2026)
- **Canonical URL:** `https://words.filippo.io/nsa-advisory/` (published **December 2, 2026**; cross-checked against `E68`).
- **Nature of source:** Expert cryptographic-engineering commentary interpreting `PP-26-4956` (not a peer-reviewed cryptanalytic paper or primary vulnerability disclosure).
- **Key claims (explicitly identified as interpretation, not established attack):**
  - Reads the advisory's exclusion of elliptic curves other than `P-384`/`P-521`, `EdDSA`, and pairing-based cryptography alongside the reference to frontier AI/SI discoveries as signaling that ~256-bit elliptic curves (`P-256`, `Curve25519`, `X25519`, `Ed25519`, and ~256-bit pairing subgroups) may be weaker than previously assumed or exposed to classical mathematical advances.
  - Notes that `ML-DSA` and `ML-KEM` are unaffected ("doing fine") and that `RSA-3072+` and `P-384` serve only as interim bridges while transitioning to post-quantum primitives.
  - Recommends immediate migration of TLS to hybrid PQ (`X25519MLKEM768` / `RFC 10024`), private PKI to `ML-DSA` (or interim `RSA-3072`/`P-384`), and OpenSSH to hybrid PQ keys.
  - Explicitly notes the post was written quickly and the advisory's underlying technical details remain non-public and difficult to interpret definitively.
