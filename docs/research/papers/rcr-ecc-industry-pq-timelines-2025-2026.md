# Primary-Source Capture: Major Tech Industry Post-Quantum Transition Schedules (2024–2026)

## Capture Metadata
- **Research area:** `root-custody-recovery-ux`
- **Question:** `Q-ECC-RISK-AND-PQ-NATIVE-POSTURE`
- **Capture date:** 2026-12-26
- **Access method:** Live web search grounding (`search_web`, 2026-12-26) verifying official vendor engineering blogs and security announcements (`blog.google`, `blog.cloudflare.com`, `security.apple.com`, `signal.org`, `aws.com`, `cloud.google.com`, Mozilla, Microsoft).
- **Evidence level:** `reviewed` (official announcement dates, URLs, algorithm selections, and concrete enforcement/completion dates verified; full text of some vendor blog posts summarized via grounded search rather than verbatim full-page extraction).

## Source 1: Google Chrome & Microsoft Edge — ECDSA P-256 CA Distrust (March 15, 2027)
- **Canonical URL:** `https://blog.google/security/keeping-https-connections-safe-in-chrome/`
- **Announcement date:** **December 3–4, 2026**.
- **Concrete enforcement rule:** Starting at `00:00:00 UTC` on **March 15, 2027** (targeted for Chrome version 164+ and mirrored by Microsoft Edge), browsers will stop trusting publicly trusted TLS server authentication certificates if **any** CA certificate in the chain (root, intermediate, or cross-certificate leading to the Chrome Root Store) uses an **ECDSA P-256 (`secp256r1`)** key.
- **User impact & scope:** Affected chains trigger a full-page security interstitial. Affects ~25% of unexpired web certificates across ~330 subordinate CAs and 3 root CAs. Private/internal PKIs are exempt, and P-256 *leaf* keys are not blocked on March 15, 2027 if chained under non-P-256 CAs, though Google strongly recommends migrating leaf keys off P-256 and deploying hybrid PQ key exchange (`X25519MLKEM768`).
- **Required interim & target replacements:** Interim CA fallback to **P-384** or **RSA >= 3072 bits**, while preparing for native post-quantum web authentication via **Merkle Tree Certificates (MTCs)** using **ML-DSA** (early 2027 test endpoints / interoperability trials by Cloudflare, Google Trust Services, and Let's Encrypt; Google Trust Services MTC target 2028).

## Source 2: Mozilla Firefox — Accelerated PQC & Curve Prioritization (December 2026)
- **Announcement date:** **December 2026**.
- **Key actions:** Accelerated Firefox PQC roadmap alongside Chrome's announcement; prioritizes **P-384** ahead of classical P-256 and X25519 fallbacks whenever hybrid post-quantum key exchange (`X25519MLKEM768`) is unavailable.

## Source 3: Cloudflare — "Project Quantum Leap" (December 2026)
- **Canonical URL:** `https://blog.cloudflare.com/project-quantum-leap/`
- **Announcement date:** **December 2026**.
- **Accelerated target:** Pulled full network-wide and product-suite post-quantum readiness forward from **2029 to the end of 2027**.
- **Key technical milestones:**
  - **ML-KEM key exchange:** Over 70% of human web traffic to Cloudflare already uses hybrid PQ key exchange (`X25519MLKEM768`).
  - **ML-DSA & authentication:** Mid-2026 rollout of `ML-DSA` for Cloudflare-to-origin authentication; early 2027 production launch of **Merkle Tree Certificates (MTCs)** to handle PQ Web PKI size overhead; end-of-2027 completion for internal CAs, visitor-to-edge paths, SSH, JWTs, and Cloudflare One.
  - **Stated drivers:** Internal risk analysis, AI-accelerated cryptographic research, and joint NSA/CISA/ONCD advisories.

## Source 4: Amazon Web Services (AWS) — PQC Migration (2025–2026)
- **Key milestones & targets:**
  - **AWS-LC:** First FIPS 140-3 validated open-source cryptographic module incorporating `ML-KEM`.
  - **Default hybrid PQ TLS (`ML-KEM`):** Enabled across CloudFront, AWS KMS, Secrets Manager, S3, and ACM.
  - **ML-DSA signatures:** Supported in AWS KMS and AWS Private CA for quantum-resistant signing and private CA chains.
  - **Target window:** Comprehensive internal and service-wide PQC migration milestones aligned to **2027** and CNSA 2.0 acquisition gates.

## Source 5: Microsoft — Enterprise PQC Roadmap (December 2026)
- **Key milestones & targets:**
  - Aligned with December 2026 joint government-industry calls and the Post-Quantum Cryptography Alliance (PQCA), setting a **2027** enterprise PQC completion target.
  - Rolling out hybrid `ML-KEM` across Azure networking and Windows security stacks, and `ML-DSA` for firmware/software-update signing and certificate validation across Windows client/server builds; Edge mirrors Chrome's **March 15, 2027** P-256 CA distrust.

## Source 6: Google Cloud & Android — Structured PQC Roadmap (2025–2026)
- **Key milestones & targets:**
  - **2027 (ML-KEM / Confidentiality):** Hybrid PQ TLS (`X25519MLKEM768` via BoringSSL) across `google.com`, `*.googleapis.com`, and Cloud load balancers; Private CA Service PQC support in 2027.
  - **2027–2028 (ML-DSA / Authentication):** Cloud KMS GA for `ML-KEM`, `ML-DSA`, and `SLH-DSA`; Cloud IAM tokens, Quantum-authentic ALTS, Android 17 Verified Boot / Keystore `ML-DSA`, and Google Trust Services MTCs targeted for 2028.
  - **2029:** Full Google Cloud PQC readiness across all domains.

## Source 7: Apple PQ3 & Signal PQXDH / SPQR (Messaging PQC Benchmarks)
- **Apple iMessage PQ3:**
  - **Canonical URL:** `https://security.apple.com/blog/imessage-pq3/` (published **February 21, 2024**).
  - **Mechanism:** Hybrid ECC + `ML-KEM` (Kyber) for both initial key establishment and ongoing post-quantum rekeying (Level 3 security with post-compromise PQ recovery).
- **Signal PQXDH & SPQR (Sparse Post-Quantum Ratchet):**
  - **Canonical URLs:** PQXDH (2023); SPQR announcement `https://signal.org/blog/signal-protocol-and-post-quantum-ratchets/` (published **October 2, 2025**).
  - **Mechanism:** `PQXDH` added `ML-KEM` to the initial handshake; `SPQR` added periodic/sparse `ML-KEM-768` post-quantum ratcheting to ongoing messaging sessions to neutralize HNDL and achieve Level 3 post-compromise PQ recovery without excessive bandwidth bloat.
