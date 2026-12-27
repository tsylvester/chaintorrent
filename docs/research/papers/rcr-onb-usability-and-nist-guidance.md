# Primary Source Capture: Empirical Onboarding/Recovery Usability Studies & NIST Guidance

- **Capture ID:** `E-ONB-USABILITY-AND-NIST`
- **Question:** `Q-ONBOARDING-AND-PROGRESSIVE-GATES` (`root-custody-recovery-ux`, Step 6)
- **Captured Date:** 2026-12-27 (verified via `search_web` against ACM, USENIX, SOUPS, CCS, and NIST publication records)
- **Evidence Level:** `abstract` for peer-reviewed academic studies and NIST SP 800-57 Rev. 5 summary (bibliographic identities, sample sizes, methodologies, and headline findings verified from published conference/author pages and abstracts; full PDF appendices not read locally); `reviewed` for NIST SP 800-63B-4 authentication/recovery lifecycle guidance summary.

---

## 1. Fröhlich, Wagenhaus, Schmidt, & Alt (ACM DIS 2021) — `abstract`
- **Exact Identity:** Michael Fröhlich, Maurizio Wagenhaus, Albrecht Schmidt, and Florian Alt, *"Don't Stop Me Now! Exploring Challenges Of First-Time Cryptocurrency Users"*, Proceedings of the 2021 ACM Designing Interactive Systems Conference (DIS '21), 2021.
- **Methodology & Sample:** Empirical user study of first-time cryptocurrency users (`n = 34`, pre-tested with `n = 3`).
- **Sourced Claims:**
  - Complex interfaces, dense cryptographic jargon, and rigid upfront backup rituals create acute friction that halts first-time users right at peak onboarding motivation.
  - Novices struggle to comprehend the permanence of self-custody backups during initial setup, leading to anxiety, workarounds, or onboarding abandonment.

---

## 2. Mai, Pfeffer, Gusenbauer, Weippl, & Krombholz (USENIX SOUPS 2020) — `abstract`
- **Exact Identity:** Alexandra Mai, Katharina Pfeffer, Matthias Gusenbauer, Edgar Weippl, and Katharina Krombholz, *"User Mental Models of Cryptocurrency Systems – A Grounded Theory Approach"*, 16th Symposium on Usable Privacy and Security (SOUPS 2020), USENIX Association, 2020.
- **Verified Venue:** `usenix.org` / `arxiv.org` SOUPS 2020 proceedings.
- **Methodology & Sample:** Qualitative Grounded Theory study (`N = 29` participants) using semi-structured interviews, drawing tasks, and card sorting.
- **Sourced Claims:**
  - Users hold incomplete or conflated mental models across passwords, PINs, public addresses, private keys, and recovery seeds, often expecting banking-style customer-support password resets.
  - Unstructured manual backups are neglected until device failure occurs; authors recommend structured scaffolding and **enforced verified backup checkpoints** without overwhelming beginners during first contact.

---

## 3. Voskobojnikov, Wiese, Mehrabi Koushki, Roth, & Beznosov (ACM CHI 2021) — `abstract`
- **Exact Identity:** Artemij Voskobojnikov, Oliver Wiese, Masoud Mehrabi Koushki, Volker Roth, and Konstantin Beznosov, *"The U in Crypto Stands for Usable: An Empirical Study of User Experience with Mobile Cryptocurrency Wallets"*, Proceedings of the 2021 CHI Conference on Human Factors in Computing Systems (CHI '21), 2021.
- **Methodology & Sample:** Corpus of `45,821` app-store reviews across five major mobile wallets, filtered to `6,859` UX-relevant reviews.
- **Sourced Claims:**
  - Both novice and experienced users face severe friction, transcription/ordering errors, abandonment, and irreversible loss when forced through manual 12/24-word seed backup ceremonies during initial onboarding.
  - Users routinely project reversible custodial mental models onto irreversible non-custodial wallets.

---

## 4. Mangipudi, Desai, Minaei, Mondal, & Kate (ACM CCS 2023) — `abstract`
- **Exact Identity:** Easwar Vivek Mangipudi, Udit Desai, Mohsen Minaei, Mainack Mondal, and Aniket Kate, *"Uncovering Impact of Mental Models towards Adoption of Multi-device Crypto-Wallets"*, Proceedings of the 30th ACM SIGSAC Conference on Computer and Communications Security (CCS '23), 2023.
- **Verified Venue:** ACM SIGSAC / IACR ePrint / DBLP CCS 2023 record.
- **Methodology & Sample:** Survey of `N = 357` crypto-wallet users segmented into "newbies" and "non-newbies".
- **Sourced Claims:**
  - A sharp gap exists between users' mental models of multi-device wallet security and actual cryptographic guarantees (e.g., misunderstanding what each device holds and what happens on single-device loss).
  - Explicit contextual explanation at setup materially improves comprehension and safe configuration choices; defaults must be contextualized rather than one-size-fits-all.

---

## 5. Gerlitz, Häring, Mädler, Smith, & Tiefenau (USENIX SOUPS 2023) — `abstract`
- **Exact Identity:** Eva Gerlitz, Maximilian Häring, Charlotte Theresa Mädler, Matthew Smith, and Christian Tiefenau, *"Adventures in Recovery Land: Testing the Account Recovery of Popular Websites When the Second Factor is Lost"*, 19th Symposium on Usable Privacy and Security (SOUPS 2023), USENIX Association, 2023.
- **Verified Venue:** `usenix.org` SOUPS 2023 proceedings.
- **Methodology & Sample:** Systematic empirical evaluation of 2FA setup and lost-factor recovery workflows across `78` popular websites.
- **Sourced Claims:**
  - `28 / 78` services (`~35.9%`) failed to warn users during setup about the consequences of losing their second factor/recovery credentials.
  - Obscure recovery entry points and missing setup warnings leave users stranded when devices are lost.

---

## 6. Höltervennhoff et al. (USENIX Security 2024) & Eleshin et al. (ACM CHI 2025) — `abstract`
- **Exact Identities:**
  - Sandra Höltervennhoff, Noah Wöhler, Arne Möhle, Marten Oltrogge, Yasemin Acar, Oliver Wiese, and Sascha Fahl, *"A Mixed-Methods Study on User Experiences and Challenges of Recovery Codes for an End-to-End Encrypted Service"*, 33rd USENIX Security Symposium (2024) (`N = 281` Tuta users + `197` Reddit support requests).
  - Farida Eleshin, Qi Sun, Mengzhe Ye, Sauvik Das, and Jason I. Hong, *"Of Secrets and Seedphrases: Conceptual Misunderstandings and Security Challenges for Seed Phrase Management among Cryptocurrency Users"*, ACM CHI 2025 (`N = 20` interviews + `N = 643` survey).
- **Sourced Claims:**
  - Password managers are the single most common storage strategy users adopt for E2EE recovery material (`Höltervennhoff et al., USENIX '24`), alongside insecure shortcuts (screenshots, cloud notes) when users fear loss or face friction (`Eleshin et al., CHI '25`).
  - Only `43.4%` (`279 / 643`) correctly identified a seed phrase; `~58%` of recognizers held the "reset fallacy" assuming support can reset lost keys (`Eleshin et al., CHI '25`).

---

## 7. NIST SP 800-63B-4 (August 2025) & NIST SP 800-57 Part 1 Rev. 5 (May 2020)
- **Exact Identities & URLs:**
  - National Institute of Standards and Technology (NIST), *Digital Identity Guidelines: Authentication and Authenticator Management*, NIST SP 800-63B-4, August 2025 (`https://pages.nist.gov/800-63-4/`, `https://doi.org/10.6028/NIST.SP.800-63B-4`) — `reviewed` summary.
  - National Institute of Standards and Technology (NIST), *Recommendation for Key Management: Part 1 – General*, NIST SP 800-57 Part 1, Rev. 5, May 2020 (`https://doi.org/10.6028/NIST.SP.800-57pt1r5`, `nvlpubs.nist.gov`) — `abstract`.
- **Sourced Claims:**
  - **NIST SP 800-63B-4:** Post-enrollment binding of backup authenticators/devices MUST require active authentication with an existing bound authenticator (preventing silent takeover); account recovery paths are high-value attack surfaces requiring enrollment-grade verification and clear user notification.
  - **NIST SP 800-57 Part 1, Rev. 5:** Backed-up keying material AND associated key metadata require equivalent integrity protection; transient or retired copies must be zeroized/sanitized (`SP 800-88` alignment); emergency restoration procedures should be **tested and verified before operational reliance** rather than assumed functional.

---

## 8. Explicit Evidence Gaps & Area Deductions
- **Explicit Evidence Gaps:**
  - None of the cited empirical studies directly measured ChainTorrent's specific JavaScript-developer `npx chaintorrent` / VS Code onboarding funnel; abandonment and reset-fallacy magnitudes are transferred by analogy from crypto-wallet and E2EE email cohorts (`abstract`-level records) and should be empirically tracked via privacy-preserving local `RO-03` funnel metrics during dogfooding.
  - Full PDF appendices of the academic papers were not downloaded locally (`abstract` level).
- **Area Deductions for `Q-ONBOARDING-AND-PROGRESSIVE-GATES`:**
  1. **Reject mandatory backup at `npx chaintorrent` first run:** Fröhlich (DIS '21) and Voskobojnikov (CHI '21) prove upfront backup walls drive abandonment and unsafe workarounds before a user has value at stake.
  2. **Require blocking verified backup before irreversible value/authority/multi-device actions:** Mai (SOUPS '20), Gerlitz (SOUPS '23), and Eleshin (CHI '25) prove pure passive deferral leaves users stranded under the ~58% reset fallacy; Mangipudi (CCS '23) specifically motivates gating `DeviceRole::Reader` pairing on verified `Root` backup so users never mistake a `Reader` device for a `holder_seed` backup.
  3. **Require setup-time round-trip verification with zero plaintext retention:** Grounded in NIST SP 800-57 Rev. 5 pre-operational testing and zeroization principles, eliminating unverified broken backups without persisting passphrases or raw seeds.
