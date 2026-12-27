# Primary Source Capture: Empirical Usable-Security Studies on Seed Phrases & Recovery Codes

- **Capture ID:** `E-KIT-USER-STUDIES`
- **Question:** `Q-OFFLINE-KIT-AND-COMPARABLES` (`root-custody-recovery-ux`, Step 4)
- **Captured Date:** 2026-12-26 (verified via web search against ACM CHI, USENIX Security, and SOUPS publication records and published abstracts/summaries)
- **Evidence Level:** `abstract` (bibliographic identities, study designs, sample sizes, and headline quantitative/qualitative findings verified from published conference pages, author pages, and abstracts; full PDF appendices and per-table raw counts not read locally)

---

## 1. Eleshin et al. (ACM CHI 2025)
- **Exact Identity:** Farida Eleshin, Qi Sun, Mengzhe Ye, Sauvik Das, and Jason I. Hong, *"Of Secrets and Seedphrases: Conceptual Misunderstandings and Security Challenges for Seed Phrase Management among Cryptocurrency Users"*, Proceedings of the 2025 CHI Conference on Human Factors in Computing Systems (CHI '25).
- **Verified Source:** Author publication page (`sauvikdas.com`) and CHI '25 record.
- **Methodology & Sample:** Mixed-methods study combining semi-structured interviews (**N = 20**) and a survey (**N = 643** respondents).
- **Sourced Findings:**
  - Only **43.4%** (`279 / 643`) of survey respondents could correctly identify an image of a seed phrase (`56.6%` could not).
  - Among respondents who recognized a seed phrase, approximately **58%** held the **"reset fallacy"** — mistakenly believing they could choose or reset their seed phrases via support.
  - **20%** reported falling prey to cryptocurrency scams.
  - **22%** shared their seed phrases with others for recovery purposes.
  - Documented widespread insecure digital storage of plaintext seed phrases (cloud notes, smartphone screenshots, unencrypted files) driven by fear of physical loss.

---

## 2. Höltervennhoff et al. (USENIX Security 2024)
- **Exact Identity:** Sandra Höltervennhoff, Noah Wöhler, Arne Möhle, Marten Oltrogge, Yasemin Acar, Oliver Wiese, and Sascha Fahl, *"A Mixed-Methods Study on User Experiences and Challenges of Recovery Codes for an End-to-End Encrypted Service"*, 33rd USENIX Security Symposium (USENIX Security '24), 2024.
- **Verified Source:** USENIX Security '24 proceedings / `usenix.org` and `arxiv.org` abstract.
- **Methodology & Sample:** Online user survey (**N = 281** users of the E2EE email provider Tuta/Tutanota) plus analysis of **197** Reddit support requests (196/197 across abstract sections).
- **Sourced Findings:**
  - Users employed **6 primary storage strategies** for E2EE recovery codes; **password managers** were the most widespread strategy, alongside screenshots, saved local/cloud files, and physical paper/printouts.
  - Recurrent failure modes included losing access to the recovery code, non-functioning/mistyped codes, circular "bootstrap" lockouts (storing recovery codes inside the locked account/manager), and assuming provider support could bypass E2EE when codes were lost.

---

## 3. Voskobojnikov et al. (ACM CHI 2021)
- **Exact Identity:** Artemij Voskobojnikov, Oliver Wiese, Masoud Mehrabi Koushki, Volker Roth, and Konstantin Beznosov, *"The U in Crypto Stands for Usable: An Empirical Study of User Experience with Mobile Cryptocurrency Wallets"*, Proceedings of the 2021 CHI Conference on Human Factors in Computing Systems (CHI '21).
- **Verified Source:** ACM Digital Library / author record (`beznosov.net`, `acm.org`).
- **Methodology & Sample:** Corpus of **45,821** app-store reviews across the top five mobile wallets, filtered to **6,859** UX-relevant reviews analyzed qualitatively and quantitatively.
- **Sourced Findings:**
  - Both novice and experienced users struggled heavily with seed-phrase backup and recovery ceremonies.
  - Manual transcription of 12-to-24-word BIP-39 phrases introduced severe onboarding friction, transcription/ordering mistakes, user abandonment, and irreversible asset loss.
  - Users routinely projected reversible banking/web-account mental models onto irreversible non-custodial custody.

---

## 4. Abramova et al. (ACM CHI 2021)
- **Exact Identity:** Svetlana Abramova, Artemij Voskobojnikov, Konstantin Beznosov, and Rainer Böhme, *"Bits Under the Mattress: Understanding Different Risk Perceptions and Security Behaviors of Crypto-Asset Users"*, Proceedings of the 2021 CHI Conference on Human Factors in Computing Systems (CHI '21).
- **Verified Source:** USENIX/ACM bibliography and paper abstract.
- **Methodology & Sample:** Survey of **N = 395** crypto-asset users across Europe and North America (195 deep-sampled from crypto communities + 200 broad panel).
- **Sourced Findings:**
  - Users split into three distinct security-behavior clusters (*cypherpunks*, *hodlers*, *rookies*) with markedly different backup practices and risk perceptions between physical-loss and digital-theft threats.
  - Self-custody backup designs that assume uniform "cypherpunk" paper-hygiene behavior fail broader user segments.

---

## 5. Gerlitz et al. (SOUPS)
- **Exact Identity:** Eva Gerlitz et al., *"Adventures in Recovery Land: Testing the Account Recovery of Popular Websites When the Second Factor is Lost"*, Symposium on Usable Privacy and Security (SOUPS).
- **Verified Source:** SOUPS / USENIX proceedings abstract.
- **Methodology & Sample:** Evaluation of account recovery UIs and workflows across **78** popular websites/services.
- **Sourced Findings:**
  - Fear of losing a recovery/second factor is a primary barrier to security-feature adoption.
  - **28 of 78 services** failed even to warn users during setup about the consequences of losing the factor, underscoring the necessity of explicit setup warnings and guided verification.

---

## 6. Literature Gap Statement & Area Deductions
- **Explicit Evidence Gap:** Formal empirical user studies specifically benchmarking **SLIP-0039** (33-word 256-bit Shamir shares) in consumer/developer recovery tasks are scarce in CHI/SOUPS/USENIX Security proceedings; multi-share fatigue and metadata-tracking failure conclusions are deduced from SLIP-0039's verified 99–165 word transcription count (`E-KIT-SLIP39`) combined with the 12/24-word transcription error and mental-model evidence above.
- **Area Deductions for `I-OFFLINE-KIT-POSTURE`:**
  1. Because users overwhelmingly reach for **password managers** (`Höltervennhoff et al., USENIX '24`) and frequently copy plaintext recovery phrases into **screenshots, cloud notes, or `Downloads` folders** (`Eleshin et al., CHI '25`), handing users a plaintext PDF containing raw `holder_seed` invites bearer-secret leakage (`R-SECRET-HYGIENE-PQ`).
  2. Conversely, pairing a password-manager-friendly encrypted `.ctrecovery.json` bundle with a **1Password-style Companion Recovery Sheet (zero raw secrets + blank analog write-in passphrase box)** aligns with observed password-manager behavior while giving users a safe, zero-plaintext physical fallback against forgotten passphrases and explicitly countering the 58% "reset fallacy".
