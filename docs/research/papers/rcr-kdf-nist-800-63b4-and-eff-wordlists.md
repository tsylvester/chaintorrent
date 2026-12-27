# Primary Source Capture: NIST SP 800-63B-4, EFF Wordlists, and Offline Argon2id Cracking Bounds

- **Evidence ID (proposed):** `E-NIST-800-63B4-EFF-ENTROPY`
- **Canonical Citations:**
  1. National Institute of Standards and Technology (NIST), *Digital Identity Guidelines: Authentication and Authenticator Management*, NIST SP 800-63B-4, August 2025, DOI `10.6028/NIST.SP.800-63B-4`.
  2. Electronic Frontier Foundation (EFF), *EFF's New Wordlists for Random Passphrases* (Long Wordlist, 7,776 words), July 2016.
  3. Hashcat Argon2id (`mode 13700`) RTX 4090 benchmark reports (secondary hardware measurement; marked `lead` below).
- **Exact URLs:**
  - https://doi.org/10.6028/NIST.SP.800-63B-4
  - https://pages.nist.gov/800-63-4/
  - https://www.eff.org/dice
- **Accessed:** 2026-12-26 (via `search_web`)
- **Evidence Level:** `reviewed` for NIST SP 800-63B-4 and EFF Long Wordlist entropy math; `lead` for empirical RTX 4090 Argon2id H/s benchmark (depends on exact `p` parameter, driver, and future GPU generations)

## Verified Claims from Sources

1. **NIST SP 800-63B-4 (August 2025, Section 3.1.1 & Password Rules):**
   - Renames "memorized secrets" (SP 800-63B-3) to **"passwords"** (Section 3.1.1: a character string intended to be memorized or memorable by the subscriber).
   - **Minimum length:** Verifiers **SHALL** require **at least 15 characters** for single-factor passwords (8 characters permitted only when paired with MFA).
   - **Maximum length and character set:** Systems **SHOULD** permit at least **64 characters** and accept all printing ASCII characters including spaces to support multi-word passphrases.
   - **Composition rules & periodic resets:** Upgraded from discouraged to strictly prohibited (**SHALL NOT** impose arbitrary composition rules or mandatory periodic password rotation).
   - **Online protection assumptions:** Requires checking candidate passwords against a blocklist of commonly used or breached passwords and enforcing **online rate-limiting / throttling** at the verifier.
2. **EFF Long Wordlist (`eff_large_wordlist.txt`, 7,776 words):**
   - Exact dictionary size: `6^5 = 7,776` curated English words removing archaic, obscure, punctuated, or autocorrect-prone entries from legacy 1995 Diceware.
   - Exact entropy per uniformly random word: `log2(7,776) = 12.9248... bits/word`.
   - Exact uniformly random passphrase entropy:
     - 5 words: `64.62 bits` (`~2.8 × 10^19` combinations)
     - 6 words: `77.55 bits` (`~2.2 × 10^23` combinations)
     - 7 words: `90.47 bits` (`~1.7 × 10^27` combinations)
     - 8 words: `103.40 bits` (`~1.3 × 10^31` combinations)
3. **Offline GPU Cracking Order-of-Magnitude Benchmark (`lead`):**
   - Public Hashcat (`mode 13700`) benchmarks on an NVIDIA RTX 4090 (24 GB VRAM) report roughly **~1,700 H/s** for `Argon2id` at `m = 64 MiB, t = 3` (constrained by VRAM capacity and memory bandwidth), compared to `10^9–10^11` H/s for fast non-memory-hard hashes.

## Area Deductions (Separated from Source Claims)

1. **Online vs. Offline Threat Model Gap:**
   - NIST SP 800-63B-4's 15-character floor assumes an **online** verifier enforcing rate-limiting/throttling. An exfiltrated offline `.ctrecovery.json` file has **zero** server-side rate limiting.
   - Therefore, 15 characters is a necessary *usability-aligned floor* for custom user passphrases (never imposing composition rules), NOT sufficient on its own without breach-blocklist checking, offline entropy warnings, and memory-hard `Argon2id` (plus default local generation of a high-entropy 6-word EFF passphrase or optional 256-bit Recovery Key).
2. **Offline Brute-Force Cost Comparison (6-Word EFF vs. 8-Word EFF vs. 256-Bit Recovery Key):**
   - At `~1,700 H/s` per RTX 4090, a 1,000-GPU cluster tests `~1.7 × 10^6 H/s ≈ 5.4 × 10^13 guesses/year (~2^45.6/year)`.
   - Expected search against a 6-word EFF passphrase (`2^76.5` guesses) takes `~2^30.9` years (~2 billion years) classically; even a 1,000,000-GPU cluster (`~2^55.6/year`) requires `~2^20.9` years (~2 million years).
   - Against a hypothetical fault-tolerant quantum adversary running Grover's algorithm (quadratic speedup, `O(sqrt(N))` sequential memory-hard oracle queries):
     - 6-word EFF (`77.5 bits`) → `~38.8` sequential Argon2id oracle steps (memory-hard per step, still nontrivial, but below 64-bit / 128-bit PQ margins).
     - 8-word EFF (`103.4 bits`) → `~51.7` sequential Argon2id oracle steps.
     - 256-bit uniform random Recovery Key (`256 bits`) → `128` sequential oracle steps (full NIST Category 5 PQ margin).
   - Because `.ctrecovery.json` is strictly local/private and NEVER posted on a public blockchain (`R-SECRET-HYGIENE-PQ`), an attacker does not obtain a free HNDL target on chain; offering 6-word EFF default + optional 8-word EFF or 256-bit Recovery Key aligns usability with risk tier.
3. **Why Non-Memory-Hard KDFs (`KMAC256` / `PBKDF2`) Fail for Passphrases:**
   - Removing memory hardness increases GPU/ASIC guessing throughput by `~10^6–10^8x`, placing weak human-chosen 15-character passphrases within practical cracking budgets. `KMAC256` (`SP 800-185`) is admissible only for >= 256-bit uniform random keys, never for human passphrases.
