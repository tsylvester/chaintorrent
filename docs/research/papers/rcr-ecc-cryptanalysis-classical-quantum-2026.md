# Primary-Source Capture: Classical & Quantum 256-Bit ECC Cryptanalysis and "AEC" Terminology Audit (2017–2026)

## Capture Metadata
- **Research area:** `root-custody-recovery-ux`
- **Question:** `Q-ECC-RISK-AND-PQ-NATIVE-POSTURE`
- **Capture date:** 2026-12-26
- **Access method:** Live web search grounding (`search_web`, 2026-12-26) verifying arXiv, EUROCRYPT/HAL, IACR/preprint, and security-community primary analyses on 256-bit curves (`P-256`, `secp256k1`, `Curve25519`/`Ed25519`/`X25519`).
- **Evidence level:** Mixed — `reviewed` for peer-reviewed classical Pollard's rho baseline, Roetteler et al. (2017), Litinski (2023), Chevignard/Fouque/Schrottenloher (EUROCRYPT 2026), and public abstracts/reported resource tables of `arXiv:2603.28846` and `arXiv:2609.05625`; `abstract`/`lead` for full quantum circuit compilation internals and for unreviewed Dec 2026 AI-generated classical preprints (Zhang, Kiltz).

## Terminology Check: "AEC" vs. ECC and AES
- **Finding:** No standard cryptographic primitive, curve family, or published vulnerability is named "AEC."
- **Disambiguation:**
  - In the owner's framing ("ECC/AEC compromise concerns" and "free of ECC/AEC methods"), "AEC" refers to **asymmetric elliptic-curve** cryptography (i.e., ECC: `ECDSA`, `ECDH`, `EdDSA`, `P-256`, `secp256k1`, `Curve25519`, and pairing curves).
  - It must **not** be conflated with **AES** (Advanced Encryption Standard), which is a **symmetric** block cipher (`AES-256` is NIST Category 5, CNSA 2.0 approved, and unaffected by Shor's algorithm or elliptic-curve discrete-logarithm cryptanalysis).

## Part A: Confirmed vs. Unconfirmed Classical Cryptanalysis of 256-Bit ECC (Status as of 2026-12-26)
- **Confirmed generic classical baseline:** Pollard's rho algorithm remains the best confirmed practical classical attack against generic 256-bit prime-order elliptic curves (`P-256`, `secp256k1`, `Curve25519`), requiring ~`2^128` group operations and `O(1)` memory.
- **Confirmed practical classical break status:** **NO confirmed practical classical key-recovery or decryption break** exists in public peer-reviewed literature against `P-256`, `secp256k1`, or `Curve25519`/`Ed25519` as of December 26, 2026.
- **Unreviewed December 2026 AI-assisted classical preprints (`lead` — NOT peer-reviewed, NOT a practical break):**
  - **Kaiyi Zhang (Tsinghua University, mid-Dec 2026):** 37-page preprint *"Elliptic Curve Discrete Logarithms in L[1/2] Time"* (hosted on GitHub / Hexagon mathematics repository, not peer-reviewed). Claims a deterministic classical algorithm in asymptotic `L_q[1/2, sqrt(12)]` time. Author explicitly disclosed the work was primarily AI-generated (OpenAI Codex / GPT-6.3 Astra) and that *"no part of the work has been both checked and understood by a human"*, though partial Lean 4 modules were posted for sub-proofs.
  - **Eike Kiltz (Ruhr University Bochum, Dec 2026):** Follow-up note *"Elliptic Curve Discrete Logarithms in L[1/2, 2] Time"* (Hexagon repository) exploring a constant reduction from `sqrt(12)` (~3.464) to `2`.
  - **Concrete evaluation:** Even if the unverified asymptotic proofs survived full human peer review, plugging 256-bit curves into Zhang's leading term yields ~`2^151` operations (plus massive memory requirements), which is millions of times **slower** than Pollard's rho (~`2^128` operations, `O(1)` memory). Both authors and community cryptographers confirm **zero practical crossover** at 256-bit curve sizes.
- **Non-public frontier-AI disclosures referenced in NSA PP-26-4956 (Dec 2026):** NSA/CISA/ONCD referenced cryptographic discoveries from frontier AI/SI entities and singled out non-`P-384`/`P-521` curves for immediate transition, while jointly stating those advances *"do not present an immediate and widespread threat."* Because the underlying disclosures are non-public, they establish a **credible policy/risk watch and accelerated migration imperative**, not a publicly verified classical break.

## Part B: Quantum Resource Estimates for 256-Bit ECDLP (CRQC Assumptions — NOT Existing Hardware Breaks)
All entries below analyze Shor's algorithm on a **future** fault-tolerant Cryptanalytically Relevant Quantum Computer (CRQC); no physical quantum computer today approaches these fault-tolerant scales. However, 2026 algorithmic and compilation breakthroughs compressed the physical-qubit threshold by orders of magnitude:

1. **Roetteler, Naehrig, Svore, Lauter (ASIACRYPT 2017):**
   - *Source:* `arXiv:1706.06752` (ASIACRYPT 2017).
   - *Estimate:* First rigorous Shor circuit bound for prime-field ECDLP: at most `9n + 2*ceil(log2(n)) + 10` logical qubits (~2,330 logical qubits for 256-bit curves) with high cubic/logarithmic Toffoli counts; tens of millions of physical qubits under surface codes.
2. **Litinski (PsiQuantum, 2023):**
   - *Source:* *"How to compute a 256-bit elliptic curve private key with only 50 million Toffoli gates"* (`arXiv:2306.08585`, 2023).
   - *Estimate:* Active-volume architecture with state reuse and batched inversions (`div` batching): ~3,000 memory qubits, ~50M Toffoli gates, translating to ~**6.9M–9M physical qubits** (under 10-us surface-code assumptions).
3. **Chevignard, Fouque, Schrottenloher (EUROCRYPT 2026):**
   - *Source:* *"Reducing the Number of Qubits in Quantum Discrete Logarithms on Elliptic Curves"*, EUROCRYPT 2026, HAL ID `hal-05634621`, DOI `10.1007/978-3-032-25291-3_13`.
   - *Estimate:* Uses Residue Number System (RNS) arithmetic and Legendre-symbol output compression to lower logical qubits for a 256-bit prime curve (`secp256k1`) to **~1,098–1,193 logical qubits** (at higher gate count).
4. **Babbush, Gidney, Boneh, Drake et al. (Google Quantum AI / Stanford / Ethereum Foundation, March–April 2026):**
   - *Source:* *"Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations"*, **`arXiv:2603.28846`** (March 2026, updated April 2026; verified via SP1 zkVM / Groth16 zero-knowledge disclosure).
   - *Estimate:* ~10x spacetime-volume reduction over Litinski (2023): either `<= 1,200` logical qubits and `<= 90M` Toffoli gates, or `<= 1,450` logical qubits and `<= 70M` Toffoli gates; on planar superconducting surface codes (`10^-3` physical error rate), runs in **minutes** on **fewer than 500,000 physical qubits**. Highlights "on-spend" mempool threats on fast-clock CRQCs.
5. **IonQ / Roetteler et al. (September 2026):**
   - *Source:* *"Computing 256-bit elliptic curve discrete logarithms in 26 days on a fault-tolerant trapped-ion quantum computer with 20,000 qubits"*, **`arXiv:2609.05625`** (September 2026).
   - *Estimate:* End-to-end compilation to IonQ's trapped-ion *Walking Cat* QCCD + QLDPC architecture: **~1,457 logical qubits** and **~39–40M Toffoli gates** compiling to **19,397 physical qubits** running in **~25.7 days** per `secp256k1` discrete logarithm.

## Summary Distinction for ChainTorrent Decision-Making
- **What IS confirmed:** (1) Quantum resource requirements for breaking 256-bit ECC dropped dramatically in 2026 (to `< 500k` superconducting physical qubits in minutes or `~20k` QLDPC trapped-ion physical qubits in ~26 days, once fault-tolerant hardware reaches those scales); (2) U.S. government (`CNSSP 15` Jan 1, 2027 acquisition gate; `NIST IR 8547` Final Oct 27, 2026 2030/2035; `OMB M-26-15` 2030/2031; `NSA PP-26-4956` Dec 2026) and major tech vendors (Chrome/Edge **March 15, 2027** P-256 CA distrust; Cloudflare/AWS/Microsoft **2027** PQC targets) have decisively accelerated migration off 256-bit ECC into **2027** rather than waiting for 2030.
- **What is NOT confirmed:** (1) No practical classical attack breaks `P-256`, `secp256k1`, or `Curve25519` today; (2) the Dec 2026 AI-generated `L[1/2]` classical preprints (Zhang, Kiltz) lack full human verification and are slower than Pollard's rho at 256 bits (`~2^151` vs. `2^128`); (3) no fault-tolerant CRQC exists today at `20,000`–`500,000` physical qubits.
