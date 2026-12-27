# Primary Source Capture: Vendor Offline Recovery Kits & Platform Recovery Keys

- **Capture IDs:** `E-KIT-1PASSWORD`, `E-KIT-PROTON`, `E-KIT-APPLE`, `E-KIT-BITLOCKER`
- **Question:** `Q-OFFLINE-KIT-AND-COMPARABLES` (`root-custody-recovery-ux`, Step 4)
- **Captured Date:** 2026-12-26 (verified via web search against official vendor support and technical design documentation)
- **Evidence Level:** `reviewed` (official vendor documentation and security architecture descriptions examined for each product)

---

## 1. 1Password Emergency Kit & Security Design (`E-KIT-1PASSWORD`)
- **Primary Sources:**
  - 1Password Support, *Get to know your Emergency Kit*: https://support.1password.com/emergency-kit/
  - 1Password Security Design Whitepaper (Two-Secret Key Derivation / 2SKD): https://1password.com/security/
- **Passages / Concepts Examined:** Emergency Kit contents, 2SKD architecture, 128-bit Secret Key generation, analog password write-in box, `Downloads` folder and storage guidance.

### Sourced Facts
1. **Two-Secret Key Derivation (2SKD):** Account Unlock Key derivation mathematically combines two independent secrets:
   - The user's memorable **Account Password**, and
   - A locally generated, 34-character alphanumeric **Secret Key** carrying **128 bits** of entropy (never sent to 1Password's servers; unrecoverable by 1Password).
2. **Emergency Kit Contents (Split-Factor PDF):**
   - Contains account sign-in address, email address, the 128-bit Secret Key, a Setup Code QR code, and an explicit **blank write-in space** for the user to record their Account Password by hand on a printed copy.
   - Crucially, the generated PDF **does not contain the Account Password** by default.
3. **Storage and Leakage Guidance:**
   - Prompts users to save the PDF at account creation (typically landing in `~/Downloads`), then explicitly advises moving it out of an unsecured `Downloads` folder, printing a physical copy, writing the Account Password by hand on at least one printed copy, and storing it in a physical safe / safe deposit box.

### Area Deduction
- **Critical Split-Factor Distinction (Refuting Draft Conflation):** Unlike a raw-seed PDF, 1Password's generated Emergency Kit PDF is **not** a standalone single-factor bearer secret when saved digitally (an attacker stealing the unmodified PDF from `~/Downloads` or cloud sync still lacks the Account Password, and 1Password's vault ciphertext lives separately). Plaintext compromise occurs only if the user digitally embeds the password into the PDF or leaves a physically annotated printout exposed.

---

## 2. Proton Recovery Kit & Recovery File (`E-KIT-PROTON`)
- **Primary Sources:**
  - Proton Support, *Set account recovery methods*: https://proton.me/support/set-account-recovery-methods
  - Proton Support, *How to use a recovery phrase* / *Recovery file* (`proton.me/support/`)
- **Passages / Concepts Examined:** 12-word recovery phrase, Recovery Kit PDF contents, Recovery File distinction, zero-access encryption storage warnings.

### Sourced Facts
1. **Proton Recovery Phrase & Recovery Kit (Plaintext Bearer PDF):**
   - Generates a **12-word recovery phrase** that can both **reset the account password** and **decrypt all historical zero-access encrypted data** (mail, calendar, drive, pass) in one step.
   - Offered as a downloadable PDF (**Recovery Kit**) containing the plaintext 12-word recovery phrase and restoration instructions.
   - Proton warns users to store the PDF or written phrase offline (e.g., printed in a safe) and warns against circular storage in cloud services or password managers gated by the locked Proton account.
2. **Proton Recovery File (Encrypted Keychain Alternative):**
   - Separate downloadable encrypted backup keychain file saved to the user's device; decrypts historical account data after a password reset, but **cannot reset the password on its own** and must be stored separately from login credentials.

### Area Deduction
- Proton's Recovery Kit PDF illustrates the exact **plaintext bearer-secret hazard**: because the PDF embeds the unencrypted 12-word phrase, leaving the downloaded PDF in `~/Downloads`, browser history/cache, OS print spoolers, or cloud-synced folders grants immediate single-factor takeover to any malware or cloud-account compromise.

---

## 3. Apple Account Recovery Key (`E-KIT-APPLE`)
- **Primary Source:**
  - Apple Support, *Set up a recovery key for your Apple Account*: https://support.apple.com/en-us/109345
- **Passages / Concepts Examined:** 28-character key format, disabling of standard account recovery, permanent lockout warning.

### Sourced Facts
1. **Format:** Optional **28-character** alphanumeric security code used alongside a trusted device/phone number to reset an Apple Account password.
2. **Lockout Trade-Off:** Enabling a recovery key explicitly **turns off Apple's standard automated account recovery**. Apple cannot generate a replacement key or bypass it; losing both the 28-character recovery key and access to trusted devices causes **permanent lockout** of the Apple Account.
3. **Ecosystem Scope:** Tied strictly to Apple Account / iCloud ecosystem recovery; non-portable to Linux or Windows hosts.

### Area Deduction
- Confirms `P-HOLDER-LIABILITY` reality for zero-backdoor recovery keys (loss equals permanent lockout, requiring proactive verification and anti-reset-fallacy UX), while failing `R-CROSS-OS-SURFACE-A11Y` and `R-NO-CENTRAL-SERVER` due to Apple ecosystem lock-in.

---

## 4. Microsoft BitLocker Recovery Key (`E-KIT-BITLOCKER`)
- **Primary Sources:**
  - Microsoft Support, *Find your BitLocker recovery key*: https://support.microsoft.com/en-us/windows/find-your-bitlocker-recovery-key-6b71ad27-0b89-ea08-f143-056f5ab347d6
  - Microsoft Learn, `Win32_EncryptableVolume::ProtectKeyWithNumericalPassword` / `UnlockWithNumericalPassword`
- **Passages / Concepts Examined:** 48-digit numerical password structure, per-group divisibility-by-11 checksum rule, Microsoft Account / Entra ID escrow paths.

### Sourced Facts
1. **Format and Checksum:** **48 digits** arranged as **8 groups of 6 digits** (encoding 128 bits of entropy). Every 6-digit group must be **divisible by 11**, and the final digit of each 6-digit block serves as a checksum over the preceding digits in that block.
2. **Default Recovery Storage:** Primarily escrowed to a personal Microsoft Account (`aka.ms/myrecoverykey`) or organizational Entra ID / Intune (`aka.ms/aadrecoverykey`), with secondary options to print or save to a plaintext `.txt` file / USB drive.

### Area Deduction
- BitLocker's per-group check-digit design provides localized typo detection during manual entry (helpful UX pattern), but its primary cloud-escrow model violates `R-NO-CENTRAL-SERVER`, its 128-bit numerical payload is half ChainTorrent's 256-bit Category 5 `holder_seed` (a 256-bit equivalent would require **96 digits**, severe transcription fatigue), and its `.txt`/printed form is a plaintext bearer secret.
