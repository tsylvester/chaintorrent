# Primary Source Capture: Progressive Backup Patterns & Industry Verification Ceremonies

- **Capture ID:** `E-ONB-INDUSTRY-CEREMONIES`
- **Question:** `Q-ONBOARDING-AND-PROGRESSIVE-GATES` (`root-custody-recovery-ux`, Step 6)
- **Captured Date:** 2026-12-27 (verified via `search_web` against official documentation and primary design guides)
- **Evidence Level:** `reviewed` (official vendor documentation, blog specifications, and design-guide sections examined)

---

## 1. Bitcoin Design Guide — Progressive & Deferred Wallet Backups
- **Exact Identity:** Bitcoin Design Community, *Bitcoin Design Guide — Daily Spending Wallet: Backup & Recovery* (and Onboarding / Backing Up a Wallet guidance).
- **Verified URLs:**
  - https://bitcoin.design/guide/daily-spending-wallet/backup-and-recovery/
  - https://bitcoin.design/guide/
- **Passages / Concepts Examined:** Upfront onboarding seed-phrase friction and abandonment, progressive/deferred backup flows, contextual value milestones, and tiered backup security levels.
- **Sourced Claims:**
  1. Forcing new users through a heavy upfront manual recovery-phrase ceremony (writing down 12–24 words and verifying them word-by-word) before they have any value at stake creates severe friction, drop-off, and **"seed phrase abandonment"** (driving users to take insecure screenshots, paste phrases into notes apps, or click skip and remain permanently unprotected).
  2. The *Daily Spending Wallet* reference design advocates **progressive/deferred backup**: low-friction first run lets users create a wallet and explore immediately (with an explicit opt-out/defer choice), then surfaces contextual backup prompts at meaningful risk milestones — specifically when the user first takes on real value (e.g., receiving first funds), aligning the security ceremony with the user's psychological incentive.
  3. The guide distinguishes tiered backup levels matched to stored value rather than imposing one heavy ceremony on zero-value exploration.

---

## 2. MetaMask — Deferred Backup ("Remind Me Later" vs. "Secure My Wallet")
- **Exact Identity:** MetaMask Support Documentation, *Secret Recovery Phrase / Secure My Wallet* (`support.metamask.io`).
- **Passages / Concepts Examined:** First-run "Secure my wallet (recommended)" vs. "Remind me later" deferred choice, later settings re-entry (`Settings -> Security & Privacy -> Reveal Secret Recovery Phrase`), and self-custody loss warnings.
- **Sourced Claims:**
  1. During wallet creation, MetaMask encourages immediate backup of the 12-word Secret Recovery Phrase but offers a **"Remind me later"** defer option so users can enter the wallet without blocking first use.
  2. Deferring leaves the wallet completely unprotected against device failure, browser data clearing, or loss because MetaMask stores neither the password nor the Secret Recovery Phrase on any server.
  3. Users who defer can return later via `Settings -> Security & Privacy -> Reveal Secret Recovery Phrase` (gated by local password authentication).

---

## 3. GitHub — 2FA Recovery Codes Setup & Confirmation Ceremony
- **Exact Identity:** GitHub Docs, *Configuring two-factor authentication* & *Recovering your account if you lose your 2FA credentials* (`docs.github.com`).
- **Verified URL:** https://docs.github.com/en/authentication/securing-your-account-with-two-factor-authentication-2fa/configuring-two-factor-authentication
- **Passages / Concepts Examined:** `github-recovery-codes.txt` download step, mandatory confirmation gate prior to finalizing activation, password-manager storage guidance, and single-use code verification.
- **Sourced Claims:**
  1. During 2FA activation, GitHub presents downloadable recovery codes (`github-recovery-codes.txt`) and requires an explicit user confirmation action (*"I have saved my recovery codes"*) **after** download before finalizing 2FA enablement.
  2. GitHub explicitly advises storing recovery codes in a secure password manager rather than leaving unencrypted files in a local `Downloads` folder.

---

## 4. Signal — PIN Spaced-Repetition Reminders & Opt-Out Trade-Off
- **Exact Identity:** Signal Messenger, *Introducing Signal PINs* (Signal Blog, published May 19, 2020) and Signal Support documentation on Signal PIN reminders.
- **Verified URLs:**
  - https://signal.org/blog/signal-pins/
  - https://support.signal.org/
- **Passages / Concepts Examined:** Zero-server-plaintext PIN recovery limitation, spaced-repetition reminder intervals, error-triggered frequency reset, and addition of the disable toggle.
- **Sourced Claims:**
  1. Because Signal cannot reset or recover a forgotten PIN (zero plaintext on servers), Signal deployed **spaced-repetition reminders** prompting users to re-enter their PIN at expanding intervals (historically `12 hours -> 1 day -> 3 days -> 7 days -> 14 days`), resetting to higher frequency after failed entries.
  2. Signal initially launched PIN reminders as mandatory, but user pushback led Signal to add an all-or-nothing **disable toggle** (`Settings -> Account -> PIN Reminders`, requiring PIN entry to confirm disabling), acknowledging that users who store secrets in a password manager do not benefit from recurring memorization nags.

---

## 5. 1Password Emergency Kit & Proton Recovery Verification Ceremonies
- **Exact Identity:**
  - 1Password Support, *Get to know your Emergency Kit* (`https://support.1password.com/emergency-kit/`)
  - Proton Support, *Set account recovery methods* (`https://proton.me/support/set-account-recovery-methods`)
- **Passages / Concepts Examined:** End-to-end encrypted non-resettable custody warnings, dry-run / test-login backup verification, and separation of digital encrypted files from physical offline backups.
- **Sourced Claims:**
  1. Both 1Password and Proton emphasize that client-side zero-knowledge encryption means support cannot reset or decrypt accounts if recovery material is lost or corrupted; a backup that has never been verified against decryption provides a false sense of security.
  2. 1Password Emergency Kit verification relies on proving the recorded Secret Key + Master Password actually authenticate and decrypt the vault (e.g., test login in a fresh private session) without storing the Master Password inside the generated PDF.
  3. Proton exposes recovery-status checks in its account safety review and allows validating recovery methods without tearing down the active session.

---

## 6. Area Deductions (Separated from Source Claims)
1. **Why pure "Remind me later forever" (MetaMask-only) is insufficient for ChainTorrent:** Allowing permanent deferral across high-stakes actions leaves users vulnerable to device loss on paid assets or publisher authority (`P-HOLDER-LIABILITY`). Combining Bitcoin Design Guide's low-friction first run with **hard blocking gates** at irreversible value/authority actions yields the best of both worlds.
2. **Why true setup-time round-trip verification improves on GitHub's honor-system checkbox and Signal's ongoing nags:** GitHub's *"I have saved my recovery codes"* button does not prove the file is readable or the passphrase is recorded; Signal's recurring spaced-repetition nags optimize for short memorized 4-digit PINs rather than developer password-manager storage. Requiring a **single mandatory round-trip verification** (re-read saved `.ctrecovery.json` from disk + fresh user re-entry of passphrase + in-memory decrypt/commitment match + zeroize) at backup setup proves recoverability once without storing plaintext or nagging verified users forever.
