# Primary-Source Capture: Accessibility (WCAG 2.2), Secret Hygiene (CWE-214/532), OS Keyring Portability, and Canonical CBOR (RFC 8949)

Captured: `2026-12-27` via `search_web` grounding against W3C WCAG 2.2, MITRE CWE, OS credential-store architecture docs, and IETF RFC 8949.
Scope: Independent verification of `R-CROSS-OS-SURFACE-A11Y`, `R-SECRET-HYGIENE-PQ`, `R-NO-SILENT-FORK`, and `XA-01` for `root-custody-recovery-ux`.

---

## `E-WCAG22-SC338` — W3C WCAG 2.2 Level AA, Success Criterion 3.3.8 (Accessible Authentication — Minimum)

- **Source:** W3C Recommendation, *Web Content Accessibility Guidelines (WCAG) 2.2* (`w3.org/TR/WCAG22/`), Success Criterion 3.3.8 (*Accessible Authentication — Minimum*, Level AA).
- **Evidence level:** `reviewed` (exact normative criterion wording and permitted assistive mechanisms verified).
- **Verified primary claims:**
  1. **Normative text:** *"A cognitive function test (such as remembering a password or solving a puzzle) is not required for any step in an authentication process unless that step provides at least one of the following: Alternative, Mechanism, Object Recognition, or Personal Content."*
  2. **Required assistive mechanisms for passphrase/recovery inputs:** Interfaces MUST NOT block password-manager autofill or clipboard copy-and-paste on passphrase, recovery-code, or bundle-text inputs (e.g., forbidding `paste`-blocking JS listeners or hostile `autocomplete` suppression).
  3. **Companion Level AA implications (`IC-10`):** Full keyboard operability (SC 2.1.1), clear textual error identification and remediation suggestions (SC 3.3.1 / 3.3.3), non-color-only status indicators (SC 1.4.1; respecting `NO_COLOR` in CLI), and screen-reader-accessible text equivalents for any visual QR recovery aid.

---

## `E-CWE214-CWE532-HYGIENE` — MITRE CWE-214 and CWE-532 (Process-Argument and Log Secret Hygiene)

- **Sources:** MITRE Common Weakness Enumeration (`cwe.mitre.org`):
  - **CWE-214:** *Invocation of Process Using Visible Sensitive Information*.
  - **CWE-532:** *Insertion of Sensitive Information into Log File*.
- **Evidence level:** `reviewed` (threat vectors and sanctioned stdin/file-descriptor mitigations verified).
- **Verified primary claims:**
  1. **CWE-214:** Passing passphrases, keys, or seeds as CLI flags (or unrestricted environment variables) exposes plaintext secrets to local users and low-privileged processes via `ps aux`, `/proc/<pid>/cmdline`, `/proc/<pid>/environ`, Windows process queries, and shell command history.
  2. **Sanctioned CLI intake channels:** Masked interactive TTY prompts, piped `stdin` (`--passphrase-stdin`), or pre-opened restricted file descriptors (`--passphrase-fd <N>` / `0600` permission-checked file).
  3. **CWE-532:** Debug dumps, structured error chains, crash reports, and settings exports must strictly scrub secret wrappers and never log raw command arrays, passphrase buffers, or unwrapped seeds.

---

## `E-OS-KEYRING-PORTABILITY` — Cross-OS Native Keyring Architecture and Headless/Portability Limits

- **Sources:** Microsoft Windows DPAPI / Credential Manager documentation; Apple macOS Keychain / `security` daemon architecture; Freedesktop Secret Service (`org.freedesktop.secrets`) / `libsecret` / GNOME Keyring & KWallet operational documentation.
- **Evidence level:** `reviewed` (OS binding, SSH lockout, code-signature prompt, and headless D-Bus failure modes verified).
- **Verified primary claims:**
  1. **Machine/user-bound non-portability:** Windows DPAPI (bound to local user/machine master keys), macOS Keychain (bound to local keychain ACLs and app code signatures; iCloud Keychain is proprietary Apple-only sync), and Linux Secret Service are NOT portable cross-OS disaster-recovery formats.
  2. **Headless & SSH failure modes:**
     - **macOS over SSH:** Login keychain remains locked when authenticating via SSH public keys (no `loginwindow` password unlock), causing hangs or errors. Binary updates without stable Developer ID signatures trigger repetitive macOS "Always Allow" prompts.
     - **Headless Linux / Docker / CI:** Lacks an active D-Bus session and running GNOME Keyring/KWallet daemon (`No such interface 'org.freedesktop.Secret.Service'`).
     - **Windows service contexts:** Service accounts (`LOCAL SYSTEM` / Network Service) cannot access interactive user Credential Manager vaults.
  3. **Architectural consequence:** Native OS keyrings serve solely as local at-rest key storage for `adapter-custody-keyring` (with explicit local encrypted-file fallback on headless hosts), never as the cross-OS backup or fresh-profile recovery mechanism.

---

## `E-RFC8949-DETERMINISTIC-CBOR` — IETF RFC 8949 Section 4.2 (Deterministically Encoded CBOR) and Untrusted Intake Fuzzing

- **Source:** C. Bormann & P. Hoffman, *Concise Binary Object Representation (CBOR)*, IETF RFC 8949 (`rfc-editor.org`, December 2020), Section 4.2 (*Deterministically Encoded CBOR*).
- **Evidence level:** `reviewed` (exact Section 4.2 deterministic encoding rules and differential/structure-aware fuzzing invariants verified).
- **Verified primary claims:**
  1. **Deterministic encoding rules (Section 4.2):** Shortest integer encoding; no indefinite-length items where definite-length applies; bytewise lexicographical sorting of encoded map keys (superseding RFC 7049 length-first ordering); preferred serialization; strict rejection of duplicate map keys.
  2. **Security rationale:** Eliminates signature/MAC/AAD malleability, map-key smuggling, and parser desynchronization when authenticating untrusted wire/file headers.
  3. **Fuzzing invariants (`XA-01`):** Untrusted decoders MUST enforce strict deterministic rejection (differential check vs. lenient decoding), enforce round-trip byte-identity on accepted inputs, bound nesting depth and field lengths before allocation, and run under coverage-guided fuzzers with memory sanitizers.
