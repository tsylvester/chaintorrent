# Primary-Source Capture: WCAG 2.1 / 2.2 AA, WCAG2ICT, OS Accessibility APIs, VS Code Webviews, and Tauri v2 (`IC-10`)

- **Research area / question:** `root-custody-recovery-ux` / `Q-CROSS-SURFACE-UX-PRESENCE-AND-HYGIENE` (Step 7)
- **Capture date:** 2026-12-27
- **Evidence levels:** See per-source entries below (`reviewed` from official W3C, Microsoft, Apple, freedesktop, VS Code, and Tauri v2 specifications/documentation retrieved via primary-source search).
- **Scope:** Establishes normative accessibility and cross-surface UI/IPC boundaries for `apps/desktop` (Tauri 2), `shells/vscode-extension` (TypeScript webviews), and `apps/cli` across Windows, macOS, and Linux (`IC-10`, `R-CROSS-OS-SURFACE-A11Y`).

---

## 1. W3C WCAG 2.2 Recommendation & WCAG2ICT (Non-Web ICT)

- **Identity & Version:**
  - W3C Recommendation: *Web Content Accessibility Guidelines (WCAG) 2.2*, initially published **5 October 2023**, updated W3C Recommendation **12 December 2024**.
  - Canonical URL: `https://www.w3.org/TR/WCAG22/`
  - W3C Group Note: *Guidance on Applying WCAG 2 to Non-Web Information and Communications Technologies (WCAG2ICT)*, published **8 October 2024**.
  - Canonical URL: `https://www.w3.org/TR/wcag2ict-22/`
- **Evidence level:** **reviewed**
- **Passages & Criteria Examined (Level A / AA requirements governing recovery ceremonies):**
  - **SC 1.1.1 Non-text Content (Level A):** Every non-text element presented to the user (including QR codes, status icons, and verification badges) MUST provide a text alternative serving the equivalent purpose (e.g., full copyable/selectable monospace text representation alongside any QR code).
  - **SC 1.3.1 Info and Relationships (Level A):** Visual grouping, step order, headings, labels, and field-to-error relationships MUST be programmatically determinable via semantic HTML/ARIA or native accessibility properties.
  - **SC 1.4.3 Contrast (Minimum) (Level AA):** Normal text MUST achieve at least `4.5:1` luminance contrast (`3:1` for large text) against its background; high-contrast OS/editor themes must be honored.
  - **SC 1.4.10 Reflow (Level AA) & SC 1.4.11 Non-text Contrast (Level AA):** Recovery dialogs/webviews must reflow cleanly at zoom without horizontal scrolling loss, and interactive UI component boundaries/focus rings must meet `3:1` contrast.
  - **SC 2.1.1 Keyboard (Level A) & SC 2.1.2 No Keyboard Trap (Level A):** Every recovery action (choose bundle, enter passphrase, toggle visibility, confirm commitments, cancel, export) MUST be fully operable via keyboard alone with predictable focus exit.
  - **SC 2.4.3 Focus Order (Level A), SC 2.4.7 Focus Visible (Level AA), & SC 2.4.11 Focus Not Obscured (Minimum) (Level AA, WCAG 2.2):** Logical Tab order, visible focus ring never stripped via `outline: none` without replacement, and focused controls never completely hidden behind sticky banners/footers.
  - **SC 2.5.8 Target Size (Minimum) (Level AA, WCAG 2.2):** Pointer targets MUST be at least `24 x 24` CSS pixels (or satisfy spacing exceptions).
  - **SC 3.3.1 Error Identification (Level A), SC 3.3.2 Labels or Instructions (Level A), & SC 3.3.3 Error Suggestion (Level AA):** Validation and pre-flight commitment/passphrase errors MUST be announced in text naming the failing field and safe recovery action (aligning with `XA-04`).
  - **SC 3.3.8 Accessible Authentication (Minimum) (Level AA, WCAG 2.2):** A cognitive function test (remembering a password, transcribing a code from memory, or solving a puzzle) MUST NOT be required for authentication unless an alternative or assistive mechanism is supported. The W3C Understanding document explicitly lists **allowing copy/paste** and **supporting password-manager autofill/injection** as conforming assistive mechanisms; blocking paste (`Ctrl+V`/`Cmd+V`) or blocking password managers fails SC 3.3.8.
  - **SC 4.1.2 Name, Role, Value (Level A) & SC 4.1.3 Status Messages (Level AA, WCAG 2.1/2.2):** All controls expose accessible name/role/state; asynchronous progress and status updates (e.g., Argon2id KDF derivation, 2-of-3 quorum lookup, batch envelope restoration) MUST use `role="status"` / `aria-live="polite"` (or `role="alert"` / `aria-live="assertive"` for fail-closed errors) so screen readers announce updates without stealing keyboard focus.
  - **WCAG2ICT (8 October 2024) mapping to desktop software:** Applies WCAG 2.1/2.2 directly to non-web desktop software (`apps/desktop` and native daemon prompts), substituting "software" for "Web page". Native desktop authentication/passphrase prompts MUST NOT block OS paste or third-party password managers if they are to conform to SC 3.3.8.

---

## 2. Platform Accessibility Bridges (`IC-10`)

- **Sources:**
  - Microsoft UI Automation & WebView2 Accessibility: `https://learn.microsoft.com/en-us/windows/win32/winauto/entry-uiauto-win32` and `https://learn.microsoft.com/en-us/microsoft-edge/webview2/`
  - Apple NSAccessibility / VoiceOver & WKWebView: `https://developer.apple.com/documentation/appkit/nsaccessibility`
  - Freedesktop AT-SPI2 / Orca & WebKitGTK: `https://www.freedesktop.org/wiki/Accessibility/AT-SPI2/` and `https://webkitgtk.org/`
- **Evidence level:** **reviewed**
- **Platform Architecture Findings:**
  - **Windows:** Tauri 2 renders webviews in Microsoft **WebView2** (Chromium-based), which bridges DOM/ARIA semantics to **Microsoft UI Automation (UIA)** for Windows Narrator, NVDA, and JAWS. Native daemon prompts (Win32/WinUI) expose UIA trees directly.
  - **macOS:** Tauri 2 renders webviews in Apple **WKWebView**, bridging DOM/ARIA semantics to **NSAccessibility** for **VoiceOver**. Native Cocoa/AppKit dialogs and `LAContext` prompts expose native `NSAccessibility` trees.
  - **Linux:** Tauri 2 renders webviews in **WebKitGTK**, bridging DOM/ARIA semantics over D-Bus via **AT-SPI2** to **Orca**. Native GTK/Polkit dialogs expose AT-SPI2 trees.
  - **Cross-OS Audit Consequence (`IC-10`):** Release evidence must verify accessibility trees, keyboard traversal, high-contrast rendering, and screen-reader announcements across all three OS webview engines (WebView2, WKWebView, WebKitGTK) and VS Code's Electron/Chromium webview host, because ARIA live-region and focus-trap behavior can diverge between Chromium (WebView2/Electron) and WebKit (WKWebView/WebKitGTK).

---

## 3. Visual Studio Code Extension & Webview Accessibility / Security Guidelines

- **Sources:**
  - VS Code Official Webview API Guide: `https://code.visualstudio.com/api/extension-guides/webview`
  - VS Code Accessibility Documentation: `https://code.visualstudio.com/docs/editor/accessibility`
  - VS Code Extension API (`SecretStorage`): `https://code.visualstudio.com/api/references/vscode-api#SecretStorage`
- **Evidence level:** **reviewed**
- **Key Findings:**
  - **Theme & High-Contrast Parity:** VS Code injects body classes `vscode-light`, `vscode-dark`, `vscode-high-contrast`, and `vscode-high-contrast-light`, plus CSS custom properties (`--vscode-editor-foreground`, `--vscode-editor-background`, `--vscode-focusBorder`, `--vscode-button-background`, etc.). Webviews must style strictly with VS Code theme variables and verify borders/focus rings under `vscode-high-contrast` and `vscode-high-contrast-light`.
  - **Keyboard Navigation:** Users move focus into and out of webviews via `F6` / `Shift+F6`. Webviews must preserve logical `Tab` order and visible focus rings without trapping keyboard focus.
  - **Webview Security (CSP & `localResourceRoots`):** Webviews run in isolated iframes and MUST enforce a strict `<meta http-equiv="Content-Security-Policy">` (`default-src 'none'; style-src ${webview.cspSource}; script-src 'nonce-${nonce}';`, zero remote CDNs, zero inline eval) and scope `localResourceRoots` tightly (or `[]` when no local disk assets are needed).
  - **`SecretStorage` Boundary Note for ChainTorrent:** VS Code's `context.secrets` (`SecretStorage`) stores secrets in the OS keychain via Electron's `safeStorage`, scoped to the extension host. Per ChainTorrent's `MVP Application Requirements.md` (thin TypeScript shell policy, `IW-04`, `IW-05`), `shells/vscode-extension` MUST NOT store `holder_seed`, `publisher_derivation_seed`, or recovery passphrases in `SecretStorage`, `settings.json`, webview state (`vscode.setState`), or OutputChannel logs — custody belongs exclusively to `apps/daemon` (`adapter-custody-keyring`).

---

## 4. Tauri v2 Security, Capabilities, and IPC Boundary

- **Sources:**
  - Tauri v2 Security Overview & Architecture: `https://v2.tauri.app/security/`
  - Tauri v2 Capabilities & Permissions: `https://v2.tauri.app/security/capabilities/` and `https://v2.tauri.app/security/permissions/`
  - Tauri v2 Content Security Policy & Isolation Pattern: `https://v2.tauri.app/security/csp/` and `https://v2.tauri.app/concept/inter-process-communication/isolation/`
- **Evidence level:** **reviewed**
- **Key Findings:**
  - **Strict Trust Boundary:** Tauri v2 treats the **Rust Core** as trusted and the **System Webview** (HTML/CSS/JS frontend) as **untrusted/sandboxed**; all communication crosses an explicit serialized IPC boundary (`invoke` commands and permission-gated events).
  - **Capabilities & Least-Privilege Permissions:** Windows/webviews with no mapped capability file (`src-tauri/capabilities/*.json`) have **zero IPC access**. Permissions and filesystem scopes (e.g., `$APPDATA/*`) are explicitly allowlisted per window.
  - **CSP & Isolation:** Tauri v2 automatically hashes local scripts and injects nonces for styles/scripts under `tauri.conf.json` CSP, and provides the Isolation Pattern to inspect/filter IPC payloads before they reach the Rust Core.
  - **Secret Boundary Guidance:** Tauri v2 explicitly warns against placing or holding raw secrets in webview JS/TS assets or memory; secrets must remain in the Rust Core (and in ChainTorrent, inside `apps/daemon`'s `SecretWrapper` / `adapter-custody-keyring`), with only non-secret typed descriptors, public `principal_id`/commitments, and status identifiers crossing IPC to the webview.
