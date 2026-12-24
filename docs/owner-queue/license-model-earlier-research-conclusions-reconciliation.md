# Research Conclusion Reconciliation: Earlier Research Files Referring to ChainTorrent as Open-Source vs. `license_model.md`

- **Kind:** finding against a research conclusion (for `research-walk` in `orchestrate-planning`)
- **Blocks:** none in the build view
- **Status:** `open`
- **Resolution:** pending `research-walk` in `orchestrate-planning`

## Source

Routed by `validate-document` run `8716f906-59df-47b4-a360-322378b5bfd0` on `docs/planning/technical-approach.md` (quoted verbatim):

> #### Route: `research-walk` (via owner queue from `orchestrate` session) — Earlier research conclusions conflict with concluded `docs/research/license_model.md`
>
> 1. **`docs/research/MVP Scope.md`** (conflicts with `license_model.md` on OSI question status, clean-room patent/protocol reach, and calling ChainTorrent's dogfood package "open-source"):
>    - Replace `"already-public project-owned open-source package bytes"` with `"already-public project-owned source-available package bytes"` (line 9).
>    - Replace `"plus the already-public open-source project package in Transaction Flow Proof"` with `"plus the already-public source-available project package in Transaction Flow Proof"` (line 165).
>    - Replace `"A conformance clause makes the software license source-available rather than OSI-open, which is a deliberate choice recorded against [cryptography.md, Core Philosophy](cryptography.md#core-philosophy); it binds forks of this code, not a clean-room client written from the specification. The license text, the OSI question, and the record field for content terms are held in the To-Do list and require legal drafting."` with:
     `"ChainTorrent uses a non-OSI bespoke source-available commercial license paired with a separate commercial patent and protocol conformance license (with registration-backed accountable distributor identity on the production handshake) so conformance obligations reach both copied source and commercially deployed, protocol-compatible clean-room implementations ([license_model.md](license_model.md)). The final license wording, redistribution/contribution/enforcement terms, and the record field for content terms remain open for legal drafting."` (line 300).
>    - Replace `"already-public open-source dogfood transaction"` with `"already-public source-available dogfood transaction"` (line 352).
> 2. **`docs/research/MVP Application Requirements.md`** (calls ChainTorrent's dogfood package "open-source", conflicting with `license_model.md`):
>    - Replace `"plus the already-public open-source project dogfood package"` with `"plus the already-public source-available project dogfood package"` (`LC-03`, line 233).
>    - Replace `"already-public open-source project package"` with `"already-public source-available project package"` (`AS-15`, line 356).
> 3. **`docs/research/blockchain.md`** (requires ChainTorrent's node/VM/snapshot importer to be "open-source", conflicting with `license_model.md`'s non-OSI publicly inspectable source-available conclusion):
>    - Replace `"must build reproducibly from open-source code with published test vectors"` with `"must build reproducibly from publicly inspectable source-available code with published test vectors"` (line 73).
>    - Replace `"The open-source snapshot builder extracts all canonical"` with `"The publicly inspectable source-available snapshot builder extracts all canonical"` (line 225).
>    - Replace `"coordinated open-source (\`LC09\`) binary upgrade heights"` with `"coordinated publicly inspectable source-available (\`LC09\`) binary upgrade heights"` (line 257).
>    - Replace `"coordinated open-source binary patch heights"` with `"coordinated publicly inspectable source-available binary patch heights"` (line 271).
> 4. **`docs/research/post-quantum-transition.md`** (`LC09` describes the node/VM verifier implementation as "Open-source", conflicting with `license_model.md`):
>    - Replace `"- **\`LC09\`:** Open-source node/VM verifier implementation, public repository, public test network, and non-deniable cross-chain entitlement migration (\`Base → Chain_PQ\` \`B_freeze\` snapshot, \`S31\`, \`S43\`)."` with `"- **\`LC09\`:** Publicly inspectable source-available node/VM verifier implementation, public repository, public test network, and non-deniable cross-chain entitlement migration (\`Base → Chain_PQ\` \`B_freeze\` snapshot, \`S31\`, \`S43\`)."` (line 105).
> 5. **`docs/research/cryptography.md`** (describes ChainTorrent's ethos and client as "open-source", conflicting with `license_model.md`):
>    - Replace `"* **No Hardware Enclaves:** The protocol strictly avoids proprietary Trusted Execution Environments (TEEs) or hardware-level DRM. Such mechanisms introduce platform friction, violate open-source ethos, and create centralized failure points."` with `"* **No Hardware Enclaves:** The protocol strictly avoids proprietary Trusted Execution Environments (TEEs) or hardware-level DRM. Such mechanisms introduce platform friction, conflict with an open, publicly inspectable source-available protocol ecosystem, and create centralized failure points."` (line 63).
>    - Replace `"A user can compile a modified version of the open-source client that retains its decrypted credential past the end of its interval and uses it outside the conforming lifecycle, allowing them to keep decrypting after selling the entitlement."` with `"A user can compile a modified version of the publicly inspectable source-available client that retains its decrypted credential past the end of its interval and uses it outside the conforming lifecycle, allowing them to keep decrypting after selling the entitlement."` (line 868).
