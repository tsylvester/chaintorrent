// Layer DAG and transitional ratchet checker for ChainTorrent workspaces and Phase 5 PC-4 multi-repo metadata.
// Runs under Node 22.18+ (native type stripping); `.mts` makes it an ES module regardless of nearby package.json.
// Usage:
//   node scripts/check-layer-dag.mts [--workspace-root <dir>]
//   node scripts/check-layer-dag.mts <metadata1.json> [<metadata2.json> ...]

import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

export type Layer = "L0" | "L1-CT" | "L1-TC" | "L2" | "L3" | "L4" | "L-WEB";

export type RuntimeLayer = Exclude<Layer, "L-WEB">;

export type DepKind = "normal" | "dev" | "build";

export type ViolationKind =
  | "unclassified-crate"
  | "duplicate-version"
  | "dependency-cycle"
  | "sibling-core-isolation"
  | "web-isolation"
  | "rank-monotonicity"
  | "plan-orchestrator-l1ct-ratchet"
  | "stale-upward-ratchet"
  | "stale-plan-orchestrator-ratchet";

export interface WorkspacePackage {
  name: string;
  version: string;
  dependencies: Map<string, Set<DepKind>>;
}

export interface LayerGraphInput {
  packages: Map<string, WorkspacePackage>;
  firstPartyVersions: Map<string, Set<string>>;
  inputCount: number;
}

export interface ValidationOptions {
  ratchetEnabled?: boolean;
  frozenUpwardEdges?: ReadonlySet<string>;
  frozenPlanOrchestratorL1CtDeps?: ReadonlySet<string>;
}

export interface Violation {
  kind: ViolationKind;
  message: string;
  from?: string;
  to?: string;
  crate?: string;
}

export interface ValidationReport {
  ok: boolean;
  crateCount: number;
  inputCount: number;
  ratchetEnabled: boolean;
  ratchetedUpwardEdgeCount: number;
  ratchetedPlanOrchestratorEdgeCount: number;
  violations: Violation[];
}

export const LAYER_RANK: Readonly<Record<RuntimeLayer, number>> = {
  L0: 0,
  "L1-CT": 1,
  "L1-TC": 1,
  L2: 2,
  L3: 3,
  L4: 4,
};

const LAYER_DECLARATIONS: ReadonlyArray<readonly [Layer, readonly string[]]> = [
  [
    "L0",
    [
      // Current monorepo crates (2)
      "boundary-wrappers",
      "telemetry-capture",
      // Target post-refactor crates (9)
      "ct-boundary-wrappers",
      "ct-canonical-frame",
      "ct-crypto-merkle",
      "ct-crypto-mldsa",
      "ct-lattice-verify",
      "ct-core-types",
      "ct-chain-boundary",
      "ct-test-support",
      "ct-pairing-verify",
    ],
  ],
  [
    "L1-CT",
    [
      // Current monorepo crates (77)
      "adapter-at-rest-cipher-aes-gcm",
      "adapter-cas-filesystem",
      "adapter-chain-base",
      "adapter-clock-os",
      "adapter-discovery-dht",
      "adapter-discovery-local",
      "adapter-discovery-pex",
      "adapter-discovery-seeder-map",
      "adapter-discovery-tracker",
      "adapter-entropy-os",
      "adapter-filesystem-os",
      "adapter-idempotency-store-redb",
      "adapter-seed-host-owned",
      "adapter-storage-redb",
      "adapter-submission-paymaster",
      "adapter-submission-relayer",
      "adapter-transport-rqbit",
      "at-rest-cipher-port",
      "canonical-codec",
      "cas-port",
      "chain-forms-port",
      "chain-port",
      "cipher-port",
      "claim-stage-port",
      "claim-verifier-port",
      "clock-port",
      "concrete-chain-forms-evm",
      "concrete-chain-forms-pq",
      "concrete-cipher-aes-256-ctr",
      "concrete-envelope-elgamal-bls12-381-arkworks",
      "concrete-envelope-mlwe-cat5",
      "concrete-hashing-blake3-bao",
      "concrete-hashing-ct-merkle",
      "concrete-identity-publisher-authority",
      "concrete-identity-stage",
      "concrete-kdf-blake3-keyed",
      "concrete-kdf-kmac256",
      "concrete-kem-bb1-bls12-381-arkworks",
      "concrete-kem-c12-mp-cat3",
      "concrete-kem-c12-mp-cat5",
      "concrete-proof-schnorr-bls12-381-arkworks",
      "concrete-signature-ml-dsa-65",
      "concrete-signature-ml-dsa-87",
      "concrete-signature-p256",
      "concrete-signature-secp256k1",
      "consumption-stage-port",
      "custody-port",
      "delivery-stage-port",
      "discovery-port",
      "entropy-port",
      "envelope-port",
      "filesystem-port",
      "first-finder-stage-port",
      "hash-to-scalar-capability",
      "hashing-port",
      "idempotency-store-port",
      "identity-port",
      "identity-stage-port",
      "kdf-port",
      "kem-port",
      "lattice-capability",
      "operator-escalation-port",
      "pairing-capability",
      "pairing-protocol-capability",
      "pairing-stage-port",
      "payment-port",
      "plan-orchestrator",
      "proof-port",
      "protocol-products",
      "publish-stage-port",
      "seed-host-port",
      "sidecar-stage-port",
      "signature-port",
      "storage-port",
      "submission-port",
      "transport-port",
      "wallet-port",
      // Target post-refactor crates (5)
      "ct-canonical-codec-evm",
      "chaintorrent-products",
      "ct-lattice-prover",
      "plan-engine",
      "calibration",
    ],
  ],
  [
    "L1-TC",
    [
      // Target sibling-core crates (3)
      "torrentchain-client",
      "torrentchaind",
      "chain-core",
    ],
  ],
  [
    "L2",
    [
      // Current monorepo crates (29)
      "platform-paths-port",
      "adapter-platform-paths-linux",
      "adapter-platform-paths-macos",
      "adapter-platform-paths-windows",
      "ipc-port",
      "adapter-ipc-named-pipe",
      "adapter-ipc-unix-socket",
      "lifecycle-port",
      "adapter-lifecycle-launchd",
      "adapter-lifecycle-scheduled-task",
      "adapter-lifecycle-systemd",
      "adapter-lifecycle-windows-service",
      "credential-store-port",
      "adapter-credential-store-linux-secret-service",
      "adapter-credential-store-macos-keychain",
      "adapter-credential-store-windows-dpapi",
      "adapter-custody-keyring",
      "firewall-port",
      "adapter-firewall-linux",
      "adapter-firewall-macos",
      "adapter-firewall-windows",
      "artifact-verifier-port",
      "adapter-artifact-verifier-apple-notarization",
      "adapter-artifact-verifier-authenticode",
      "adapter-artifact-verifier-sigstore",
      "adapter-operator-escalation-ipc",
      "install-stage-port",
      "concrete-install-stage",
      "settings-catalogue",
      // Target post-refactor crates (7)
      "adapter-chain-torrentchain",
      "host-settings",
      "host-ipc-sdk",
      "wasm-host",
      "chaintorrentd",
      "daemon",
      "installer",
    ],
  ],
  [
    "L3",
    [
      // Current monorepo crates (9)
      "package-host-port",
      "adapter-package-host-npm",
      "ingest-port",
      "adapter-ingest-npm",
      "redirect-port",
      "adapter-redirect-npm",
      "resolution-stage-port",
      "concrete-resolution-stage",
      "publisher-proof-port",
      // Target post-refactor crates (19)
      "ecosystem-coordinate-port",
      "adapter-wire-npm",
      "adapter-wire-cargo",
      "adapter-wire-pypi",
      "adapter-wire-git",
      "adapter-ingest-cargo",
      "adapter-ingest-pypi",
      "adapter-ingest-git-mirror",
      "adapter-redirect-npm-cli",
      "adapter-redirect-pnpm",
      "adapter-redirect-yarn-berry",
      "adapter-redirect-bun",
      "adapter-redirect-cargo",
      "adapter-redirect-pip",
      "adapter-redirect-git",
      "ext-pkg-host",
      "desktop",
      "cli",
      "package-claim-verifier",
    ],
  ],
  [
    "L4",
    [
      // Current monorepo crates (1)
      "relayer",
      // Target post-refactor crates (3)
      "relayer-base",
      "relayer-chain-pq",
      "seed-host",
    ],
  ],
  [
    "L-WEB",
    [
      // Target non-runtime web crates (2)
      "wasm-demo",
      "chaintorrent-site",
    ],
  ],
];

function buildCrateLayerMap(): ReadonlyMap<string, Layer> {
  const map = new Map<string, Layer>();
  for (const [layer, crates] of LAYER_DECLARATIONS) {
    for (const crateName of crates) {
      if (map.has(crateName)) {
        throw new Error(`Duplicate crate classification entry for "${crateName}"`);
      }
      map.set(crateName, layer);
    }
  }
  return map;
}

export const CRATE_LAYERS: ReadonlyMap<string, Layer> = buildCrateLayerMap();

export function classifyCrate(name: string): Layer | null {
  return CRATE_LAYERS.get(name) ?? null;
}

export function edgeKey(from: string, to: string): string {
  return `${from}->${to}`;
}

// Exact 20 frozen transitional upward cross-layer edges in the single monorepo (disabled in PC-4 multi-repo mode).
export const FROZEN_UPWARD_EDGES: ReadonlySet<string> = new Set([
  // plan-orchestrator (L1-CT) -> 7 L2 ports
  edgeKey("plan-orchestrator", "artifact-verifier-port"),
  edgeKey("plan-orchestrator", "credential-store-port"),
  edgeKey("plan-orchestrator", "firewall-port"),
  edgeKey("plan-orchestrator", "install-stage-port"),
  edgeKey("plan-orchestrator", "ipc-port"),
  edgeKey("plan-orchestrator", "lifecycle-port"),
  edgeKey("plan-orchestrator", "platform-paths-port"),
  // plan-orchestrator (L1-CT) -> 5 L3 ports
  edgeKey("plan-orchestrator", "ingest-port"),
  edgeKey("plan-orchestrator", "package-host-port"),
  edgeKey("plan-orchestrator", "publisher-proof-port"),
  edgeKey("plan-orchestrator", "redirect-port"),
  edgeKey("plan-orchestrator", "resolution-stage-port"),
  // settings-catalogue (L2) -> 4 L3 ports
  edgeKey("settings-catalogue", "ingest-port"),
  edgeKey("settings-catalogue", "package-host-port"),
  edgeKey("settings-catalogue", "publisher-proof-port"),
  edgeKey("settings-catalogue", "redirect-port"),
  // concrete-install-stage (L2) -> 4 L3 ports
  edgeKey("concrete-install-stage", "ingest-port"),
  edgeKey("concrete-install-stage", "package-host-port"),
  edgeKey("concrete-install-stage", "publisher-proof-port"),
  edgeKey("concrete-install-stage", "redirect-port"),
]);

// Exact 4 L1-CT infrastructure ports retained when plan-orchestrator becomes generic plan-engine.
export const PLAN_ENGINE_RETAINED_L1CT_DEPS: ReadonlySet<string> = new Set([
  "at-rest-cipher-port",
  "clock-port",
  "idempotency-store-port",
  "operator-escalation-port",
]);

// Exact 31 frozen transitional non-plan-engine L1-CT domain-port deps in plan-orchestrator.
export const FROZEN_PLAN_ORCHESTRATOR_L1CT_DEPS: ReadonlySet<string> = new Set([
  "cas-port",
  "chain-forms-port",
  "chain-port",
  "cipher-port",
  "claim-stage-port",
  "claim-verifier-port",
  "consumption-stage-port",
  "custody-port",
  "delivery-stage-port",
  "discovery-port",
  "entropy-port",
  "envelope-port",
  "filesystem-port",
  "first-finder-stage-port",
  "hashing-port",
  "identity-port",
  "identity-stage-port",
  "kdf-port",
  "kem-port",
  "pairing-stage-port",
  "payment-port",
  "proof-port",
  "protocol-products",
  "publish-stage-port",
  "seed-host-port",
  "sidecar-stage-port",
  "signature-port",
  "storage-port",
  "submission-port",
  "transport-port",
  "wallet-port",
]);

// --- Minimal zero-dependency TOML / Cargo.lock helpers -------------------------

function stripTomlComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

function delimiterBalanceDelta(text: string): number {
  let delta = 0;
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "[" || ch === "{") {
      delta += 1;
    } else if (ch === "]" || ch === "}") {
      delta -= 1;
    }
  }
  return delta;
}

function collectTomlStatements(text: string): string[] {
  const statements: string[] = [];
  let buffer = "";
  let depth = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const cleaned = stripTomlComment(rawLine).trim();
    if (cleaned === "") continue;
    buffer = buffer === "" ? cleaned : `${buffer} ${cleaned}`;
    depth += delimiterBalanceDelta(cleaned);
    if (depth <= 0) {
      statements.push(buffer);
      buffer = "";
      depth = 0;
    }
  }
  if (buffer !== "") statements.push(buffer);
  return statements;
}

function splitTopLevel(text: string, delimiter: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "[" || ch === "{") {
      depth += 1;
    } else if (ch === "]" || ch === "}") {
      depth -= 1;
    } else if (depth === 0 && ch === delimiter) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

function splitFirstTopLevelEquals(statement: string): [string, string] | null {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < statement.length; i += 1) {
    const ch = statement[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "[" || ch === "{") {
      depth += 1;
    } else if (ch === "]" || ch === "}") {
      depth -= 1;
    } else if (depth === 0 && ch === "=") {
      return [statement.slice(0, i).trim(), statement.slice(i + 1).trim()];
    }
  }
  return null;
}

function unquoteTomlString(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length < 2) return null;
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return typeof parsed === "string" ? parsed : null;
    } catch {
      return null;
    }
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1);
  }
  return null;
}

function parseTomlKeyPath(raw: string): string[] | null {
  const segments = splitTopLevel(raw.trim(), ".");
  const parsed: string[] = [];
  for (const segment of segments) {
    const trimmed = segment.trim();
    if (trimmed === "") return null;
    if (trimmed.startsWith('"') || trimmed.startsWith("'")) {
      const unquoted = unquoteTomlString(trimmed);
      if (unquoted === null) return null;
      parsed.push(unquoted);
    } else {
      parsed.push(trimmed);
    }
  }
  return parsed;
}

function parseTomlStringArray(raw: string): string[] | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) return null;
  const inner = trimmed.slice(1, -1).trim();
  if (inner === "") return [];
  const items: string[] = [];
  for (const part of splitTopLevel(inner, ",")) {
    const entry = part.trim();
    if (entry === "") continue;
    const value = unquoteTomlString(entry);
    if (value === null) return null;
    items.push(value);
  }
  return items;
}

function parseTomlInlineTable(raw: string): Map<string, string> | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null;
  const inner = trimmed.slice(1, -1).trim();
  const entries = new Map<string, string>();
  if (inner === "") return entries;
  for (const part of splitTopLevel(inner, ",")) {
    const entry = part.trim();
    if (entry === "") continue;
    const pair = splitFirstTopLevelEquals(entry);
    if (pair === null) return null;
    const keyPath = parseTomlKeyPath(pair[0]);
    if (keyPath === null || keyPath.length === 0) return null;
    entries.set(keyPath.join("."), pair[1]);
  }
  return entries;
}

export interface WorkspaceRootManifest {
  members: string[];
  workspaceVersion: string | null;
}

export interface ParsedDependencyEntry {
  alias: string;
  packageName: string;
  kind: DepKind;
  hasPath: boolean;
}

export interface ParsedPackageManifest {
  name: string | null;
  version: string | null;
  versionWorkspace: boolean;
  dependencies: ParsedDependencyEntry[];
}

export interface CargoLockPackage {
  name: string;
  version: string;
  source: string | null;
}

function parseTableHeader(statement: string): { isArray: boolean; path: string[] } | null {
  if (statement.startsWith("[[") && statement.endsWith("]]")) {
    const keyPath = parseTomlKeyPath(statement.slice(2, -2));
    return keyPath === null ? null : { isArray: true, path: keyPath };
  }
  if (statement.startsWith("[") && statement.endsWith("]")) {
    const keyPath = parseTomlKeyPath(statement.slice(1, -1));
    return keyPath === null ? null : { isArray: false, path: keyPath };
  }
  return null;
}

function depKindForSectionName(section: string): DepKind | null {
  if (section === "dependencies") return "normal";
  if (section === "dev-dependencies") return "dev";
  if (section === "build-dependencies") return "build";
  return null;
}

function dependencySectionInfo(sectionPath: string[]): { kind: DepKind; subKey: string | null } | null {
  if (sectionPath.length === 1 || sectionPath.length === 2) {
    const kind = depKindForSectionName(sectionPath[0] ?? "");
    if (kind !== null) return { kind, subKey: sectionPath[1] ?? null };
  }
  if ((sectionPath.length === 3 || sectionPath.length === 4) && sectionPath[0] === "target") {
    const kind = depKindForSectionName(sectionPath[2] ?? "");
    if (kind !== null) return { kind, subKey: sectionPath[3] ?? null };
  }
  return null;
}

export function parseWorkspaceRootToml(tomlText: string): WorkspaceRootManifest {
  const members: string[] = [];
  let workspaceVersion: string | null = null;
  let section: string[] = [];
  for (const statement of collectTomlStatements(tomlText)) {
    const header = parseTableHeader(statement);
    if (header !== null) {
      section = header.path;
      continue;
    }
    const pair = splitFirstTopLevelEquals(statement);
    if (pair === null) continue;
    const keyPath = parseTomlKeyPath(pair[0]);
    if (keyPath === null || keyPath.length === 0) continue;
    const fullPath = [...section, ...keyPath];
    if (fullPath.length === 2 && fullPath[0] === "workspace" && fullPath[1] === "members") {
      const parsedMembers = parseTomlStringArray(pair[1]);
      if (parsedMembers === null) {
        throw new Error("Failed to parse [workspace].members array in root Cargo.toml");
      }
      members.push(...parsedMembers);
    } else if (
      fullPath.length === 3 &&
      fullPath[0] === "workspace" &&
      fullPath[1] === "package" &&
      fullPath[2] === "version"
    ) {
      workspaceVersion = unquoteTomlString(pair[1]);
    }
  }
  return { members, workspaceVersion };
}

export function parsePackageToml(tomlText: string): ParsedPackageManifest {
  let name: string | null = null;
  let version: string | null = null;
  let versionWorkspace = false;
  let section: string[] = [];
  const depMap = new Map<string, ParsedDependencyEntry>();

  const ensureDep = (kind: DepKind, alias: string): ParsedDependencyEntry => {
    const mapKey = `${kind}:${alias}`;
    let existing = depMap.get(mapKey);
    if (existing === undefined) {
      existing = { alias, packageName: alias, kind, hasPath: false };
      depMap.set(mapKey, existing);
    }
    return existing;
  };

  for (const statement of collectTomlStatements(tomlText)) {
    const header = parseTableHeader(statement);
    if (header !== null) {
      section = header.path;
      const depSection = dependencySectionInfo(section);
      if (depSection !== null && depSection.subKey !== null) {
        ensureDep(depSection.kind, depSection.subKey);
      }
      continue;
    }
    const pair = splitFirstTopLevelEquals(statement);
    if (pair === null) continue;
    const keyPath = parseTomlKeyPath(pair[0]);
    if (keyPath === null || keyPath.length === 0) continue;

    if (section.length === 1 && section[0] === "package") {
      if (keyPath.length === 1 && keyPath[0] === "name") {
        name = unquoteTomlString(pair[1]);
      } else if (keyPath.length === 1 && keyPath[0] === "version") {
        const inline = parseTomlInlineTable(pair[1]);
        if (inline !== null && inline.get("workspace")?.trim() === "true") {
          versionWorkspace = true;
        } else {
          version = unquoteTomlString(pair[1]);
        }
      } else if (keyPath.length === 2 && keyPath[0] === "version" && keyPath[1] === "workspace") {
        if (pair[1].trim() === "true") versionWorkspace = true;
      }
      continue;
    }

    const depSection = dependencySectionInfo(section);
    if (depSection === null) continue;

    if (depSection.subKey !== null) {
      const entry = ensureDep(depSection.kind, depSection.subKey);
      if (keyPath.length === 1 && keyPath[0] === "package") {
        const renamed = unquoteTomlString(pair[1]);
        if (renamed !== null) entry.packageName = renamed;
      } else if (keyPath.length === 1 && keyPath[0] === "path") {
        entry.hasPath = true;
      }
      continue;
    }

    const alias = keyPath[0];
    if (alias === undefined) continue;
    const entry = ensureDep(depSection.kind, alias);
    if (keyPath.length === 1) {
      const inline = parseTomlInlineTable(pair[1]);
      if (inline !== null) {
        const renamedRaw = inline.get("package");
        if (renamedRaw !== undefined) {
          const renamed = unquoteTomlString(renamedRaw);
          if (renamed !== null) entry.packageName = renamed;
        }
        if (inline.has("path")) entry.hasPath = true;
      }
    } else if (keyPath.length === 2) {
      if (keyPath[1] === "package") {
        const renamed = unquoteTomlString(pair[1]);
        if (renamed !== null) entry.packageName = renamed;
      } else if (keyPath[1] === "path") {
        entry.hasPath = true;
      }
    }
  }

  return { name, version, versionWorkspace, dependencies: [...depMap.values()] };
}

export function parseCargoLock(lockText: string): CargoLockPackage[] {
  const packages: CargoLockPackage[] = [];
  let current: { name: string | null; version: string | null; source: string | null } | null = null;
  let inPackage = false;

  const flush = (): void => {
    if (current !== null && current.name !== null && current.version !== null) {
      packages.push({ name: current.name, version: current.version, source: current.source });
    }
    current = null;
  };

  for (const statement of collectTomlStatements(lockText)) {
    const header = parseTableHeader(statement);
    if (header !== null) {
      flush();
      inPackage = header.isArray && header.path.length === 1 && header.path[0] === "package";
      if (inPackage) current = { name: null, version: null, source: null };
      continue;
    }
    if (!inPackage || current === null) continue;
    const pair = splitFirstTopLevelEquals(statement);
    if (pair === null) continue;
    const keyPath = parseTomlKeyPath(pair[0]);
    if (keyPath === null || keyPath.length !== 1) continue;
    if (keyPath[0] === "name") {
      current.name = unquoteTomlString(pair[1]);
    } else if (keyPath[0] === "version") {
      current.version = unquoteTomlString(pair[1]);
    } else if (keyPath[0] === "source") {
      current.source = unquoteTomlString(pair[1]);
    }
  }
  flush();
  return packages;
}

// --- Dual intake: workspace-root disk loader & cargo metadata JSON loader ------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

function recordVersion(versions: Map<string, Set<string>>, name: string, version: string): void {
  let set = versions.get(name);
  if (set === undefined) {
    set = new Set<string>();
    versions.set(name, set);
  }
  set.add(version);
}

function addDependencyEdge(pkg: WorkspacePackage, depName: string, kind: DepKind): void {
  let kinds = pkg.dependencies.get(depName);
  if (kinds === undefined) {
    kinds = new Set<DepKind>();
    pkg.dependencies.set(depName, kinds);
  }
  kinds.add(kind);
}

export function loadWorkspaceFromDisk(workspaceRoot: string): LayerGraphInput {
  const rootManifestPath = path.join(workspaceRoot, "Cargo.toml");
  const rootManifest = parseWorkspaceRootToml(readFileSync(rootManifestPath, "utf8"));
  if (rootManifest.members.length === 0) {
    throw new Error(`No [workspace].members found in ${rootManifestPath}`);
  }

  const parsedMembers: Array<{ memberPath: string; manifest: ParsedPackageManifest; name: string; version: string }> =
    [];
  const workspaceNames = new Set<string>();

  for (const member of rootManifest.members) {
    const manifestPath = path.join(workspaceRoot, member, "Cargo.toml");
    const manifest = parsePackageToml(readFileSync(manifestPath, "utf8"));
    if (manifest.name === null || manifest.name === "") {
      throw new Error(`Missing [package].name in ${manifestPath}`);
    }
    const version =
      manifest.version ?? (manifest.versionWorkspace ? rootManifest.workspaceVersion : null) ?? "0.0.0";
    workspaceNames.add(manifest.name);
    parsedMembers.push({ memberPath: member, manifest, name: manifest.name, version });
  }

  const packages = new Map<string, WorkspacePackage>();
  const firstPartyVersions = new Map<string, Set<string>>();

  for (const entry of parsedMembers) {
    recordVersion(firstPartyVersions, entry.name, entry.version);
    let wsPkg = packages.get(entry.name);
    if (wsPkg === undefined) {
      wsPkg = { name: entry.name, version: entry.version, dependencies: new Map() };
      packages.set(entry.name, wsPkg);
    }
    for (const dep of entry.manifest.dependencies) {
      const isFirstParty =
        dep.hasPath || workspaceNames.has(dep.packageName) || CRATE_LAYERS.has(dep.packageName);
      if (isFirstParty) {
        addDependencyEdge(wsPkg, dep.packageName, dep.kind);
      }
    }
  }

  const lockPath = path.join(workspaceRoot, "Cargo.lock");
  if (existsSync(lockPath)) {
    for (const lockPkg of parseCargoLock(readFileSync(lockPath, "utf8"))) {
      if (workspaceNames.has(lockPkg.name) || CRATE_LAYERS.has(lockPkg.name)) {
        recordVersion(firstPartyVersions, lockPkg.name, lockPkg.version);
      }
    }
  }

  return { packages, firstPartyVersions, inputCount: 1 };
}

interface RawMetadataDep {
  name: string;
  source: string | null;
  kind: DepKind;
}

interface RawMetadataPackage {
  id: string;
  name: string;
  version: string;
  source: string | null;
  dependencies: RawMetadataDep[];
}

function parseDepKind(raw: unknown, context: string): DepKind {
  if (raw === null || raw === undefined || raw === "normal") return "normal";
  if (raw === "dev") return "dev";
  if (raw === "build") return "build";
  throw new Error(`Unsupported dependency kind ${JSON.stringify(raw)} in ${context}`);
}

function parseRawMetadataPayload(payload: unknown, index: number): {
  memberIds: Set<string>;
  packages: RawMetadataPackage[];
} {
  if (!isPlainObject(payload)) {
    throw new Error(`Metadata payload #${index + 1} must be a JSON object`);
  }
  const rawMembers = Object.hasOwn(payload, "workspace_members")
    ? payload.workspace_members
    : payload.workspace_default_members;
  if (!isStringArray(rawMembers)) {
    throw new Error(`Metadata payload #${index + 1} is missing string[] workspace_members`);
  }
  if (!Array.isArray(payload.packages)) {
    throw new Error(`Metadata payload #${index + 1} is missing packages array`);
  }

  const parsedPackages: RawMetadataPackage[] = [];
  for (const rawPkg of payload.packages) {
    if (!isPlainObject(rawPkg)) {
      throw new Error(`Invalid package entry in metadata payload #${index + 1}`);
    }
    const { id, name, version, source, dependencies } = rawPkg;
    if (typeof id !== "string" || typeof name !== "string" || typeof version !== "string") {
      throw new Error(`Package missing id/name/version in metadata payload #${index + 1}`);
    }
    const normalizedSource = source === null || source === undefined ? null : typeof source === "string" ? source : null;
    if (source !== null && source !== undefined && typeof source !== "string") {
      throw new Error(`Package "${name}" has non-string source in metadata payload #${index + 1}`);
    }
    const rawDeps = Array.isArray(dependencies) ? dependencies : [];
    const parsedDeps: RawMetadataDep[] = [];
    for (const rawDep of rawDeps) {
      if (!isPlainObject(rawDep) || typeof rawDep.name !== "string") {
        throw new Error(`Invalid dependency on package "${name}" in metadata payload #${index + 1}`);
      }
      const depSource =
        rawDep.source === null || rawDep.source === undefined
          ? null
          : typeof rawDep.source === "string"
            ? rawDep.source
            : null;
      if (rawDep.source !== null && rawDep.source !== undefined && typeof rawDep.source !== "string") {
        throw new Error(`Invalid dependency source on "${name}" -> "${rawDep.name}"`);
      }
      parsedDeps.push({
        name: rawDep.name,
        source: depSource,
        kind: parseDepKind(rawDep.kind, `${name} -> ${rawDep.name}`),
      });
    }
    parsedPackages.push({ id, name, version, source: normalizedSource, dependencies: parsedDeps });
  }

  return { memberIds: new Set(rawMembers), packages: parsedPackages };
}

export function parseCargoMetadata(metadataPayloads: readonly unknown[]): LayerGraphInput {
  if (metadataPayloads.length === 0) {
    throw new Error("At least one cargo metadata payload is required");
  }

  const parsedPayloads = metadataPayloads.map((payload, index) => parseRawMetadataPayload(payload, index));
  const workspaceNames = new Set<string>();
  const packages = new Map<string, WorkspacePackage>();
  const firstPartyVersions = new Map<string, Set<string>>();

  for (const parsed of parsedPayloads) {
    for (const pkg of parsed.packages) {
      if (!parsed.memberIds.has(pkg.id)) continue;
      workspaceNames.add(pkg.name);
      recordVersion(firstPartyVersions, pkg.name, pkg.version);
      if (!packages.has(pkg.name)) {
        packages.set(pkg.name, { name: pkg.name, version: pkg.version, dependencies: new Map() });
      }
    }
  }

  for (const parsed of parsedPayloads) {
    for (const pkg of parsed.packages) {
      if (workspaceNames.has(pkg.name) || CRATE_LAYERS.has(pkg.name) || pkg.source === null) {
        recordVersion(firstPartyVersions, pkg.name, pkg.version);
      }
      if (!parsed.memberIds.has(pkg.id)) continue;
      const wsPkg = packages.get(pkg.name);
      if (wsPkg === undefined) continue;
      for (const dep of pkg.dependencies) {
        const isFirstParty =
          dep.source === null || workspaceNames.has(dep.name) || CRATE_LAYERS.has(dep.name);
        if (isFirstParty) {
          addDependencyEdge(wsPkg, dep.name, dep.kind);
        }
      }
    }
  }

  return { packages, firstPartyVersions, inputCount: metadataPayloads.length };
}

// --- Graph validation engine ---------------------------------------------------

function canonicalCycleKey(cycleWithoutRepeat: string[]): string {
  if (cycleWithoutRepeat.length === 0) return "";
  let best = cycleWithoutRepeat.join("->");
  for (let i = 1; i < cycleWithoutRepeat.length; i += 1) {
    const rotated = [...cycleWithoutRepeat.slice(i), ...cycleWithoutRepeat.slice(0, i)].join("->");
    if (rotated < best) best = rotated;
  }
  return best;
}

function detectDependencyCycles(packages: ReadonlyMap<string, WorkspacePackage>): Violation[] {
  const state = new Map<string, number>(); // 0/absent = unvisited, 1 = visiting, 2 = visited
  const stack: string[] = [];
  const seenCycles = new Set<string>();
  const violations: Violation[] = [];

  const sortedNodes = [...packages.keys()].sort();

  const visit = (node: string): void => {
    state.set(node, 1);
    stack.push(node);
    const pkg = packages.get(node);
    if (pkg !== undefined) {
      const neighbors = [...pkg.dependencies.keys()].sort();
      for (const neighbor of neighbors) {
        const neighborState = state.get(neighbor) ?? 0;
        if (neighborState === 1) {
          const startIdx = stack.indexOf(neighbor);
          const loop = stack.slice(startIdx);
          const sig = canonicalCycleKey(loop);
          if (!seenCycles.has(sig)) {
            seenCycles.add(sig);
            const cyclePath = [...loop, neighbor].join(" -> ");
            violations.push({
              kind: "dependency-cycle",
              from: node,
              to: neighbor,
              message: `Dependency cycle detected: ${cyclePath}`,
            });
          }
        } else if (neighborState === 0 && packages.has(neighbor)) {
          visit(neighbor);
        }
      }
    }
    stack.pop();
    state.set(node, 2);
  };

  for (const node of sortedNodes) {
    if ((state.get(node) ?? 0) === 0) {
      visit(node);
    }
  }

  return violations;
}

export function validateLayerGraph(input: LayerGraphInput, options?: ValidationOptions): ValidationReport {
  const violations: Violation[] = [];
  const ratchetEnabled = options?.ratchetEnabled ?? input.inputCount === 1;
  const upwardRatchet = options?.frozenUpwardEdges ?? FROZEN_UPWARD_EDGES;
  const planOrchRatchet = options?.frozenPlanOrchestratorL1CtDeps ?? FROZEN_PLAN_ORCHESTRATOR_L1CT_DEPS;

  // 1. Exhaustive first-party crate classification (fail closed)
  const referencedCrates = new Set<string>();
  for (const [pkgName, pkg] of input.packages) {
    referencedCrates.add(pkgName);
    for (const depName of pkg.dependencies.keys()) {
      referencedCrates.add(depName);
    }
  }
  for (const crateName of [...referencedCrates].sort()) {
    if (classifyCrate(crateName) === null) {
      violations.push({
        kind: "unclassified-crate",
        crate: crateName,
        message: `Unclassified first-party crate "${crateName}" (fail closed: assign explicit layer in CRATE_LAYERS)`,
      });
    }
  }

  // 2. Zero duplicate versions across any first-party crate name (Ruling A1)
  for (const crateName of [...input.firstPartyVersions.keys()].sort()) {
    const versions = input.firstPartyVersions.get(crateName);
    if (versions !== undefined && versions.size > 1) {
      const sortedVersions = [...versions].sort().join(", ");
      violations.push({
        kind: "duplicate-version",
        crate: crateName,
        message: `Duplicate versions for first-party crate "${crateName}": [${sortedVersions}]`,
      });
    }
  }

  // 3. Strict DAG acyclicity across first-party crates
  violations.push(...detectDependencyCycles(input.packages));

  // 4. Layer invariants and frozen transitional ratchet
  const usedUpwardRatchet = new Set<string>();
  const usedPlanOrchRatchet = new Set<string>();

  for (const pkgName of [...input.packages.keys()].sort()) {
    const pkg = input.packages.get(pkgName);
    const pkgLayer = classifyCrate(pkgName);
    if (pkg === undefined || pkgLayer === null) continue;

    for (const depName of [...pkg.dependencies.keys()].sort()) {
      const kinds = pkg.dependencies.get(depName);
      const depLayer = classifyCrate(depName);
      if (kinds === undefined || depLayer === null) continue;
      const kindLabel = [...kinds].sort().join(",");

      // 4a. Sibling-core isolation: zero L1-CT <-> L1-TC edges
      if (
        (pkgLayer === "L1-CT" && depLayer === "L1-TC") ||
        (pkgLayer === "L1-TC" && depLayer === "L1-CT")
      ) {
        violations.push({
          kind: "sibling-core-isolation",
          from: pkgName,
          to: depName,
          message: `Forbidden sibling-core edge (${kindLabel}): ${pkgName} [${pkgLayer}] -> ${depName} [${depLayer}]`,
        });
        continue;
      }

      // 4b. Non-runtime web isolation
      if (pkgLayer === "L-WEB") {
        if (depLayer !== "L0" && depLayer !== "L1-CT" && depLayer !== "L-WEB") {
          violations.push({
            kind: "web-isolation",
            from: pkgName,
            to: depName,
            message: `Forbidden L-WEB dependency (${kindLabel}): ${pkgName} [L-WEB] -> ${depName} [${depLayer}] (only L0 and L1-CT allowed)`,
          });
        }
        continue;
      }
      if (depLayer === "L-WEB") {
        violations.push({
          kind: "web-isolation",
          from: pkgName,
          to: depName,
          message: `Forbidden runtime dependency on L-WEB (${kindLabel}): ${pkgName} [${pkgLayer}] -> ${depName} [L-WEB]`,
        });
        continue;
      }

      // 4c. Rank monotonicity (rank(dep) <= rank(pkg))
      const pkgRank = LAYER_RANK[pkgLayer];
      const depRank = LAYER_RANK[depLayer];
      if (depRank > pkgRank) {
        const key = edgeKey(pkgName, depName);
        if (ratchetEnabled && upwardRatchet.has(key)) {
          usedUpwardRatchet.add(key);
        } else {
          violations.push({
            kind: "rank-monotonicity",
            from: pkgName,
            to: depName,
            message: `Upward cross-layer edge (${kindLabel}): ${pkgName} [${pkgLayer}, rank ${pkgRank}] -> ${depName} [${depLayer}, rank ${depRank}]`,
          });
        }
      }

      // 4d. plan-orchestrator L1-CT domain-port ratchet
      if (pkgName === "plan-orchestrator" && depLayer === "L1-CT") {
        if (PLAN_ENGINE_RETAINED_L1CT_DEPS.has(depName)) {
          // Retained plan-engine infrastructure dependency.
        } else if (ratchetEnabled && planOrchRatchet.has(depName)) {
          usedPlanOrchRatchet.add(depName);
        } else {
          violations.push({
            kind: "plan-orchestrator-l1ct-ratchet",
            from: pkgName,
            to: depName,
            message: `Unratcheted plan-orchestrator L1-CT edge (${kindLabel}): plan-orchestrator -> ${depName}`,
          });
        }
      }
    }
  }

  // 5. Stale / unused ratchet entries must be shrunk immediately
  if (ratchetEnabled) {
    for (const key of [...upwardRatchet].sort()) {
      if (!usedUpwardRatchet.has(key)) {
        violations.push({
          kind: "stale-upward-ratchet",
          message: `Stale upward ratchet entry "${key}" is no longer present in the workspace; shrink FROZEN_UPWARD_EDGES`,
        });
      }
    }
    for (const depName of [...planOrchRatchet].sort()) {
      if (!usedPlanOrchRatchet.has(depName)) {
        violations.push({
          kind: "stale-plan-orchestrator-ratchet",
          from: "plan-orchestrator",
          to: depName,
          message: `Stale plan-orchestrator L1-CT ratchet entry "${depName}" is no longer present; shrink FROZEN_PLAN_ORCHESTRATOR_L1CT_DEPS`,
        });
      }
    }
  }

  return {
    ok: violations.length === 0,
    crateCount: input.packages.size,
    inputCount: input.inputCount,
    ratchetEnabled,
    ratchetedUpwardEdgeCount: usedUpwardRatchet.size,
    ratchetedPlanOrchestratorEdgeCount: usedPlanOrchRatchet.size,
    violations,
  };
}

// --- CLI parsing, formatting, and entrypoint -----------------------------------

export type CliMode =
  | { kind: "workspace"; workspaceRoot: string }
  | { kind: "metadata"; files: string[] };

export function defaultWorkspaceRoot(): string {
  const cwd = process.cwd();
  if (existsSync(path.join(cwd, "Cargo.toml"))) return cwd;
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
}

export function parseCliArgs(argv: readonly string[]): CliMode {
  let workspaceRoot: string | null = null;
  const files: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) continue;
    if (arg === "--workspace-root") {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("-")) {
        throw new Error("--workspace-root requires a directory argument");
      }
      if (workspaceRoot !== null) {
        throw new Error("--workspace-root may only be passed once");
      }
      workspaceRoot = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--workspace-root=")) {
      const value = arg.slice("--workspace-root=".length);
      if (value === "") {
        throw new Error("--workspace-root= requires a non-empty directory");
      }
      if (workspaceRoot !== null) {
        throw new Error("--workspace-root may only be passed once");
      }
      workspaceRoot = value;
      continue;
    }
    if (arg.startsWith("-")) {
      throw new Error(`Unknown CLI flag: ${arg}`);
    }
    files.push(arg);
  }

  if (workspaceRoot !== null && files.length > 0) {
    throw new Error("Cannot combine --workspace-root with positional metadata JSON files");
  }
  if (files.length > 0) {
    return { kind: "metadata", files };
  }
  return { kind: "workspace", workspaceRoot: workspaceRoot ?? defaultWorkspaceRoot() };
}

export function formatReport(report: ValidationReport): string {
  const ratchetSummary = report.ratchetEnabled
    ? `ratchet active (${report.ratchetedUpwardEdgeCount} upward, ${report.ratchetedPlanOrchestratorEdgeCount} plan-orchestrator L1-CT)`
    : "ratchet disabled (multi-repo PC-4 mode)";
  if (report.ok) {
    return `OK: ${report.crateCount} crates validated across ${report.inputCount} input(s); ${ratchetSummary}; 0 violations.`;
  }
  const lines = [
    `FAIL: ${report.violations.length} violation(s) across ${report.crateCount} crates (${report.inputCount} input(s), ${ratchetSummary}):`,
    ...report.violations.map((v) => `  - [${v.kind}] ${v.message}`),
  ];
  return lines.join("\n");
}

// `import.meta.main` exists from Node 24.2; earlier Node compares the module URL with the entry script.
export function isEntry(meta: { url: string; main?: boolean }): boolean {
  if (typeof meta.main === "boolean") return meta.main;
  const entry = process.argv[1];
  return entry !== undefined && pathToFileURL(path.resolve(entry)).href === meta.url;
}

export function runCli(argv: readonly string[]): number {
  try {
    const mode = parseCliArgs(argv);
    let input: LayerGraphInput;
    if (mode.kind === "workspace") {
      input = loadWorkspaceFromDisk(path.resolve(mode.workspaceRoot));
    } else {
      const payloads: unknown[] = mode.files.map((filePath) => {
        const resolved = path.resolve(filePath);
        return JSON.parse(readFileSync(resolved, "utf8")) as unknown;
      });
      input = parseCargoMetadata(payloads);
    }
    const report = validateLayerGraph(input);
    const formatted = formatReport(report);
    if (report.ok) {
      process.stdout.write(`${formatted}\n`);
      return 0;
    }
    process.stderr.write(`${formatted}\n`);
    return 1;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`ERROR: ${message}\n`);
    return 1;
  }
}

if (isEntry(import.meta)) {
  process.exitCode = runCli(process.argv.slice(2));
}

