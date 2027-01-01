// Research SSOT ownership validator for docs/research/ across chain-foundation (L0), torrent-core (L1-CT), and chain-core (L1-TC).
// Runs under Node 22.18+ (native type stripping); `.mts` makes it an ES module regardless of nearby package.json files.

import { existsSync, readdirSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

export type ResearchOwner = "chain-foundation" | "torrent-core" | "chain-core";

export type ResearchLayer = "L0" | "L1-CT" | "L1-TC";

export type MatchKind = "exact" | "prefix";

export interface ResearchOwnershipEntry {
  readonly kind: MatchKind;
  readonly path: string;
  readonly owner: ResearchOwner;
  readonly layer: ResearchLayer;
  readonly transitionalHoldUntil?: string;
}

export type ViolationKind =
  | "unmapped-file"
  | "duplicate-ownership"
  | "missing-explicit-file"
  | "missing-transitional-hold"
  | "foreign-owner-file"
  | "invalid-entry";

export interface ResearchSsotViolation {
  readonly kind: ViolationKind;
  readonly path: string;
  readonly message: string;
  readonly owners?: readonly ResearchOwner[];
}

export interface ValidationOptions {
  readonly targetRepo?: ResearchOwner;
}

export interface ResearchSsotReport {
  readonly ok: boolean;
  readonly totalFiles: number;
  readonly countsByOwner: Record<ResearchOwner, number>;
  readonly assignments: Readonly<Record<string, ResearchOwner>>;
  readonly violations: readonly ResearchSsotViolation[];
}

export const VALID_OWNERS: readonly ResearchOwner[] = [
  "chain-foundation",
  "torrent-core",
  "chain-core",
];

export const OWNER_LAYER: Readonly<Record<ResearchOwner, ResearchLayer>> = {
  "chain-foundation": "L0",
  "torrent-core": "L1-CT",
  "chain-core": "L1-TC",
};

export const CHAIN_CORE_HOLD =
  "Phase 3c.2 after Checkpoint 1 clears active planning citations";

export function normalizeRelativePath(value: string): string {
  const slashed = value.split("\\").join("/");
  return slashed.startsWith("./") ? slashed.slice(2) : slashed;
}

export function collectResearchFiles(repoRoot: string): string[] {
  const researchDir = path.join(repoRoot, "docs", "research");
  if (!existsSync(researchDir)) return [];
  const entries = readdirSync(researchDir, {
    recursive: true,
    withFileTypes: true,
  });
  const files: string[] = [];
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const parent = entry.parentPath;
    const fullPath = path.join(parent, entry.name);
    const relative = path.relative(researchDir, fullPath);
    files.push(normalizeRelativePath(relative));
  }
  files.sort();
  return files;
}

export function exactEntry(
  relativePath: string,
  owner: ResearchOwner,
  transitionalHoldUntil?: string,
): ResearchOwnershipEntry {
  const base: ResearchOwnershipEntry = {
    kind: "exact",
    path: normalizeRelativePath(relativePath),
    owner,
    layer: OWNER_LAYER[owner],
  };
  return transitionalHoldUntil === undefined
    ? base
    : { ...base, transitionalHoldUntil };
}

export function prefixEntry(
  prefix: string,
  owner: ResearchOwner,
  transitionalHoldUntil?: string,
): ResearchOwnershipEntry {
  const normalized = normalizeRelativePath(prefix);
  const base: ResearchOwnershipEntry = {
    kind: "prefix",
    path: normalized,
    owner,
    layer: OWNER_LAYER[owner],
  };
  return transitionalHoldUntil === undefined
    ? base
    : { ...base, transitionalHoldUntil };
}

export const RESEARCH_OWNERSHIP_MANIFEST: readonly ResearchOwnershipEntry[] = [
  // chain-foundation (L0): concluded hash-card specification suite, rederivation, scratch, and papers
  exactEntry("hash-card-conclusion.md", "chain-foundation"),
  exactEntry("hash-card-critical-path.md", "chain-foundation"),
  exactEntry("hash-card-deferred-requirements.md", "chain-foundation"),
  exactEntry("hash-card-requirements.md", "chain-foundation"),
  exactEntry("hash-card-research-notebook.md", "chain-foundation"),
  exactEntry("rederivation/hash-card.md", "chain-foundation"),
  prefixEntry("scratch/hash-card/", "chain-foundation"),
  prefixEntry("papers/hash-card-", "chain-foundation"),

  // chain-core (L1-TC): TorrentChain consensus/execution/ledger research (held until Phase 3c.2)
  exactEntry("blockchain.md", "chain-core", CHAIN_CORE_HOLD),
  exactEntry("blockchain-research-notebook.md", "chain-core", CHAIN_CORE_HOLD),
  prefixEntry("rederivation/blockchain", "chain-core", CHAIN_CORE_HOLD),
  prefixEntry("scratch/blockchain/", "chain-core", CHAIN_CORE_HOLD),
  prefixEntry("papers/blockchain", "chain-core", CHAIN_CORE_HOLD),

  // torrent-core (L1-CT): content-protocol, entitlement-cryptography, PQ transition, custody UX, license model, MVP, deferred backlogs
  exactEntry("MVP Application Requirements.md", "torrent-core"),
  exactEntry("MVP Execution Trace.md", "torrent-core"),
  exactEntry("MVP Scope.md", "torrent-core"),
  exactEntry("PQ Rederivation Full Report.md", "torrent-core"),
  exactEntry("PQ Rederivation Summary Conclusion.md", "torrent-core"),
  exactEntry("Root Custody Recovery UX.md", "torrent-core"),
  exactEntry("application-deferred-requirements.md", "torrent-core"),
  exactEntry("background-concept-audit-scratchpad.md", "torrent-core"),
  exactEntry("cryptography-critical-path.md", "torrent-core"),
  exactEntry("cryptography-pq-credential-kem-derivation.md", "torrent-core"),
  exactEntry("cryptography-requirements.md", "torrent-core"),
  exactEntry("cryptography-research-archive-classical.md", "torrent-core"),
  exactEntry("cryptography-research-notebook.md", "torrent-core"),
  exactEntry("cryptography.md", "torrent-core"),
  exactEntry("license_model.md", "torrent-core"),
  exactEntry("network-deferred-requirements.md", "torrent-core"),
  exactEntry("post-quantum-transition.md", "torrent-core"),
  exactEntry("root-custody-recovery-ux-conclusion.md", "torrent-core"),
  exactEntry("root-custody-recovery-ux-critical-path.md", "torrent-core"),
  exactEntry("root-custody-recovery-ux-deferred-requirements.md", "torrent-core"),
  exactEntry("root-custody-recovery-ux-requirements.md", "torrent-core"),
  exactEntry("root-custody-recovery-ux-research-notebook.md", "torrent-core"),
  exactEntry("solidity_contract_draft.md", "torrent-core"),
  exactEntry("rederivation/root-custody-recovery-ux.md", "torrent-core"),
  prefixEntry("scratch/root-custody-recovery-ux/", "torrent-core"),
  exactEntry("scripts/chat-scripts.md", "torrent-core"),
  exactEntry("scripts/pq_params_and_hash_benchmarks.py", "torrent-core"),
  prefixEntry("papers/rcr-", "torrent-core"),

  // torrent-core (L1-CT): explicit entitlement-cryptography & PQ primary-source papers
  exactEntry("papers/2014-794.txt", "torrent-core"),
  exactEntry("papers/2022-1341.latex", "torrent-core"),
  exactEntry("papers/2022-284.txt", "torrent-core"),
  exactEntry("papers/arXiv-2003.05207v3/mFS-QROM.bbl", "torrent-core"),
  exactEntry("papers/arXiv-2003.05207v3/mFS-QROM.tex", "torrent-core"),
  exactEntry("papers/blake3.latex", "torrent-core"),
  exactEntry(
    "papers/vertopal.com_1-s2.0-S0166218X11001648-main/9bd1c399148b4d479439e96d3fa83645.latex",
    "torrent-core",
  ),
  exactEntry(
    "papers/vertopal.com_1-s2.0-S0166218X11001648-main/vertopal_9bd1c399148b4d479439e96d3fa83645/media/image1.png",
    "torrent-core",
  ),
  exactEntry(
    "papers/vertopal.com_1-s2.0-S0166218X11001648-main/vertopal_9bd1c399148b4d479439e96d3fa83645/media/image2.png",
    "torrent-core",
  ),
  exactEntry("papers/vertopal.com_2004-172.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2006-304.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2007-432.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2010-591.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2011-501.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2012-076.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2012-704.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2014-494.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2017-122.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2019-190.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2019-262.latex", "torrent-core"),
  exactEntry(
    "papers/vertopal.com_2021-1377/fd02612fe97649f8a2cc8f11d16d9ed4.latex",
    "torrent-core",
  ),
  exactEntry(
    "papers/vertopal.com_2021-1377/vertopal_fd02612fe97649f8a2cc8f11d16d9ed4/media/image1.png",
    "torrent-core",
  ),
  exactEntry("papers/vertopal.com_2021-1575.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2021-564.latex", "torrent-core"),
  exactEntry("papers/vertopal.com_2022-284.latex", "torrent-core"),
  exactEntry(
    "papers/vertopal.com_2026-1289/42773d90c20647dca418cf2b3cb0fc59.latex",
    "torrent-core",
  ),
  exactEntry(
    "papers/vertopal.com_2026-1289/vertopal_42773d90c20647dca418cf2b3cb0fc59/media/image1.png",
    "torrent-core",
  ),
];

export function isValidOwner(value: string): value is ResearchOwner {
  return (VALID_OWNERS as readonly string[]).includes(value);
}

export function entryMatches(
  entry: ResearchOwnershipEntry,
  normalizedFile: string,
): boolean {
  const normalizedEntryPath = normalizeRelativePath(entry.path);
  if (entry.kind === "exact") {
    return normalizedFile === normalizedEntryPath;
  }
  return normalizedFile.startsWith(normalizedEntryPath);
}

export function validateResearchSsot(
  files: readonly string[],
  entries: readonly ResearchOwnershipEntry[],
  options: ValidationOptions = {},
): ResearchSsotReport {
  const violations: ResearchSsotViolation[] = [];
  const countsByOwner: Record<ResearchOwner, number> = {
    "chain-foundation": 0,
    "torrent-core": 0,
    "chain-core": 0,
  };
  const assignments: Record<string, ResearchOwner> = {};
  const normalizedFiles = [...new Set(files.map(normalizeRelativePath))].sort();
  const fileSet = new Set(normalizedFiles);

  for (const entry of entries) {
    const normalizedPath = normalizeRelativePath(entry.path);
    if (normalizedPath === "") {
      violations.push({
        kind: "invalid-entry",
        path: entry.path,
        message: "Manifest entry path must be non-empty.",
      });
    }
    if (!isValidOwner(entry.owner)) {
      violations.push({
        kind: "invalid-entry",
        path: normalizedPath,
        message: `Invalid owning repo "${String(entry.owner)}".`,
      });
      continue;
    }
    if (entry.layer !== OWNER_LAYER[entry.owner]) {
      violations.push({
        kind: "invalid-entry",
        path: normalizedPath,
        message: `Layer "${entry.layer}" does not match owner "${entry.owner}" (expected "${OWNER_LAYER[entry.owner]}").`,
      });
    }
    if (
      entry.owner === "chain-core" &&
      (entry.transitionalHoldUntil === undefined ||
        entry.transitionalHoldUntil.trim() === "")
    ) {
      violations.push({
        kind: "missing-transitional-hold",
        path: normalizedPath,
        message: `chain-core entry "${normalizedPath}" must declare a non-empty transitionalHoldUntil.`,
        owners: ["chain-core"],
      });
    }
  }

  for (const file of normalizedFiles) {
    const matched = entries.filter((entry) => entryMatches(entry, file));
    if (matched.length === 0) {
      violations.push({
        kind: "unmapped-file",
        path: file,
        message: `Unmapped file under docs/research/: "${file}" has no owning repository.`,
      });
      continue;
    }
    if (matched.length > 1) {
      const owners = matched.map((entry) => entry.owner);
      violations.push({
        kind: "duplicate-ownership",
        path: file,
        message: `File "${file}" matches ${matched.length} ownership rules (${owners.join(", ")}); expected exactly 1.`,
        owners,
      });
      continue;
    }
    const only = matched[0];
    if (only === undefined || !isValidOwner(only.owner)) continue;
    assignments[file] = only.owner;
    countsByOwner[only.owner] += 1;
    if (
      options.targetRepo !== undefined &&
      only.owner !== options.targetRepo
    ) {
      violations.push({
        kind: "foreign-owner-file",
        path: file,
        message: `File "${file}" is owned by "${only.owner}" (${only.layer}), which is forbidden in post-amputation "--repo ${options.targetRepo}" mode.`,
        owners: [only.owner],
      });
    }
  }

  for (const entry of entries) {
    if (entry.kind !== "exact") continue;
    if (
      options.targetRepo !== undefined &&
      entry.owner !== options.targetRepo
    ) {
      continue;
    }
    const normalizedPath = normalizeRelativePath(entry.path);
    if (!fileSet.has(normalizedPath)) {
      violations.push({
        kind: "missing-explicit-file",
        path: normalizedPath,
        message: `Explicit manifest entry "${normalizedPath}" (owner: ${entry.owner}) does not exist on disk.`,
        owners: isValidOwner(entry.owner) ? [entry.owner] : undefined,
      });
    }
  }

  return {
    ok: violations.length === 0,
    totalFiles: normalizedFiles.length,
    countsByOwner,
    assignments,
    violations,
  };
}

export interface CliArgs {
  readonly rootDir: string;
  readonly targetRepo?: ResearchOwner;
}

export function parseCliArgs(
  argv: readonly string[],
  defaultRoot: string,
): CliArgs {
  let rootDir = defaultRoot;
  let targetRepo: ResearchOwner | undefined;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--root") {
      const next = argv[i + 1];
      if (next === undefined || next.trim() === "") {
        throw new Error("--root requires a directory argument.");
      }
      rootDir = path.resolve(next);
      i += 1;
      continue;
    }
    if (arg === "--repo") {
      const next = argv[i + 1];
      if (next === undefined || !isValidOwner(next)) {
        throw new Error(
          `--repo must be one of: ${VALID_OWNERS.join(", ")}.`,
        );
      }
      targetRepo = next;
      i += 1;
      continue;
    }
    throw new Error(`Unknown CLI argument: ${arg}`);
  }
  return targetRepo === undefined ? { rootDir } : { rootDir, targetRepo };
}

export function formatReport(report: ResearchSsotReport): string {
  const lines: string[] = [
    `Research SSOT check: ${report.ok ? "PASS" : "FAIL"} (${report.totalFiles} files)`,
    `  chain-foundation (L0): ${report.countsByOwner["chain-foundation"]}`,
    `  torrent-core (L1-CT): ${report.countsByOwner["torrent-core"]}`,
    `  chain-core (L1-TC): ${report.countsByOwner["chain-core"]}`,
  ];
  if (report.violations.length > 0) {
    lines.push(`Violations (${report.violations.length}):`);
    for (const violation of report.violations) {
      lines.push(`  [${violation.kind}] ${violation.message}`);
    }
  }
  return lines.join("\n");
}

export function isEntry(meta: { url: string; main?: boolean }): boolean {
  if (typeof meta.main === "boolean") return meta.main;
  const entry = process.argv[1];
  return (
    entry !== undefined && pathToFileURL(path.resolve(entry)).href === meta.url
  );
}

export function runCli(argv: readonly string[]): number {
  const defaultRoot = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "..",
  );
  const parsed = parseCliArgs(argv, defaultRoot);
  const files = collectResearchFiles(parsed.rootDir);
  const report = validateResearchSsot(
    files,
    RESEARCH_OWNERSHIP_MANIFEST,
    parsed.targetRepo === undefined ? {} : { targetRepo: parsed.targetRepo },
  );
  const output = formatReport(report);
  if (report.ok) {
    process.stdout.write(output + "\n");
    return 0;
  }
  process.stderr.write(output + "\n");
  return 1;
}

if (isEntry(import.meta)) {
  try {
    process.exitCode = runCli(process.argv.slice(2));
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`Error: ${message}\n`);
    process.exitCode = 2;
  }
}
