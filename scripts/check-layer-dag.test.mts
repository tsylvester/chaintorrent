// Unit tests for scripts/check-layer-dag.mts.
// Run: node --test scripts/check-layer-dag.test.mts  (Node 22.18+)

import assert from "node:assert/strict";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  FROZEN_PLAN_ORCHESTRATOR_L1CT_DEPS,
  FROZEN_UPWARD_EDGES,
  classifyCrate,
  edgeKey,
  loadWorkspaceFromDisk,
  parseCargoLock,
  parseCargoMetadata,
  parseCliArgs,
  parsePackageToml,
  parseWorkspaceRootToml,
  validateLayerGraph,
} from "./check-layer-dag.mts";
import type { DepKind, LayerGraphInput, WorkspacePackage } from "./check-layer-dag.mts";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function cloneGraph(input: LayerGraphInput): LayerGraphInput {
  const packages = new Map<string, WorkspacePackage>();
  for (const [name, pkg] of input.packages) {
    const deps = new Map<string, Set<DepKind>>();
    for (const [depName, kinds] of pkg.dependencies) {
      deps.set(depName, new Set(kinds));
    }
    packages.set(name, { name: pkg.name, version: pkg.version, dependencies: deps });
  }
  const firstPartyVersions = new Map<string, Set<string>>();
  for (const [name, versions] of input.firstPartyVersions) {
    firstPartyVersions.set(name, new Set(versions));
  }
  return { packages, firstPartyVersions, inputCount: input.inputCount };
}

function makeGraph(
  entries: ReadonlyArray<{
    name: string;
    version?: string;
    deps?: ReadonlyArray<string | [string, DepKind]>;
  }>,
  inputCount = 1,
): LayerGraphInput {
  const packages = new Map<string, WorkspacePackage>();
  const firstPartyVersions = new Map<string, Set<string>>();
  for (const entry of entries) {
    const version = entry.version ?? "0.1.0";
    const depMap = new Map<string, Set<DepKind>>();
    for (const dep of entry.deps ?? []) {
      const [depName, kind]: [string, DepKind] = typeof dep === "string" ? [dep, "normal"] : dep;
      let kinds = depMap.get(depName);
      if (kinds === undefined) {
        kinds = new Set<DepKind>();
        depMap.set(depName, kinds);
      }
      kinds.add(kind);
    }
    packages.set(entry.name, { name: entry.name, version, dependencies: depMap });
    let versions = firstPartyVersions.get(entry.name);
    if (versions === undefined) {
      versions = new Set<string>();
      firstPartyVersions.set(entry.name, versions);
    }
    versions.add(version);
  }
  return { packages, firstPartyVersions, inputCount };
}

interface SyntheticMetadataSpec {
  workspaceCrates: ReadonlyArray<{
    name: string;
    version?: string;
    deps?: ReadonlyArray<{ name: string; source?: string | null; kind?: DepKind | null }>;
  }>;
  extraPackages?: ReadonlyArray<{
    name: string;
    version: string;
    source: string | null;
  }>;
}

function buildMetadataPayload(spec: SyntheticMetadataSpec): Record<string, unknown> {
  const workspaceMembers: string[] = [];
  const packages: Array<Record<string, unknown>> = [];

  for (const crate of spec.workspaceCrates) {
    const version = crate.version ?? "0.1.0";
    const id = `path+file:///repo/${crate.name}#${version}`;
    workspaceMembers.push(id);
    packages.push({
      id,
      name: crate.name,
      version,
      source: null,
      dependencies: (crate.deps ?? []).map((dep) => ({
        name: dep.name,
        source: dep.source === undefined ? null : dep.source,
        kind: dep.kind === undefined ? null : dep.kind,
      })),
    });
  }

  for (const extra of spec.extraPackages ?? []) {
    packages.push({
      id: `${extra.source ?? "path+file:///ext"}#${extra.name}@${extra.version}`,
      name: extra.name,
      version: extra.version,
      source: extra.source,
      dependencies: [],
    });
  }

  return {
    packages,
    workspace_members: workspaceMembers,
  };
}

// --- Live repository workspace check -------------------------------------------

test("live ChainTorrent workspace passes with 122 crates, 20 upward and 31 plan-orchestrator ratcheted edges", () => {
  const graph = loadWorkspaceFromDisk(REPO_ROOT);
  const report = validateLayerGraph(graph);

  assert.equal(report.ok, true, JSON.stringify(report.violations, null, 2));
  assert.equal(report.crateCount, 122);
  assert.equal(report.inputCount, 1);
  assert.equal(report.ratchetEnabled, true);
  assert.equal(report.ratchetedUpwardEdgeCount, 20);
  assert.equal(report.ratchetedPlanOrchestratorEdgeCount, 31);
  assert.equal(report.violations.length, 0);
  assert.equal(graph.packages.has("relayer"), true);
  assert.equal(classifyCrate("relayer"), "L4");
  assert.equal(FROZEN_UPWARD_EDGES.size, 20);
  assert.equal(FROZEN_PLAN_ORCHESTRATOR_L1CT_DEPS.size, 31);
});

// --- Transitional ratchet violation tests --------------------------------------

test("rejects an unratcheted L1-CT -> L3 upward edge", () => {
  const graph = cloneGraph(loadWorkspaceFromDisk(REPO_ROOT));
  const casPort = graph.packages.get("cas-port");
  assert.ok(casPort !== undefined);
  casPort.dependencies.set("ingest-port", new Set<DepKind>(["normal"]));

  const report = validateLayerGraph(graph);
  assert.equal(report.ok, false);
  assert.equal(
    report.violations.some(
      (v) => v.kind === "rank-monotonicity" && v.from === "cas-port" && v.to === "ingest-port",
    ),
    true,
  );
});

test("rejects a stale/unused upward ratchet entry when an upward edge is removed", () => {
  const graph = cloneGraph(loadWorkspaceFromDisk(REPO_ROOT));
  const settings = graph.packages.get("settings-catalogue");
  assert.ok(settings !== undefined);
  settings.dependencies.delete("ingest-port");

  const report = validateLayerGraph(graph);
  assert.equal(report.ok, false);
  assert.equal(report.ratchetedUpwardEdgeCount, 19);
  assert.equal(
    report.violations.some(
      (v) =>
        v.kind === "stale-upward-ratchet" &&
        v.message.includes(edgeKey("settings-catalogue", "ingest-port")),
    ),
    true,
  );
});

test("rejects an unratcheted new L1-CT dependency on plan-orchestrator", () => {
  const graph = cloneGraph(loadWorkspaceFromDisk(REPO_ROOT));
  const orchestrator = graph.packages.get("plan-orchestrator");
  assert.ok(orchestrator !== undefined);
  orchestrator.dependencies.set("canonical-codec", new Set<DepKind>(["normal"]));

  const report = validateLayerGraph(graph);
  assert.equal(report.ok, false);
  assert.equal(
    report.violations.some(
      (v) =>
        v.kind === "plan-orchestrator-l1ct-ratchet" &&
        v.from === "plan-orchestrator" &&
        v.to === "canonical-codec",
    ),
    true,
  );
});

test("rejects a stale/unused plan-orchestrator L1-CT ratchet entry", () => {
  const graph = cloneGraph(loadWorkspaceFromDisk(REPO_ROOT));
  const orchestrator = graph.packages.get("plan-orchestrator");
  assert.ok(orchestrator !== undefined);
  orchestrator.dependencies.delete("wallet-port");

  const report = validateLayerGraph(graph);
  assert.equal(report.ok, false);
  assert.equal(report.ratchetedPlanOrchestratorEdgeCount, 30);
  assert.equal(
    report.violations.some(
      (v) =>
        v.kind === "stale-plan-orchestrator-ratchet" &&
        v.from === "plan-orchestrator" &&
        v.to === "wallet-port",
    ),
    true,
  );
});

// --- Core architectural invariant violation tests ------------------------------

const NO_RATCHET = {
  frozenUpwardEdges: new Set<string>(),
  frozenPlanOrchestratorL1CtDeps: new Set<string>(),
};

test("rejects sibling-core edges in both directions (L1-CT <-> L1-TC)", () => {
  const ctToTc = makeGraph([
    { name: "chain-port", deps: ["torrentchain-client"] },
    { name: "torrentchain-client" },
  ]);
  const r1 = validateLayerGraph(ctToTc, NO_RATCHET);
  assert.equal(r1.ok, false);
  assert.equal(
    r1.violations.some(
      (v) =>
        v.kind === "sibling-core-isolation" &&
        v.from === "chain-port" &&
        v.to === "torrentchain-client",
    ),
    true,
  );

  const tcToCt = makeGraph([
    { name: "chain-core", deps: ["chaintorrent-products"] },
    { name: "chaintorrent-products" },
  ]);
  const r2 = validateLayerGraph(tcToCt, NO_RATCHET);
  assert.equal(r2.ok, false);
  assert.equal(
    r2.violations.some(
      (v) =>
        v.kind === "sibling-core-isolation" &&
        v.from === "chain-core" &&
        v.to === "chaintorrent-products",
    ),
    true,
  );
});

test("enforces non-runtime L-WEB isolation (allows L0/L1-CT; rejects L-WEB -> L2 and L1-CT -> L-WEB)", () => {
  const cleanWeb = makeGraph([
    { name: "ct-core-types" },
    { name: "chaintorrent-products", deps: ["ct-core-types"] },
    { name: "wasm-demo", deps: ["ct-core-types", "chaintorrent-products"] },
  ]);
  assert.equal(validateLayerGraph(cleanWeb, NO_RATCHET).ok, true);

  const webToL2 = makeGraph([
    { name: "host-ipc-sdk" },
    { name: "wasm-demo", deps: ["host-ipc-sdk"] },
  ]);
  const r1 = validateLayerGraph(webToL2, NO_RATCHET);
  assert.equal(r1.ok, false);
  assert.equal(
    r1.violations.some(
      (v) => v.kind === "web-isolation" && v.from === "wasm-demo" && v.to === "host-ipc-sdk",
    ),
    true,
  );

  const l1ToWeb = makeGraph([
    { name: "wasm-demo" },
    { name: "plan-engine", deps: ["wasm-demo"] },
  ]);
  const r2 = validateLayerGraph(l1ToWeb, NO_RATCHET);
  assert.equal(r2.ok, false);
  assert.equal(
    r2.violations.some(
      (v) => v.kind === "web-isolation" && v.from === "plan-engine" && v.to === "wasm-demo",
    ),
    true,
  );
});

test("detects and reports dependency cycles across first-party crates", () => {
  const cyclic = makeGraph([
    { name: "cas-port", deps: ["storage-port"] },
    { name: "storage-port", deps: [["cas-port", "dev"]] },
  ]);
  const report = validateLayerGraph(cyclic, NO_RATCHET);
  assert.equal(report.ok, false);
  const cycleViolation = report.violations.find((v) => v.kind === "dependency-cycle");
  assert.ok(cycleViolation !== undefined);
  assert.match(cycleViolation.message, /cas-port -> storage-port -> cas-port/);
});

test("rejects duplicate versions for any first-party crate name (Ruling A1)", () => {
  const graph = makeGraph([
    { name: "ct-core-types", version: "0.1.0" },
    { name: "chaintorrent-products", version: "0.1.0", deps: ["ct-core-types"] },
  ]);
  graph.firstPartyVersions.get("ct-core-types")?.add("0.2.0");

  const report = validateLayerGraph(graph, NO_RATCHET);
  assert.equal(report.ok, false);
  assert.equal(
    report.violations.some(
      (v) => v.kind === "duplicate-version" && v.crate === "ct-core-types",
    ),
    true,
  );
});

test("fails closed on any unclassified workspace crate", () => {
  const graph = makeGraph([
    { name: "ct-core-types" },
    { name: "unlisted-mystery-crate", deps: ["ct-core-types"] },
  ]);
  const report = validateLayerGraph(graph, NO_RATCHET);
  assert.equal(report.ok, false);
  assert.equal(
    report.violations.some(
      (v) => v.kind === "unclassified-crate" && v.crate === "unlisted-mystery-crate",
    ),
    true,
  );
});

// --- Multi-repo PC-4 cargo metadata tests --------------------------------------

function buildCleanPc4Payloads(): Record<string, unknown>[] {
  const reg = "registry+https://github.com/rust-lang/crates.io-index";
  return [
    // 1. chain-foundation (L0)
    buildMetadataPayload({
      workspaceCrates: [
        { name: "ct-boundary-wrappers", version: "0.1.0" },
        { name: "ct-core-types", version: "0.1.0", deps: [{ name: "ct-boundary-wrappers" }] },
      ],
    }),
    // 2. torrent-core (L1-CT)
    buildMetadataPayload({
      workspaceCrates: [
        {
          name: "chaintorrent-products",
          version: "0.1.0",
          deps: [{ name: "ct-core-types", source: reg }],
        },
        {
          name: "plan-engine",
          version: "0.1.0",
          deps: [{ name: "ct-boundary-wrappers", source: reg }],
        },
      ],
      extraPackages: [
        { name: "ct-core-types", version: "0.1.0", source: reg },
        { name: "ct-boundary-wrappers", version: "0.1.0", source: reg },
      ],
    }),
    // 3. host-platform (L2)
    buildMetadataPayload({
      workspaceCrates: [
        {
          name: "host-settings",
          version: "0.1.0",
          deps: [{ name: "chaintorrent-products", source: reg }],
        },
        {
          name: "adapter-chain-torrentchain",
          version: "0.1.0",
          deps: [
            { name: "chaintorrent-products", source: reg },
            { name: "torrentchain-client", source: reg },
          ],
        },
      ],
      extraPackages: [
        { name: "chaintorrent-products", version: "0.1.0", source: reg },
        { name: "torrentchain-client", version: "0.1.0", source: reg },
      ],
    }),
    // 4. chaintorrent-pkg (L3)
    buildMetadataPayload({
      workspaceCrates: [
        {
          name: "ecosystem-coordinate-port",
          version: "0.1.0",
          deps: [
            { name: "ct-core-types", source: reg },
            { name: "host-settings", source: reg },
          ],
        },
      ],
      extraPackages: [
        { name: "ct-core-types", version: "0.1.0", source: reg },
        { name: "host-settings", version: "0.1.0", source: reg },
      ],
    }),
    // 5. operated-services (L4)
    buildMetadataPayload({
      workspaceCrates: [
        {
          name: "relayer-base",
          version: "0.1.0",
          deps: [{ name: "plan-engine", source: reg }],
        },
        {
          name: "relayer-chain-pq",
          version: "0.1.0",
          deps: [
            { name: "adapter-chain-torrentchain", source: reg },
            { name: "torrentchain-client", source: reg },
          ],
        },
      ],
      extraPackages: [
        { name: "plan-engine", version: "0.1.0", source: reg },
        { name: "adapter-chain-torrentchain", version: "0.1.0", source: reg },
        { name: "torrentchain-client", version: "0.1.0", source: reg },
      ],
    }),
    // 6. chaintorrent-site (L-WEB)
    buildMetadataPayload({
      workspaceCrates: [
        {
          name: "wasm-demo",
          version: "0.1.0",
          deps: [
            { name: "ct-core-types", source: reg },
            { name: "chaintorrent-products", source: reg },
          ],
        },
      ],
      extraPackages: [
        { name: "ct-core-types", version: "0.1.0", source: reg },
        { name: "chaintorrent-products", version: "0.1.0", source: reg },
      ],
    }),
  ];
}

test("PC-4 6-repo cargo metadata passes when clean and disables monorepo ratchets", () => {
  const clean = parseCargoMetadata(buildCleanPc4Payloads());
  const report = validateLayerGraph(clean);
  assert.equal(report.ok, true, JSON.stringify(report.violations, null, 2));
  assert.equal(report.inputCount, 6);
  assert.equal(report.ratchetEnabled, false);
  assert.equal(report.ratchetedUpwardEdgeCount, 0);
  assert.equal(report.ratchetedPlanOrchestratorEdgeCount, 0);

  // Even a previously monorepo-ratcheted upward edge must fail in PC-4 mode!
  const dirtyPayloads = buildCleanPc4Payloads();
  const reg = "registry+https://github.com/rust-lang/crates.io-index";
  dirtyPayloads[2] = buildMetadataPayload({
    workspaceCrates: [
      {
        name: "settings-catalogue",
        version: "0.1.0",
        deps: [{ name: "ingest-port", source: reg }],
      },
    ],
    extraPackages: [{ name: "ingest-port", version: "0.1.0", source: reg }],
  });
  const dirtyReport = validateLayerGraph(parseCargoMetadata(dirtyPayloads));
  assert.equal(dirtyReport.ok, false);
  assert.equal(dirtyReport.ratchetEnabled, false);
  assert.equal(
    dirtyReport.violations.some(
      (v) =>
        v.kind === "rank-monotonicity" &&
        v.from === "settings-catalogue" &&
        v.to === "ingest-port",
    ),
    true,
  );

  // Cross-repo duplicate first-party version must also fail in PC-4 mode.
  const dupPayloads = buildCleanPc4Payloads();
  dupPayloads[5] = buildMetadataPayload({
    workspaceCrates: [
      {
        name: "wasm-demo",
        version: "0.1.0",
        deps: [{ name: "ct-core-types", source: reg }],
      },
    ],
    extraPackages: [{ name: "ct-core-types", version: "0.2.0", source: reg }],
  });
  const dupReport = validateLayerGraph(parseCargoMetadata(dupPayloads));
  assert.equal(dupReport.ok, false);
  assert.equal(
    dupReport.violations.some(
      (v) => v.kind === "duplicate-version" && v.crate === "ct-core-types",
    ),
    true,
  );
});

test("parseCargoMetadata handles normal/dev/build edges and ignores external registry crates", () => {
  const reg = "registry+https://github.com/rust-lang/crates.io-index";
  const payload = buildMetadataPayload({
    workspaceCrates: [
      { name: "ct-boundary-wrappers", version: "0.1.0" },
      { name: "ct-core-types", version: "0.1.0" },
      { name: "ct-test-support", version: "0.1.0" },
      {
        name: "plan-engine",
        version: "0.1.0",
        deps: [
          { name: "ct-boundary-wrappers", source: null, kind: null },
          { name: "ct-test-support", source: null, kind: "dev" },
          { name: "ct-core-types", source: null, kind: "build" },
          { name: "serde_json", source: reg, kind: null },
          { name: "proptest", source: reg, kind: "dev" },
          { name: "cc", source: reg, kind: "build" },
        ],
      },
    ],
    extraPackages: [
      { name: "serde_json", version: "1.0.130", source: reg },
      { name: "serde_json", version: "1.0.140", source: reg },
    ],
  });

  const graph = parseCargoMetadata([payload]);
  const planEngine = graph.packages.get("plan-engine");
  assert.ok(planEngine !== undefined);
  assert.deepEqual([...planEngine.dependencies.keys()].sort(), [
    "ct-boundary-wrappers",
    "ct-core-types",
    "ct-test-support",
  ]);
  assert.deepEqual([...(planEngine.dependencies.get("ct-boundary-wrappers") ?? [])], ["normal"]);
  assert.deepEqual([...(planEngine.dependencies.get("ct-test-support") ?? [])], ["dev"]);
  assert.deepEqual([...(planEngine.dependencies.get("ct-core-types") ?? [])], ["build"]);

  const report = validateLayerGraph(graph, NO_RATCHET);
  assert.equal(report.ok, true, JSON.stringify(report.violations, null, 2));
});

// --- TOML, Cargo.lock, and CLI parsing tests -----------------------------------

test("TOML and Cargo.lock parsers handle inline tables, dotted/quoted keys, comments, and workspace.members", () => {
  const rootToml = `
    # workspace comment
    [workspace]
    resolver = "3"
    members = [
      "apps/relayer", # comment with [bracket] inside
      "packages/plan-engine",
      'packages/ct-core-types',
    ]

    [workspace.package]
    version = "0.2.0"
  `;
  const root = parseWorkspaceRootToml(rootToml);
  assert.deepEqual(root.members, ["apps/relayer", "packages/plan-engine", "packages/ct-core-types"]);
  assert.equal(root.workspaceVersion, "0.2.0");

  const pkgToml = `
    [package]
    name = "plan-engine" # inline comment
    version.workspace = true

    [dependencies]
    ct-boundary-wrappers = { path = "../ct-boundary-wrappers", features = ["std"] }
    aliased = { package = "ct-core-types", path = "../ct-core-types" }
    "quoted.key".path = "../quoted-dep"
    serde_json.workspace = true

    [dev-dependencies]
    ct-test-support = { path = "../ct-test-support" }

    [target.'cfg(unix)'.build-dependencies.cc-helper]
    package = "ct-canonical-frame"
    path = "../ct-canonical-frame"
  `;
  const pkg = parsePackageToml(pkgToml);
  assert.equal(pkg.name, "plan-engine");
  assert.equal(pkg.versionWorkspace, true);
  assert.deepEqual(
    pkg.dependencies.map((d) => [d.packageName, d.kind, d.hasPath]).sort(),
    [
      ["ct-boundary-wrappers", "normal", true],
      ["ct-canonical-frame", "build", true],
      ["ct-core-types", "normal", true],
      ["ct-test-support", "dev", true],
      ["quoted.key", "normal", true],
      ["serde_json", "normal", false],
    ].sort(),
  );

  const lockText = `
    version = 4

    [[package]]
    name = "ct-core-types"
    version = "0.1.0"

    [[package]]
    name = "ct-core-types"
    version = "0.2.0"
    source = "registry+https://github.com/rust-lang/crates.io-index"
  `;
  const lockPkgs = parseCargoLock(lockText);
  assert.deepEqual(lockPkgs, [
    { name: "ct-core-types", version: "0.1.0", source: null },
    {
      name: "ct-core-types",
      version: "0.2.0",
      source: "registry+https://github.com/rust-lang/crates.io-index",
    },
  ]);

  assert.deepEqual(parseCliArgs(["--workspace-root", "/tmp/ws"]), {
    kind: "workspace",
    workspaceRoot: "/tmp/ws",
  });
  assert.deepEqual(parseCliArgs(["a.json", "b.json"]), {
    kind: "metadata",
    files: ["a.json", "b.json"],
  });
  assert.throws(() => parseCliArgs(["--workspace-root", "/tmp/ws", "a.json"]));
});

