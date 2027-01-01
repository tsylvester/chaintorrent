// Tests for scripts/check-research-ssot.mts (live repository partition + synthetic violation checks).

import assert from "node:assert/strict";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  CHAIN_CORE_HOLD,
  RESEARCH_OWNERSHIP_MANIFEST,
  collectResearchFiles,
  exactEntry,
  formatReport,
  parseCliArgs,
  prefixEntry,
  validateResearchSsot,
} from "./check-research-ssot.mts";

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

describe("docs/research/ live repository SSOT partition", () => {
  it("maps every file under docs/research/ to exactly one owning repo with zero violations", () => {
    const files = collectResearchFiles(REPO_ROOT);
    assert.ok(files.length > 0, "Expected at least one file under docs/research/");

    const report = validateResearchSsot(files, RESEARCH_OWNERSHIP_MANIFEST);
    console.log(formatReport(report));
    assert.equal(
      report.violations.length,
      0,
      `Expected 0 SSOT violations, got:\n${formatReport(report)}`,
    );
    assert.equal(report.ok, true);
    assert.equal(Object.keys(report.assignments).length, files.length);
    assert.ok(report.countsByOwner["chain-foundation"] > 0);
    assert.ok(report.countsByOwner["torrent-core"] > 0);
    assert.ok(report.countsByOwner["chain-core"] > 0);
    assert.equal(
      report.assignments["hash-card-conclusion.md"],
      "chain-foundation",
    );
    assert.equal(report.assignments["blockchain.md"], "chain-core");
    assert.equal(report.assignments["cryptography.md"], "torrent-core");
  });
});

describe("validateResearchSsot synthetic violation checks", () => {
  const baseEntries = [
    exactEntry("hash-card-conclusion.md", "chain-foundation"),
    exactEntry("cryptography.md", "torrent-core"),
    exactEntry("blockchain.md", "chain-core", CHAIN_CORE_HOLD),
  ];

  it("fails when an unmapped new file exists under docs/research/", () => {
    const files = [
      "hash-card-conclusion.md",
      "cryptography.md",
      "blockchain.md",
      "new-unassigned-research.md",
    ];
    const report = validateResearchSsot(files, baseEntries);
    assert.equal(report.ok, false);
    assert.equal(report.violations.length, 1);
    assert.equal(report.violations[0]?.kind, "unmapped-file");
    assert.equal(report.violations[0]?.path, "new-unassigned-research.md");
  });

  it("fails when a file matches more than one repo rule (duplicate ownership)", () => {
    const overlappingEntries = [
      ...baseEntries,
      prefixEntry("hash-card-", "torrent-core"),
    ];
    const files = [
      "hash-card-conclusion.md",
      "cryptography.md",
      "blockchain.md",
    ];
    const report = validateResearchSsot(files, overlappingEntries);
    assert.equal(report.ok, false);
    const duplicate = report.violations.find(
      (violation) => violation.kind === "duplicate-ownership",
    );
    assert.ok(duplicate !== undefined);
    assert.equal(duplicate.path, "hash-card-conclusion.md");
    assert.deepEqual(duplicate.owners, ["chain-foundation", "torrent-core"]);
  });

  it("fails when an explicit manifest file is missing on disk", () => {
    const files = ["hash-card-conclusion.md", "blockchain.md"];
    const report = validateResearchSsot(files, baseEntries);
    assert.equal(report.ok, false);
    assert.equal(report.violations.length, 1);
    assert.equal(report.violations[0]?.kind, "missing-explicit-file");
    assert.equal(report.violations[0]?.path, "cryptography.md");
  });

  it("fails when a chain-core entry omits transitionalHoldUntil", () => {
    const entriesMissingHold = [
      exactEntry("hash-card-conclusion.md", "chain-foundation"),
      exactEntry("cryptography.md", "torrent-core"),
      exactEntry("blockchain.md", "chain-core"),
    ];
    const files = [
      "hash-card-conclusion.md",
      "cryptography.md",
      "blockchain.md",
    ];
    const report = validateResearchSsot(files, entriesMissingHold);
    assert.equal(report.ok, false);
    const missingHold = report.violations.find(
      (violation) => violation.kind === "missing-transitional-hold",
    );
    assert.ok(missingHold !== undefined);
    assert.equal(missingHold.path, "blockchain.md");
  });

  it("fails in post-amputation --repo torrent-core mode when blockchain.md is present", () => {
    const files = ["cryptography.md", "blockchain.md"];
    const report = validateResearchSsot(files, baseEntries, {
      targetRepo: "torrent-core",
    });
    assert.equal(report.ok, false);
    assert.equal(report.violations.length, 1);
    assert.equal(report.violations[0]?.kind, "foreign-owner-file");
    assert.equal(report.violations[0]?.path, "blockchain.md");
    assert.deepEqual(report.violations[0]?.owners, ["chain-core"]);
  });

  it("passes in post-amputation --repo torrent-core mode when only torrent-core files exist", () => {
    const files = ["cryptography.md"];
    const report = validateResearchSsot(files, baseEntries, {
      targetRepo: "torrent-core",
    });
    assert.equal(report.ok, true);
    assert.equal(report.violations.length, 0);
    assert.equal(report.countsByOwner["torrent-core"], 1);
    assert.equal(report.countsByOwner["chain-core"], 0);
    assert.equal(report.countsByOwner["chain-foundation"], 0);
  });

  it("parses --root and --repo CLI flags and rejects unknown repo names", () => {
    const parsed = parseCliArgs(
      ["--root", REPO_ROOT, "--repo", "torrent-core"],
      REPO_ROOT,
    );
    assert.equal(parsed.rootDir, REPO_ROOT);
    assert.equal(parsed.targetRepo, "torrent-core");

    assert.throws(
      () => parseCliArgs(["--repo", "unknown-repo"], REPO_ROOT),
      /--repo must be one of/,
    );
  });
});
