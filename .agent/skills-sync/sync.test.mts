// Fails when a Copilot skill body differs from its prompt. Fix: node .agent/skills-sync/sync.mts
// Run: node --test .agent/skills-sync/sync.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { deepenLinks, expected, frontmatterOf, pairs, renderSkill, repoRoot, skillName } from "./sync.mts";

test("skillName lowercases the prompt name", () => {
  assert.equal(skillName(".cursor/commands/orchestratePlanning.prompt.md"), "orchestrateplanning");
});

test("deepenLinks deepens each ../../ link one level", () => {
  assert.equal(deepenLinks("[a](../../docs/x.md) and [b](../../y.md)"), "[a](../../../docs/x.md) and [b](../../../y.md)");
  assert.equal(deepenLinks("`../../plain`"), "`../../plain`");
});

test("frontmatterOf returns the leading block or null", () => {
  assert.equal(frontmatterOf("---\nname: a\n---\nbody"), "---\nname: a\n---\n");
  assert.equal(frontmatterOf("---\r\nname: a\r\n---\r\nbody"), "---\r\nname: a\r\n---\r\n");
  assert.equal(frontmatterOf("body"), null);
});

test("renderSkill puts the frontmatter before the deepened prompt", () => {
  assert.equal(renderSkill("[x](../../d.md)\n", "---\nname: x\n---\n"), "---\nname: x\n---\n[x](../../../d.md)\n");
});

for (const pair of pairs(repoRoot)) {
  test(`skill ${skillName(pair.prompt)} matches its prompt`, () => {
    assert.ok(existsSync(pair.skill), `missing ${pair.skill}`);
    assert.equal(readFileSync(pair.skill, "utf8"), expected(pair));
  });
}
