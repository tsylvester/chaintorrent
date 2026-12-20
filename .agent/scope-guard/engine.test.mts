// Unit tests for the scope guard engine. Branch contract: ./interaction.spec.md
// Run: node --test .agent/scope-guard/engine.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";
import {
  admits,
  decide,
  decideCall,
  denialMessage,
  isEntry,
  isPlainObject,
  normalize,
  parsePolicy,
  parseRecord,
  parseWorktreeRoot,
  roleOf,
} from "./engine.mts";
import type { Call, Policy } from "./engine.mts";

const PROJECT = path.resolve("/repo");
const POLICY: Policy = {
  roles: {
    refine: { read: ["docs/", ".cursor/commands/"], write: ["docs/planning/"] },
    implement: { read: "any", write: "any" },
    validate: { read: ["docs/"], write: [] },
  },
  protected: [".config/nextest.toml", ".agent/nextest-measure/"],
};
const POLICY_TEXT = JSON.stringify(POLICY);
const WORKTREE_ROOT = ".agent/worktrees";
const SETTINGS_TEXT = JSON.stringify({ loopBound: 3, worktreeRoot: WORKTREE_ROOT });
const READ_SETTINGS = (_projectDir: string): string | null => SETTINGS_TEXT;

function inProject(...segments: string[]): string {
  return path.join(PROJECT, ...segments);
}

// --- isPlainObject -------------------------------------------------------------

/**
 * Contract: only a non-null object that is not an array is a plain object.
 * Arrange: an object, an array, null, and a string.
 * Act:     isPlainObject on each.
 * Assert:  true, then false three times.
 */
test("isPlainObject holds only for a non-null, non-array object", () => {
  // Arrange
  const values: unknown[] = [{ path: "docs" }, [], null, "docs"];
  // Act
  const results = values.map((value) => isPlainObject(value));
  // Assert
  assert.deepEqual(results, [true, false, false, false]);
}); // isPlainObject holds only for a non-null, non-array object

// --- parseRecord ---------------------------------------------------------------

/**
 * Contract: a JSON object is returned; anything else, invalid JSON included, is null.
 * Arrange: a JSON object, a JSON array, a JSON string, and text that is not JSON.
 * Act:     parseRecord on each.
 * Assert:  the object, then null three times.
 */
test("parseRecord returns a JSON object and null for anything else", () => {
  // Arrange
  const raws = ["{\"tool_name\":\"Read\"}", "[]", "\"Read\"", "not json"];
  // Act
  const results = raws.map((raw) => parseRecord(raw));
  // Assert
  assert.deepEqual(results, [{ tool_name: "Read" }, null, null, null]);
}); // parseRecord returns a JSON object and null for anything else

// --- parsePolicy ---------------------------------------------------------------

/**
 * Contract: text that is not JSON yields no policy.
 * Arrange: a truncated JSON text.
 * Act:     parsePolicy on it.
 * Assert:  the result is null.
 */
test("parsePolicy returns null for text that is not JSON", () => {
  // Arrange
  const text = "{\"roles\":";
  // Act
  const result = parsePolicy(text);
  // Assert
  assert.equal(result, null);
}); // parsePolicy returns null for text that is not JSON

/**
 * Contract: a value with no own roles object yields no policy.
 * Arrange: a JSON array, an object without roles, and an object whose roles is an array.
 * Act:     parsePolicy on each.
 * Assert:  each result is null.
 */
test("parsePolicy returns null when roles is missing or not a plain object", () => {
  // Arrange
  const texts = ["[]", "{\"other\":{}}", "{\"roles\":[]}"];
  // Act
  const results = texts.map((text) => parsePolicy(text));
  // Assert
  assert.deepEqual(results, [null, null, null]);
}); // parsePolicy returns null when roles is missing or not a plain object

/**
 * Contract: a role that is not an object, or whose read or write is neither "any" nor a string array, yields no policy.
 * Arrange: a role that is a string, one with a numeric write list, and one with a read of "all".
 * Act:     parsePolicy on each.
 * Assert:  each result is null.
 */
test("parsePolicy returns null when a role is malformed", () => {
  // Arrange
  const texts = [
    "{\"roles\":{\"fix\":\"docs/\"}}",
    "{\"roles\":{\"fix\":{\"read\":[\"docs/\"],\"write\":[7]}}}",
    "{\"roles\":{\"fix\":{\"read\":\"all\",\"write\":[]}}}",
  ];
  // Act
  const results = texts.map((text) => parsePolicy(text));
  // Assert
  assert.deepEqual(results, [null, null, null]);
}); // parsePolicy returns null when a role is malformed

/**
 * Contract: a well-formed policy is returned with each role's lists as given.
 * Arrange: a policy with "any" lists and string-array lists.
 * Act:     parsePolicy on its JSON text.
 * Assert:  the result equals the policy.
 */
test("parsePolicy returns a well-formed policy", () => {
  // Arrange
  const text = POLICY_TEXT;
  // Act
  const result = parsePolicy(text);
  // Assert
  assert.deepEqual(result, POLICY);
}); // parsePolicy returns a well-formed policy

/**
 * Contract: a policy with no own protected list holds an empty one.
 * Arrange: a policy text holding only roles.
 * Act:     parsePolicy on it.
 * Assert:  the roles as given and an empty protected list.
 */
test("parsePolicy defaults a missing protected list to empty", () => {
  // Arrange
  const text = "{\"roles\":{\"fix\":{\"read\":\"any\",\"write\":[\"docs/\"]}}}";
  // Act
  const result = parsePolicy(text);
  // Assert
  assert.deepEqual(result, { roles: { fix: { read: "any", write: ["docs/"] } }, protected: [] });
}); // parsePolicy defaults a missing protected list to empty

/**
 * Contract: a protected value that is not an array of strings yields no policy.
 * Arrange: a protected of "any", one holding a number, and one that is an object.
 * Act:     parsePolicy on each.
 * Assert:  each result is null.
 */
test("parsePolicy returns null when protected is not a string array", () => {
  // Arrange
  const texts = [
    "{\"roles\":{},\"protected\":\"any\"}",
    "{\"roles\":{},\"protected\":[7]}",
    "{\"roles\":{},\"protected\":{}}",
  ];
  // Act
  const results = texts.map((text) => parsePolicy(text));
  // Assert
  assert.deepEqual(results, [null, null, null]);
}); // parsePolicy returns null when protected is not a string array

// --- normalize -----------------------------------------------------------------

/**
 * Contract: a target resolving to the project directory is the empty path.
 * Arrange: the project directory itself and ".".
 * Act:     normalize on each.
 * Assert:  each result is "".
 */
test("normalize returns the empty path for the project root", () => {
  // Arrange
  const targets = [PROJECT, "."];
  // Act
  const results = targets.map((target) => normalize(PROJECT, target, "linux", WORKTREE_ROOT));
  // Assert
  assert.deepEqual(results, ["", ""]);
}); // normalize returns the empty path for the project root

/**
 * Contract: a target outside the project yields null.
 * Arrange: a sibling of the project directory, reached by ".." and absolutely.
 * Act:     normalize on each.
 * Assert:  each result is null.
 */
test("normalize returns null for a target outside the project", () => {
  // Arrange
  const targets = ["../other/file.md", path.resolve(PROJECT, "..", "other", "file.md")];
  // Act
  const results = targets.map((target) => normalize(PROJECT, target, "linux", WORKTREE_ROOT));
  // Assert
  assert.deepEqual(results, [null, null]);
}); // normalize returns null for a target outside the project

/**
 * Contract: a directory whose name begins with ".." lies inside the project.
 * Arrange: a file beneath "..cache" in the project.
 * Act:     normalize on it.
 * Assert:  the result is "..cache/file.md".
 */
test("normalize keeps a directory named with a leading .. inside the project", () => {
  // Arrange
  const target = inProject("..cache", "file.md");
  // Act
  const result = normalize(PROJECT, target, "linux", WORKTREE_ROOT);
  // Assert
  assert.equal(result, "..cache/file.md");
}); // normalize keeps a directory named with a leading .. inside the project

/**
 * Contract: on win32 the relative path uses / and is lower-cased.
 * Arrange: a mixed-case file beneath docs.
 * Act:     normalize on it for win32.
 * Assert:  the result is "docs/agents/index.md".
 */
test("normalize lower-cases the relative path on win32", () => {
  // Arrange
  const target = inProject("Docs", "Agents", "Index.md");
  // Act
  const result = normalize(PROJECT, target, "win32", WORKTREE_ROOT);
  // Assert
  assert.equal(result, "docs/agents/index.md");
}); // normalize lower-cases the relative path on win32

/**
 * Contract: on other platforms the relative path uses / and keeps its case.
 * Arrange: the same mixed-case file.
 * Act:     normalize on it for linux.
 * Assert:  the result is "Docs/Agents/Index.md".
 */
test("normalize keeps case on other platforms", () => {
  // Arrange
  const target = inProject("Docs", "Agents", "Index.md");
  // Act
  const result = normalize(PROJECT, target, "linux", WORKTREE_ROOT);
  // Assert
  assert.equal(result, "Docs/Agents/Index.md");
}); // normalize keeps case on other platforms

/**
 * Contract: a path beneath one worktree of the root is made relative to that worktree; the worktree itself is the empty path.
 * Arrange: a file beneath a worktree, and the worktree itself.
 * Act:     normalize on each for linux.
 * Assert:  the path within the worktree, then "".
 */
test("normalize makes a path beneath a worktree relative to it", () => {
  // Arrange
  const targets = [inProject(".agent", "worktrees", "unit", "Docs", "a.md"), inProject(".agent", "worktrees", "unit")];
  // Act
  const results = targets.map((target) => normalize(PROJECT, target, "linux", WORKTREE_ROOT));
  // Assert
  assert.deepEqual(results, ["Docs/a.md", ""]);
}); // normalize makes a path beneath a worktree relative to it

/**
 * Contract: on win32 the worktree root is compared without case, and the path within the worktree is lower-cased.
 * Arrange: a mixed-case path beneath a worktree.
 * Act:     normalize on it for win32.
 * Assert:  the lower-cased path within the worktree.
 */
test("normalize compares the worktree root without case on win32", () => {
  // Arrange
  const target = inProject(".Agent", "Worktrees", "Unit", "Docs", "A.md");
  // Act
  const result = normalize(PROJECT, target, "win32", WORKTREE_ROOT);
  // Assert
  assert.equal(result, "docs/a.md");
}); // normalize compares the worktree root without case on win32

/**
 * Contract: the worktree root itself, a path outside it, or any path with no root given, stays relative to the project.
 * Arrange: the worktree root itself and a file beside it, with the root; a file beneath a worktree, with no root.
 * Act:     normalize on each for linux.
 * Assert:  each path relative to the project.
 */
test("normalize keeps a path outside every worktree relative to the project", () => {
  // Arrange
  const root = inProject(".agent", "worktrees");
  const beside = inProject(".agent", "settings.json");
  const beneath = inProject(".agent", "worktrees", "unit", "a.md");
  // Act
  const results = [
    normalize(PROJECT, root, "linux", WORKTREE_ROOT),
    normalize(PROJECT, beside, "linux", WORKTREE_ROOT),
    normalize(PROJECT, beneath, "linux", null),
  ];
  // Assert
  assert.deepEqual(results, [".agent/worktrees", ".agent/settings.json", ".agent/worktrees/unit/a.md"]);
}); // normalize keeps a path outside every worktree relative to the project

// --- parseWorktreeRoot ---------------------------------------------------------

/**
 * Contract: a JSON object whose own worktreeRoot is a non-blank string yields it trimmed, slashed, and without one trailing slash; anything else is null.
 * Arrange: a padded root with backslashes and a trailing separator; text that is not JSON, an object with no worktreeRoot, a numeric one, and a blank one.
 * Act:     parseWorktreeRoot on each.
 * Assert:  the normalized root, then null four times.
 */
test("parseWorktreeRoot returns the normalized worktree root or null", () => {
  // Arrange
  const texts = [
    "{\"worktreeRoot\":\" .agent\\\\worktrees\\\\ \"}",
    "{\"worktreeRoot\":",
    "{\"loopBound\":3}",
    "{\"worktreeRoot\":7}",
    "{\"worktreeRoot\":\"  \"}",
  ];
  // Act
  const results = texts.map((text) => parseWorktreeRoot(text));
  // Assert
  assert.deepEqual(results, [WORKTREE_ROOT, null, null, null, null]);
}); // parseWorktreeRoot returns the normalized worktree root or null

// --- admits --------------------------------------------------------------------

/**
 * Contract: "any" admits every path, the project root included.
 * Arrange: the root and a source path.
 * Act:     admits with "any".
 * Assert:  both are admitted.
 */
test("admits admits every path when the list is any", () => {
  // Arrange
  const paths = ["", "adapters/x/src/mod.rs"];
  // Act
  const results = paths.map((relative) => admits("any", relative, "linux"));
  // Assert
  assert.deepEqual(results, [true, true]);
}); // admits admits every path when the list is any

/**
 * Contract: the project root is refused by any list that is not "any".
 * Arrange: a list holding docs/.
 * Act:     admits with the root.
 * Assert:  the root is refused.
 */
test("admits refuses the project root unless the list is any", () => {
  // Arrange
  const list = ["docs/"];
  // Act
  const result = admits(list, "", "linux");
  // Assert
  assert.equal(result, false);
}); // admits refuses the project root unless the list is any

/**
 * Contract: an entry admits itself and paths beneath it, with or without a trailing /.
 * Arrange: entries "docs/" and "CLAUDE.md"; the paths docs, a file beneath docs, and CLAUDE.md.
 * Act:     admits on each path.
 * Assert:  all three are admitted.
 */
test("admits admits an entry and the paths beneath it", () => {
  // Arrange
  const list = ["docs/", "CLAUDE.md"];
  const paths = ["docs", "docs/agents/index.md", "CLAUDE.md"];
  // Act
  const results = paths.map((relative) => admits(list, relative, "linux"));
  // Assert
  assert.deepEqual(results, [true, true, true]);
}); // admits admits an entry and the paths beneath it

/**
 * Contract: an entry does not admit a sibling that merely shares its prefix text.
 * Arrange: the entry "docs/"; the path "docs-old/a.md".
 * Act:     admits on that path.
 * Assert:  it is refused.
 */
test("admits refuses a sibling sharing the entry's prefix text", () => {
  // Arrange
  const list = ["docs/"];
  // Act
  const result = admits(list, "docs-old/a.md", "linux");
  // Assert
  assert.equal(result, false);
}); // admits refuses a sibling sharing the entry's prefix text

/**
 * Contract: entries are normalized: \ becomes /, and on win32 they are lower-cased.
 * Arrange: the entry "Adapters\\X\\src\\mod.rs"; the lower-cased path.
 * Act:     admits on win32 and on linux.
 * Assert:  admitted on win32, refused on linux.
 */
test("admits normalizes entry separators and case by platform", () => {
  // Arrange
  const list = ["Adapters\\X\\src\\mod.rs"];
  // Act
  const onWindows = admits(list, "adapters/x/src/mod.rs", "win32");
  const onLinux = admits(list, "adapters/x/src/mod.rs", "linux");
  // Assert
  assert.equal(onWindows, true);
  assert.equal(onLinux, false);
}); // admits normalizes entry separators and case by platform

/**
 * Contract: an entry empty after normalization matches nothing.
 * Arrange: the entries "" and "/"; a file path.
 * Act:     admits on it.
 * Assert:  it is refused.
 */
test("admits ignores entries that are empty after normalization", () => {
  // Arrange
  const list = ["", "/"];
  // Act
  const result = admits(list, "docs/a.md", "linux");
  // Assert
  assert.equal(result, false);
}); // admits ignores entries that are empty after normalization

// --- decide --------------------------------------------------------------------

const READ_DOCS: Call = { kind: "read", label: "Read", target: inProject("docs", "a.md") };

/**
 * Contract: an unreadable policy denies.
 * Arrange: a null policy and a read under docs.
 * Act:     decide.
 * Assert:  denied for the unreadable policy.
 */
test("decide denies when the policy is unreadable", () => {
  // Arrange
  const call = READ_DOCS;
  // Act
  const result = decide(null, "refine", PROJECT, call, "linux", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(result, { allowed: false, reason: "the scope policy is unreadable" });
}); // decide denies when the policy is unreadable

/**
 * Contract: a role that is not an own key of the policy's roles is an agent the policy does not govern, inherited keys included.
 * Arrange: the roles "Explore", absent from the policy, and "constructor", an inherited key; a write outside every list.
 * Act:     decide for each.
 * Assert:  each is allowed.
 */
test("decide allows an agent whose role the policy does not hold", () => {
  // Arrange
  const call: Call = { kind: "write", label: "Write", target: inProject("adapters", "x", "mod.rs") };
  const roles = ["Explore", "constructor"];
  // Act
  const results = roles.map((role) => decide(POLICY, role, PROJECT, call, "linux", WORKTREE_ROOT));
  // Assert
  assert.deepEqual(results, [{ allowed: true, reason: "" }, { allowed: true, reason: "" }]);
}); // decide allows an agent whose role the policy does not hold

/**
 * Contract: a call the guard does not govern is allowed.
 * Arrange: an "other" call for a role that may write nothing.
 * Act:     decide.
 * Assert:  allowed.
 */
test("decide allows a call of another kind", () => {
  // Arrange
  const call: Call = { kind: "other", label: "Shell", target: null };
  // Act
  const result = decide(POLICY, "validate", PROJECT, call, "linux", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(result, { allowed: true, reason: "" });
}); // decide allows a call of another kind

/**
 * Contract: a write naming no path denies.
 * Arrange: a Write call with no target.
 * Act:     decide.
 * Assert:  denied naming the tool.
 */
test("decide denies a write that names no path", () => {
  // Arrange
  const call: Call = { kind: "write", label: "Write", target: null };
  // Act
  const result = decide(POLICY, "implement", PROJECT, call, "linux", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(result, { allowed: false, reason: "Write named no path" });
}); // decide denies a write that names no path

/**
 * Contract: a target outside the project denies, even for a role that reads anything.
 * Arrange: a read of a sibling directory's file by the implement role.
 * Act:     decide.
 * Assert:  denied naming the target.
 */
test("decide denies a target outside the project", () => {
  // Arrange
  const target = path.resolve(PROJECT, "..", "other", "secret.md");
  const call: Call = { kind: "read", label: "Read", target };
  // Act
  const result = decide(POLICY, "implement", PROJECT, call, "linux", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(result, { allowed: false, reason: `${target} is outside the project` });
}); // decide denies a target outside the project

/**
 * Contract: a read admitted by the role's read list is allowed; one it does not admit is denied.
 * Arrange: the refine role reading under docs and under adapters.
 * Act:     decide for each.
 * Assert:  docs allowed; adapters denied naming role, kind, and path.
 */
test("decide applies the role's read list to a read", () => {
  // Arrange
  const outside: Call = { kind: "read", label: "Read", target: inProject("adapters", "x", "mod.rs") };
  // Act
  const admitted = decide(POLICY, "refine", PROJECT, READ_DOCS, "linux", WORKTREE_ROOT);
  const refused = decide(POLICY, "refine", PROJECT, outside, "linux", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(admitted, { allowed: true, reason: "" });
  assert.deepEqual(refused, { allowed: false, reason: "the refine role may not read adapters/x/mod.rs" });
}); // decide applies the role's read list to a read

/**
 * Contract: a write admitted by the role's write list is allowed; one it does not admit is denied.
 * Arrange: the refine role writing a planning file and a research file.
 * Act:     decide for each.
 * Assert:  the planning file allowed; the research file denied naming role, kind, and path.
 */
test("decide applies the role's write list to a write", () => {
  // Arrange
  const planning: Call = { kind: "write", label: "Write", target: inProject("docs", "planning", "milestones.md") };
  const research: Call = { kind: "write", label: "Write", target: inProject("docs", "research", "a.md") };
  // Act
  const admitted = decide(POLICY, "refine", PROJECT, planning, "linux", WORKTREE_ROOT);
  const refused = decide(POLICY, "refine", PROJECT, research, "linux", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(admitted, { allowed: true, reason: "" });
  assert.deepEqual(refused, { allowed: false, reason: "the refine role may not write docs/research/a.md" });
}); // decide applies the role's write list to a write

/**
 * Contract: a path beneath a worktree is judged by the role's lists relative to that worktree.
 * Arrange: the refine role writing a planning file and a research file beneath a worktree.
 * Act:     decide for each.
 * Assert:  the planning file allowed; the research file denied naming its path within the worktree.
 */
test("decide applies the role's lists within a worktree", () => {
  // Arrange
  const planning: Call = {
    kind: "write",
    label: "Write",
    target: inProject(".agent", "worktrees", "unit", "docs", "planning", "milestones.md"),
  };
  const research: Call = { kind: "write", label: "Write", target: inProject(".agent", "worktrees", "unit", "docs", "research", "a.md") };
  // Act
  const admitted = decide(POLICY, "refine", PROJECT, planning, "linux", WORKTREE_ROOT);
  const refused = decide(POLICY, "refine", PROJECT, research, "linux", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(admitted, { allowed: true, reason: "" });
  assert.deepEqual(refused, { allowed: false, reason: "the refine role may not write docs/research/a.md" });
}); // decide applies the role's lists within a worktree

/**
 * Contract: a read with no target reads the project root, which a restricted role may not read.
 * Arrange: a Grep with no target by the refine role.
 * Act:     decide.
 * Assert:  denied naming the project root.
 */
test("decide denies a restricted read of the project root", () => {
  // Arrange
  const call: Call = { kind: "read", label: "Grep", target: null };
  // Act
  const result = decide(POLICY, "refine", PROJECT, call, "linux", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(result, { allowed: false, reason: "the refine role may not read the project root" });
}); // decide denies a restricted read of the project root

/**
 * Contract: a write to a protected path, or beneath one, is denied even for a role that may write anything.
 * Arrange: the implement role writing the protected file and a file beneath the protected folder.
 * Act:     decide for each.
 * Assert:  both denied naming the path as protected.
 */
test("decide denies a write to a protected path for every role", () => {
  // Arrange
  const config: Call = { kind: "write", label: "Edit", target: inProject(".config", "nextest.toml") };
  const wrapper: Call = { kind: "write", label: "Write", target: inProject(".agent", "nextest-measure", "src", "main.rs") };
  // Act
  const results = [config, wrapper].map((call) => decide(POLICY, "implement", PROJECT, call, "linux", WORKTREE_ROOT));
  // Assert
  assert.deepEqual(results, [
    { allowed: false, reason: ".config/nextest.toml is protected: no role may write it" },
    { allowed: false, reason: ".agent/nextest-measure/src/main.rs is protected: no role may write it" },
  ]);
}); // decide denies a write to a protected path for every role

/**
 * Contract: a protected path beneath a worktree is judged relative to that worktree, compared without case on win32.
 * Arrange: the implement role writing a mixed-case copy of the protected file beneath a worktree.
 * Act:     decide on win32.
 * Assert:  denied naming the lower-cased path within the worktree.
 */
test("decide denies a write to a protected path within a worktree", () => {
  // Arrange
  const call: Call = { kind: "write", label: "Edit", target: inProject(".agent", "worktrees", "unit", ".Config", "Nextest.toml") };
  // Act
  const result = decide(POLICY, "implement", PROJECT, call, "win32", WORKTREE_ROOT);
  // Assert
  assert.deepEqual(result, { allowed: false, reason: ".config/nextest.toml is protected: no role may write it" });
}); // decide denies a write to a protected path within a worktree

/**
 * Contract: a protected path may still be read, and a sibling sharing its prefix text may still be written.
 * Arrange: the implement role reading the protected file and writing ".config/nextest.toml.bak".
 * Act:     decide for each.
 * Assert:  both allowed.
 */
test("decide protects only writes to the protected path and beneath it", () => {
  // Arrange
  const read: Call = { kind: "read", label: "Read", target: inProject(".config", "nextest.toml") };
  const sibling: Call = { kind: "write", label: "Write", target: inProject(".config", "nextest.toml.bak") };
  // Act
  const results = [read, sibling].map((call) => decide(POLICY, "implement", PROJECT, call, "linux", WORKTREE_ROOT));
  // Assert
  assert.deepEqual(results, [{ allowed: true, reason: "" }, { allowed: true, reason: "" }]);
}); // decide protects only writes to the protected path and beneath it

// --- roleOf --------------------------------------------------------------------

/**
 * Contract: a value that is not a string, or is blank, is no role; any other value is the trimmed role.
 * Arrange: an absent value, a number, a blank string, and a padded role.
 * Act:     roleOf on each.
 * Assert:  null, null, null, and the trimmed role.
 */
test("roleOf returns the trimmed role or null when the run carries none", () => {
  // Arrange
  const values: unknown[] = [undefined, 7, "  ", " refine "];
  // Act
  const results = values.map((value) => roleOf(value));
  // Assert
  assert.deepEqual(results, [null, null, null, "refine"]);
}); // roleOf returns the trimmed role or null when the run carries none

// --- decideCall ----------------------------------------------------------------

/**
 * Contract: the call is decided from the policy the reader returns for the project.
 * Arrange: a reader that records the directory it is asked for; a write to a planning file and to a research file.
 * Act:     decideCall for each.
 * Assert:  the reader asked for the project; the planning write allowed; the research write denied.
 */
test("decideCall decides from the policy the reader returns", () => {
  // Arrange
  const asked: string[] = [];
  const reader = (projectDir: string): string | null => {
    asked.push(projectDir);
    return POLICY_TEXT;
  };
  const planning: Call = { kind: "write", label: "Write", target: inProject("docs", "planning", "milestones.md") };
  const research: Call = { kind: "write", label: "Write", target: inProject("docs", "research", "a.md") };
  // Act
  const admitted = decideCall("refine", PROJECT, planning, reader, READ_SETTINGS, "linux");
  const refused = decideCall("refine", PROJECT, research, reader, READ_SETTINGS, "linux");
  // Assert
  assert.deepEqual(asked, [PROJECT, PROJECT]);
  assert.deepEqual(admitted, { allowed: true, reason: "" });
  assert.deepEqual(refused, { allowed: false, reason: "the refine role may not write docs/research/a.md" });
}); // decideCall decides from the policy the reader returns

/**
 * Contract: a reader that returns null is an unreadable policy.
 * Arrange: a null reader.
 * Act:     decideCall.
 * Assert:  denied for the unreadable policy.
 */
test("decideCall denies an unreadable policy", () => {
  // Arrange
  const noPolicy = (_projectDir: string): string | null => null;
  // Act
  const result = decideCall("refine", PROJECT, READ_DOCS, noPolicy, READ_SETTINGS, "linux");
  // Assert
  assert.deepEqual(result, { allowed: false, reason: "the scope policy is unreadable" });
}); // decideCall denies an unreadable policy

/**
 * Contract: the worktree root is the one the settings reader returns for the project; a null settings text is no root.
 * Arrange: a settings reader that records the directory it is asked for, and a null settings reader; a planning write beneath a worktree.
 * Act:     decideCall with each.
 * Assert:  the reader asked for the project; allowed with the settings; denied, naming the full path, with none.
 */
test("decideCall takes the worktree root from the settings reader", () => {
  // Arrange
  const asked: string[] = [];
  const settings = (projectDir: string): string | null => {
    asked.push(projectDir);
    return SETTINGS_TEXT;
  };
  const noSettings = (_projectDir: string): string | null => null;
  const policy = (_projectDir: string): string | null => POLICY_TEXT;
  const target = inProject(".agent", "worktrees", "unit", "docs", "planning", "milestones.md");
  const call: Call = { kind: "write", label: "Write", target };
  // Act
  const admitted = decideCall("refine", PROJECT, call, policy, settings, "linux");
  const refused = decideCall("refine", PROJECT, call, policy, noSettings, "linux");
  // Assert
  assert.deepEqual(asked, [PROJECT]);
  assert.deepEqual(admitted, { allowed: true, reason: "" });
  assert.deepEqual(refused, {
    allowed: false,
    reason: "the refine role may not write .agent/worktrees/unit/docs/planning/milestones.md",
  });
}); // decideCall takes the worktree root from the settings reader

// --- isEntry -------------------------------------------------------------------

/**
 * Contract: a boolean import.meta.main decides; without it, the module is the entry when its URL is the entry script's.
 * Arrange: metas with main true and false; a meta without main at the entry script's URL; one at another URL.
 * Act:     isEntry on each.
 * Assert:  true, false, true, false.
 */
test("isEntry uses import.meta.main and otherwise compares with the entry script", () => {
  // Arrange
  const elsewhere = "file:///nowhere/guard.mts";
  const entryUrl = pathToFileURL(path.resolve(String(process.argv[1]))).href;
  const metas = [
    { url: elsewhere, main: true },
    { url: entryUrl, main: false },
    { url: entryUrl },
    { url: elsewhere },
  ];
  // Act
  const results = metas.map((meta) => isEntry(meta));
  // Assert
  assert.deepEqual(results, [true, false, true, false]);
}); // isEntry uses import.meta.main and otherwise compares with the entry script

// --- denialMessage -------------------------------------------------------------

/**
 * Contract: the message names the reason, the policy file, and the orchestration topic.
 * Arrange: a reason.
 * Act:     denialMessage on it.
 * Assert:  the whole message.
 */
test("denialMessage names the reason, the policy file, and the orchestration topic", () => {
  // Arrange
  const reason = "the generate role may not read adapters";
  // Act
  const result = denialMessage(reason);
  // Assert
  assert.equal(
    result,
    "Blocked by the repo's scope guard: the generate role may not read adapters. Policy: " +
      ".agent/scope-guard/policy.json; orchestrated runs: docs/agents/process/orchestration.md",
  );
}); // denialMessage names the reason, the policy file, and the orchestration topic
