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
  expand,
  isEntry,
  isPlainObject,
  normalize,
  parsePolicy,
  parseRecord,
  parseWritePaths,
  roleOf,
} from "./engine.mts";
import type { Call, Policy } from "./engine.mts";

const PROJECT = path.resolve("/repo");
const POLICY: Policy = {
  roles: {
    generate: { read: ["docs/", ".cursor/commands/"], write: ["$AGENT_WRITE_PATHS"] },
    implement: { read: "any", write: ["$AGENT_WRITE_PATHS"] },
    validate: { read: ["docs/"], write: [] },
  },
};
const POLICY_TEXT = JSON.stringify(POLICY);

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
 * Arrange: a policy with an "any" read and string-array reads.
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

// --- parseWritePaths -----------------------------------------------------------

/**
 * Contract: an absent or blank value yields an empty list.
 * Arrange: undefined and a whitespace string.
 * Act:     parseWritePaths on each.
 * Assert:  each result is the empty array.
 */
test("parseWritePaths returns an empty list for an absent or blank value", () => {
  // Arrange
  const values = [undefined, "   "];
  // Act
  const results = values.map((value) => parseWritePaths(value));
  // Assert
  assert.deepEqual(results, [[], []]);
}); // parseWritePaths returns an empty list for an absent or blank value

/**
 * Contract: a JSON array of strings is returned as given.
 * Arrange: an array naming a workplan file and a source file.
 * Act:     parseWritePaths on its JSON text.
 * Assert:  the result is that array.
 */
test("parseWritePaths returns a JSON array of strings", () => {
  // Arrange
  const value = "[\"docs/workplans/m/u.md\",\"adapters/x/src/mod.rs\"]";
  // Act
  const result = parseWritePaths(value);
  // Assert
  assert.deepEqual(result, ["docs/workplans/m/u.md", "adapters/x/src/mod.rs"]);
}); // parseWritePaths returns a JSON array of strings

/**
 * Contract: text that is not JSON, or JSON other than a string array, yields null.
 * Arrange: a bare path, a JSON object, and an array holding a number.
 * Act:     parseWritePaths on each.
 * Assert:  each result is null.
 */
test("parseWritePaths returns null for anything but a JSON array of strings", () => {
  // Arrange
  const values = ["docs/a.md", "{\"path\":\"docs/a.md\"}", "[\"docs/a.md\",3]"];
  // Act
  const results = values.map((value) => parseWritePaths(value));
  // Assert
  assert.deepEqual(results, [null, null, null]);
}); // parseWritePaths returns null for anything but a JSON array of strings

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
  const results = targets.map((target) => normalize(PROJECT, target, "linux"));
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
  const results = targets.map((target) => normalize(PROJECT, target, "linux"));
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
  const result = normalize(PROJECT, target, "linux");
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
  const result = normalize(PROJECT, target, "win32");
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
  const result = normalize(PROJECT, target, "linux");
  // Assert
  assert.equal(result, "Docs/Agents/Index.md");
}); // normalize keeps case on other platforms

// --- expand --------------------------------------------------------------------

/**
 * Contract: the write-paths token is replaced by every write path in order; other entries are kept.
 * Arrange: a list with an entry before and after the token, and two write paths.
 * Act:     expand the list.
 * Assert:  the result is the entry, both write paths, then the entry after.
 */
test("expand replaces the token with the write paths and keeps other entries", () => {
  // Arrange
  const list = ["docs/", "$AGENT_WRITE_PATHS", "CLAUDE.md"];
  const writePaths = ["a/b.rs", "a/c.rs"];
  // Act
  const result = expand(list, writePaths);
  // Assert
  assert.deepEqual(result, ["docs/", "a/b.rs", "a/c.rs", "CLAUDE.md"]);
}); // expand replaces the token with the write paths and keeps other entries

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
  const results = paths.map((relative) => admits("any", relative, [], "linux"));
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
  const result = admits(list, "", [], "linux");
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
  const results = paths.map((relative) => admits(list, relative, [], "linux"));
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
  const result = admits(list, "docs-old/a.md", [], "linux");
  // Assert
  assert.equal(result, false);
}); // admits refuses a sibling sharing the entry's prefix text

/**
 * Contract: entries are normalized: \ becomes /, and on win32 they are lower-cased.
 * Arrange: a token expanding to "Adapters\\X\\src\\mod.rs"; the lower-cased path.
 * Act:     admits on win32 and on linux.
 * Assert:  admitted on win32, refused on linux.
 */
test("admits normalizes entry separators and case by platform", () => {
  // Arrange
  const list = ["$AGENT_WRITE_PATHS"];
  const writePaths = ["Adapters\\X\\src\\mod.rs"];
  // Act
  const onWindows = admits(list, "adapters/x/src/mod.rs", writePaths, "win32");
  const onLinux = admits(list, "adapters/x/src/mod.rs", writePaths, "linux");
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
  const result = admits(list, "docs/a.md", [], "linux");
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
  const result = decide(null, "generate", [], PROJECT, call, "linux");
  // Assert
  assert.deepEqual(result, { allowed: false, reason: "the scope policy is unreadable" });
}); // decide denies when the policy is unreadable

/**
 * Contract: a role that is not an own key of the policy's roles denies, inherited keys included.
 * Arrange: the roles "refine", absent from the policy, and "constructor", an inherited key.
 * Act:     decide for each.
 * Assert:  each is denied naming the role.
 */
test("decide denies a role the policy does not hold", () => {
  // Arrange
  const roles = ["refine", "constructor"];
  // Act
  const results = roles.map((role) => decide(POLICY, role, [], PROJECT, READ_DOCS, "linux"));
  // Assert
  assert.deepEqual(results, [
    { allowed: false, reason: "the role 'refine' is not in the scope policy" },
    { allowed: false, reason: "the role 'constructor' is not in the scope policy" },
  ]);
}); // decide denies a role the policy does not hold

/**
 * Contract: unparsable write paths deny.
 * Arrange: null write paths.
 * Act:     decide.
 * Assert:  denied for the write paths.
 */
test("decide denies when the write paths are unparsable", () => {
  // Arrange
  const writePaths = null;
  // Act
  const result = decide(POLICY, "generate", writePaths, PROJECT, READ_DOCS, "linux");
  // Assert
  assert.deepEqual(result, { allowed: false, reason: "AGENT_WRITE_PATHS is not a JSON array of paths" });
}); // decide denies when the write paths are unparsable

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
  const result = decide(POLICY, "validate", [], PROJECT, call, "linux");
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
  const result = decide(POLICY, "implement", ["a/b.rs"], PROJECT, call, "linux");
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
  const result = decide(POLICY, "implement", [], PROJECT, call, "linux");
  // Assert
  assert.deepEqual(result, { allowed: false, reason: `${target} is outside the project` });
}); // decide denies a target outside the project

/**
 * Contract: a read admitted by the role's read list is allowed; one it does not admit is denied.
 * Arrange: the generate role reading under docs and under adapters.
 * Act:     decide for each.
 * Assert:  docs allowed; adapters denied naming role, kind, and path.
 */
test("decide applies the role's read list to a read", () => {
  // Arrange
  const outside: Call = { kind: "read", label: "Read", target: inProject("adapters", "x", "mod.rs") };
  // Act
  const admitted = decide(POLICY, "generate", [], PROJECT, READ_DOCS, "linux");
  const refused = decide(POLICY, "generate", [], PROJECT, outside, "linux");
  // Assert
  assert.deepEqual(admitted, { allowed: true, reason: "" });
  assert.deepEqual(refused, { allowed: false, reason: "the generate role may not read adapters/x/mod.rs" });
}); // decide applies the role's read list to a read

/**
 * Contract: a write admitted by the role's write list is allowed; one it does not admit is denied.
 * Arrange: the generate role writing its handed workplan file and another workplan file.
 * Act:     decide for each.
 * Assert:  the handed file allowed; the other denied naming role, kind, and path.
 */
test("decide applies the role's write list to a write", () => {
  // Arrange
  const writePaths = ["docs/workplans/m/u.md"];
  const handed: Call = { kind: "write", label: "Write", target: inProject("docs", "workplans", "m", "u.md") };
  const other: Call = { kind: "write", label: "Write", target: inProject("docs", "workplans", "m", "v.md") };
  // Act
  const admitted = decide(POLICY, "generate", writePaths, PROJECT, handed, "linux");
  const refused = decide(POLICY, "generate", writePaths, PROJECT, other, "linux");
  // Assert
  assert.deepEqual(admitted, { allowed: true, reason: "" });
  assert.deepEqual(refused, { allowed: false, reason: "the generate role may not write docs/workplans/m/v.md" });
}); // decide applies the role's write list to a write

/**
 * Contract: a read with no target reads the project root, which a restricted role may not read.
 * Arrange: a Grep with no target by the generate role.
 * Act:     decide.
 * Assert:  denied naming the project root.
 */
test("decide denies a restricted read of the project root", () => {
  // Arrange
  const call: Call = { kind: "read", label: "Grep", target: null };
  // Act
  const result = decide(POLICY, "generate", [], PROJECT, call, "linux");
  // Assert
  assert.deepEqual(result, { allowed: false, reason: "the generate role may not read the project root" });
}); // decide denies a restricted read of the project root

// --- roleOf --------------------------------------------------------------------

/**
 * Contract: an absent or blank AGENT_ROLE is no role; any other value is the trimmed role.
 * Arrange: an empty environment, a blank role, and a padded role.
 * Act:     roleOf on each.
 * Assert:  null, null, and the trimmed role.
 */
test("roleOf returns the trimmed role or null outside an orchestrated run", () => {
  // Arrange
  const envs = [{}, { AGENT_ROLE: "  " }, { AGENT_ROLE: " generate " }];
  // Act
  const results = envs.map((env) => roleOf(env));
  // Assert
  assert.deepEqual(results, [null, null, "generate"]);
}); // roleOf returns the trimmed role or null outside an orchestrated run

// --- decideCall ----------------------------------------------------------------

/**
 * Contract: the call is decided from the policy the reader returns for the project and the environment's write paths.
 * Arrange: a reader that records the directory it is asked for; a handed write path; a write to it and to another file.
 * Act:     decideCall for each.
 * Assert:  the reader asked for the project; the handed write allowed; the other denied.
 */
test("decideCall decides from the read policy and the environment's write paths", () => {
  // Arrange
  const asked: string[] = [];
  const reader = (projectDir: string): string | null => {
    asked.push(projectDir);
    return POLICY_TEXT;
  };
  const env = { AGENT_WRITE_PATHS: "[\"docs/workplans/m/u.md\"]" };
  const handed: Call = { kind: "write", label: "Write", target: inProject("docs", "workplans", "m", "u.md") };
  const other: Call = { kind: "write", label: "Write", target: inProject("docs", "workplans", "m", "v.md") };
  // Act
  const admitted = decideCall("generate", env, PROJECT, handed, reader, "linux");
  const refused = decideCall("generate", env, PROJECT, other, reader, "linux");
  // Assert
  assert.deepEqual(asked, [PROJECT, PROJECT]);
  assert.deepEqual(admitted, { allowed: true, reason: "" });
  assert.deepEqual(refused, { allowed: false, reason: "the generate role may not write docs/workplans/m/v.md" });
}); // decideCall decides from the read policy and the environment's write paths

/**
 * Contract: a reader that returns null is an unreadable policy; unparsable write paths deny.
 * Arrange: a null reader; then a policy reader with write paths that are not a JSON array.
 * Act:     decideCall for each.
 * Assert:  denied for the unreadable policy; denied for the write paths.
 */
test("decideCall denies an unreadable policy and unparsable write paths", () => {
  // Arrange
  const noPolicy = (_projectDir: string): string | null => null;
  const withPolicy = (_projectDir: string): string | null => POLICY_TEXT;
  const badEnv = { AGENT_WRITE_PATHS: "docs/a.md" };
  // Act
  const unreadable = decideCall("generate", {}, PROJECT, READ_DOCS, noPolicy, "linux");
  const unparsable = decideCall("generate", badEnv, PROJECT, READ_DOCS, withPolicy, "linux");
  // Assert
  assert.deepEqual(unreadable, { allowed: false, reason: "the scope policy is unreadable" });
  assert.deepEqual(unparsable, { allowed: false, reason: "AGENT_WRITE_PATHS is not a JSON array of paths" });
}); // decideCall denies an unreadable policy and unparsable write paths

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
      ".agent/scope-guard/policy.json; orchestrated runs: docs/agents/orchestration.md",
  );
}); // denialMessage names the reason, the policy file, and the orchestration topic
