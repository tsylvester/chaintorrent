// Unit tests for the terminal guard engine. Branch contract: ./interaction.spec.md
// Run: node --test .agent/terminal-guard/engine.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";
import {
  decide,
  entriesFor,
  isEntry,
  isPlainObject,
  matches,
  parseAllowlist,
  parseRecord,
  roleOf,
} from "./engine.mts";
import type { Allowlist } from "./engine.mts";

const ALLOWLIST: Allowlist = {
  allow: ["cargo check", "cargo fmt --all"],
  root: ["cargo test", "git diff"],
};

// --- isPlainObject -------------------------------------------------------------

/**
 * Contract: only a non-null object that is not an array is a plain object.
 * Arrange: an object, an array, null, and a string.
 * Act:     isPlainObject on each.
 * Assert:  true, then false three times.
 */
test("isPlainObject holds only for a non-null, non-array object", () => {
  // Arrange
  const values: unknown[] = [{ command: "ls" }, [], null, "ls"];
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
  const raws = ["{\"command\":\"ls\"}", "[]", "\"ls\"", "not json"];
  // Act
  const results = raws.map((raw) => parseRecord(raw));
  // Assert
  assert.deepEqual(results, [{ command: "ls" }, null, null, null]);
}); // parseRecord returns a JSON object and null for anything else

// --- parseAllowlist ------------------------------------------------------------

/**
 * Contract: text that is not a JSON object, or whose allow is not a string array, yields no allowlist.
 * Arrange: text that is not JSON, a JSON array, an object with no allow, and an allow holding a number.
 * Act:     parseAllowlist on each.
 * Assert:  each result is null.
 */
test("parseAllowlist returns null when allow is not a string array", () => {
  // Arrange
  const texts = ["{\"allow\":", "[]", "{\"root\":[]}", "{\"allow\":[\"cargo check\",7]}"];
  // Act
  const results = texts.map((text) => parseAllowlist(text));
  // Assert
  assert.deepEqual(results, [null, null, null, null]);
}); // parseAllowlist returns null when allow is not a string array

/**
 * Contract: an allowlist with no own root has no root entries.
 * Arrange: an object holding allow and examples only.
 * Act:     parseAllowlist on it.
 * Assert:  its allow entries and empty root entries.
 */
test("parseAllowlist reads an allowlist with no root entries", () => {
  // Arrange
  const text = "{\"allow\":[\"cargo check\"],\"examples\":[\"eslint\"]}";
  // Act
  const result = parseAllowlist(text);
  // Assert
  assert.deepEqual(result, { allow: ["cargo check"], root: [] });
}); // parseAllowlist reads an allowlist with no root entries

/**
 * Contract: root that is not a string array yields no allowlist.
 * Arrange: root as a string, root as an object, and root holding a number.
 * Act:     parseAllowlist on each.
 * Assert:  each result is null.
 */
test("parseAllowlist returns null when root is malformed", () => {
  // Arrange
  const texts = [
    "{\"allow\":[],\"root\":\"cargo test\"}",
    "{\"allow\":[],\"root\":{\"orchestrate\":[\"cargo test\"]}}",
    "{\"allow\":[],\"root\":[\"cargo test\",7]}",
  ];
  // Act
  const results = texts.map((text) => parseAllowlist(text));
  // Assert
  assert.deepEqual(results, [null, null, null]);
}); // parseAllowlist returns null when root is malformed

/**
 * Contract: a well-formed allowlist is returned with its allow and root entries as given.
 * Arrange: the allowlist's JSON text.
 * Act:     parseAllowlist on it.
 * Assert:  the result equals the allowlist.
 */
test("parseAllowlist returns a well-formed allowlist", () => {
  // Arrange
  const text = JSON.stringify(ALLOWLIST);
  // Act
  const result = parseAllowlist(text);
  // Assert
  assert.deepEqual(result, ALLOWLIST);
}); // parseAllowlist returns a well-formed allowlist

// --- roleOf --------------------------------------------------------------------

/**
 * Contract: a value that is not a string, or is blank, is no role; any other value is the trimmed role.
 * Arrange: an absent value, a number, a blank string, and a padded role.
 * Act:     roleOf on each.
 * Assert:  null, null, null, and the trimmed role.
 */
test("roleOf returns the trimmed role or null when the run carries none", () => {
  // Arrange
  const values: unknown[] = [undefined, 7, "  ", " implement "];
  // Act
  const results = values.map((value) => roleOf(value));
  // Assert
  assert.deepEqual(results, [null, null, null, "implement"]);
}); // roleOf returns the trimmed role or null when the run carries none

// --- entriesFor ----------------------------------------------------------------

/**
 * Contract: a dispatched run, whatever its role, is admitted the allow entries alone.
 * Arrange: the implement role, the orchestrate role, and "constructor".
 * Act:     entriesFor on each.
 * Assert:  the allow entries each time.
 */
test("entriesFor admits the allow entries alone to a run that carries a role", () => {
  // Arrange
  const roles = ["implement", "orchestrate", "constructor"];
  // Act
  const results = roles.map((role) => entriesFor(ALLOWLIST, role));
  // Assert
  assert.deepEqual(results, [ALLOWLIST.allow, ALLOWLIST.allow, ALLOWLIST.allow]);
}); // entriesFor admits the allow entries alone to a run that carries a role

/**
 * Contract: the root session, which carries no role, is admitted the allow entries, then the root entries.
 * Arrange: no role.
 * Act:     entriesFor.
 * Assert:  the allow entries followed by the root entries.
 */
test("entriesFor adds the root entries after the allow entries for the root session", () => {
  // Arrange
  const role = null;
  // Act
  const result = entriesFor(ALLOWLIST, role);
  // Assert
  assert.deepEqual(result, ["cargo check", "cargo fmt --all", "cargo test", "git diff"]);
}); // entriesFor adds the root entries after the allow entries for the root session

// --- matches -------------------------------------------------------------------

/**
 * Contract: an empty command is never admitted.
 * Arrange: an empty and a blank command.
 * Act:     matches on each.
 * Assert:  false for both.
 */
test("matches refuses an empty command", () => {
  // Arrange
  const commands = ["", "   "];
  // Act
  const results = commands.map((command) => matches(command, ALLOWLIST.allow));
  // Assert
  assert.deepEqual(results, [false, false]);
}); // matches refuses an empty command

/**
 * Contract: a command holding a composition metacharacter is never admitted, even under an admitted prefix.
 * Arrange: an admitted prefix followed by each metacharacter.
 * Act:     matches on each.
 * Assert:  false for every one.
 */
test("matches refuses a command holding a composition metacharacter", () => {
  // Arrange
  const commands = [";", "&", "|", "<", ">", "`", "$", "(", ")", "\n", "\r"].map((mark) => `cargo check ${mark} x`);
  // Act
  const results = commands.map((command) => matches(command, ALLOWLIST.allow));
  // Assert
  assert.deepEqual(results, commands.map(() => false));
}); // matches refuses a command holding a composition metacharacter

/**
 * Contract: a command equal to an entry, or beginning with it followed by a space, is admitted; padding is trimmed.
 * Arrange: an exact entry, the entry with an argument, and a padded command.
 * Act:     matches on each.
 * Assert:  true for all three.
 */
test("matches admits an entry and the entry followed by a space", () => {
  // Arrange
  const commands = ["cargo check", "cargo check --workspace", "  cargo check  "];
  // Act
  const results = commands.map((command) => matches(command, ALLOWLIST.allow));
  // Assert
  assert.deepEqual(results, [true, true, true]);
}); // matches admits an entry and the entry followed by a space

/**
 * Contract: a command that only shares an entry's text, or matches no entry, is refused; blank entries match nothing.
 * Arrange: "cargo checkout", an unlisted command, and a blank entry.
 * Act:     matches on each.
 * Assert:  false for all three.
 */
test("matches refuses a command no entry admits", () => {
  // Arrange
  const blankEntries = ["  "];
  // Act
  const sharing = matches("cargo checkout", ALLOWLIST.allow);
  const unlisted = matches("cargo test", ALLOWLIST.allow);
  const blank = matches("cargo test", blankEntries);
  // Assert
  assert.deepEqual([sharing, unlisted, blank], [false, false, false]);
}); // matches refuses a command no entry admits

// --- decide --------------------------------------------------------------------

/**
 * Contract: an unreadable allowlist admits nothing.
 * Arrange: a null allowlist and an allow entry's command.
 * Act:     decide.
 * Assert:  false.
 */
test("decide refuses every command when the allowlist is unreadable", () => {
  // Arrange
  const command = "cargo check";
  // Act
  const result = decide(null, null, command);
  // Assert
  assert.equal(result, false);
}); // decide refuses every command when the allowlist is unreadable

/**
 * Contract: the root session is admitted the root entries; a run that carries any role is not; both are admitted the allow entries.
 * Arrange: "cargo test" for no role, the implement role, and the orchestrate role; "cargo check" for the implement role.
 * Act:     decide for each.
 * Assert:  true, false, false, true.
 */
test("decide admits the root entries to the root session alone", () => {
  // Arrange
  const cases: Array<[string | null, string]> = [
    [null, "cargo test -p domain"],
    ["implement", "cargo test -p domain"],
    ["orchestrate", "cargo test -p domain"],
    ["implement", "cargo check"],
  ];
  // Act
  const results = cases.map(([role, command]) => decide(ALLOWLIST, role, command));
  // Assert
  assert.deepEqual(results, [true, false, false, true]);
}); // decide admits the root entries to the root session alone

/**
 * Contract: the composition rule applies to the root entries too.
 * Arrange: a root entry chained to another command, for the root session.
 * Act:     decide.
 * Assert:  false.
 */
test("decide applies the composition rule to the root session", () => {
  // Arrange
  const command = "git diff && git push";
  // Act
  const result = decide(ALLOWLIST, null, command);
  // Assert
  assert.equal(result, false);
}); // decide applies the composition rule to the root session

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
