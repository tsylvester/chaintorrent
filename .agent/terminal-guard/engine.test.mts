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
  roles: { orchestrate: ["cargo test", "git commit -m"] },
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
  const texts = ["{\"allow\":", "[]", "{\"roles\":{}}", "{\"allow\":[\"cargo check\",7]}"];
  // Act
  const results = texts.map((text) => parseAllowlist(text));
  // Assert
  assert.deepEqual(results, [null, null, null, null]);
}); // parseAllowlist returns null when allow is not a string array

/**
 * Contract: an allowlist with no own roles has no role entries.
 * Arrange: an object holding allow and examples only.
 * Act:     parseAllowlist on it.
 * Assert:  its allow entries and empty roles.
 */
test("parseAllowlist reads an allowlist with no roles", () => {
  // Arrange
  const text = "{\"allow\":[\"cargo check\"],\"examples\":[\"eslint\"]}";
  // Act
  const result = parseAllowlist(text);
  // Assert
  assert.deepEqual(result, { allow: ["cargo check"], roles: {} });
}); // parseAllowlist reads an allowlist with no roles

/**
 * Contract: roles that is not a plain object, or a role whose entries are not a string array, yields no allowlist.
 * Arrange: roles as an array, and a role holding a string.
 * Act:     parseAllowlist on each.
 * Assert:  each result is null.
 */
test("parseAllowlist returns null when roles is malformed", () => {
  // Arrange
  const texts = [
    "{\"allow\":[],\"roles\":[]}",
    "{\"allow\":[],\"roles\":{\"orchestrate\":\"cargo test\"}}",
  ];
  // Act
  const results = texts.map((text) => parseAllowlist(text));
  // Assert
  assert.deepEqual(results, [null, null]);
}); // parseAllowlist returns null when roles is malformed

/**
 * Contract: a well-formed allowlist is returned with its allow and role entries as given.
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
  const values: unknown[] = [undefined, 7, "  ", " orchestrate "];
  // Act
  const results = values.map((value) => roleOf(value));
  // Assert
  assert.deepEqual(results, [null, null, null, "orchestrate"]);
}); // roleOf returns the trimmed role or null when the run carries none

// --- entriesFor ----------------------------------------------------------------

/**
 * Contract: no role, a role without entries, and an inherited key admit the allow entries alone.
 * Arrange: a null role, the implement role, and "constructor".
 * Act:     entriesFor on each.
 * Assert:  the allow entries each time.
 */
test("entriesFor admits the allow entries alone for any role without entries", () => {
  // Arrange
  const roles = [null, "implement", "constructor"];
  // Act
  const results = roles.map((role) => entriesFor(ALLOWLIST, role));
  // Assert
  assert.deepEqual(results, [ALLOWLIST.allow, ALLOWLIST.allow, ALLOWLIST.allow]);
}); // entriesFor admits the allow entries alone for any role without entries

/**
 * Contract: a role with entries admits the allow entries, then its own.
 * Arrange: the orchestrate role.
 * Act:     entriesFor.
 * Assert:  the allow entries followed by the orchestrate entries.
 */
test("entriesFor adds a role's own entries after the allow entries", () => {
  // Arrange
  const role = "orchestrate";
  // Act
  const result = entriesFor(ALLOWLIST, role);
  // Assert
  assert.deepEqual(result, ["cargo check", "cargo fmt --all", "cargo test", "git commit -m"]);
}); // entriesFor adds a role's own entries after the allow entries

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
  const result = decide(null, "orchestrate", command);
  // Assert
  assert.equal(result, false);
}); // decide refuses every command when the allowlist is unreadable

/**
 * Contract: the orchestrate role is admitted its own entries; every other role and no role are not.
 * Arrange: "cargo test" for the orchestrate role, the implement role, and no role; "cargo check" for no role.
 * Act:     decide for each.
 * Assert:  true, false, false, true.
 */
test("decide admits a role's entries to that role alone", () => {
  // Arrange
  const cases: Array<[string | null, string]> = [
    ["orchestrate", "cargo test -p domain"],
    ["implement", "cargo test -p domain"],
    [null, "cargo test -p domain"],
    [null, "cargo check"],
  ];
  // Act
  const results = cases.map(([role, command]) => decide(ALLOWLIST, role, command));
  // Assert
  assert.deepEqual(results, [true, false, false, true]);
}); // decide admits a role's entries to that role alone

/**
 * Contract: the composition rule applies to the orchestrate role's entries too.
 * Arrange: a commit chained to another command, for the orchestrate role.
 * Act:     decide.
 * Assert:  false.
 */
test("decide applies the composition rule to every role", () => {
  // Arrange
  const command = "git commit -m done && git push";
  // Act
  const result = decide(ALLOWLIST, "orchestrate", command);
  // Assert
  assert.equal(result, false);
}); // decide applies the composition rule to every role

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
