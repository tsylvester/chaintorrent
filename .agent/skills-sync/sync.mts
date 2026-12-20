// Copilot skill sync. Each `.github/skills/<name>/SKILL.md` holds the prompt
// `.cursor/commands/<Name>.prompt.md` whose lowercased name is <name>, under its own frontmatter,
// with each `../../` relative link deepened one level for the extra folder.
// Write: node .agent/skills-sync/sync.mts   (Node 22.18+)
// Check: node --test .agent/skills-sync/sync.test.mts

import { readFileSync, readdirSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const PROMPT_SUFFIX = ".prompt.md";

export function skillName(promptFile: string): string {
  return path.basename(promptFile, PROMPT_SUFFIX).toLowerCase();
}

export function deepenLinks(body: string): string {
  return body.replaceAll("](../../", "](../../../");
}

export function frontmatterOf(skill: string): string | null {
  const match = /^---\r?\n[\s\S]*?\r?\n---\r?\n/.exec(skill);
  return match === null ? null : match[0];
}

export function defaultFrontmatter(promptFile: string): string {
  const name = skillName(promptFile);
  const description = path.basename(promptFile, PROMPT_SUFFIX);
  return `---\nname: ${name}\ndescription: ${description}\ndisable-model-invocation: true\n---\n`;
}

export function renderSkill(prompt: string, frontmatter: string): string {
  return frontmatter + deepenLinks(prompt);
}

export interface Pair {
  prompt: string;
  skill: string;
}

export function pairs(root: string): Pair[] {
  const commands = path.join(root, ".cursor", "commands");
  return readdirSync(commands)
    .filter((file) => file.endsWith(PROMPT_SUFFIX))
    .sort()
    .map((file) => ({
      prompt: path.join(commands, file),
      skill: path.join(root, ".github", "skills", skillName(file), "SKILL.md"),
    }));
}

export function expected(pair: Pair): string {
  const prompt = readFileSync(pair.prompt, "utf8");
  const current = existsSync(pair.skill) ? readFileSync(pair.skill, "utf8") : "";
  const frontmatter = frontmatterOf(current) ?? defaultFrontmatter(pair.prompt);
  return renderSkill(prompt, frontmatter);
}

export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const pair of pairs(repoRoot)) {
    const text = expected(pair);
    mkdirSync(path.dirname(pair.skill), { recursive: true });
    writeFileSync(pair.skill, text);
  }
}
