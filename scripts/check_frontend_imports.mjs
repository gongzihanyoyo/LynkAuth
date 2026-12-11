#!/usr/bin/env node
/**
 * Catch helpers that are used but never imported (e.g. formatTime in
 * settings.js). Such a mistake throws a ReferenceError at render time, which
 * silently kills a whole view in the browser but never shows up in Python
 * tests.
 *
 * Usage: node scripts/check_frontend_imports.mjs [frontend/js]
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = process.argv[2] || "frontend/js";
const modules = ["ui.js", "api.js", "i18n/index.js"];
const shared = new Map();

function collectExports(file) {
  const source = readFileSync(join(root, file), "utf8");
  const names = [];
  for (const match of source.matchAll(/export (?:async )?function ([A-Za-z0-9_$]+)/g)) {
    names.push(match[1]);
  }
  for (const match of source.matchAll(/export const ([A-Za-z0-9_$]+)/g)) {
    names.push(match[1]);
  }
  return names;
}

for (const file of modules) shared.set(file, collectExports(file));
const allExports = [...new Set([...shared.values()].flat())];

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      if (entry !== "vendor") walk(full, out);
    } else if (entry.endsWith(".js")) {
      out.push(full);
    }
  }
  return out;
}

let problems = 0;
for (const full of walk(root)) {
  const rel = relative(root, full).replaceAll("\\", "/");
  if (modules.includes(rel)) continue; // module's own helpers are in scope
  const source = readFileSync(full, "utf8");
  const imported = new Set();
  for (const match of source.matchAll(/import\s*\{([^}]+)\}\s*from\s*"[^"]+"/g)) {
    for (const piece of match[1].split(",")) {
      const name = piece.trim().split(/\s+as\s+/).pop();
      if (name) imported.add(name);
    }
  }
  const used = allExports.filter((name) => new RegExp(`\\b${name}\\s*\\(`).test(source));
  const missing = [...new Set(used.filter((name) => !imported.has(name)))];
  if (missing.length) {
    problems += 1;
    console.log(`${rel}: missing import -> ${missing.join(", ")}`);
  }
}

if (problems) {
  console.log(`\n${problems} file(s) use helpers without importing them.`);
  process.exit(1);
}
console.log("frontend imports look complete");
