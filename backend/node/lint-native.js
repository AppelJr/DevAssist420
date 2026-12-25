"use strict";

// Repository-owned offline syntax and dependency-policy lint.
// Uses only Node.js built-ins; it never installs packages or accesses the network.
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const backendRoot = path.resolve(__dirname, "..");
const repositoryRoot = path.resolve(backendRoot, "..");
const failures = [];
const checked = [];

function walk(directory) {
  if (!fs.existsSync(directory)) return [];
  const entries = fs.readdirSync(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (entry.name === "node_modules" || entry.name === ".git") continue;
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...walk(full));
    else files.push(full);
  }
  return files;
}

const sourceFiles = walk(path.join(backendRoot, "node")).filter((file) => file.endsWith(".js"));
for (const file of sourceFiles) {
  const result = spawnSync(process.execPath, ["--check", file], { encoding: "utf8" });
  checked.push(path.relative(repositoryRoot, file));
  if (result.status !== 0) {
    failures.push({ file: path.relative(repositoryRoot, file), error: (result.stderr || result.stdout || "node --check failed").trim() });
  }
}

const manifestPath = path.join(backendRoot, "package.json");
const lockPath = path.join(backendRoot, "package-lock.json");
for (const manifest of [manifestPath, lockPath]) {
  const parsed = JSON.parse(fs.readFileSync(manifest, "utf8"));
  const serialized = JSON.stringify(parsed).toLowerCase();
  for (const forbidden of ["jest", "testing-library", "jest-dom", "@types/jest", "react", "react-dom", "react-scripts"]) {
    if (serialized.includes(forbidden)) failures.push({ file: path.relative(repositoryRoot, manifest), error: "forbidden dependency token: " + forbidden });
  }
}

const workflows = path.join(repositoryRoot, ".github", "workflows");
for (const file of walk(workflows).filter((item) => /\.(yml|yaml)$/i.test(item))) {
  const content = fs.readFileSync(file, "utf8");
  if (/^\s*(?:-\s*)?uses\s*:/m.test(content)) failures.push({ file: path.relative(repositoryRoot, file), error: "third-party workflow action reference is prohibited" });
}

const report = {
  status: failures.length === 0 ? "PASS" : "FAIL",
  mode: "offline-native-node",
  syntax_files_checked: checked.length,
  failures,
};
process.stdout.write(JSON.stringify(report, null, 2) + "\n");
process.exitCode = failures.length === 0 ? 0 : 1;
