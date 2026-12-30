"use strict";

// Repository-owned offline syntax and dependency-policy lint.
// Uses only Node.js built-ins; it never installs packages or accesses the network.
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const backendRoot = path.resolve(__dirname, "..");
const repositoryRoot = path.basename(backendRoot) === "backend" ? path.resolve(backendRoot, "..") : backendRoot;
const failures = [];
const checked = [];

function walk(directory) {
  if (!fs.existsSync(directory)) return [];
  const entries = fs.readdirSync(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (["node_modules", ".git", ".venv", "venv", "__pycache__"].includes(entry.name)) continue;
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...walk(full));
    else files.push(full);
  }
  return files;
}

const allFiles = walk(repositoryRoot);
const sourceFiles = allFiles.filter((file) => /\.(?:js|cjs|mjs|ts|tsx|jsx|py)$/i.test(file));
for (const file of sourceFiles) {
  if (file === __filename) continue;
  const content = fs.readFileSync(file, "utf8");
  if (/\.(?:tsx|jsx)$/i.test(file)) failures.push({ file: path.relative(repositoryRoot, file), error: "React TSX/JSX source is prohibited" });
  if (/\b(?:from\s*|require\s*\()\s*["'](?:react|react-dom|react-scripts)(?:\/|["'])/i.test(content)) {
    failures.push({ file: path.relative(repositoryRoot, file), error: "React runtime import is prohibited" });
  }
  if (/\bjest\s*\.|\bexpect\s*\(/.test(content)) {
    failures.push({ file: path.relative(repositoryRoot, file), error: "Jest-style test API is prohibited; use node:test and node:assert" });
  }
  if (/\b(?:import\s+pytest|from\s+pytest\s+import|pytest\.(?:raises|fixture|mark|skip|fail))/.test(content)) {
    failures.push({ file: path.relative(repositoryRoot, file), error: "Third-party pytest API is prohibited; migrate to standard-library tests" });
  }
  if (file.startsWith(path.join(backendRoot, "node") + path.sep) && file.endsWith(".js")) {
    const result = spawnSync(process.execPath, ["--check", file], { encoding: "utf8" });
    checked.push(path.relative(repositoryRoot, file));
    if (result.status !== 0) failures.push({ file: path.relative(repositoryRoot, file), error: (result.stderr || result.stdout || "node --check failed").trim() });
  }
}

const manifests = allFiles.filter((file) => /(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/i.test(file));
for (const manifest of manifests) {
  const content = fs.readFileSync(manifest, "utf8").toLowerCase();
  for (const forbidden of ["jest", "testing-library", "jest-dom", "@types/jest", "react", "react-dom", "react-scripts"]) {
    if (content.includes(forbidden)) failures.push({ file: path.relative(repositoryRoot, manifest), error: "forbidden dependency token: " + forbidden });
  }
}

const pythonManifests = allFiles.filter((file) =>
  /(?:^|\/)(?:requirements[^/]*\.txt|pyproject\.toml|setup\.cfg|tox\.ini|pytest\.ini)$/i.test(file) &&
  !file.includes(path.sep + "external" + path.sep)
);
for (const manifest of pythonManifests) {
  const content = fs.readFileSync(manifest, "utf8").toLowerCase();
  for (const forbidden of ["pytest", "pytest-asyncio", "flake8", "pylint", "ruff", "mypy", "pip-audit", "njsscan"]) {
    if (content.includes(forbidden)) failures.push({ file: path.relative(repositoryRoot, manifest), error: "forbidden third-party Python test/lint dependency: " + forbidden });
  }
}

const workflows = allFiles.filter((file) => file.includes(path.sep + ".github" + path.sep + "workflows" + path.sep) && /\.ya?ml$/i.test(file));
for (const file of workflows) {
  const content = fs.readFileSync(file, "utf8");
  if (/^\s*(?:-\s*)?uses\s*:/m.test(content)) failures.push({ file: path.relative(repositoryRoot, file), error: "third-party workflow action reference is prohibited" });
  if (/\b(?:npm\s+(?:ci|install)|pip\s+install|pip-audit|pytest|jest|flake8|pylint|ruff|mypy|njsscan)\b/i.test(content)) {
    failures.push({ file: path.relative(repositoryRoot, file), error: "third-party package installation or test/lint tool invocation is prohibited" });
  }
}

const report = {
  status: failures.length === 0 ? "PASS" : "FAIL",
  mode: "offline-native-node",
  syntax_files_checked: checked.length,
  manifests_checked: manifests.length + pythonManifests.length,
  workflows_checked: workflows.length,
  failures,
};
process.stdout.write(JSON.stringify(report, null, 2) + "\n");
process.exitCode = failures.length === 0 ? 0 : 1;
