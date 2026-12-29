#!/usr/bin/env node
"use strict";

// Thin launcher for `npx raivana`. The tool itself is the Python package on
// PyPI; this shim runs the exact same version through uvx or pipx so the
// npm and PyPI releases can never drift apart.

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const { version } = require("../package.json");
const args = process.argv.slice(2);

function onPath(command) {
  const dirs = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
  const extensions =
    process.platform === "win32"
      ? (process.env.PATHEXT || ".EXE;.CMD;.BAT").split(";")
      : [""];
  return dirs.some((dir) =>
    extensions.some((ext) => {
      try {
        fs.accessSync(path.join(dir, command + ext), fs.constants.X_OK);
        return true;
      } catch {
        return false;
      }
    }),
  );
}

const runners = [
  {
    command: "uvx",
    argv: ["--from", `raivana==${version}`, "raivana", ...args],
  },
  {
    command: "pipx",
    argv: ["run", "--spec", `raivana==${version}`, "raivana", ...args],
  },
];

const runner = runners.find(({ command }) => onPath(command));

if (!runner) {
  console.error(
    [
      `raivana ${version} needs uv or pipx to run the Python package.`,
      "Install one of:",
      "  uv:   https://docs.astral.sh/uv/getting-started/installation/",
      "  pipx: https://pipx.pypa.io/stable/installation/",
      "Then re-run: npx raivana --help",
    ].join("\n"),
  );
  process.exit(127);
}

const result = spawnSync(runner.command, runner.argv, { stdio: "inherit" });

if (result.error) {
  console.error(`Failed to run ${runner.command}: ${result.error.message}`);
  process.exit(127);
}

if (result.signal) {
  process.kill(process.pid, result.signal);
} else {
  process.exit(result.status ?? 1);
}
