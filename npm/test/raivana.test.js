"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const bin = path.join(__dirname, "..", "bin", "raivana.js");
const { version } = require("../package.json");

function runWithFakeUvx(args, exitCode) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "raivana-npm-"));
  const uvx = path.join(dir, "uvx");
  fs.writeFileSync(
    uvx,
    `#!/bin/sh\nprintf '%s\\n' "$@"\nexit ${exitCode}\n`,
    { mode: 0o755 },
  );
  return spawnSync(process.execPath, [bin, ...args], {
    encoding: "utf8",
    env: { ...process.env, PATH: dir },
  });
}

test("forwards args to the pinned PyPI version through uvx", {
  skip: process.platform === "win32",
}, () => {
  const result = runWithFakeUvx(["scan", "--format", "json"], 0);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.stdout.trim().split("\n"), [
    "--from",
    `raivana==${version}`,
    "raivana",
    "scan",
    "--format",
    "json",
  ]);
});

test("propagates the child exit code", {
  skip: process.platform === "win32",
}, () => {
  const result = runWithFakeUvx(["scan"], 3);
  assert.equal(result.status, 3);
});

test("fails with install guidance when no runner is on PATH", () => {
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), "raivana-npm-"));
  const result = spawnSync(process.execPath, [bin, "--help"], {
    encoding: "utf8",
    env: { ...process.env, PATH: empty },
  });
  assert.equal(result.status, 127);
  assert.match(result.stderr, /needs uv or pipx/);
});
