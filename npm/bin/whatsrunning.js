#!/usr/bin/env node
"use strict";

/*
 * npm launcher for whatsrunning.
 *
 * whatsrunning's engine is Python (packet capture needs raw sockets + libpcap,
 * which Node can't do cleanly). This launcher makes `npx whatsrunning` work
 * anyway: it finds Python 3, sets up a private virtual environment on first
 * run, installs the bundled engine wheel into it, then runs the real CLI and
 * passes your arguments straight through.
 *
 * Requires: Python 3.9+ on PATH. macOS / Linux only (Windows needs Npcap).
 */

const { spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

function log(msg) {
  process.stderr.write(`[whatsrunning] ${msg}\n`);
}

function findPython() {
  for (const cand of ["python3", "python"]) {
    const r = spawnSync(cand, ["-c", "import sys;print('%d.%d'%sys.version_info[:2])"],
                        { encoding: "utf8" });
    if (r.status === 0 && r.stdout) {
      const [maj, min] = r.stdout.trim().split(".").map(Number);
      if (maj === 3 && min >= 9) return cand;
    }
  }
  return null;
}

function venvPython(venvDir) {
  return process.platform === "win32"
    ? path.join(venvDir, "Scripts", "python.exe")
    : path.join(venvDir, "bin", "python");
}

function bundledWheel() {
  const vendor = path.join(__dirname, "..", "vendor");
  let whls = [];
  try {
    whls = fs.readdirSync(vendor).filter((f) => f.endsWith(".whl"));
  } catch (e) {
    return null;
  }
  if (!whls.length) return null;
  whls.sort();
  return path.join(vendor, whls[whls.length - 1]);
}

function ensureEngine(py) {
  const cacheRoot = process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");
  const venvDir = path.join(cacheRoot, "whatsrunning", "venv");
  const vpy = venvPython(venvDir);
  const wheel = bundledWheel();
  if (!wheel) {
    log("internal error: bundled engine wheel is missing.");
    process.exit(1);
  }
  const marker = path.join(venvDir, ".installed");
  const want = path.basename(wheel);
  const upToDate = fs.existsSync(vpy) && fs.existsSync(marker) &&
    fs.readFileSync(marker, "utf8").trim() === want;

  if (!upToDate) {
    log("first run: setting up the Python engine (one time, needs internet)...");
    fs.mkdirSync(path.dirname(venvDir), { recursive: true });
    let r = spawnSync(py, ["-m", "venv", venvDir], { stdio: "inherit" });
    if (r.status !== 0) {
      log("could not create a Python virtual environment.");
      log("make sure the venv module is available (Debian/Ubuntu: sudo apt install python3-venv).");
      process.exit(1);
    }
    spawnSync(vpy, ["-m", "pip", "install", "--quiet", "--upgrade", "pip"], { stdio: "inherit" });
    r = spawnSync(vpy, ["-m", "pip", "install", "--quiet", wheel], { stdio: "inherit" });
    if (r.status !== 0) {
      log("could not install the engine.");
      process.exit(1);
    }
    fs.writeFileSync(marker, want);
    log("setup complete.");
  }
  return vpy;
}

function main() {
  if (process.platform === "win32") {
    log("Windows is not supported yet (packet capture needs Npcap).");
    process.exit(1);
  }
  const py = findPython();
  if (!py) {
    log("needs Python 3.9+ on your PATH.");
    log("  macOS:          brew install python");
    log("  Debian/Ubuntu:  sudo apt install python3 python3-venv");
    process.exit(1);
  }
  const vpy = ensureEngine(py);
  const args = process.argv.slice(2);
  const r = spawnSync(vpy, ["-m", "whatsrunning", ...args], { stdio: "inherit" });
  process.exit(r.status === null ? 1 : r.status);
}

main();
