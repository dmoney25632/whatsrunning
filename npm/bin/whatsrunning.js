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
 * Works on macOS, Linux and Windows 11. Requires Python 3.9+ on PATH. On
 * Windows, packet capture additionally needs Npcap (https://npcap.com).
 */

const { spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const isWin = process.platform === "win32";
// Commands that capture packets — they need admin/root, and Npcap on Windows.
const CAPTURE_CMDS = new Set(["spoof", "discover"]);

function log(msg) {
  process.stderr.write(`[whatsrunning] ${msg}\n`);
}

// Candidate Python launchers, each as an argv prefix. On Windows the `py`
// launcher and the real python come before the Microsoft Store `python.exe`
// alias stub (which just opens the Store); we detect a working one by actually
// running it and checking the version prints.
function pythonCandidates() {
  if (isWin) return [["py", "-3"], ["python"], ["python3"]];
  return [["python3"], ["python"]];
}

function findPython() {
  for (const prefix of pythonCandidates()) {
    const r = spawnSync(prefix[0], [...prefix.slice(1),
      "-c", "import sys;print('%d.%d' % sys.version_info[:2])"],
      { encoding: "utf8" });
    if (r.status === 0 && r.stdout) {
      const [maj, min] = r.stdout.trim().split(".").map(Number);
      if (maj === 3 && min >= 9) return prefix;
    }
  }
  return null;
}

function venvDir() {
  if (isWin) {
    const base = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    return path.join(base, "whatsrunning", "venv");
  }
  const cacheRoot = process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");
  return path.join(cacheRoot, "whatsrunning", "venv");
}

function venvPython(dir) {
  return isWin
    ? path.join(dir, "Scripts", "python.exe")
    : path.join(dir, "bin", "python");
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

function ensureEngine(pyPrefix) {
  const dir = venvDir();
  const vpy = venvPython(dir);
  const wheel = bundledWheel();
  if (!wheel) {
    log("internal error: bundled engine wheel is missing.");
    process.exit(1);
  }
  const marker = path.join(dir, ".installed");
  const want = path.basename(wheel);
  const upToDate = fs.existsSync(vpy) && fs.existsSync(marker) &&
    fs.readFileSync(marker, "utf8").trim() === want;

  if (!upToDate) {
    log("first run: setting up the Python engine (one time, needs internet)...");
    fs.mkdirSync(path.dirname(dir), { recursive: true });
    let r = spawnSync(pyPrefix[0], [...pyPrefix.slice(1), "-m", "venv", dir],
                      { stdio: "inherit" });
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

function npcapInstalled() {
  const root = process.env.SystemRoot || "C:\\Windows";
  return fs.existsSync(path.join(root, "System32", "Npcap", "wpcap.dll")) ||
    fs.existsSync(path.join(root, "System32", "wpcap.dll"));
}

function isElevated() {
  if (isWin) {
    // `net session` succeeds only from an elevated prompt.
    const r = spawnSync("net", ["session"], { stdio: "ignore" });
    return r.status === 0;
  }
  return typeof process.getuid === "function" && process.getuid() === 0;
}

function adminHint() {
  if (isWin) {
    return "This needs Administrator rights. Open Terminal as Administrator, then run: npx whatsrunning spoof";
  }
  return "This needs root. Re-run with: sudo npx whatsrunning spoof";
}

function main() {
  const py = findPython();
  if (!py) {
    log("needs Python 3.9+ on your PATH.");
    log("  macOS:          brew install python");
    log("  Debian/Ubuntu:  sudo apt install python3 python3-venv");
    log("  Windows:        install Python 3 from https://python.org (tick 'Add to PATH')");
    process.exit(1);
  }

  const args = process.argv.slice(2);
  const cmd = args.find((a) => !a.startsWith("-"));

  if (CAPTURE_CMDS.has(cmd)) {
    if (isWin && !npcapInstalled()) {
      log("packet capture on Windows needs Npcap.");
      log("install it from https://npcap.com (default options are fine; you do NOT");
      log("need 'WinPcap API-compatible mode' or 'Support raw 802.11 traffic').");
      process.exit(1);
    }
    if (!isElevated()) {
      log(adminHint());
      process.exit(1);
    }
  }

  const vpy = ensureEngine(py);
  const r = spawnSync(vpy, ["-m", "whatsrunning", ...args], { stdio: "inherit" });
  process.exit(r.status === null ? 1 : r.status);
}

main();
