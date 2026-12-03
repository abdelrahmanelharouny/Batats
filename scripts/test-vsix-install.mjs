import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { downloadAndUnzipVSCode, resolveCliArgsFromVSCodeExecutablePath } from "@vscode/test-electron";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
const vsixPath = path.join(root, "BATATS.vsix");
const tempRoot = await mkdtemp(path.join(os.tmpdir(), "batats-vsix-install-"));
const userDataDir = path.join(tempRoot, "user-data");
const extensionsDir = path.join(tempRoot, "extensions");

try {
  const executable = process.env.VSCODE_EXECUTABLE_PATH ||
    await downloadAndUnzipVSCode({ version: "stable" });

  const [cliPath, ...cliBaseArgs] = resolveCliArgsFromVSCodeExecutablePath(executable, { reuseMachineInstall: true });
  const runCli = (args) => {
    const result = spawnSync(cliPath, [...cliBaseArgs, ...args], {
      cwd: root,
      encoding: "utf8",
      timeout: 120_000,
      windowsHide: true,
      env: { ...process.env, ELECTRON_DISABLE_GPU: "1" },
    });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, [
      "VS Code CLI command failed.",
      result.stdout,
      result.stderr,
    ].filter(Boolean).join("\n"));
    return result.stdout || "";
  };

  runCli([
    "--disable-gpu",
    "--user-data-dir", userDataDir,
    "--extensions-dir", extensionsDir,
    "--install-extension", vsixPath,
    "--force",
  ]);

  const installed = runCli([
    "--disable-gpu",
    "--user-data-dir", userDataDir,
    "--extensions-dir", extensionsDir,
    "--list-extensions",
    "--show-versions",
  ]);
  const expected = new RegExp("^" + manifest.publisher + "\\." + manifest.name + "@" + manifest.version + "$", "mi");
  assert.match(installed, expected, "The packaged VSIX must install into an isolated, clean VS Code profile at the package version.");

  console.log("VSIX installation smoke test passed: " + manifest.publisher + "." + manifest.name + "@" + manifest.version);
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
