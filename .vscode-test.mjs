import { defineConfig } from '@vscode/test-cli';
import { existsSync, statSync } from 'node:fs';

const vscodeExecutablePath = process.env.VSCODE_EXECUTABLE_PATH;

if (vscodeExecutablePath && (!existsSync(vscodeExecutablePath) || !statSync(vscodeExecutablePath).isFile())) {
	throw new Error(`VSCODE_EXECUTABLE_PATH must point to a VS Code executable file. Received: ${vscodeExecutablePath}`);
}

export default defineConfig({
	files: 'out/test/**/*.test.js',
	// test-cli forwards this to @vscode/test-electron's vscodeExecutablePath option.
	// With no environment value, test-cli retains its normal download-based behavior.
	...(vscodeExecutablePath ? { useInstallation: { fromPath: vscodeExecutablePath } } : {}),
});
