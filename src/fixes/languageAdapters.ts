import { spawn } from 'child_process';
import { mkdtemp, rm, writeFile } from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import * as ts from 'typescript';

export type FixLanguage = 'python' | 'javascript' | 'typescript' | 'java' | 'go';
export type FixPackId = 'python-sast' | 'javascript' | 'java' | 'go';

export interface FixLanguageProfile {
	language: FixLanguage;
	label: string;
	languageIds: readonly string[];
	extensions: readonly string[];
	packId: FixPackId;
	rulesFile: string;
}

export interface FixValidationOptions {
	pythonPath?: string;
	javaPath?: string;
	gofmtPath?: string;
	timeoutMs?: number;
}

export interface FixValidationResult {
	valid: boolean;
	language: FixLanguage | 'unknown';
	validator: string;
	message?: string;
}

export interface PythonSyntaxResult {
	valid: boolean;
	message?: string;
}

const DEFAULT_TIMEOUT_MS = 20_000;
const MAX_OUTPUT_CHARACTERS = 8_000;
const MAX_VALIDATION_SOURCE_BYTES = 2 * 1024 * 1024;

export const FIX_LANGUAGE_PROFILES: readonly FixLanguageProfile[] = [
	{ language: 'python', label: 'Python', languageIds: ['python'], extensions: ['.py'], packId: 'python-sast', rulesFile: 'python-security.yml' },
	{ language: 'javascript', label: 'JavaScript', languageIds: ['javascript', 'javascriptreact'], extensions: ['.js', '.jsx', '.mjs', '.cjs'], packId: 'javascript', rulesFile: 'javascript-security.yml' },
	{ language: 'typescript', label: 'TypeScript', languageIds: ['typescript', 'typescriptreact'], extensions: ['.ts', '.tsx', '.mts', '.cts'], packId: 'javascript', rulesFile: 'javascript-security.yml' },
	{ language: 'java', label: 'Java', languageIds: ['java'], extensions: ['.java'], packId: 'java', rulesFile: 'java-security.yml' },
	{ language: 'go', label: 'Go', languageIds: ['go'], extensions: ['.go'], packId: 'go', rulesFile: 'go-security.yml' },
];

/** Returns true only when the selected finding belongs to a language pack with a local syntax validator. */
export function canGenerateSecureFix(
	languageId: string,
	fileName: string,
	packId?: string,
	sensitive = false,
): boolean {
	if (sensitive) { return false; }
	const profile = resolveFixLanguage(languageId, fileName);
	return Boolean(profile && (!packId || packId === profile.packId));
}

export function resolveFixLanguage(languageId: string, fileName: string): FixLanguageProfile | undefined {
	const normalizedLanguageId = languageId.toLowerCase();
	const extension = path.extname(fileName).toLowerCase();
	const byLanguageId = FIX_LANGUAGE_PROFILES.find((profile) => profile.languageIds.includes(normalizedLanguageId));
	const byExtension = FIX_LANGUAGE_PROFILES.find((profile) => profile.extensions.includes(extension));
	// A contradictory editor language and file extension is ambiguous, so never generate or apply a patch.
	if (byLanguageId && byExtension && byLanguageId.language !== byExtension.language) { return undefined; }
	return byExtension ?? byLanguageId;
}

interface ProcessResult {
	code: number | null;
	stdout: string;
	stderr: string;
}

function appendOutput(current: string, chunk: Buffer | string): string {
	return (current + String(chunk)).slice(-MAX_OUTPUT_CHARACTERS);
}

/** Runs only a fixed parser/compiler command. No shell is involved and generated workspace code is never executed. */
function runFixedProcess(executable: string, args: string[], input: string | undefined, timeoutMs: number): Promise<ProcessResult> {
	return new Promise((resolve, reject) => {
		const child = spawn(executable, args, {
			shell: false,
			windowsHide: true,
			stdio: ['pipe', 'pipe', 'pipe'],
		});
		let stdout = '';
		let stderr = '';
		let settled = false;
		let timer: NodeJS.Timeout | undefined;
		const finish = (callback: () => void) => {
			if (settled) { return; }
			settled = true;
			if (timer) { clearTimeout(timer); }
			callback();
		};
		timer = setTimeout(() => {
			child.kill();
			finish(() => reject(new Error(executable + ' validation timed out after ' + timeoutMs + ' ms.')));
		}, Math.max(1000, timeoutMs));
		child.stdout?.on('data', (chunk: Buffer | string) => { stdout = appendOutput(stdout, chunk); });
		child.stderr?.on('data', (chunk: Buffer | string) => { stderr = appendOutput(stderr, chunk); });
		child.once('error', (error) => finish(() => reject(new Error('Could not start ' + executable + ' validation: ' + error.message))));
		child.once('close', (code) => finish(() => resolve({ code, stdout, stderr })));
		try { child.stdin?.end(input, 'utf8'); }
		catch { /* A fast parser exit is reported through its close code. */ }
	});
}

async function withTemporaryDirectory<T>(action: (directory: string) => Promise<T>): Promise<T> {
	const directory = await mkdtemp(path.join(os.tmpdir(), 'batats-fix-validation-'));
	try {
		return await action(directory);
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
}

function failed(language: FixLanguage, validator: string, error: unknown): FixValidationResult {
	return {
		valid: false,
		language,
		validator,
		message: error instanceof Error ? error.message : String(error),
	};
}

export function validateTypeScriptSyntax(source: string, fileName: string, language: 'javascript' | 'typescript'): FixValidationResult {
	const extension = path.extname(fileName).toLowerCase();
	const isJsx = extension === '.jsx' || extension === '.tsx';
	const scriptKind = language === 'typescript'
		? (isJsx ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
		: (isJsx ? ts.ScriptKind.JSX : ts.ScriptKind.JS);
	const sourceFile = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, scriptKind);
	const diagnostics = (sourceFile as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? [];
	if (diagnostics.length === 0) {
		return { valid: true, language, validator: 'TypeScript compiler parser (syntax-only)' };
	}
	const diagnostic = diagnostics[0];
	const position = sourceFile.getLineAndCharacterOfPosition(diagnostic.start ?? 0);
	const detail = ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n');
	return {
		valid: false,
		language,
		validator: 'TypeScript compiler parser (syntax-only)',
		message: 'Line ' + (position.line + 1) + ', column ' + (position.character + 1) + ': ' + detail,
	};
}

/** Uses Python's isolated AST parser. The submitted source is read from stdin and never imported or executed. */
export async function validatePythonSyntax(source: string, executable = 'python', timeoutMs = DEFAULT_TIMEOUT_MS): Promise<PythonSyntaxResult> {
	try {
		const result = await runFixedProcess(executable, ['-I', '-c', 'import ast,sys; ast.parse(sys.stdin.read())'], source, timeoutMs);
		return {
			valid: result.code === 0,
			...(result.code === 0 ? {} : { message: result.stderr.trim() || 'Python parser exited with code ' + (result.code ?? 'unknown') + '.' }),
		};
	} catch (error) {
		return { valid: false, message: error instanceof Error ? error.message : String(error) };
	}
}

const JAVA_SYNTAX_VALIDATOR = [
	'import java.util.Arrays;',
	'import java.util.Locale;',
	'import javax.tools.Diagnostic;',
	'import javax.tools.DiagnosticCollector;',
	'import javax.tools.JavaCompiler;',
	'import javax.tools.JavaFileObject;',
	'import javax.tools.StandardJavaFileManager;',
	'import javax.tools.ToolProvider;',
	'import com.sun.source.util.JavacTask;',
	'',
	'public class BatatsJavaSyntaxValidator {',
	'  public static void main(String[] args) throws Exception {',
	'    if (args.length != 1) { System.err.println("Expected one Java source file."); System.exit(2); }',
	'    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();',
	'    if (compiler == null) { System.err.println("A JDK with the Java compiler is required; a JRE is not sufficient."); System.exit(2); }',
	'    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();',
	'    try (StandardJavaFileManager manager = compiler.getStandardFileManager(diagnostics, Locale.ROOT, null)) {',
	'      Iterable<? extends JavaFileObject> units = manager.getJavaFileObjects(args[0]);',
	'      JavacTask task = (JavacTask) compiler.getTask(null, manager, diagnostics, Arrays.asList("-proc:none"), null, units);',
	'      task.parse();',
	'    }',
	'    boolean invalid = false;',
	'    for (Diagnostic<? extends JavaFileObject> diagnostic : diagnostics.getDiagnostics()) {',
	'      if (diagnostic.getKind() == Diagnostic.Kind.ERROR) {',
	'        invalid = true;',
	'        System.err.println("Line " + diagnostic.getLineNumber() + ", column " + diagnostic.getColumnNumber() + ": " + diagnostic.getMessage(Locale.ROOT));',
	'      }',
	'    }',
	'    if (invalid) { System.exit(1); }',
	'  }',
	'}',
].join('\n');

/** Invokes the JDK compiler front-end in parse-only mode: no annotation processing, attribution or generated classes. */
export async function validateJavaSyntax(source: string, javaExecutable = 'java', timeoutMs = DEFAULT_TIMEOUT_MS): Promise<FixValidationResult> {
	const validator = 'JDK compiler front-end (parse-only; no annotation processing or type analysis)';
	try {
		return await withTemporaryDirectory(async (directory) => {
			const helperPath = path.join(directory, 'BatatsJavaSyntaxValidator.java');
			const candidatePath = path.join(directory, 'Candidate.java');
			await writeFile(helperPath, JAVA_SYNTAX_VALIDATOR, { encoding: 'utf8', mode: 0o600 });
			await writeFile(candidatePath, source, { encoding: 'utf8', mode: 0o600 });
			const result = await runFixedProcess(javaExecutable, ['--source', '11', helperPath, candidatePath], undefined, timeoutMs);
			return {
				valid: result.code === 0,
				language: 'java',
				validator,
				...(result.code === 0 ? {} : { message: (result.stderr || result.stdout).trim() || 'Java parser exited with code ' + (result.code ?? 'unknown') + '.' }),
			};
		});
	} catch (error) {
		return failed('java', validator, error);
	}
}

/** gofmt parses a temporary candidate and writes formatted output only to a bounded capture stream; it never formats workspace files. */
export async function validateGoSyntax(source: string, gofmtExecutable = 'gofmt', timeoutMs = DEFAULT_TIMEOUT_MS): Promise<FixValidationResult> {
	const validator = 'gofmt parser (syntax-only)';
	try {
		return await withTemporaryDirectory(async (directory) => {
			const candidatePath = path.join(directory, 'candidate.go');
			await writeFile(candidatePath, source, { encoding: 'utf8', mode: 0o600 });
			const result = await runFixedProcess(gofmtExecutable, ['-e', candidatePath], undefined, timeoutMs);
			return {
				valid: result.code === 0,
				language: 'go',
				validator,
				...(result.code === 0 ? {} : { message: [result.stderr.trim(), result.stdout.trim(), 'gofmt exited with code ' + (result.code ?? 'unknown') + '.'].filter(Boolean).join(' ') }),
			};
		});
	} catch (error) {
		return failed('go', validator, error);
	}
}

export async function validateFixSource(
	languageId: string,
	fileName: string,
	source: string,
	options: FixValidationOptions = {},
): Promise<FixValidationResult> {
	const profile = resolveFixLanguage(languageId, fileName);
	if (!profile) {
		return { valid: false, language: 'unknown', validator: 'none', message: 'No language-specific fix validator is registered for this file. The patch was not applied.' };
	}
	if (Buffer.byteLength(source, 'utf8') > MAX_VALIDATION_SOURCE_BYTES) {
		const profile = resolveFixLanguage(languageId, fileName);
		return { valid: false, language: profile?.language ?? 'unknown', validator: 'source size guard', message: 'The complete proposed file exceeds the 2 MiB local syntax-validation limit. Narrow the patch or reduce the file size; no change was applied.' };
	}
	const timeoutMs = Math.max(1000, Math.min(30_000, options.timeoutMs ?? DEFAULT_TIMEOUT_MS));
	switch (profile.language) {
		case 'python': {
			const result = await validatePythonSyntax(source, options.pythonPath ?? 'python', timeoutMs);
			return { valid: result.valid, language: 'python', validator: 'isolated Python AST parser', ...(result.message ? { message: result.message } : {}) };
		}
		case 'javascript':
		case 'typescript':
			return validateTypeScriptSyntax(source, fileName, profile.language);
		case 'java':
			return validateJavaSyntax(source, options.javaPath ?? 'java', timeoutMs);
		case 'go':
			return validateGoSyntax(source, options.gofmtPath ?? 'gofmt', timeoutMs);
	}
}
