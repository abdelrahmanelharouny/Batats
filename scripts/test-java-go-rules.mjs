import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const executable = process.env.SEMGREP_BIN || 'semgrep';
const vulnerable = [
  ['java', 'examples/java/vulnerable/Vulnerable.java'],
  ['go', 'examples/go/vulnerable/vulnerable.go'],
];
const secure = [
  ['java', 'examples/java/secure/Secure.java'],
  ['go', 'examples/go/secure/secure.go'],
];
const expected = [
  'batats.java.unsafe-deserialization',
  'batats.java.sql-string-concatenation',
  'batats.java.xml-external-entity',
  'batats.go.command-injection-shell',
  'batats.go.sql-string-concatenation',
  'batats.go.tls-insecure-skip-verify',
  'batats.go.path-traversal-file-open',
  'batats.go.http-server-no-timeouts',
];

function scan(files) {
  const args = ['scan', '--config', 'rules/java-security.yml', '--config', 'rules/go-security.yml', '--json', '--quiet', ...files.map((entry) => entry[1])];
  const output = execFileSync(executable, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return JSON.parse(output).results.map((item) => item.check_id.replace(/^rules\./, ''));
}

const vulnerableResults = scan(vulnerable);
const secureResults = scan(secure);
const missing = expected.filter((rule) => !vulnerableResults.includes(rule));
if (missing.length) throw new Error('Java/Go vulnerable fixtures missed expected rules: ' + missing.join(', '));
if (secureResults.length) throw new Error('Java/Go secure fixtures produced findings: ' + secureResults.join(', '));
console.log('Java/Go regression passed: ' + vulnerableResults.length + ' vulnerable findings, 0 secure findings.');
