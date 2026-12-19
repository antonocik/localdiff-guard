import type { Rule } from './types.js';

const TEST_GLOBS = [
  '**/*.test.*',
  '**/*.spec.*',
  '**/test/**',
  '**/tests/**',
  '**/__tests__/**',
  '**/fixtures/**',
  '**/*.stories.*',
];

/** True when the value is a single string literal without interpolation. */
function isStaticLiteral(value: string): boolean {
  const literal = /^(['"`])([\s\S]*)\1$/.exec(value);
  if (!literal) return false;
  return !literal[2]!.includes('${');
}

export const securityRules: Rule[] = [
  {
    id: 'security/eval',
    title: 'Dynamic code execution',
    severity: 'high',
    category: 'security',
    fix: 'Replace eval with an explicit parser or a lookup table of allowed operations.',
    matchLine(line) {
      if (!/\beval\s*\(/.test(line)) return null;
      return { message: 'eval() executes attacker-controlled strings as code.' };
    },
  },
  {
    id: 'security/new-function',
    title: 'Function constructed from a string',
    severity: 'high',
    category: 'security',
    fix: 'Avoid new Function(); use a real function or a sandboxed interpreter.',
    matchLine(line) {
      if (!/new\s+Function\s*\(/.test(line)) return null;
      return { message: 'new Function() is an eval() in disguise and breaks CSP.' };
    },
  },
  {
    id: 'security/inner-html',
    title: 'HTML sink assigned a dynamic value',
    severity: 'medium',
    category: 'security',
    fix: 'Use textContent, or sanitize the value with a vetted sanitizer before assigning HTML.',
    matchLine(line) {
      const assignment = /\.(?:innerHTML|outerHTML)\s*=\s*(.*)$/.exec(line);
      if (!assignment) return null;
      const rightHandSide = assignment[1]!.trim().replace(/;$/, '').trim();
      if (isStaticLiteral(rightHandSide)) return null;
      return { message: 'Assigning dynamic values to innerHTML/outerHTML enables DOM XSS.' };
    },
  },
  {
    id: 'security/react-dangerous-html',
    title: 'dangerouslySetInnerHTML',
    severity: 'high',
    category: 'security',
    fix: 'Render text instead, or sanitize with DOMPurify before using dangerouslySetInnerHTML.',
    matchLine(line) {
      if (!/dangerouslySetInnerHTML/.test(line)) return null;
      return { message: 'dangerouslySetInnerHTML bypasses React escaping and enables XSS.' };
    },
  },
  {
    id: 'security/shell-injection',
    title: 'Shell command built from interpolated input',
    severity: 'high',
    category: 'security',
    fix: 'Use execFile/spawn with an argument array, or quote with a vetted helper.',
    matchLine(line) {
      const call = /\b(?:exec|execSync|execFile|spawn)\s*\(/.exec(line);
      if (!call) return null;
      if (!/(?:\$\{|\+\s*\w|['"]\s*\+)/.test(line.slice(call.index))) return null;
      return { message: 'Command string interpolation in a shell call allows command injection.' };
    },
  },
  {
    id: 'security/child-process-shell-option',
    title: 'Child process with shell: true',
    severity: 'medium',
    category: 'security',
    fix: 'Drop shell: true and pass arguments as an array.',
    matchLine(line) {
      if (!/\bshell\s*:\s*true\b/.test(line)) return null;
      return { message: 'shell: true routes arguments through a shell and enables injection.' };
    },
  },
  {
    id: 'security/python-shell-true',
    title: 'subprocess with shell=True',
    severity: 'high',
    category: 'security',
    fix: 'Pass a list of arguments and leave shell=False.',
    matchLine(line) {
      if (!/subprocess\.\w+\s*\([^)]*shell\s*=\s*True/.test(line)) return null;
      return { message: 'subprocess(shell=True) interprets the command through a shell.' };
    },
  },
  {
    id: 'security/python-os-system',
    title: 'os.system call',
    severity: 'medium',
    category: 'security',
    fix: 'Use subprocess.run([...], check=True) instead of os.system.',
    matchLine(line) {
      if (!/\bos\.system\s*\(/.test(line)) return null;
      return { message: 'os.system runs a shell command and cannot separate arguments safely.' };
    },
  },
  {
    id: 'security/tls-verify-disabled',
    title: 'TLS certificate verification disabled',
    severity: 'critical',
    category: 'security',
    fix: 'Remove the override and trust the platform CA bundle; pin a CA if needed.',
    matchLine(line) {
      const disabled =
        /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|CURLOPT_SSL_VERIFYHOST\s*,\s*0|strictSSL\s*:\s*false|ssl\._create_unverified_context|curl\s+-[a-zA-Z]*k\b/i.test(
          line
        );
      if (!disabled) return null;
      return { message: 'Certificate verification is turned off, so TLS provides no authenticity.' };
    },
  },
  {
    id: 'security/sql-injection',
    title: 'SQL query built by string concatenation',
    severity: 'high',
    category: 'security',
    fix: 'Use parameterized queries or an ORM query builder.',
    matchLine(line) {
      if (!/\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b/i.test(line)) return null;
      const dynamic =
        /\$\{[^}]+\}|['"]\s*\+\s*\w|%\s*\(?\w|\.format\s*\(|\+\s*(?:req|request|input|params|args|body|query|user|id|name)\b/.test(
          line
        );
      if (!dynamic) return null;
      return { message: 'User input concatenated into SQL enables SQL injection.' };
    },
  },
  {
    id: 'security/unsafe-deserialization',
    title: 'Unsafe deserialization',
    severity: 'high',
    category: 'security',
    fix: 'Use a safe format (JSON) or a loader with an explicit allowlist of types.',
    matchLine(line) {
      if (!/\b(?:pickle\.loads?|marshal\.loads?|cPickle\.loads?|node-serialize|unserialize\s*\()/.test(line)) {
        return null;
      }
      return { message: 'Deserializing untrusted data can execute arbitrary code.' };
    },
  },
  {
    id: 'security/yaml-unsafe-load',
    title: 'yaml.load without a safe loader',
    severity: 'high',
    category: 'security',
    fix: 'Use yaml.safe_load() or pass Loader=yaml.SafeLoader.',
    matchLine(line) {
      const call = /yaml\.load\s*\(([^)]*)\)/.exec(line);
      if (!call) return null;
      if (/Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe|Base)Loader/.test(call[1]!)) return null;
      if (/safe_load/.test(line)) return null;
      return { message: 'yaml.load() can instantiate arbitrary Python objects; use safe_load().' };
    },
  },
  {
    id: 'security/weak-hash',
    title: 'MD5 or SHA-1 used for hashing',
    severity: 'medium',
    category: 'security',
    fix: 'Use SHA-256 or better; for passwords use bcrypt, scrypt or argon2.',
    matchLine(line) {
      if (
        !/(?:createHash|hashlib\.(?:md5|sha1)|MessageDigest\.getInstance|DigestUtils\.(?:md5|sha1Hex))\s*\(\s*['"](?:md5|sha1)['"]/i.test(
          line
        )
      ) {
        return null;
      }
      return { message: 'MD5/SHA-1 are broken for integrity and unsafe for password storage.' };
    },
  },
  {
    id: 'security/insecure-random-token',
    title: 'Math.random used for a security value',
    severity: 'medium',
    category: 'security',
    fix: 'Use crypto.randomUUID(), crypto.randomBytes() or crypto.getRandomValues().',
    matchLine(line) {
      if (!/Math\.random\s*\(/.test(line)) return null;
      if (!/(?:token|secret|key|password|passwd|nonce|otp|salt|session|csrf|state)\w*\s*[:=]/i.test(line)) {
        return null;
      }
      return { message: 'Math.random() is not cryptographically secure and is predictable.' };
    },
  },
  {
    id: 'security/world-writable-permissions',
    title: 'World-writable permissions',
    severity: 'medium',
    category: 'security',
    fix: 'Grant the minimum permission set, e.g. chmod 750 or 640.',
    matchLine(line) {
      if (!/chmod\s+(?:-\w+\s+)*0?777\b|\b0o?777\b/.test(line)) return null;
      return { message: 'chmod 777 lets any local user modify the file.' };
    },
  },
  {
    id: 'security/jwt-none-algorithm',
    title: 'JWT "none" algorithm',
    severity: 'critical',
    category: 'security',
    fix: 'Pin the accepted algorithms to a fixed allowlist (e.g. RS256) and reject "none".',
    matchLine(line) {
      if (!/["']alg["']\s*:\s*["']none["']|algorithms\s*=\s*\[?\s*["']none["']/i.test(line)) return null;
      return { message: 'Accepting alg "none" lets anyone forge tokens.' };
    },
  },
  {
    id: 'security/curl-pipe-shell',
    title: 'Remote script piped into a shell',
    severity: 'high',
    category: 'security',
    fix: 'Download, verify a checksum or signature, then execute.',
    matchLine(line) {
      if (!/\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b/.test(line)) return null;
      return { message: 'curl | sh executes whatever the server returns today.' };
    },
  },
  {
    id: 'security/cors-wildcard',
    title: 'Wildcard CORS origin',
    severity: 'low',
    category: 'security',
    fix: 'Reflect only allowlisted origins instead of "*".',
    matchLine(line) {
      if (!/(?:Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|origin\s*:\s*['"]\*['"])/i.test(line)) {
        return null;
      }
      return { message: 'A wildcard CORS origin exposes the API to any website.' };
    },
  },
  {
    id: 'file/env-file-committed',
    title: 'Environment file committed',
    severity: 'critical',
    category: 'secret',
    fix: 'Delete the file, rotate every value it held, and commit a .env.example instead.',
    matchFile(file) {
      const base = file.path.slice(file.path.lastIndexOf('/') + 1);
      if (!/^\.env(?:\.|$)/.test(base)) return null;
      if (/^\.env\.(?:example|sample|template|schema|dist)$/.test(base)) return null;
      return { message: `Environment file "${file.path}" is being added to the repository.` };
    },
  },
  {
    id: 'file/private-key-file',
    title: 'Key material file committed',
    severity: 'high',
    category: 'secret',
    fix: 'Remove the file and rotate the key pair. Store private keys outside the repository.',
    matchFile(file) {
      if (!/\.(?:pem|key|p12|pfx|jks|keystore)$/i.test(file.path)) return null;
      if (/(?:public|pub)\.(?:pem|key)$/i.test(file.path)) return null;
      if (/\.pub$/i.test(file.path)) return null;
      return { message: `Key material file "${file.path}" is being added to the repository.` };
    },
  },
  {
    id: 'file/terraform-state',
    title: 'Terraform state committed',
    severity: 'high',
    category: 'secret',
    fix: 'Keep state in a remote backend; state files contain plaintext secrets.',
    matchFile(file) {
      if (!/\.tfstate(?:\.backup)?$/i.test(file.path)) return null;
      return { message: `Terraform state "${file.path}" often contains plaintext credentials.` };
    },
  },
  {
    id: 'file/npmrc-auth-token',
    title: 'Registry auth token in .npmrc',
    severity: 'critical',
    category: 'secret',
    fix: 'Use an environment variable placeholder such as ${NPM_TOKEN} and rotate the token.',
    matchFile(file) {
      if (!/(^|\/)\.npmrc$/.test(file.path)) return null;
      const hit = file.addedLines.find((line) => /_authToken\s*=/.test(line.text));
      if (!hit) return null;
      return { message: 'A registry auth token is committed in .npmrc.' };
    },
  },
];

export const styleRules: Rule[] = [
  {
    id: 'style/debugger',
    title: 'Leftover debugger statement',
    severity: 'low',
    category: 'style',
    fix: 'Remove the statement before merging.',
    matchLine(line) {
      if (!/^\s*debugger\s*;?\s*$/.test(line)) return null;
      return { message: 'debugger pauses execution in the browser.' };
    },
  },
  {
    id: 'style/console-log',
    title: 'Debug logging left in',
    severity: 'info',
    category: 'style',
    fix: 'Remove it, or route through the project logger.',
    excludePaths: TEST_GLOBS,
    matchLine(line) {
      if (!/\bconsole\.(?:log|debug|trace)\s*\(/.test(line)) return null;
      return { message: 'Console logging left in production code.' };
    },
  },
  {
    id: 'style/python-print',
    title: 'print() left in',
    severity: 'info',
    category: 'style',
    fix: 'Use the logging module instead of print().',
    excludePaths: TEST_GLOBS,
    paths: ['**/*.py'],
    matchLine(line) {
      if (!/^\s*print\s*\(/.test(line)) return null;
      return { message: 'print() output bypasses the logging configuration.' };
    },
  },
  {
    id: 'style/bare-except',
    title: 'Bare except clause',
    severity: 'low',
    category: 'style',
    fix: 'Catch the specific exception types you expect.',
    paths: ['**/*.py'],
    matchLine(line) {
      if (!/^\s*except\s*:/.test(line)) return null;
      return { message: 'A bare except hides programming errors and swallows interrupts.' };
    },
  },
  {
    id: 'style/todo-comment',
    title: 'TODO/FIXME left in the diff',
    severity: 'info',
    category: 'style',
    fix: 'Track the work in an issue, or resolve it before merging.',
    matchLine(line) {
      if (!/(?:\/\/|#|\/\*|<!--)\s*(?:TODO|FIXME|HACK|XXX)\b/.test(line)) return null;
      return { message: 'An unresolved TODO/FIXME marker was added.' };
    },
  },
  {
    id: 'style/lint-disable',
    title: 'Linter or type checker suppressed',
    severity: 'info',
    category: 'style',
    fix: 'Fix the underlying issue, or narrow the suppression and explain why.',
    matchLine(line) {
      if (!/(?:eslint-disable(?:-next-line|-line)?(?:\s|$)|@ts-ignore|@ts-nocheck|#\s*type:\s*ignore|#\s*noqa(?:\s|$)|#\[allow\()/.test(line)) {
        return null;
      }
      return { message: 'A lint or type error is being suppressed for this line.' };
    },
  },
  {
    id: 'style/insecure-http',
    title: 'Plaintext HTTP URL',
    severity: 'low',
    category: 'security',
    fix: 'Use https:// so traffic is encrypted and authenticated.',
    matchLine(line) {
      const match = /http:\/\/([^\s'"`)<>]+)/.exec(line);
      if (!match) return null;
      const host = match[1]!.split('/')[0]!.split(':')[0]!.toLowerCase();
      if (
        host === 'localhost' ||
        host === '127.0.0.1' ||
        host === '0.0.0.0' ||
        host === '[::1]' ||
        host.endsWith('.local') ||
        host.endsWith('.test') ||
        host.endsWith('.invalid') ||
        host === 'schemas.xmlsoap.org' ||
        host === 'www.w3.org' ||
        host === 'ns.adobe.com' ||
        host === 'xmlns.jcp.org'
      ) {
        return null;
      }
      return { message: `Plaintext http:// request to ${host}.` };
    },
  },
  {
    id: 'style/git-no-verify',
    title: 'Git hooks bypassed',
    severity: 'low',
    category: 'style',
    fix: 'Fix the failing hook instead of bypassing it.',
    matchLine(line) {
      if (!/--no-verify\b/.test(line)) return null;
      return { message: '--no-verify skips pre-commit and commit-msg checks.' };
    },
  },
];

export const fileAndStyleRules: Rule[] = [...securityRules, ...styleRules];
