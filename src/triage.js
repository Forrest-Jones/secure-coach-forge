// Pure triage logic: no Forge imports, so it runs in Node tests.
export const CLASSES = {
  sqli: { name: 'SQL injection', owasp: 'A03:2021 Injection', cwe: 'CWE-89',
    words: ['sql injection', 'sqli', "' or 1=1", 'union select', 'sqlmap', 'raw query', 'string concatenation in query'],
    checklist: ['Use parameterized queries or the ORM\'s bound parameters everywhere this input reaches SQL', 'Remove string-built SQL in the affected code path', 'Add a regression test that sends a quote character and expects no SQL error', 'Run the DB account with least privilege', 'Check logs for earlier exploitation'],
    labs: [['PortSwigger: SQL injection (all apprentice labs)', 'https://portswigger.net/web-security/sql-injection'], ['picoCTF practice: Web Exploitation', 'https://play.picoctf.org/practice']] },
  xss: { name: 'Cross-site scripting', owasp: 'A03:2021 Injection', cwe: 'CWE-79',
    words: ['xss', 'cross-site scripting', '<script', 'onerror=', 'innerhtml', 'dangerouslysetinnerhtml', 'unescaped'],
    checklist: ['Encode output for its context (HTML, attribute, JS, URL)', 'Replace innerHTML / dangerouslySetInnerHTML with safe text APIs or a sanitizer', 'Add a Content-Security-Policy that blocks inline script', 'Add a test that renders <script> and expects it as text', 'Set HttpOnly on session cookies'],
    labs: [['PortSwigger: Cross-site scripting', 'https://portswigger.net/web-security/cross-site-scripting'], ['OWASP Juice Shop (run locally)', 'https://owasp.org/www-project-juice-shop/']] },
  auth: { name: 'Broken authentication / session', owasp: 'A07:2021 Identification and Authentication Failures', cwe: 'CWE-287',
    words: ['login bypass', 'brute force', 'session fixation', 'jwt', 'password reset', 'no rate limit', 'weak password', 'mfa', '2fa bypass', 'token never expires'],
    checklist: ['Rate-limit and lock out repeated login and reset attempts', 'Verify JWT signature and algorithm server-side, reject alg=none', 'Rotate session IDs on login and expire tokens', 'Make reset tokens single-use and short-lived', 'Offer MFA'],
    labs: [['PortSwigger: Authentication', 'https://portswigger.net/web-security/authentication'], ['PortSwigger: JWT attacks', 'https://portswigger.net/web-security/jwt']] },
  'access-control': { name: 'Broken access control / IDOR', owasp: 'A01:2021 Broken Access Control', cwe: 'CWE-639',
    words: ['idor', 'access control', 'other user\'s', 'another user', 'privilege escalation', 'unauthorized access', 'can see other', 'missing authorization', 'admin endpoint'],
    checklist: ['Check ownership/role on the server for every object ID', 'Deny by default; add an authorization middleware test per route', 'Use unguessable IDs as defense in depth, not as the fix', 'Log and alert on authorization failures'],
    labs: [['PortSwigger: Access control', 'https://portswigger.net/web-security/access-control']] },
  secrets: { name: 'Exposed secret', owasp: 'A02:2021 Cryptographic Failures', cwe: 'CWE-798',
    words: ['api key', 'hardcoded', 'secret in repo', 'leaked token', 'aws_access_key', 'password in code', '.env committed', 'private key'],
    checklist: ['Revoke and rotate the exposed credential now', 'Remove it from the code and the git history', 'Move secrets to a vault / environment config', 'Add secret scanning to CI', 'Check provider logs for misuse'],
    labs: [['OverTheWire: Bandit (Linux and secrets hygiene)', 'https://overthewire.org/wargames/bandit/']] },
  crypto: { name: 'Weak cryptography', owasp: 'A02:2021 Cryptographic Failures', cwe: 'CWE-327',
    words: ['md5', 'sha1', 'ecb', 'weak cipher', 'plaintext password', 'no tls', 'http only', 'self-signed'],
    checklist: ['Hash passwords with argon2id or bcrypt', 'Use TLS 1.2+ everywhere', 'Replace MD5/SHA-1/ECB with modern primitives', 'Use a vetted library, never custom crypto'],
    labs: [['picoCTF practice: Cryptography', 'https://play.picoctf.org/practice']] },
  ssrf: { name: 'Server-side request forgery', owasp: 'A10:2021 SSRF', cwe: 'CWE-918',
    words: ['ssrf', 'server-side request', '169.254.169.254', 'fetches any url', 'url parameter', 'webhook url'],
    checklist: ['Allow-list destination hosts and schemes', 'Block private and link-local ranges after DNS resolution', 'Disable redirects or re-check them', 'Use IMDSv2 on cloud hosts'],
    labs: [['PortSwigger: SSRF', 'https://portswigger.net/web-security/ssrf']] },
  deps: { name: 'Vulnerable dependency', owasp: 'A06:2021 Vulnerable and Outdated Components', cwe: 'CWE-1104',
    words: ['cve-', 'dependabot', 'outdated', 'vulnerable version', 'npm audit', 'snyk', 'log4j'],
    checklist: ['Upgrade to the fixed version from the advisory', 'Check whether the vulnerable function is reachable', 'Pin and lock versions', 'Turn on automated dependency alerts'],
    labs: [['OWASP Dependency-Check docs', 'https://owasp.org/www-project-dependency-check/']] },
  misconfig: { name: 'Security misconfiguration', owasp: 'A05:2021 Security Misconfiguration', cwe: 'CWE-16',
    words: ['debug mode', 'directory listing', 'default credentials', 'open bucket', 'public s3', 'cors *', 'stack trace', 'verbose error'],
    checklist: ['Turn off debug and verbose errors in production', 'Remove default accounts and change default passwords', 'Lock down bucket / storage policies', 'Set a strict CORS allow-list', 'Add config checks to CI'],
    labs: [['PortSwigger: Information disclosure', 'https://portswigger.net/web-security/information-disclosure']] },
};

const SEVERITY_WORDS = { high: ['production', 'customer data', 'pii', 'remote code', 'rce', 'admin', 'payment', 'unauthenticated', 'all users'], low: ['staging', 'test env', 'internal only', 'requires admin'] };

/** Flatten Atlassian Document Format (or a plain string) to text. */
export function adfToText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (Array.isArray(node)) return node.map(adfToText).join(' ');
  return [node.text || '', adfToText(node.content)].join(' ');
}

/** Classify issue text. Returns the best class with its evidence, or unknown. */
export function classify(summary, description, labels = []) {
  const text = [summary, adfToText(description), labels.join(' ')].join(' ').toLowerCase();
  let best = null;
  for (const [id, c] of Object.entries(CLASSES)) {
    const hits = c.words.filter((w) => text.includes(w));
    if (labels.map((l) => l.toLowerCase()).includes(id)) hits.push(`label:${id}`);
    if (hits.length && (!best || hits.length > best.evidence.length)) best = { id, evidence: hits };
  }
  const high = SEVERITY_WORDS.high.filter((w) => text.includes(w));
  const low = SEVERITY_WORDS.low.filter((w) => text.includes(w));
  const severityHint = high.length ? 'High' : low.length ? 'Low' : best ? 'Medium' : 'Unknown';
  if (!best) return { vulnClass: 'unknown', severityHint, evidence: [], note: 'No known vulnerability keywords found. Ask the reporter for steps to reproduce and the affected endpoint.' };
  const c = CLASSES[best.id];
  return { vulnClass: best.id, name: c.name, owasp: c.owasp, cwe: c.cwe, severityHint, severityEvidence: high.length ? high : low, evidence: best.evidence, note: 'Severity is a keyword hint, not a CVSS score. Confirm it with the team.' };
}

export function labsFor(vulnClass) {
  const c = CLASSES[vulnClass];
  if (!c) return { ok: false, reason: `Unknown class "${vulnClass}". Use one of: ${Object.keys(CLASSES).join(', ')}.` };
  return { ok: true, vulnClass, name: c.name, labs: c.labs.map(([title, url]) => ({ title, url })), note: 'Free, legal training environments. Practice only on these or on systems you own.' };
}

export function checklistFor(vulnClass) {
  const c = CLASSES[vulnClass];
  return c ? c.checklist : [];
}

/** The ADF comment body the checklist action posts. */
export function checklistComment(result) {
  const c = CLASSES[result.vulnClass];
  const para = (text, marks) => ({ type: 'paragraph', content: [{ type: 'text', text, ...(marks ? { marks } : {}) }] });
  const list = (items) => ({ type: 'bulletList', content: items.map((t) => ({ type: 'listItem', content: [para(t)] })) });
  return {
    type: 'doc', version: 1,
    content: [
      para(`Secure Coach: likely ${c.name} (${c.owasp}, ${c.cwe}). Severity hint: ${result.severityHint} (keyword-based, please confirm).`, [{ type: 'strong' }]),
      para('Fix checklist'),
      list(c.checklist),
      para('Practice the fix first (legal labs)'),
      list(c.labs.map(([t, u]) => `${t}: ${u}`)),
    ],
  };
}
