import test from 'node:test';
import assert from 'node:assert/strict';
import { classify, labsFor, checklistComment, adfToText } from '../src/triage.js';

test('classifies SQL injection with evidence and high severity', () => {
  const r = classify('Login form vulnerable to SQL injection', { type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: "Entering ' or 1=1 -- logs in as admin on production" }] }] });
  assert.equal(r.vulnClass, 'sqli'); assert.equal(r.cwe, 'CWE-89'); assert.equal(r.severityHint, 'High');
  assert.ok(r.evidence.includes('sql injection'));
});
test('uses labels', () => { assert.equal(classify('Profile page bug', null, ['xss']).vulnClass, 'xss'); });
test('IDOR maps to A01', () => { assert.equal(classify('Users can see other user\'s invoices by changing the id (IDOR)', '').owasp, 'A01:2021 Broken Access Control'); });
test('unknown when no keywords', () => { const r = classify('Button is misaligned', 'CSS issue on staging'); assert.equal(r.vulnClass, 'unknown'); });
test('labsFor refuses unknown class', () => { assert.equal(labsFor('nope').ok, false); assert.ok(labsFor('ssrf').labs.length > 0); });
test('checklist comment is valid ADF', () => {
  const doc = checklistComment(classify('Hardcoded API key in repo', ''));
  assert.equal(doc.type, 'doc'); assert.ok(adfToText(doc).includes('Revoke and rotate'));
});
