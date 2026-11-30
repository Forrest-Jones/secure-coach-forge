import api, { route } from '@forge/api';
import { classify, labsFor, checklistComment } from './triage.js';

async function readIssue(issueKey) {
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}?fields=summary,description,labels`);
  if (!res.ok) return { ok: false, reason: `Could not read ${issueKey} (HTTP ${res.status}).` };
  const issue = await res.json();
  return { ok: true, issue };
}

export async function getSecurityContext(payload) {
  const r = await readIssue(payload.issueKey);
  if (!r.ok) return r;
  const f = r.issue.fields;
  return { ok: true, issueKey: payload.issueKey, summary: f.summary, ...classify(f.summary, f.description, f.labels || []) };
}

export async function recommendLabs(payload) {
  return labsFor(payload.vulnClass);
}

export async function addSecurityChecklist(payload) {
  const ctx = await getSecurityContext(payload);
  if (!ctx.ok) return ctx;
  if (ctx.vulnClass === 'unknown') return { ok: false, reason: ctx.note };
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${payload.issueKey}/comment`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: checklistComment(ctx) }),
  });
  if (!res.ok) return { ok: false, reason: `Jira refused the comment (HTTP ${res.status}).` };
  return { ok: true, issueKey: payload.issueKey, added: `Checklist for ${ctx.name}` };
}
