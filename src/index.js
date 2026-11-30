import Resolver from '@forge/resolver';
import { getSecurityContext, recommendLabs, addSecurityChecklist } from './actions.js';
import { checklistFor } from './triage.js';

const resolver = new Resolver();

resolver.define('triage', async ({ context }) => {
  const issueKey = context.extension.issue.key;
  const ctx = await getSecurityContext({ issueKey });
  if (!ctx.ok || ctx.vulnClass === 'unknown') return ctx;
  return { ...ctx, checklist: checklistFor(ctx.vulnClass), labs: (await recommendLabs({ vulnClass: ctx.vulnClass })).labs };
});

resolver.define('addChecklist', async ({ context }) => addSecurityChecklist({ issueKey: context.extension.issue.key }));

export const handler = resolver.getDefinitions();
export { getSecurityContext, recommendLabs, addSecurityChecklist };
