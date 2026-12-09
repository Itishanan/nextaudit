import { columnOf, lineOf, wildcardMatcher } from '../ast.js';
import type { RawFinding, Rule } from '../types.js';
import { findMutation, findServerActions } from './server-actions.js';

export const serverActionNoAuth: Rule = {
  id: 'NA001',
  name: 'server-action-no-auth',
  title: 'Server action mutates data without an auth check',
  severity: 'high',
  description:
    "Every server action ('use server') is a public HTTP endpoint that anyone can call with a crafted POST request, regardless of which page renders it. Actions that write data must authenticate and authorize the caller themselves.",
  fix: 'Verify the session at the top of the action (e.g. `const session = await auth(); if (!session) throw new Error("Unauthorized")`) and check that the user may modify this resource.',
  run(ctx) {
    const findings: RawFinding[] = [];
    const isPublicAction = wildcardMatcher(ctx.config.publicActions);
    for (const rel of ctx.sourceFiles) {
      const text = ctx.readText(rel);
      if (!text || !text.includes('use server')) continue;
      const file = ctx.parse(rel);
      if (!file) continue;
      for (const action of findServerActions(file)) {
        if (isPublicAction(action.name)) continue;
        const mutation = findMutation(action.node);
        if (!mutation) continue;
        if (ctx.checksAuth(rel, action.node)) continue;
        findings.push({
          file: rel,
          line: lineOf(action.reportNode),
          column: columnOf(action.reportNode),
          message: `Server action \`${action.name}\` performs ${mutation.description} without checking the session or user`,
        });
      }
    }
    return findings;
  },
};
