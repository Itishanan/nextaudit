import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA005';
const component = (expr: string, prelude = '') =>
  `${prelude}\nexport function C({ html, post }) { return <div dangerouslySetInnerHTML={{ __html: ${expr} }} />; }`;

describe('NA005 dangerous-html', () => {
  it('flags unsanitized HTML and unescaped JSON-LD in the vulnerable fixture', async () => {
    const result = await audit(fixture('vulnerable-app'));
    const findings = result.findings.filter((f) => f.ruleId === RULE);
    expect(findings.map((f) => `${f.severity} ${f.file}:${f.line}`)).toEqual([
      'high components/Comment.tsx:8',
      'medium components/JsonLd.tsx:6',
    ]);
    expect(findings[0]?.message).toContain('`body` is not sanitized');
    expect(findings[1]?.fix).toContain('\\\\u003c');
  });

  it('reports nothing for the clean fixture', async () => {
    const result = await audit(fixture('clean-app'));
    expect(result.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it.each([
    ['a string literal', `'<b>hi</b>'`],
    ['a static template literal', '`<b>hi</b>`'],
    ['DOMPurify.sanitize', 'DOMPurify.sanitize(html)'],
    ['sanitize-html', 'sanitizeHtml(post.body, { allowedTags: [] })'],
    ['xss / filterXSS', 'filterXSS(html)'],
    ['a sanitized const', 'safe', 'const safe = DOMPurify.sanitize(html);'],
    ['a literal const', 'banner', "const banner = '<b>Sale</b>';"],
    ['escaped JSON', "JSON.stringify(post).replace(/</g, '\\\\u003c')"],
    ['a conditional of safe values', "html ? DOMPurify.sanitize(html) : ''"],
    ['a template with a sanitized value', '`<p>${DOMPurify.sanitize(html)}</p>`'],
  ])('accepts %s', async (_label, expr, prelude = '') => {
    expect(await findingsFor(RULE, { 'components/C.tsx': component(expr, prelude) })).toEqual([]);
  });

  it.each([
    ['a prop', 'html', 'high', '`html` is not sanitized'],
    ['a member expression', 'post.body', 'high', '`post.body` is not sanitized'],
    ['a markdown renderer', 'marked.parse(post.body)', 'high', '`marked.parse()`'],
    ['a template literal', '`<p>${post.title}</p>`', 'high', 'template literal'],
    ['concatenation', "'<p>' + html + '</p>'", 'high', '`html`'],
    ['a conditional with one unsafe branch', "html ? html : ''", 'high', '`html`'],
    ['raw JSON.stringify', 'JSON.stringify(post)', 'medium', 'JSON.stringify'],
  ])('flags %s', async (_label, expr, severity, reason) => {
    const findings = await findingsFor(RULE, { 'components/C.tsx': component(expr) });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe(severity);
    expect(findings[0]?.message).toContain(reason);
  });

  it('flags an opaque __html object', async () => {
    const findings = await findingsFor(RULE, {
      'components/C.jsx': 'export const C = (p) => <div dangerouslySetInnerHTML={p.markup} />;',
    });
    expect(findings[0]?.message).toContain('`p.markup`');
  });

  it('checks React.createElement props too', async () => {
    const findings = await findingsFor(RULE, {
      'lib/render.js':
        "export const r = (x) => React.createElement('div', { dangerouslySetInnerHTML: { __html: x } });",
    });
    expect(findings).toHaveLength(1);
  });

  it('supports custom sanitizers and JSX comment suppressions', async () => {
    const custom = { 'components/C.tsx': component('cleanHtml(html)') };
    expect(await findingsFor(RULE, custom)).toHaveLength(1);
    expect(await findingsFor(RULE, custom, { sanitizers: ['cleanHtml'] })).toEqual([]);

    const suppressed = await findingsFor(RULE, {
      'components/D.tsx': `export function D({ html }) {
  return (
    <div>
      {/* nextaudit-ignore NA005 -- html comes from our CMS and is sanitized on write */}
      <div dangerouslySetInnerHTML={{ __html: html }} />
    </div>
  );
}`,
    });
    expect(suppressed).toEqual([]);
  });
});
