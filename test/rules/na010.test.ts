import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit.js';
import { findingsFor, fixture } from '../helpers.js';

const RULE = 'NA010';
const PKG = JSON.stringify({ dependencies: { next: '15.5.29' } });
const check = (config: string, file = 'next.config.mjs') =>
  findingsFor(RULE, { 'package.json': PKG, [file]: config });

describe('NA010 production-source-maps', () => {
  it('flags the vulnerable fixture and not the clean one', async () => {
    const bad = await audit(fixture('vulnerable-app'));
    const found = bad.findings.filter((f) => f.ruleId === RULE);
    expect(found.map((f) => `${f.severity} ${f.file}:${f.line}`)).toEqual([
      'low next.config.js:16',
    ]);
    expect(found[0]?.message).toBe(
      'productionBrowserSourceMaps is enabled in next.config.js; original client source will be downloadable from production',
    );
    const good = await audit(fixture('clean-app'));
    expect(good.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
  });

  it.each([
    ['a plain true', 'export default { productionBrowserSourceMaps: true };'],
    ['a quoted key', "export default { 'productionBrowserSourceMaps': true };"],
    [
      'a config bound to a const',
      'const nextConfig = { productionBrowserSourceMaps: true };\nexport default nextConfig;',
    ],
    [
      'a flag bound to a const',
      'const on = true;\nexport default { productionBrowserSourceMaps: on };',
    ],
    [
      'shorthand with a true const',
      'const productionBrowserSourceMaps = true;\nexport default { productionBrowserSourceMaps };',
    ],
    [
      'a ternary with an enabled branch',
      'export default { productionBrowserSourceMaps: process.env.CI ? true : false };',
    ],
    [
      'an || fallback of true',
      'export default { productionBrowserSourceMaps: process.env.MAPS || true };',
    ],
    [
      'a wrapped config',
      'export default withBundleAnalyzer({ productionBrowserSourceMaps: true });',
    ],
    [
      'a function config',
      'export default (phase) => ({ reactStrictMode: true, productionBrowserSourceMaps: true });',
    ],
    [
      'a later assignment',
      'const c = {};\nc.productionBrowserSourceMaps = true;\nexport default c;',
    ],
    [
      'a computed string assignment',
      "const c = {};\nc['productionBrowserSourceMaps'] = true;\nmodule.exports = c;",
    ],
    [
      'an && with a true right side',
      'export default { productionBrowserSourceMaps: process.env.X && true };',
    ],
    [
      'a ||= assignment',
      'const c = {};\nc.productionBrowserSourceMaps ||= true;\nexport default c;',
    ],
    [
      'a ??= assignment',
      'const c = {};\nc.productionBrowserSourceMaps ??= true;\nexport default c;',
    ],
    [
      'Object.assign',
      'const c = {};\nObject.assign(c, { productionBrowserSourceMaps: true });\nexport default c;',
    ],
    [
      'a spread of a local object',
      'const o = { productionBrowserSourceMaps: true };\nexport default { ...o };',
    ],
    ['a template-literal key', 'export default { [`productionBrowserSourceMaps`]: true };'],
    ['CommonJS', 'module.exports = { productionBrowserSourceMaps: true };'],
  ])('flags %s', async (_name, config) => {
    const found = await check(config);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ ruleId: RULE, severity: 'low', file: 'next.config.mjs' });
  });

  it.each([
    ['the option set to false', 'export default { productionBrowserSourceMaps: false };'],
    ['the option omitted', 'export default { reactStrictMode: true };'],
    [
      'a runtime value',
      'export default { productionBrowserSourceMaps: process.env.MAPS === "1" };',
    ],
    [
      'an && with a runtime right side',
      'export default { productionBrowserSourceMaps: true && process.env.X };',
    ],
    [
      'an &&= assignment',
      'const c = {};\nc.productionBrowserSourceMaps &&= true;\nexport default c;',
    ],
    ['a false const', 'const on = false;\nexport default { productionBrowserSourceMaps: on };'],
    [
      'an assignment of false',
      'const c = {};\nc.productionBrowserSourceMaps = false;\nexport default c;',
    ],
    [
      'a nested key of the same name',
      'export default { experimental: { productionBrowserSourceMaps: true } };',
    ],
    [
      'unrelated app data with the same key',
      'export default { env: { productionBrowserSourceMaps: true } };',
    ],
    ['a similarly named option', 'export default { productionBrowserSourceMap: true };'],
    [
      'webpack devtool config',
      'export default { webpack(config) { config.devtool = "source-map"; return config; } };',
    ],
  ])('ignores %s', async (_name, config) => {
    expect(await check(config)).toEqual([]);
  });

  it('does nothing without a next.config file', async () => {
    expect(await findingsFor(RULE, { 'package.json': PKG })).toEqual([]);
  });

  it('works in next.config.ts', async () => {
    const found = await check(
      "import type { NextConfig } from 'next';\nconst config: NextConfig = { productionBrowserSourceMaps: true };\nexport default config;",
      'next.config.ts',
    );
    expect(found).toHaveLength(1);
    expect(found[0]?.line).toBe(2);
  });

  it('flags a satisfies-wrapped TS config', async () => {
    const found = await check(
      "export default { productionBrowserSourceMaps: true } satisfies import('next').NextConfig;",
      'next.config.ts',
    );
    expect(found).toHaveLength(1);
  });

  it('can be suppressed inline', async () => {
    const found = await check(
      'export default {\n  // nextaudit-ignore NA010 -- maps are IP-restricted at the CDN\n  productionBrowserSourceMaps: true,\n};',
    );
    expect(found).toEqual([]);
  });
});
