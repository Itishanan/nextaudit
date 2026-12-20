import { readFileSync } from 'node:fs';
import Ajv from 'ajv';
import { describe, expect, it } from 'vitest';
import { DEFAULT_CONFIG, resolveConfig } from '../src/config.js';
import { rules } from '../src/rules/index.js';
import { SEVERITIES } from '../src/types.js';

const schema = JSON.parse(
  readFileSync(new URL('../schema/nextaudit.config.schema.json', import.meta.url), 'utf8'),
);
const validate = new Ajv({ strict: true, allErrors: true }).compile(schema);

describe('nextaudit.config.json schema', () => {
  it('accepts the example config from the README', () => {
    const config = {
      $schema: './node_modules/nextaudit/schema/nextaudit.config.schema.json',
      rules: { NA004: 'off', 'dangerous-html': 'medium' },
      ignore: ['scripts/**'],
      authFunctions: ['requireOrgMember', 'assertCan*'],
      sanitizers: ['renderSafeMarkdown'],
      publicEnvAllowlist: ['NEXT_PUBLIC_MAPTILER_KEY'],
      publicActions: ['joinBeta'],
      rateLimitFunctions: ['enforceLimit'],
      failOn: 'high',
    };
    expect(validate(config), JSON.stringify(validate.errors)).toBe(true);
    expect(resolveConfig(config).warnings).toEqual([]);
  });

  it('accepts an empty config', () => {
    expect(validate({})).toBe(true);
  });

  it.each([
    ['unknown severity in rules', { rules: { NA001: 'warn' } }],
    ['unknown severity for an unlisted rule key', { rules: { NA999: 'warn' } }],
    ['failOn typo', { failOn: 'severe' }],
    ['string instead of array', { ignore: 'scripts/**' }],
    ['non-string array item', { authFunctions: ['ok', 3] }],
    ['rules as array', { rules: ['NA001'] }],
  ])('rejects %s, matching the runtime validation', (_label, config) => {
    expect(validate(config)).toBe(false);
    expect(() => resolveConfig(config)).toThrow();
  });

  it('lists every built-in rule by id and by name', () => {
    const listed = Object.keys(schema.properties.rules.properties);
    for (const rule of rules) {
      expect(listed, rule.id).toContain(rule.id);
      expect(listed, rule.name).toContain(rule.name);
    }
    expect(listed).toHaveLength(rules.length * 2);
  });

  it('is exposed through package.json exports and files', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    expect(pkg.exports['./config.schema.json']).toBe('./schema/nextaudit.config.schema.json');
    expect(pkg.files).toContain('schema');
  });

  it('uses the same severities as the runtime', () => {
    for (const prop of Object.values<{ enum: string[] }>(schema.properties.rules.properties)) {
      expect(prop.enum).toEqual(['off', ...SEVERITIES]);
    }
    expect(schema.definitions.ruleSetting.enum).toEqual(['off', ...SEVERITIES]);
    expect(schema.properties.failOn.enum).toEqual(['none', ...SEVERITIES]);
    expect(schema.properties.failOn.default).toBe(DEFAULT_CONFIG.failOn);
  });

  it('documents every option the runtime accepts', () => {
    const keys = [
      'rules',
      'failOn',
      'ignore',
      'authFunctions',
      'sanitizers',
      'publicEnvAllowlist',
      'publicActions',
      'rateLimitFunctions',
    ];
    for (const key of keys) expect(schema.properties, key).toHaveProperty(key);
    expect(Object.keys(schema.properties).sort()).toEqual([...keys, '$schema'].sort());
  });
});
