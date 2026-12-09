/**
 * Inline suppressions.
 *
 *   // nextaudit-ignore NA001            → silences NA001 on this line and the next line
 *   // nextaudit-ignore NA001, NA005     → several rules
 *   // nextaudit-ignore                  → every rule on this line and the next line
 *   // nextaudit-ignore-file NA004       → NA004 anywhere in this file
 *
 * Works in any comment syntax (`//`, `/* *\/`, `{/* *\/}` in JSX, `#` in .env files) because the
 * raw line text is scanned.
 */
const DIRECTIVE = /nextaudit-ignore(-file)?(?![\w-])([^\n]*)/;
const RULE_ID = /\bNA\d{3}\b/g;

interface Directive {
  fileLevel: boolean;
  /** Empty = all rules. */
  rules: string[];
}

function parseDirective(line: string): Directive | null {
  const match = DIRECTIVE.exec(line);
  if (!match) return null;
  return { fileLevel: Boolean(match[1]), rules: (match[2] ?? '').match(RULE_ID) ?? [] };
}

function covers(directive: Directive, ruleId: string): boolean {
  return directive.rules.length === 0 || directive.rules.includes(ruleId);
}

export class SuppressionIndex {
  private readonly lines: string[];
  private readonly fileDirectives: Directive[];

  constructor(text: string) {
    this.lines = text.split(/\r?\n/);
    this.fileDirectives = [];
    for (const line of this.lines) {
      const directive = parseDirective(line);
      if (directive?.fileLevel) this.fileDirectives.push(directive);
    }
  }

  /** Is `ruleId` suppressed at 1-based `line`? */
  isSuppressed(ruleId: string, line: number): boolean {
    if (this.fileDirectives.some((d) => covers(d, ruleId))) return true;
    for (const candidate of [line, line - 1]) {
      const text = this.lines[candidate - 1];
      if (text === undefined) continue;
      const directive = parseDirective(text);
      if (directive && !directive.fileLevel && covers(directive, ruleId)) return true;
    }
    return false;
  }
}
