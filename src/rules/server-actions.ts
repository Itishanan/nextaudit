import {
  calleeName,
  dottedName,
  hasDirective,
  isCall,
  isFunction,
  keyName,
  stringValue,
  unwrap,
  walk,
  type FunctionNode,
  type Node,
  type ParsedFile,
  type t,
} from '../ast.js';

export interface ServerAction {
  name: string;
  /** The function itself, or the exported initializer (e.g. a wrapper call). */
  node: Node;
  /** Node to report the finding on. */
  reportNode: Node;
  /** `module` = exported from a 'use server' file; `inline` = function with its own directive. */
  kind: 'module' | 'inline';
}

/** Methods that write to a database / ORM / external store. */
const MUTATING_METHODS = new Set([
  'create',
  'createMany',
  'createManyAndReturn',
  'update',
  'updateMany',
  'updateManyAndReturn',
  'upsert',
  'delete',
  'deleteMany',
  'insert',
  'insertOne',
  'insertMany',
  'updateOne',
  'deleteOne',
  'replaceOne',
  'bulkWrite',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'findByIdAndUpdate',
  'findByIdAndDelete',
  'findByIdAndRemove',
  'remove',
  'destroy',
  'save',
  'increment',
  'decrement',
  'truncate',
  '$executeRaw',
  '$executeRawUnsafe',
  'executeRaw',
  '$transaction',
  // HTTP clients (axios.post, ky.put, ...)
  'post',
  'put',
  'patch',
]);

/** Plain function calls that mutate (Firebase modular SDK, fs). */
const MUTATING_FUNCTIONS = new Set([
  'addDoc',
  'setDoc',
  'updateDoc',
  'deleteDoc',
  'writeBatch',
  'runTransaction',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'rename',
  'renameSync',
]);

/** Receivers whose `.delete()` / `.set()` style calls are not data mutations. */
const NON_DATA_RECEIVER =
  /(^|\.)(cookies\(\)|headers\(\)|searchParams|params|url|nextUrl|formData|map|set|cache|weakMap|router|history|localStorage|sessionStorage|console|createHash\(\)|createHmac\(\)|hash|hmac|cipher|decipher)(\.|$)/i;

const SQL_WRITE =
  /\b(insert\s+into|update\s+[\w".`[\]]+\s+set|delete\s+from|drop\s+(table|database)|truncate\s|alter\s+table)\b/i;

function templateText(node: t.TemplateLiteral): string {
  return node.quasis.map((q) => q.value.raw).join(' ');
}

/**
 * Heuristic: return a short description of the first data mutation inside `fn`, or `null`.
 * Detects ORM writes (Prisma, Drizzle, Mongoose, Supabase, Sequelize, TypeORM), raw SQL writes,
 * Firebase writes, fs writes and non-GET `fetch` calls.
 */
export function findMutation(fn: Node): { description: string; node: Node } | null {
  let result: { description: string; node: Node } | null = null;
  walk(fn, (node) => {
    if (result) return false;

    if (node.type === 'TaggedTemplateExpression' && SQL_WRITE.test(templateText(node.quasi))) {
      result = { description: `SQL write (${dottedName(node.tag) ?? 'sql'}\`…\`)`, node };
      return false;
    }
    if (!isCall(node)) return undefined;

    const name = calleeName(node);
    const full = dottedName(node.callee) ?? name ?? '';
    if (!name) return undefined;

    if (name === 'fetch' && node.callee.type === 'Identifier') {
      const init = node.arguments[1];
      if (init && init.type === 'ObjectExpression') {
        for (const prop of init.properties) {
          if (prop.type !== 'ObjectProperty' || keyName(prop.key, prop.computed) !== 'method')
            continue;
          const method = stringValue(prop.value)?.toUpperCase();
          if (method && method !== 'GET' && method !== 'HEAD') {
            result = { description: `fetch(…, { method: '${method}' })`, node };
            return false;
          }
        }
      }
      return undefined;
    }

    if (node.callee.type === 'Identifier' && MUTATING_FUNCTIONS.has(name)) {
      result = { description: `${name}()`, node };
      return false;
    }

    const isMember =
      node.callee.type === 'MemberExpression' || node.callee.type === 'OptionalMemberExpression';
    if (isMember && MUTATING_METHODS.has(name)) {
      const receiver = full.slice(0, Math.max(0, full.length - name.length - 1));
      if (!NON_DATA_RECEIVER.test(receiver)) {
        result = { description: `${full}()`, node };
        return false;
      }
    }

    // db.query('UPDATE ...'), pool.execute(`DELETE FROM ...`), db.run(sql)
    if (isMember && ['query', 'execute', 'exec', 'run', 'raw', 'unsafe'].includes(name)) {
      const first = node.arguments[0];
      const text =
        first?.type === 'StringLiteral'
          ? first.value
          : first?.type === 'TemplateLiteral'
            ? templateText(first)
            : '';
      if (SQL_WRITE.test(text)) {
        result = { description: `SQL write (${full}(…))`, node };
        return false;
      }
    }
    return undefined;
  });
  return result;
}

function functionName(fn: FunctionNode, parents: readonly Node[]): string {
  if ((fn.type === 'FunctionDeclaration' || fn.type === 'FunctionExpression') && fn.id) {
    return fn.id.name;
  }
  const parent = parents[parents.length - 1];
  if (parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier')
    return parent.id.name;
  if (parent?.type === 'ObjectProperty' || parent?.type === 'ClassProperty') {
    return keyName(parent.key, parent.computed) ?? '(anonymous)';
  }
  if (parent?.type === 'JSXExpressionContainer') {
    const attr = parents[parents.length - 2];
    if (attr?.type === 'JSXAttribute' && attr.name.type === 'JSXIdentifier')
      return `${attr.name.name} handler`;
  }
  return '(anonymous)';
}

/** Find every server action in a parsed file. */
export function findServerActions(file: ParsedFile): ServerAction[] {
  const actions: ServerAction[] = [];
  const program = file.ast.program;

  if (hasDirective(program, 'use server')) {
    const locals = new Map<string, Node>();
    for (const stmt of program.body) {
      if (stmt.type === 'FunctionDeclaration' && stmt.id) locals.set(stmt.id.name, stmt);
      if (stmt.type === 'VariableDeclaration') {
        for (const d of stmt.declarations) {
          if (d.id.type === 'Identifier' && d.init) locals.set(d.id.name, d);
        }
      }
    }
    const fromDeclarator = (d: t.VariableDeclarator): void => {
      if (d.id.type !== 'Identifier' || !d.init) return;
      actions.push({ name: d.id.name, node: unwrap(d.init), reportNode: d, kind: 'module' });
    };

    for (const stmt of program.body) {
      if (stmt.type === 'ExportNamedDeclaration') {
        const decl = stmt.declaration;
        if (decl?.type === 'FunctionDeclaration' && decl.id) {
          actions.push({ name: decl.id.name, node: decl, reportNode: decl, kind: 'module' });
        } else if (decl?.type === 'VariableDeclaration') {
          decl.declarations.forEach(fromDeclarator);
        } else if (!stmt.source) {
          for (const spec of stmt.specifiers) {
            if (spec.type !== 'ExportSpecifier') continue;
            const local = locals.get(spec.local.name);
            const exported =
              spec.exported.type === 'Identifier' ? spec.exported.name : spec.exported.value;
            if (local?.type === 'FunctionDeclaration') {
              actions.push({ name: exported, node: local, reportNode: local, kind: 'module' });
            } else if (local?.type === 'VariableDeclarator' && local.init) {
              actions.push({
                name: exported,
                node: unwrap(local.init),
                reportNode: local,
                kind: 'module',
              });
            }
          }
        }
      } else if (stmt.type === 'ExportDefaultDeclaration') {
        const decl = stmt.declaration;
        if (decl.type === 'FunctionDeclaration' || isFunction(decl)) {
          const name = decl.type === 'FunctionDeclaration' && decl.id ? decl.id.name : 'default';
          actions.push({ name, node: decl, reportNode: stmt, kind: 'module' });
        }
      }
    }
    return actions;
  }

  walk(program, (node, parents) => {
    if (isFunction(node) && hasDirective(node.body, 'use server')) {
      actions.push({ name: functionName(node, parents), node, reportNode: node, kind: 'inline' });
    }
  });
  return actions;
}
