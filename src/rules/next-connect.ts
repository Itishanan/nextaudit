import {
  isCall,
  stringValue,
  topLevelBindings,
  unwrap,
  walk,
  type Node,
  type ParsedFile,
} from '../ast.js';

/** One `.use(...)` or `.get(...)` / `.post(...)` / `.all(...)` call on a `next-connect` router. */
export interface RouterRegistration {
  kind: 'use' | 'method';
  /** Upper-case HTTP methods, or `['ALL']` for `.all()` / `.any()`. Empty for `use`. */
  methods: string[];
  /** Middleware / handler arguments, without a leading path string. */
  args: Node[];
  /** The call node, used to report a location. */
  node: Node;
}

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace']);
const ALL_METHODS = new Set(['all', 'any']);

/** Local names bound to anything imported from (or required from) `next-connect`. */
function routerFactories(file: ParsedFile): Set<string> {
  const names = new Set<string>();
  for (const stmt of file.ast.program.body) {
    if (stmt.type === 'ImportDeclaration' && stmt.source.value === 'next-connect') {
      for (const spec of stmt.specifiers) names.add(spec.local.name);
    }
    if (stmt.type === 'VariableDeclaration') {
      for (const decl of stmt.declarations) {
        const init = decl.init ? unwrap(decl.init) : null;
        if (
          init &&
          isCall(init) &&
          init.callee.type === 'Identifier' &&
          init.callee.name === 'require' &&
          stringValue(init.arguments[0] as Node | undefined) === 'next-connect'
        ) {
          if (decl.id.type === 'Identifier') names.add(decl.id.name);
          if (decl.id.type === 'ObjectPattern') {
            for (const prop of decl.id.properties) {
              if (prop.type === 'ObjectProperty' && prop.value.type === 'Identifier')
                names.add(prop.value.name);
            }
          }
        }
      }
    }
  }
  return names;
}

export function importsNextConnect(file: ParsedFile): boolean {
  return routerFactories(file).size > 0;
}

/**
 * Registrations of a `next-connect` router in the order they were added, following
 * `nc().use(a).get(b)` chains, `const router = createRouter()` bindings and later
 * `router.post(c)` statements. Returns `null` when `endpoint` is not a next-connect router.
 */
export function routerRegistrations(file: ParsedFile, endpoint: Node): RouterRegistration[] | null {
  const factories = routerFactories(file);
  if (factories.size === 0) return null;
  const bindings = topLevelBindings(file.ast);
  const regs: RouterRegistration[] = [];
  const seen = new Map<string, boolean>();

  /** Flatten a chain; returns true when it is rooted at a router factory. */
  const collect = (input: Node): boolean => {
    const expr = unwrap(input);
    if (expr.type === 'Identifier') {
      if (factories.has(expr.name)) return false; // the factory itself, not a router instance
      const known = seen.get(expr.name);
      if (known !== undefined) return known;
      seen.set(expr.name, false); // guards against cycles while resolving
      const bound = bindings.get(expr.name);
      if (!bound || !collect(bound)) return false;
      seen.set(expr.name, true);
      // Statements such as `router.post(...)` after the declaration.
      for (const stmt of file.ast.program.body) {
        if (stmt.type !== 'ExpressionStatement') continue;
        const call = unwrap(stmt.expression);
        if (!isCall(call)) continue;
        if (chainRoot(call) === expr.name) collect(call);
      }
      return true;
    }
    if (!isCall(expr)) return false;
    const callee = unwrap(expr.callee as Node);
    if (callee.type === 'Identifier') return factories.has(callee.name);
    if (callee.type !== 'MemberExpression' || callee.computed) return false;
    if (callee.property.type !== 'Identifier') return false;
    if (!collect(callee.object)) return false;
    const name = callee.property.name;
    const args = (expr.arguments as Node[])
      .filter((arg, i) => !(i === 0 && stringValue(arg)))
      // v1 accepts arrays of handlers: `.post([requireAuth], handler)`.
      .flatMap((arg) => {
        const item = unwrap(arg);
        return item.type === 'ArrayExpression'
          ? (item.elements.filter((el) => el && el.type !== 'SpreadElement') as Node[])
          : [arg];
      });
    const at = callee.property;
    if (name === 'use') regs.push({ kind: 'use', methods: [], args, node: at });
    else if (HTTP_METHODS.has(name))
      regs.push({ kind: 'method', methods: [name.toUpperCase()], args, node: at });
    else if (ALL_METHODS.has(name)) regs.push({ kind: 'method', methods: ['ALL'], args, node: at });
    return true;
  };

  if (!collect(endpoint)) return null;

  // Registrations inside `if` blocks or helper functions (`if (prod) router.use(auth)`) are not
  // visible to us. Rather than guess, give up on the file when we saw fewer than exist.
  const roots = new Set([...seen].filter(([, ok]) => ok).map(([name]) => name));
  let total = 0;
  walk(file.ast.program, (node) => {
    if (!isCall(node)) return undefined;
    const callee = unwrap(node.callee as Node);
    if (callee.type !== 'MemberExpression' || callee.computed) return undefined;
    if (callee.property.type !== 'Identifier') return undefined;
    const name = callee.property.name;
    if (name !== 'use' && !HTTP_METHODS.has(name) && !ALL_METHODS.has(name)) return undefined;
    const root = chainRoot(node);
    if (root && roots.has(root)) total++;
    else if (rootedAtFactory(node, factories)) total++;
    return undefined;
  });
  return total === regs.length ? regs : null;
}

/** `createRouter().get(...)`: a chain that starts with a direct call to a router factory. */
function rootedAtFactory(node: Node, factories: Set<string>): boolean {
  let current = unwrap(node);
  for (let depth = 0; depth < 50; depth++) {
    if (isCall(current)) {
      const callee = unwrap(current.callee as Node);
      if (callee.type === 'Identifier') return factories.has(callee.name);
      current = callee;
    } else if (current.type === 'MemberExpression') current = unwrap(current.object);
    else return false;
  }
  return false;
}

/** The identifier at the start of `a.b(...).c(...)`, if any. */
function chainRoot(node: Node): string | null {
  let current = unwrap(node);
  for (let depth = 0; depth < 50; depth++) {
    if (isCall(current)) current = unwrap(current.callee as Node);
    else if (current.type === 'MemberExpression') current = unwrap(current.object);
    else break;
  }
  return current.type === 'Identifier' ? current.name : null;
}
