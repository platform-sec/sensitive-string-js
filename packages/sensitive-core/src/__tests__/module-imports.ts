/**
 * The modules a source file loads at runtime, read with the TypeScript parser
 * rather than a pattern: a comment inside an import clause, a quote or a brace
 * in that comment, a statement with no spaces, and an indented one are each
 * read as the compiler reads them, and an example in a doc comment is never
 * one.
 *
 * Counted: every `import` and `export ... from` whose clause is not `type`
 * (a side-effect import included, and `import { type A }`, which the compiler
 * may drop: counting it errs toward a failure), `import x = require()`, and
 * every `import()`, `require()` and call of a call's result (a
 * `createRequire()` result called in place) whose first argument is a string
 * literal, `import(specifier, options)` included. Not counted: a `typeof
 * import()` type; a `require` reached as a property (`module.require`,
 * `require.call`) or held in a variable and called later; and a module reached
 * without its specifier, such as a `Symbol.for` global, which no reading of
 * the imports can follow.
 */
import * as ts from 'typescript';

export function runtimeImports(source: string): string[] {
  const file = ts.createSourceFile('module.ts', source, ts.ScriptTarget.Latest, false);
  const found: string[] = [];

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      if (node.importClause?.isTypeOnly !== true && ts.isStringLiteral(node.moduleSpecifier)) {
        found.push(node.moduleSpecifier.text);
      }
    } else if (ts.isExportDeclaration(node)) {
      if (
        !node.isTypeOnly &&
        node.moduleSpecifier !== undefined &&
        ts.isStringLiteral(node.moduleSpecifier)
      ) {
        found.push(node.moduleSpecifier.text);
      }
    } else if (ts.isImportEqualsDeclaration(node)) {
      if (
        !node.isTypeOnly &&
        ts.isExternalModuleReference(node.moduleReference) &&
        ts.isStringLiteral(node.moduleReference.expression)
      ) {
        found.push(node.moduleReference.expression.text);
      }
    } else if (ts.isCallExpression(node) && node.arguments.length >= 1) {
      const [argument] = node.arguments;
      const callee = node.expression;

      if (
        argument !== undefined &&
        ts.isStringLiteralLike(argument) &&
        (callee.kind === ts.SyntaxKind.ImportKeyword ||
          (ts.isIdentifier(callee) && callee.text === 'require') ||
          ts.isCallExpression(callee))
      ) {
        found.push(argument.text);
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(file);
  return found;
}

/**
 * Whether every statement of a source is an `export ... from`: a module that
 * only re-exports runs no code of its own, so what it costs and what it reads
 * are the modules it names.
 */
export function onlyReexports(source: string): boolean {
  const file = ts.createSourceFile('module.ts', source, ts.ScriptTarget.Latest, false);

  return file.statements.every(
    (statement) => ts.isExportDeclaration(statement) && statement.moduleSpecifier !== undefined
  );
}
