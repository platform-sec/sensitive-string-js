/**
 * The modules a source file loads at runtime, read with the TypeScript parser
 * rather than a pattern: a comment inside an import clause, a quote or a brace
 * in that comment, a statement with no spaces, and an indented one are each
 * read as the compiler reads them, and an example in a doc comment is never
 * one.
 *
 * Counted: every `import` and `export ... from` that is not `type`-only (a
 * side-effect import included), `import x = require()`, and every `import()`,
 * `require()` and call of a call's result (a `createRequire()` result called
 * in place) whose one argument is a string literal. Not counted: a `typeof
 * import()` type, and a `require` held in a variable and called later, which
 * no reading of the text can follow.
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
    } else if (ts.isCallExpression(node) && node.arguments.length === 1) {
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
