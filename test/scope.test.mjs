import assert from 'node:assert/strict';
import test from 'node:test';
import { normalizeScope, scopesOverlap } from '../src/scope.mjs';

test('normalizeScope cleans Windows separators, leading dots, and trailing slashes', () => {
  assert.equal(normalizeScope('./src\\auth\\login.ts'), 'src/auth/login.ts');
  assert.equal(normalizeScope('/src/auth/'), 'src/auth');
  assert.equal(normalizeScope('  src//api///users.ts  '), 'src/api/users.ts');
});

test('scopesOverlap detects exact, parent-child, and glob overlaps', () => {
  assert.equal(scopesOverlap('src/auth/login.ts', 'src\\auth\\login.ts'), true);
  assert.equal(scopesOverlap('src/auth', 'src/auth/login.ts'), true);
  assert.equal(scopesOverlap('src/auth/*', 'src/auth/login.ts'), true);
  assert.equal(scopesOverlap('src/auth/**', 'src/auth/middleware/jwt.ts'), true);
  assert.equal(scopesOverlap('src/auth', 'src/auth/*.ts'), true);
  assert.equal(scopesOverlap('src/auth/**', 'src/auth/sub/*'), true);
  assert.equal(scopesOverlap('task:billing', 'task:billing'), true);
});

test('scopesOverlap avoids false positives across siblings, boundaries, and namespaces', () => {
  assert.equal(scopesOverlap('src/auth', 'src/auth-utils/helpers.ts'), false);
  assert.equal(scopesOverlap('src/auth/login.ts', 'src/auth/logout.ts'), false);
  assert.equal(scopesOverlap('src/auth/*', 'src/billing/*'), false);
  assert.equal(scopesOverlap('src/*.ts', 'src/*.css'), false);
  assert.equal(scopesOverlap('task:auth', 'src/auth'), false);
});
