/* global process, console */
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Deterministic production runtime packaging for SupplyGuard backend.
 * Runs after `npm ci`, `prisma generate`, and `tsc` build:
 * 1. Prunes devDependencies via `npm prune --omit=dev`.
 * 2. Removes Prisma CLI/config toolchain packages retained via `@prisma/client`
 *    `peerOptional prisma` (`prisma`, `@prisma/config`, `deepmerge-ts`, `effect`),
 *    eliminating the 4 CLI-only high advisories from the deployed runtime image
 *    while preserving `.prisma/client` and `@prisma/client`.
 */
const ROOT_DIR = path.resolve(process.cwd());
const NODE_MODULES = path.join(ROOT_DIR, 'node_modules');

function assertExists(relPath, description) {
  const full = path.join(ROOT_DIR, relPath);
  if (!fs.existsSync(full)) {
    throw new Error(`Missing required runtime artifact (${description}): ${full}`);
  }
}

function main() {
  assertExists('node_modules/.prisma/client', 'generated Prisma Client');
  assertExists('node_modules/@prisma/client', '@prisma/client runtime');
  assertExists('backend/dist/server.js', 'compiled backend entrypoint');

  console.log('1. Pruning devDependencies with npm prune --omit=dev...');
  execSync('npm prune --omit=dev', { cwd: ROOT_DIR, stdio: 'inherit' });

  const cliOnlyPaths = [
    'node_modules/prisma',
    'node_modules/@prisma/config',
    'node_modules/deepmerge-ts',
    'node_modules/effect',
    'node_modules/.bin/prisma',
    'node_modules/.bin/prisma.cmd',
    'node_modules/.bin/prisma.ps1',
  ];

  const removed = [];
  for (const rel of cliOnlyPaths) {
    const target = path.join(ROOT_DIR, rel);
    if (fs.existsSync(target)) {
      fs.rmSync(target, { recursive: true, force: true });
      removed.push(rel);
    }
  }

  // Re-verify runtime artifacts remain intact after CLI toolchain removal
  assertExists('node_modules/.prisma/client', 'generated Prisma Client');
  assertExists('node_modules/@prisma/client', '@prisma/client runtime');
  assertExists('backend/dist/server.js', 'compiled backend entrypoint');

  const remaining = cliOnlyPaths
    .slice(0, 4)
    .filter((rel) => fs.existsSync(path.join(ROOT_DIR, rel)));

  if (remaining.length > 0) {
    throw new Error(`Failed to exclude CLI-only packages from runtime: ${remaining.join(', ')}`);
  }

  console.log(
    JSON.stringify(
      {
        status: 'RUNTIME_PACKAGED_CLEAN',
        nodeModulesDir: NODE_MODULES,
        removedCliPackages: removed,
        generatedPrismaClientPresent: true,
        compiledServerPresent: true,
      },
      null,
      2,
    ),
  );
}

main();
