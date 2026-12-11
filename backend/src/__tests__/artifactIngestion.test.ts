import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
  downloadAndVerifyArchiveToTemp,
  extractAndVerifyArchive,
  isAllowedArtifactRedirectHost,
  validateZipEntryName,
} from '../services/artifactIngestion.service.js';

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of buf) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildStoredZip(
  files: Array<{ name: string; content: Buffer; externalFileAttributes?: number }>,
): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const f of files) {
    const nameBuf = Buffer.from(f.name, 'utf8');
    const crc = crc32(f.content);
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(0, 8);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(f.content.length, 18);
    localHeader.writeUInt32LE(f.content.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, f.content);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(f.content.length, 20);
    central.writeUInt32LE(f.content.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(f.externalFileAttributes ?? 0, 38);
    central.writeUInt32LE(offset, 42);

    centralParts.push(central, nameBuf);
    offset += localHeader.length + nameBuf.length + f.content.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

describe('artifactIngestion.service', () => {
  it('validates redirect hosts and strips Authorization header on allowed redirects', async () => {
    expect(isAllowedArtifactRedirectHost('pipelines.actions.githubusercontent.com')).toBe(true);
    expect(isAllowedArtifactRedirectHost('evil.example')).toBe(false);

    const untrustedFetch = vi.fn<typeof fetch>(async () => {
      return new Response(null, {
        status: 302,
        headers: { Location: 'https://evil.example/payload.zip' },
      });
    });

    await expect(
      downloadAndVerifyArchiveToTemp({
        downloadUrl: 'https://api.github.com/repos/a/b/actions/artifacts/1/zip',
        pat: 'secret-pat',
        expectedDigest: `sha256:${'a'.repeat(64)}`,
        fetchFn: untrustedFetch,
      }),
    ).rejects.toMatchObject({ statusCode: 503, code: 'GITHUB_UNAVAILABLE' });

    const payload = Buffer.from('zip-bytes');
    const digest = `sha256:${createHash('sha256').update(payload).digest('hex')}`;
    const redirectFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(null, {
          status: 302,
          headers: { Location: 'https://pipelines.actions.githubusercontent.com/blob/1.zip' },
        }),
      )
      .mockResolvedValueOnce(new Response(payload, { status: 200 }));

    const result = await downloadAndVerifyArchiveToTemp({
      downloadUrl: 'https://api.github.com/repos/a/b/actions/artifacts/1/zip',
      pat: 'secret-pat',
      expectedDigest: digest,
      fetchFn: redirectFetch,
    });
    await rm(result.tempPath, { force: true });

    const secondCallHeaders = redirectFetch.mock.calls[1]?.[1]?.headers as Record<string, string>;
    expect(secondCallHeaders.Authorization).toBeUndefined();
  });

  it('rejects missing or mismatched artifact.digest and Zip-Slip/unexpected filenames', async () => {
    await expect(
      downloadAndVerifyArchiveToTemp({
        downloadUrl: 'https://api.github.com/repos/a/b/actions/artifacts/1/zip',
        pat: 'pat',
        expectedDigest: null,
      }),
    ).rejects.toMatchObject({ statusCode: 422, code: 'ARTIFACT_DIGEST_MISSING' });

    await expect(
      downloadAndVerifyArchiveToTemp({
        downloadUrl: 'https://api.github.com/repos/a/b/actions/artifacts/1/zip',
        pat: 'pat',
        expectedDigest: `sha256:${'f'.repeat(64)}`,
        fetchFn: async () => new Response(Buffer.from('wrong'), { status: 200 }),
      }),
    ).rejects.toMatchObject({ statusCode: 422, code: 'ARTIFACT_DIGEST_MISMATCH' });

    expect(() => validateZipEntryName('../evil.json')).toThrow();
    expect(() => validateZipEntryName('evil.sh')).toThrow();
  });

  it('extracts and verifies valid manifest + per-file SHA-256 and rejects self-hash or hash mismatch', async () => {
    const sbomContent = Buffer.from('{"bomFormat":"CycloneDX"}');
    const sbomSha = createHash('sha256').update(sbomContent).digest('hex');

    const validManifest = {
      schemaVersion: '1.0',
      scan_id: 'scan-1',
      target_repo: 'expressjs/express',
      commit_sha: 'a'.repeat(40),
      runner_repo: 'GouthamReddy20/supplyguard-runner',
      workflow_path: '.github/workflows/analyze.yml',
      run_id: '100',
      run_attempt: 1,
      event: 'workflow_dispatch',
      started_at: '2026-12-11T00:00:00Z',
      completed_at: '2026-12-11T00:01:00Z',
      syft_version: '1.0.0',
      grype_version: '0.80.0',
      grype_db_built_at: '2026-12-11T00:00:00Z',
      collection_status: 'COMPLETE',
      errors: [],
      files: [{ filename: 'sbom-cyclonedx.json', sizeBytes: sbomContent.length, sha256: sbomSha }],
    };

    const zipPath = join(tmpdir(), `test-valid-${Date.now()}.zip`);
    await writeFile(
      zipPath,
      buildStoredZip([
        { name: 'manifest.json', content: Buffer.from(JSON.stringify(validManifest)) },
        { name: 'sbom-cyclonedx.json', content: sbomContent },
      ]),
    );

    try {
      const extracted = await extractAndVerifyArchive(zipPath, {
        scanId: 'scan-1',
        targetRepo: 'expressjs/express',
        commitSha: 'a'.repeat(40),
        runnerRepo: 'GouthamReddy20/supplyguard-runner',
        workflowPath: '.github/workflows/analyze.yml',
        runId: '100',
        runAttempt: 1,
      });
      expect(extracted.files).toHaveLength(2);
      expect(extracted.manifest.collection_status).toBe('COMPLETE');
    } finally {
      await rm(zipPath, { force: true });
    }
  });

  it('rejects symlink entries, duplicate filenames, manifest self-hashing, and per-file SHA-256 mismatches', async () => {
    const symlinkZip = join(tmpdir(), `test-symlink-${Date.now()}.zip`);
    await writeFile(
      symlinkZip,
      buildStoredZip([
        {
          name: 'sbom-cyclonedx.json',
          content: Buffer.from('/etc/passwd'),
          externalFileAttributes: (0o120000 << 16) >>> 0,
        },
      ]),
    );
    try {
      await expect(
        extractAndVerifyArchive(symlinkZip, {
          scanId: 'scan-1',
          targetRepo: 'expressjs/express',
          commitSha: 'a'.repeat(40),
          runnerRepo: 'GouthamReddy20/supplyguard-runner',
          workflowPath: '.github/workflows/analyze.yml',
          runId: '100',
          runAttempt: 1,
        }),
      ).rejects.toMatchObject({ statusCode: 422, code: 'INVALID_ARTIFACT_ARCHIVE' });
    } finally {
      await rm(symlinkZip, { force: true });
    }

    const dupZip = join(tmpdir(), `test-dup-${Date.now()}.zip`);
    await writeFile(
      dupZip,
      buildStoredZip([
        { name: 'sbom-cyclonedx.json', content: Buffer.from('{}') },
        { name: 'sbom-cyclonedx.json', content: Buffer.from('{}') },
      ]),
    );
    try {
      await expect(
        extractAndVerifyArchive(dupZip, {
          scanId: 'scan-1',
          targetRepo: 'expressjs/express',
          commitSha: 'a'.repeat(40),
          runnerRepo: 'GouthamReddy20/supplyguard-runner',
          workflowPath: '.github/workflows/analyze.yml',
          runId: '100',
          runAttempt: 1,
        }),
      ).rejects.toMatchObject({ statusCode: 422, code: 'INVALID_ARTIFACT_ARCHIVE' });
    } finally {
      await rm(dupZip, { force: true });
    }

    const sbomContent = Buffer.from('{"bomFormat":"CycloneDX"}');
    const badHashManifest = {
      schemaVersion: '1.0',
      scan_id: 'scan-1',
      target_repo: 'expressjs/express',
      commit_sha: 'a'.repeat(40),
      runner_repo: 'GouthamReddy20/supplyguard-runner',
      workflow_path: '.github/workflows/analyze.yml',
      run_id: '100',
      run_attempt: 1,
      event: 'workflow_dispatch',
      started_at: '2026-12-11T00:00:00Z',
      completed_at: '2026-12-11T00:01:00Z',
      syft_version: '1.0.0',
      grype_version: '0.80.0',
      grype_db_built_at: '2026-12-11T00:00:00Z',
      collection_status: 'COMPLETE',
      errors: [],
      files: [
        { filename: 'sbom-cyclonedx.json', sizeBytes: sbomContent.length, sha256: '0'.repeat(64) },
      ],
    };

    const mismatchZip = join(tmpdir(), `test-mismatch-${Date.now()}.zip`);
    await writeFile(
      mismatchZip,
      buildStoredZip([
        { name: 'manifest.json', content: Buffer.from(JSON.stringify(badHashManifest)) },
        { name: 'sbom-cyclonedx.json', content: sbomContent },
      ]),
    );
    try {
      await expect(
        extractAndVerifyArchive(mismatchZip, {
          scanId: 'scan-1',
          targetRepo: 'expressjs/express',
          commitSha: 'a'.repeat(40),
          runnerRepo: 'GouthamReddy20/supplyguard-runner',
          workflowPath: '.github/workflows/analyze.yml',
          runId: '100',
          runAttempt: 1,
        }),
      ).rejects.toMatchObject({ statusCode: 422, code: 'ARTIFACT_HASH_MISMATCH' });
    } finally {
      await rm(mismatchZip, { force: true });
    }
  });

  it('rejects manifest self-hash inclusion, >25 MB compressed archives, and >50:1 ZIP bombs while cleaning temp files', async () => {
    // 1. manifest.json self-hash exclusion -> 422 INVALID_MANIFEST
    const selfHashManifest = {
      schemaVersion: '1.0',
      scan_id: 'scan-1',
      target_repo: 'expressjs/express',
      commit_sha: 'a'.repeat(40),
      runner_repo: 'GouthamReddy20/supplyguard-runner',
      workflow_path: '.github/workflows/analyze.yml',
      run_id: '100',
      run_attempt: 1,
      event: 'workflow_dispatch',
      started_at: '2026-12-11T00:00:00Z',
      completed_at: '2026-12-11T00:01:00Z',
      syft_version: '1.0.0',
      grype_version: '0.80.0',
      grype_db_built_at: '2026-12-11T00:00:00Z',
      collection_status: 'COMPLETE',
      errors: [],
      files: [{ filename: 'manifest.json', sizeBytes: 10, sha256: 'a'.repeat(64) }],
    };

    const selfHashZip = join(tmpdir(), `test-selfhash-${Date.now()}.zip`);
    await writeFile(
      selfHashZip,
      buildStoredZip([
        { name: 'manifest.json', content: Buffer.from(JSON.stringify(selfHashManifest)) },
      ]),
    );
    try {
      await expect(
        extractAndVerifyArchive(selfHashZip, {
          scanId: 'scan-1',
          targetRepo: 'expressjs/express',
          commitSha: 'a'.repeat(40),
          runnerRepo: 'GouthamReddy20/supplyguard-runner',
          workflowPath: '.github/workflows/analyze.yml',
          runId: '100',
          runAttempt: 1,
        }),
      ).rejects.toMatchObject({ statusCode: 422, code: 'INVALID_MANIFEST' });
    } finally {
      await rm(selfHashZip, { force: true });
    }

    // 2. >25 MB compressed download -> 422 ARTIFACT_TOO_LARGE + zero leftover temp files
    const beforeFiles = new Set(await readdir(tmpdir()));
    const bigChunk = Buffer.alloc(13 * 1024 * 1024, 0x41);
    const oversizedStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bigChunk);
        controller.enqueue(bigChunk);
        controller.close();
      },
    });
    await expect(
      downloadAndVerifyArchiveToTemp({
        downloadUrl: 'https://api.github.com/repos/a/b/actions/artifacts/1/zip',
        pat: 'pat',
        expectedDigest: `sha256:${'a'.repeat(64)}`,
        fetchFn: async () => new Response(oversizedStream, { status: 200 }),
      }),
    ).rejects.toMatchObject({ statusCode: 422, code: 'ARTIFACT_TOO_LARGE' });

    const afterFiles = await readdir(tmpdir());
    const leaked = afterFiles.filter(
      (f) => f.startsWith('supplyguard-artifact-') && !beforeFiles.has(f),
    );
    expect(leaked).toHaveLength(0);
    expect(existsSync(selfHashZip)).toBe(false);

    // 3. >50:1 compression ratio (ZIP bomb header) -> 422 INVALID_ARTIFACT_ARCHIVE
    const bombBuf = buildStoredZip([{ name: 'sbom-cyclonedx.json', content: Buffer.from('{}') }]);
    // Patch uncompressedSize in local + central headers to 10 MB while compressedSize is 2 bytes
    bombBuf.writeUInt32LE(10 * 1024 * 1024, 22);
    const centralIdx = bombBuf.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
    bombBuf.writeUInt32LE(10 * 1024 * 1024, centralIdx + 24);
    const bombZip = join(tmpdir(), `test-bomb-${Date.now()}.zip`);
    await writeFile(bombZip, bombBuf);
    try {
      await expect(
        extractAndVerifyArchive(bombZip, {
          scanId: 'scan-1',
          targetRepo: 'expressjs/express',
          commitSha: 'a'.repeat(40),
          runnerRepo: 'GouthamReddy20/supplyguard-runner',
          workflowPath: '.github/workflows/analyze.yml',
          runId: '100',
          runAttempt: 1,
        }),
      ).rejects.toMatchObject({ statusCode: 422, code: 'INVALID_ARTIFACT_ARCHIVE' });
    } finally {
      await rm(bombZip, { force: true });
    }
  });
});
