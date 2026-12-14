import { createHash } from 'node:crypto';
import { rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createApp } from '../app.js';
import {
  downloadAndVerifyArchiveToTemp,
  extractAndVerifyArchive,
} from '../services/artifactIngestion.service.js';
import {
  MAX_JSON_DEPTH,
  MAX_SBOM_BYTES,
  parseAndValidateSbomBuffer,
} from '../validators/sbom.validator.js';

/** Minimal deterministic ZIP builder supporting custom fileNames and Unix externalFileAttributes. */
function buildRawZip(
  entries: ReadonlyArray<{
    readonly name: string;
    readonly content: Buffer;
    readonly externalFileAttributes?: number;
    readonly compress?: boolean;
  }>,
): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const compressed = e.compress ? deflateRawSync(e.content) : e.content;
    const method = e.compress ? 8 : 0;
    const crc = crc32(e.content);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeInt32LE(crc | 0, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(e.content.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);
    localParts.push(localHeader, nameBuf, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(0x031e, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeInt32LE(crc | 0, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(e.content.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(e.externalFileAttributes ?? 0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);

    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i]!;
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

const EXPECTED_META = {
  scanId: '11111111-1111-4111-8111-111111111111',
  targetRepo: 'octocat/Hello-World',
  commitSha: 'a'.repeat(40),
  runnerRepo: 'GouthamReddy20/supplyguard-runner',
  workflowPath: '.github/workflows/analyze.yml',
  runId: '48754963807',
  runAttempt: 1,
};

describe('Phase 11 Artifact ZIP & Download Negative Security Tests', () => {
  it('rejects ZIP path traversal, symlinks, duplicate entries, and compression-ratio bombs', async () => {
    const scenarios: Array<{ label: string; buf: Buffer; code: string }> = [
      {
        label: 'path-traversal',
        buf: buildRawZip([{ name: '../evil.json', content: Buffer.from('{}') }]),
        code: 'INVALID_ARTIFACT_ARCHIVE',
      },
      {
        label: 'symlink-entry',
        buf: buildRawZip([
          {
            name: 'manifest.json',
            content: Buffer.from('/etc/passwd'),
            externalFileAttributes: (0o120777 << 16) >>> 0,
          },
        ]),
        code: 'INVALID_ARTIFACT_ARCHIVE',
      },
      {
        label: 'duplicate-entry',
        buf: buildRawZip([
          { name: 'manifest.json', content: Buffer.from('{}') },
          { name: 'manifest.json', content: Buffer.from('{}') },
        ]),
        code: 'INVALID_ARTIFACT_ARCHIVE',
      },
      {
        label: 'zip-bomb-ratio',
        buf: buildRawZip([
          {
            name: 'manifest.json',
            content: Buffer.alloc(100_000, 0x41),
            compress: true,
          },
        ]),
        code: 'INVALID_ARTIFACT_ARCHIVE',
      },
    ];

    for (const sc of scenarios) {
      const p = join(tmpdir(), `p11-${sc.label}-${Date.now()}.zip`);
      await writeFile(p, sc.buf);
      try {
        await expect(extractAndVerifyArchive(p, EXPECTED_META)).rejects.toMatchObject({
          code: sc.code,
        });
      } finally {
        await rm(p, { force: true });
      }
    }
  });

  it('rejects unsafe download redirects (non-GitHub host) and archive SHA-256 mismatches', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      new Response(null, {
        status: 302,
        headers: { location: 'https://169.254.169.254/latest/meta-data' },
      }),
    );

    await expect(
      downloadAndVerifyArchiveToTemp({
        downloadUrl:
          'https://api.github.com/repos/GouthamReddy20/supplyguard-runner/actions/artifacts/1/zip',
        pat: 'secret-token',
        expectedDigest: `sha256:${'a'.repeat(64)}`,
        fetchFn: fetchMock,
      }),
    ).rejects.toMatchObject({ code: 'GITHUB_UNAVAILABLE' });

    const payload = Buffer.from('tampered-zip');
    fetchMock.mockResolvedValueOnce(
      new Response(payload, { status: 200, headers: { 'content-length': String(payload.length) } }),
    );

    await expect(
      downloadAndVerifyArchiveToTemp({
        downloadUrl:
          'https://api.github.com/repos/GouthamReddy20/supplyguard-runner/actions/artifacts/1/zip',
        pat: 'secret-token',
        expectedDigest: `sha256:${'b'.repeat(64)}`,
        fetchFn: fetchMock,
      }),
    ).rejects.toMatchObject({ code: 'ARTIFACT_DIGEST_MISMATCH' });
  });

  it('rejects manifest repo/commit mismatch and per-file SHA-256 tampering', async () => {
    const badFile = Buffer.from('{"bomFormat":"CycloneDX"}');
    const manifest = {
      schemaVersion: '1.0',
      scanId: EXPECTED_META.scanId,
      targetRepo: 'other/evil-repo',
      commitSha: EXPECTED_META.commitSha,
      runnerRepo: EXPECTED_META.runnerRepo,
      workflowPath: EXPECTED_META.workflowPath,
      runId: EXPECTED_META.runId,
      runAttempt: EXPECTED_META.runAttempt,
      files: [
        {
          name: 'sbom-cyclonedx.json',
          sha256: createHash('sha256').update(badFile).digest('hex'),
          sizeBytes: badFile.length,
        },
        {
          name: 'sbom-spdx.json',
          sha256: createHash('sha256').update(badFile).digest('hex'),
          sizeBytes: badFile.length,
        },
        {
          name: 'grype-report.json',
          sha256: createHash('sha256').update(badFile).digest('hex'),
          sizeBytes: badFile.length,
        },
        {
          name: 'repo-evidence.json',
          sha256: createHash('sha256').update(badFile).digest('hex'),
          sizeBytes: badFile.length,
        },
      ],
    };
    const zipBuf = buildRawZip([
      { name: 'manifest.json', content: Buffer.from(JSON.stringify(manifest)) },
      { name: 'sbom-cyclonedx.json', content: badFile },
      { name: 'sbom-spdx.json', content: badFile },
      { name: 'grype-report.json', content: badFile },
      { name: 'repo-evidence.json', content: badFile },
    ]);
    const p = join(tmpdir(), `p11-bad-manifest-${Date.now()}.zip`);
    await writeFile(p, zipBuf);
    try {
      await expect(extractAndVerifyArchive(p, EXPECTED_META)).rejects.toMatchObject({
        code: 'PROVENANCE_MISMATCH',
      });
    } finally {
      await rm(p, { force: true });
    }
  });
});

describe('Phase 11 SBOM Input Limits & Malformed Document Security Tests', () => {
  it('enforces 10 MiB SBOM size cap, 64 max JSON depth, and rejects unsupported/malformed formats', () => {
    expect(MAX_SBOM_BYTES).toBe(10 * 1024 * 1024);
    expect(MAX_JSON_DEPTH).toBe(64);

    // Oversized buffer (> 10 MiB)
    const overBuf = Buffer.alloc(MAX_SBOM_BYTES + 1, 0x20);
    expect(() => parseAndValidateSbomBuffer(overBuf)).toThrow(/10485760/);

    // Excessive nesting (> 64)
    let deep = '{"a":1}';
    for (let i = 0; i < MAX_JSON_DEPTH + 2; i++) deep = `{"nested":${deep}}`;
    expect(() => parseAndValidateSbomBuffer(Buffer.from(deep))).toThrow(/depth/i);

    // Unsupported CycloneDX version
    expect(() =>
      parseAndValidateSbomBuffer(
        Buffer.from(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.2', components: [] })),
      ),
    ).toThrow();
  });

  it('rejects oversized multipart SBOM upload via HTTP route before parsing', async () => {
    const app = createApp({
      authMiddleware: (req, _res, next) => {
        req.user = {
          id: '11111111-1111-4111-8111-111111111111',
          supabaseAuthId: '11111111-1111-4111-8111-111111111111',
          email: 'a@e.com',
          displayName: 'User A',
          role: 'RESEARCHER',
        };
        next();
      },
    });
    const tooBig = Buffer.alloc(MAX_SBOM_BYTES + 1024, 0x61);
    const res = await request(app)
      .post('/api/v1/scans/22222222-2222-4222-8222-222222222222/sboms/import')
      .attach('file', tooBig, 'big.json');
    expect(res.status).toBe(413);
    expect(['SBOM_TOO_LARGE', 'PAYLOAD_TOO_LARGE']).toContain(res.body.error.code);
  });
});
