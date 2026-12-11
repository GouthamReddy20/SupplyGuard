import { createHash, randomUUID } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ArtifactType } from '@prisma/client';
import yauzl from 'yauzl';
import { HttpError } from '../middleware/errorHandler.js';

export const MAX_ARCHIVE_BYTES = 25 * 1024 * 1024; // 25 MB compressed & uncompressed
export const MAX_ENTRY_BYTES = 15 * 1024 * 1024; // 15 MB per entry
export const MAX_ZIP_ENTRIES = 20;
export const MAX_COMPRESSION_RATIO = 50;

const ALLOWED_FILENAMES = new Set([
  'manifest.json',
  'sbom-cyclonedx.json',
  'sbom-spdx.json',
  'grype-report.json',
  'repo-evidence.json',
]);

const FILENAME_TO_ARTIFACT_TYPE: Readonly<Record<string, ArtifactType>> = {
  'manifest.json': 'MANIFEST',
  'sbom-cyclonedx.json': 'SYFT_CDX',
  'sbom-spdx.json': 'SYFT_SPDX',
  'grype-report.json': 'GRYPE_JSON',
  'repo-evidence.json': 'REPO_EVIDENCE',
};

const ALLOWED_REDIRECT_HOSTS = [
  '.actions.githubusercontent.com',
  '.blob.core.windows.net',
  'pipelines.actions.githubusercontent.com',
];

const SHA256_DIGEST_REGEX = /^sha256:([0-9a-f]{64})$/;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

export interface ManifestFileEntry {
  readonly filename: string;
  readonly sizeBytes: number;
  readonly sha256: string;
}

export interface RunnerManifest {
  readonly schemaVersion: string;
  readonly scan_id: string;
  readonly target_repo: string;
  readonly commit_sha: string;
  readonly runner_repo: string;
  readonly workflow_path: string;
  readonly run_id: string;
  readonly run_attempt: number;
  readonly event: string;
  readonly started_at: string;
  readonly completed_at: string;
  readonly syft_version: string | null;
  readonly grype_version: string | null;
  readonly grype_db_built_at: string | null;
  readonly collection_status: 'COMPLETE' | 'PARTIAL' | 'FAILED';
  readonly errors: readonly string[];
  readonly files: readonly ManifestFileEntry[];
}

export interface VerifiedExtractedFile {
  readonly filename: string;
  readonly artifactType: ArtifactType;
  readonly content: Buffer;
  readonly sha256: string;
  readonly sizeBytes: number;
}

export interface IngestedArchiveResult {
  readonly manifest: RunnerManifest;
  readonly files: readonly VerifiedExtractedFile[];
  readonly archiveSha256: string;
}

export function isAllowedArtifactRedirectHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return ALLOWED_REDIRECT_HOSTS.some((allowed) =>
    allowed.startsWith('.') ? lower.endsWith(allowed) : lower === allowed,
  );
}

export function validateZipEntryName(fileName: string): string {
  if (
    !fileName ||
    fileName.includes('..') ||
    fileName.includes('\\') ||
    fileName.startsWith('/') ||
    fileName.includes('\0')
  ) {
    throw new HttpError(
      422,
      'INVALID_ARTIFACT_ARCHIVE',
      'Artifact archive contains an unsafe entry path.',
    );
  }
  if (!ALLOWED_FILENAMES.has(fileName)) {
    throw new HttpError(
      422,
      'INVALID_ARTIFACT_ARCHIVE',
      `Artifact archive contains unexpected file "${fileName}".`,
    );
  }
  return fileName;
}

export async function downloadAndVerifyArchiveToTemp(options: {
  readonly downloadUrl: string;
  readonly pat: string;
  readonly expectedDigest: string | null | undefined;
  readonly fetchFn?: typeof fetch;
  readonly timeoutMs?: number;
}): Promise<{ readonly tempPath: string; readonly archiveSha256: string }> {
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 30_000;

  if (!options.expectedDigest || !SHA256_DIGEST_REGEX.test(options.expectedDigest)) {
    throw new HttpError(
      422,
      'ARTIFACT_DIGEST_MISSING',
      'GitHub artifact digest is missing or unsupported; refusing unverifiable archive.',
    );
  }
  const expectedHex = SHA256_DIGEST_REGEX.exec(options.expectedDigest)![1]!;

  let currentUrl = options.downloadUrl;
  let response: Response | null = null;

  for (let hop = 0; hop <= 2; hop++) {
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'SupplyGuard-Capstone/0.1',
    };
    // Never forward GitHub PAT to redirected external storage hosts
    if (hop === 0) {
      headers.Authorization = `Bearer ${options.pat}`;
      headers['X-GitHub-Api-Version'] = '2022-11-28';
    }

    const res = await fetchFn(currentUrl, {
      method: 'GET',
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location || hop === 2) {
        throw new HttpError(
          503,
          'GITHUB_UNAVAILABLE',
          'Artifact download redirect limit exceeded or missing Location.',
        );
      }
      let parsed: URL;
      try {
        parsed = new URL(location);
      } catch {
        throw new HttpError(
          503,
          'GITHUB_UNAVAILABLE',
          'Artifact download returned a malformed redirect URL.',
        );
      }
      if (parsed.protocol !== 'https:' || !isAllowedArtifactRedirectHost(parsed.hostname)) {
        throw new HttpError(
          503,
          'GITHUB_UNAVAILABLE',
          'Artifact download redirected to an untrusted host.',
        );
      }
      currentUrl = parsed.toString();
      continue;
    }

    response = res;
    break;
  }

  if (!response || !response.ok || !response.body) {
    throw new HttpError(
      503,
      'GITHUB_UNAVAILABLE',
      'Failed to download artifact archive from GitHub.',
    );
  }

  const tempPath = join(tmpdir(), `supplyguard-artifact-${randomUUID()}.zip`);
  const hash = createHash('sha256');
  let downloadedBytes = 0;
  const writer = createWriteStream(tempPath);

  try {
    const reader = response.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      downloadedBytes += value.byteLength;
      if (downloadedBytes > MAX_ARCHIVE_BYTES) {
        throw new HttpError(
          422,
          'ARTIFACT_TOO_LARGE',
          'Compressed artifact archive exceeds the 25 MB limit.',
        );
      }
      hash.update(value);
      await new Promise<void>((resolve, reject) => {
        writer.write(value, (err) => (err ? reject(err) : resolve()));
      });
    }
    await new Promise<void>((resolve, reject) => {
      writer.end((err?: Error | null) => (err ? reject(err) : resolve()));
    });

    const archiveSha256 = hash.digest('hex');
    if (archiveSha256 !== expectedHex) {
      throw new HttpError(
        422,
        'ARTIFACT_DIGEST_MISMATCH',
        'Downloaded artifact archive SHA-256 does not match GitHub artifact digest.',
      );
    }

    return { tempPath, archiveSha256 };
  } catch (err) {
    writer.destroy();
    await rm(tempPath, { force: true }).catch(() => {});
    throw err;
  }
}

export async function extractAndVerifyArchive(
  tempPath: string,
  expected: {
    readonly scanId: string;
    readonly targetRepo: string;
    readonly commitSha: string;
    readonly runnerRepo: string;
    readonly workflowPath: string;
    readonly runId: string;
    readonly runAttempt: number;
  },
): Promise<{
  readonly manifest: RunnerManifest;
  readonly files: readonly VerifiedExtractedFile[];
}> {
  const entries = await new Promise<Map<string, Buffer>>((resolve, reject) => {
    yauzl.open(tempPath, { lazyEntries: true }, (openErr, zipfile) => {
      if (openErr || !zipfile) {
        reject(
          new HttpError(422, 'INVALID_ARTIFACT_ARCHIVE', 'Unable to open artifact ZIP archive.'),
        );
        return;
      }

      const extracted = new Map<string, Buffer>();
      let entryCount = 0;
      let totalUncompressed = 0;

      zipfile.on('error', () => {
        reject(new HttpError(422, 'INVALID_ARTIFACT_ARCHIVE', 'Corrupted artifact ZIP archive.'));
      });

      zipfile.on('entry', (entry: yauzl.Entry) => {
        entryCount += 1;
        if (entryCount > MAX_ZIP_ENTRIES) {
          zipfile.close();
          reject(
            new HttpError(
              422,
              'INVALID_ARTIFACT_ARCHIVE',
              'Artifact archive exceeds maximum 20 entries.',
            ),
          );
          return;
        }

        // Reject directories and Unix symlinks (externalFileAttributes upper 16 bits mode 0120000)
        const unixMode = (entry.externalFileAttributes >>> 16) & 0o170000;
        if (entry.fileName.endsWith('/') || unixMode === 0o120000) {
          zipfile.close();
          reject(
            new HttpError(
              422,
              'INVALID_ARTIFACT_ARCHIVE',
              'Artifact archive contains unsupported directory or symlink entry.',
            ),
          );
          return;
        }

        let safeName: string;
        try {
          safeName = validateZipEntryName(entry.fileName);
        } catch (err) {
          zipfile.close();
          reject(err);
          return;
        }

        if (extracted.has(safeName)) {
          zipfile.close();
          reject(
            new HttpError(
              422,
              'INVALID_ARTIFACT_ARCHIVE',
              `Duplicate entry "${safeName}" in artifact archive.`,
            ),
          );
          return;
        }

        if (entry.uncompressedSize > MAX_ENTRY_BYTES) {
          zipfile.close();
          reject(
            new HttpError(
              422,
              'ARTIFACT_TOO_LARGE',
              `Entry "${safeName}" exceeds 15 MB per-file limit.`,
            ),
          );
          return;
        }

        if (
          entry.compressedSize > 0 &&
          entry.uncompressedSize / entry.compressedSize > MAX_COMPRESSION_RATIO
        ) {
          zipfile.close();
          reject(
            new HttpError(
              422,
              'INVALID_ARTIFACT_ARCHIVE',
              'Artifact entry exceeded maximum compression ratio (possible ZIP bomb).',
            ),
          );
          return;
        }

        totalUncompressed += entry.uncompressedSize;
        if (totalUncompressed > MAX_ARCHIVE_BYTES) {
          zipfile.close();
          reject(
            new HttpError(
              422,
              'ARTIFACT_TOO_LARGE',
              'Uncompressed artifact archive exceeds 25 MB limit.',
            ),
          );
          return;
        }

        zipfile.openReadStream(entry, (streamErr, readStream) => {
          if (streamErr || !readStream) {
            zipfile.close();
            reject(
              new HttpError(
                422,
                'INVALID_ARTIFACT_ARCHIVE',
                `Failed to read entry "${safeName}" from ZIP.`,
              ),
            );
            return;
          }

          const chunks: Buffer[] = [];
          let actualSize = 0;

          readStream.on('data', (chunk: Buffer) => {
            actualSize += chunk.byteLength;
            if (actualSize > MAX_ENTRY_BYTES) {
              readStream.destroy();
              zipfile.close();
              reject(
                new HttpError(
                  422,
                  'ARTIFACT_TOO_LARGE',
                  `Entry "${safeName}" exceeded 15 MB while streaming.`,
                ),
              );
              return;
            }
            chunks.push(chunk);
          });

          readStream.on('end', () => {
            extracted.set(safeName, Buffer.concat(chunks));
            zipfile.readEntry();
          });

          readStream.on('error', () => {
            zipfile.close();
            reject(
              new HttpError(422, 'INVALID_ARTIFACT_ARCHIVE', `Stream error reading "${safeName}".`),
            );
          });
        });
      });

      zipfile.on('end', () => {
        resolve(extracted);
      });

      zipfile.readEntry();
    });
  });

  const manifestBuf = entries.get('manifest.json');
  if (!manifestBuf) {
    throw new HttpError(422, 'MANIFEST_MISSING', 'Artifact archive is missing manifest.json.');
  }

  let manifest: RunnerManifest;
  try {
    manifest = JSON.parse(manifestBuf.toString('utf8')) as RunnerManifest;
  } catch {
    throw new HttpError(422, 'INVALID_MANIFEST', 'manifest.json is not valid JSON.');
  }

  if (
    manifest.schemaVersion !== '1.0' ||
    manifest.scan_id !== expected.scanId ||
    manifest.target_repo.toLowerCase() !== expected.targetRepo.toLowerCase() ||
    manifest.commit_sha.toLowerCase() !== expected.commitSha.toLowerCase() ||
    manifest.runner_repo.toLowerCase() !== expected.runnerRepo.toLowerCase() ||
    manifest.workflow_path !== expected.workflowPath ||
    String(manifest.run_id) !== String(expected.runId) ||
    Number(manifest.run_attempt) !== expected.runAttempt ||
    manifest.event !== 'workflow_dispatch' ||
    !Array.isArray(manifest.files)
  ) {
    throw new HttpError(
      422,
      'PROVENANCE_MISMATCH',
      'manifest.json provenance fields do not match the expected scan or workflow run.',
    );
  }

  if (manifest.files.some((f) => f.filename === 'manifest.json')) {
    throw new HttpError(
      422,
      'INVALID_MANIFEST',
      'manifest.json must not include itself in the files hash list.',
    );
  }

  const verifiedFiles: VerifiedExtractedFile[] = [
    {
      filename: 'manifest.json',
      artifactType: 'MANIFEST',
      content: manifestBuf,
      sha256: createHash('sha256').update(manifestBuf).digest('hex'),
      sizeBytes: manifestBuf.byteLength,
    },
  ];

  for (const fileMeta of manifest.files) {
    if (
      typeof fileMeta.filename !== 'string' ||
      typeof fileMeta.sha256 !== 'string' ||
      !SHA256_HEX_REGEX.test(fileMeta.sha256)
    ) {
      throw new HttpError(422, 'INVALID_MANIFEST', 'Invalid file entry metadata in manifest.json.');
    }

    const content = entries.get(fileMeta.filename);
    if (!content) {
      throw new HttpError(
        422,
        'MANIFEST_FILE_MISSING',
        `Declared manifest file "${fileMeta.filename}" is missing from archive.`,
      );
    }

    const actualSha = createHash('sha256').update(content).digest('hex');
    if (actualSha !== fileMeta.sha256.toLowerCase()) {
      throw new HttpError(
        422,
        'ARTIFACT_HASH_MISMATCH',
        `SHA-256 mismatch for "${fileMeta.filename}".`,
      );
    }

    verifiedFiles.push({
      filename: fileMeta.filename,
      artifactType: FILENAME_TO_ARTIFACT_TYPE[fileMeta.filename]!,
      content,
      sha256: actualSha,
      sizeBytes: content.byteLength,
    });
  }

  return { manifest, files: verifiedFiles };
}
