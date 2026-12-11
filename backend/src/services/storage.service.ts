import { createClient } from '@supabase/supabase-js';
import { env } from '../config/env.js';
import { HttpError } from '../middleware/errorHandler.js';

export interface ArtifactStorageService {
  uploadPrivateArtifact(
    scanId: string,
    filename: string,
    content: Buffer,
    contentType?: string,
  ): Promise<{ readonly bucket: string; readonly key: string }>;
  uploadPrivateObject?(
    key: string,
    content: Buffer,
    contentType?: string,
  ): Promise<{ readonly bucket: string; readonly key: string }>;
  downloadPrivateArtifact?(key: string): Promise<Buffer>;
  deletePrivateArtifact?(key: string): Promise<void>;
}

export function createSupabaseArtifactStorage(
  supabaseUrl: string | undefined = env.supabaseUrl,
  serviceRoleKey: string | undefined = env.supabaseServiceRoleKey,
  bucket: string = env.supabaseArtifactsBucket,
): ArtifactStorageService {
  const client =
    supabaseUrl && serviceRoleKey
      ? createClient(supabaseUrl, serviceRoleKey, {
          auth: { persistSession: false, autoRefreshToken: false },
        })
      : null;

  return {
    async uploadPrivateArtifact(
      scanId,
      filename,
      content,
      contentType = 'application/json',
    ): Promise<{ readonly bucket: string; readonly key: string }> {
      if (!client) {
        throw new HttpError(
          503,
          'STORAGE_NOT_CONFIGURED',
          'Private artifact storage is not configured.',
        );
      }

      const key = `scans/${scanId}/${filename}`;
      const { error } = await client.storage.from(bucket).upload(key, content, {
        contentType,
        upsert: true,
      });

      if (error) {
        throw new HttpError(
          503,
          'STORAGE_UNAVAILABLE',
          'Failed to persist verified artifact to private storage.',
        );
      }

      return { bucket, key };
    },

    async uploadPrivateObject(
      key: string,
      content: Buffer,
      contentType = 'application/json',
    ): Promise<{ readonly bucket: string; readonly key: string }> {
      if (!client) {
        throw new HttpError(
          503,
          'STORAGE_NOT_CONFIGURED',
          'Private artifact storage is not configured.',
        );
      }

      const { error } = await client.storage.from(bucket).upload(key, content, {
        contentType,
        upsert: false,
      });

      if (error) {
        throw new HttpError(
          503,
          'STORAGE_UNAVAILABLE',
          'Failed to persist SBOM artifact to private storage.',
        );
      }

      return { bucket, key };
    },

    async downloadPrivateArtifact(key: string): Promise<Buffer> {
      if (!client) {
        throw new HttpError(
          503,
          'STORAGE_NOT_CONFIGURED',
          'Private artifact storage is not configured.',
        );
      }

      const { data, error } = await client.storage.from(bucket).download(key);
      if (error || !data) {
        throw new HttpError(
          503,
          'STORAGE_UNAVAILABLE',
          'Failed to download artifact from private storage.',
        );
      }

      return Buffer.from(await data.arrayBuffer());
    },

    async deletePrivateArtifact(key: string): Promise<void> {
      if (!client) {
        return;
      }

      const { error } = await client.storage.from(bucket).remove([key]);
      if (error) {
        throw new Error(`Storage cleanup failed for ${key}: ${error.message}`);
      }
    },
  };
}

export const defaultArtifactStorage: ArtifactStorageService = createSupabaseArtifactStorage();
