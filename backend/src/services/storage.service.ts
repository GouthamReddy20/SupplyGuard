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
  };
}

export const defaultArtifactStorage: ArtifactStorageService = createSupabaseArtifactStorage();
