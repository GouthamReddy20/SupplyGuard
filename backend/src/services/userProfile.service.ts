import { Prisma } from '@prisma/client';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';

export type AppUserRole = 'RESEARCHER' | 'ADMIN';

export interface UserRecord {
  readonly id: string;
  readonly supabaseAuthId: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly role: AppUserRole;
}

export interface UserRepository {
  findUnique(args: { where: { supabaseAuthId: string } }): Promise<UserRecord | null>;
  create(args: {
    data: { supabaseAuthId: string; email: string; role: AppUserRole };
  }): Promise<UserRecord>;
  update(args: { where: { id: string }; data: { email: string } }): Promise<UserRecord>;
}

export interface ResolveUserInput {
  readonly supabaseAuthId: string;
  readonly email: string;
}

export type UserProfileResolver = (input: ResolveUserInput) => Promise<UserRecord>;

function isUniqueConstraintError(err: unknown): boolean {
  if (err instanceof Prisma.PrismaClientKnownRequestError) {
    return err.code === 'P2002';
  }
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: unknown }).code === 'P2002'
  );
}

export function createUserProfileResolver(userRepo: UserRepository): UserProfileResolver {
  return async ({ supabaseAuthId, email }: ResolveUserInput): Promise<UserRecord> => {
    const normalizedEmail = email.trim().toLowerCase();

    try {
      const existing = await userRepo.findUnique({ where: { supabaseAuthId } });

      if (existing) {
        if (existing.email === normalizedEmail) {
          return existing;
        }
        try {
          return await userRepo.update({
            where: { id: existing.id },
            data: { email: normalizedEmail },
          });
        } catch (err) {
          if (isUniqueConstraintError(err)) {
            throw new HttpError(
              409,
              'EMAIL_CONFLICT',
              'Email address is already associated with another account.',
            );
          }
          throw err;
        }
      }

      try {
        return await userRepo.create({
          data: {
            supabaseAuthId,
            email: normalizedEmail,
            role: 'RESEARCHER',
          },
        });
      } catch (err) {
        if (!isUniqueConstraintError(err)) {
          throw err;
        }

        const concurrentUser = await userRepo.findUnique({ where: { supabaseAuthId } });
        if (concurrentUser) {
          return concurrentUser;
        }

        throw new HttpError(
          409,
          'EMAIL_CONFLICT',
          'Email address is already associated with another account.',
        );
      }
    } catch (err) {
      if (err instanceof HttpError) {
        throw err;
      }
      throw new HttpError(
        503,
        'DATABASE_UNAVAILABLE',
        'Authentication storage is temporarily unavailable.',
      );
    }
  };
}

export const resolveOrProvisionUser: UserProfileResolver = createUserProfileResolver(prisma.user);
