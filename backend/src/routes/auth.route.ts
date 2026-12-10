import { Router, type RequestHandler } from 'express';
import { getAuthenticatedUser, requireAuth } from '../middleware/requireAuth.js';

export function createAuthRouter(authMiddleware: RequestHandler = requireAuth): Router {
  const router = Router();

  router.get('/me', authMiddleware, (req, res) => {
    const user = getAuthenticatedUser(req);
    res.status(200).json({
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        role: user.role,
      },
    });
  });

  return router;
}
