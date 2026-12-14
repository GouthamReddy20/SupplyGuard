import { Router } from 'express';
import { requireAuth } from '../middleware/requireAuth.js';
import { defaultDashboardService, type DashboardService } from '../services/dashboard.service.js';

export function createDashboardRouter(
  dashboardService: DashboardService = defaultDashboardService,
  authMiddleware = requireAuth,
): Router {
  const router = Router();

  router.get('/dashboard/overview', authMiddleware, async (req, res) => {
    const overview = await dashboardService.getOverview(req.user!.id);
    res.status(200).json(overview);
  });

  return router;
}
