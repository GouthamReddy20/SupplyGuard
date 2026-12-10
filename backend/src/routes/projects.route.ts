import { Router, type RequestHandler } from 'express';
import { getAuthenticatedUser, requireAuth } from '../middleware/requireAuth.js';
import { defaultProjectService, type ProjectService } from '../services/project.service.js';
import {
  createProjectBodySchema,
  formatZodValidationError,
  listProjectsQuerySchema,
  projectIdParamsSchema,
} from '../validators/project.schema.js';

export function createProjectsRouter(
  authMiddleware: RequestHandler = requireAuth,
  projectService: ProjectService = defaultProjectService,
): Router {
  const router = Router();

  router.use(authMiddleware);

  router.post('/', async (req, res) => {
    const user = getAuthenticatedUser(req);
    const parsed = createProjectBodySchema.safeParse(req.body);
    if (!parsed.success) {
      throw formatZodValidationError(parsed.error);
    }

    const project = await projectService.createProject(user.id, parsed.data);
    res.status(201).json({ project });
  });

  router.get('/', async (req, res) => {
    const user = getAuthenticatedUser(req);
    const parsed = listProjectsQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      throw formatZodValidationError(parsed.error);
    }

    const result = await projectService.listProjects(user.id, parsed.data);
    res.status(200).json(result);
  });

  router.get('/:id', async (req, res) => {
    const user = getAuthenticatedUser(req);
    const parsed = projectIdParamsSchema.safeParse(req.params);
    if (!parsed.success) {
      throw formatZodValidationError(parsed.error);
    }

    const project = await projectService.getProjectById(user.id, parsed.data.id);
    res.status(200).json({ project });
  });

  router.delete('/:id', async (req, res) => {
    const user = getAuthenticatedUser(req);
    const parsed = projectIdParamsSchema.safeParse(req.params);
    if (!parsed.success) {
      throw formatZodValidationError(parsed.error);
    }

    await projectService.deleteProject(user.id, parsed.data.id);
    res.status(204).send();
  });

  return router;
}
