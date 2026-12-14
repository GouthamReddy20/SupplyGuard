const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export type AppRoute =
  | { readonly name: 'login' }
  | { readonly name: 'overview' }
  | { readonly name: 'projects' }
  | { readonly name: 'project_detail'; readonly projectId: string }
  | { readonly name: 'scan_workspace'; readonly scanId: string }
  | { readonly name: 'assurance_report'; readonly scanId: string; readonly decisionId: string }
  | { readonly name: 'not_found'; readonly path: string };

export function sanitizeReturnToPath(raw: string | null | undefined): string {
  if (!raw) return '/';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\')) {
    return '/';
  }
  if (/[\r\n]/.test(trimmed) || trimmed.startsWith('/login')) {
    return '/';
  }
  return trimmed;
}

export function parseRoute(pathname: string): AppRoute {
  const clean = pathname.split('?')[0]?.split('#')[0] ?? '/';
  if (clean === '/login') {
    return { name: 'login' };
  }
  if (clean === '/' || clean === '') {
    return { name: 'overview' };
  }
  if (clean === '/projects') {
    return { name: 'projects' };
  }

  const projectMatch = /^\/projects\/([^/]+)$/.exec(clean);
  if (projectMatch?.[1] && UUID_REGEX.test(projectMatch[1])) {
    return { name: 'project_detail', projectId: projectMatch[1] };
  }

  const reportMatch = /^\/scans\/([^/]+)\/reports\/([^/]+)$/.exec(clean);
  if (
    reportMatch?.[1] &&
    reportMatch[2] &&
    UUID_REGEX.test(reportMatch[1]) &&
    UUID_REGEX.test(reportMatch[2])
  ) {
    return { name: 'assurance_report', scanId: reportMatch[1], decisionId: reportMatch[2] };
  }

  const scanMatch = /^\/scans\/([^/]+)$/.exec(clean);
  if (scanMatch?.[1] && UUID_REGEX.test(scanMatch[1])) {
    return { name: 'scan_workspace', scanId: scanMatch[1] };
  }

  return { name: 'not_found', path: clean };
}

export function isUuid(value: string): boolean {
  return UUID_REGEX.test(value);
}
