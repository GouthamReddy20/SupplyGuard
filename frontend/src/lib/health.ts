export type HealthResult =
  { ok: true; status: string; timestamp: string } | { ok: false; message: string };

export async function fetchHealthStatus(
  apiBaseUrl: string,
  fetchFn: typeof fetch = fetch,
): Promise<HealthResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);

  try {
    const response = await fetchFn(`${apiBaseUrl.replace(/\/$/, '')}/health`, {
      signal: controller.signal,
    });
    if (!response.ok) {
      return { ok: false, message: `HTTP ${response.status}` };
    }
    const data = (await response.json()) as { status?: string; timestamp?: string };
    return {
      ok: true,
      status: data.status ?? 'ok',
      timestamp: data.timestamp ?? '',
    };
  } catch (err) {
    return {
      ok: false,
      message: err instanceof Error ? err.message : 'Unable to reach backend',
    };
  } finally {
    clearTimeout(timer);
  }
}
