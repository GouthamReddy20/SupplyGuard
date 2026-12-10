import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { App } from './App';
import type { FrontendEnvResult } from './config/env';

const UNCONFIGURED_ENV: FrontendEnvResult = {
  ok: false,
  apiBaseUrl: 'http://localhost:4000/api/v1',
  errors: ['VITE_SUPABASE_URL is required.'],
  isProd: false,
};

describe('SupplyGuard App shell', () => {
  it('renders heading and unconfigured alert without network calls when autoCheckHealth is disabled', () => {
    render(<App autoCheckHealth={false} envResult={UNCONFIGURED_ENV} />);

    expect(screen.getByRole('heading', { name: 'SupplyGuard' })).toBeInTheDocument();
    expect(screen.getByText(/Not checked/i)).toBeInTheDocument();
    expect(screen.getByText(/Authentication Provider Not Configured/i)).toBeInTheDocument();
  });

  it('displays connected status when healthFetcher resolves ok', async () => {
    render(
      <App
        autoCheckHealth={true}
        envResult={UNCONFIGURED_ENV}
        healthFetcher={async () => ({
          ok: true,
          status: 'ok',
          timestamp: '2026-12-10T00:00:00.000Z',
        })}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText(/Connected \(ok\)/i)).toBeInTheDocument();
    });
  });

  it('displays offline status when healthFetcher returns failure', async () => {
    render(
      <App
        autoCheckHealth={true}
        envResult={UNCONFIGURED_ENV}
        healthFetcher={async () => ({
          ok: false,
          message: 'Connection refused',
        })}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText(/Offline \(Connection refused\)/i)).toBeInTheDocument();
    });
  });
});
