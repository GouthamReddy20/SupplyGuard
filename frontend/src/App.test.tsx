import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { App } from './App';

describe('SupplyGuard App skeleton', () => {
  it('renders heading without network calls when autoCheckHealth is disabled', () => {
    render(<App autoCheckHealth={false} />);

    expect(screen.getByRole('heading', { name: /SupplyGuard/i })).toBeInTheDocument();
    expect(screen.getByText(/Not checked/i)).toBeInTheDocument();
  });

  it('displays connected status when healthFetcher resolves ok', async () => {
    render(
      <App
        autoCheckHealth={true}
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
