import { useEffect, useState } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type {
  ComponentNeighborhoodDto,
  SbomArtifactDto,
  SbomComparisonDto,
  SbomDetailDto,
} from '../types/api';
import { StatusBadge } from './StatusBadge';

export interface SbomExplorerProps {
  readonly sboms: readonly SbomArtifactDto[];
  readonly apiClient: ApiClient;
}

export function SbomExplorer({ sboms, apiClient }: SbomExplorerProps) {
  const [selectedSbomId, setSelectedSbomId] = useState(sboms[0]?.id ?? '');
  const [search, setSearch] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [scopeFilter, setScopeFilter] = useState<'' | 'DIRECT' | 'TRANSITIVE' | 'UNKNOWN'>('');
  const [page, setPage] = useState(1);
  const [edgesPage, setEdgesPage] = useState(1);
  const [detail, setDetail] = useState<SbomDetailDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedComponentId, setSelectedComponentId] = useState<string | null>(null);
  const [neighborhood, setNeighborhood] = useState<ComponentNeighborhoodDto | null>(null);
  const [neighborhoodLoading, setNeighborhoodLoading] = useState(false);
  const [neighborhoodError, setNeighborhoodError] = useState<string | null>(null);

  const [compareLeftId, setCompareLeftId] = useState(sboms[0]?.id ?? '');
  const [compareRightId, setCompareRightId] = useState(sboms[1]?.id ?? '');
  const [comparePage, setComparePage] = useState(1);
  const [comparison, setComparison] = useState<SbomComparisonDto | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);

  const effectiveSbomId = selectedSbomId || sboms[0]?.id || '';
  const effectiveCompareLeftId = compareLeftId || sboms[0]?.id || '';
  const effectiveCompareRightId = compareRightId || sboms[1]?.id || '';

  useEffect(() => {
    if (!effectiveSbomId || typeof apiClient.getSbomDetail !== 'function') return;
    const controller = new AbortController();
    void apiClient
      .getSbomDetail(
        effectiveSbomId,
        {
          page,
          limit: 20,
          edgesPage,
          edgesLimit: 20,
          search: appliedSearch || undefined,
          scope: scopeFilter || undefined,
        },
        controller.signal,
      )
      .then((res) => {
        if (!controller.signal.aborted) {
          setDetail(res);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setError(err instanceof ApiClientError ? err.message : 'Unable to load SBOM detail.');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [apiClient, effectiveSbomId, page, edgesPage, appliedSearch, scopeFilter]);

  async function inspectNeighborhood(componentId: string) {
    if (!effectiveSbomId || typeof apiClient.getComponentNeighborhood !== 'function') return;
    setSelectedComponentId(componentId);
    setNeighborhoodLoading(true);
    setNeighborhoodError(null);
    try {
      const res = await apiClient.getComponentNeighborhood(effectiveSbomId, componentId);
      setNeighborhood(res);
    } catch (err) {
      setNeighborhoodError(
        err instanceof ApiClientError ? err.message : 'Unable to load dependency neighborhood.',
      );
    } finally {
      setNeighborhoodLoading(false);
    }
  }

  async function runCompare(targetPage = 1) {
    if (
      !effectiveCompareLeftId ||
      !effectiveCompareRightId ||
      effectiveCompareLeftId === effectiveCompareRightId ||
      typeof apiClient.compareSboms !== 'function'
    ) {
      setCompareError('Select two different SBOM artifacts to compare.');
      return;
    }
    setCompareLoading(true);
    setCompareError(null);
    setComparePage(targetPage);
    try {
      const res = await apiClient.compareSboms(effectiveCompareLeftId, effectiveCompareRightId, {
        page: targetPage,
        limit: 20,
      });
      setComparison(res);
    } catch (err) {
      setCompareError(err instanceof ApiClientError ? err.message : 'Unable to compare SBOMs.');
    } finally {
      setCompareLoading(false);
    }
  }

  if (sboms.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-6 text-sm text-slate-600">
        No SBOM artifacts have been ingested or imported for this scan yet.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-end gap-3">
          <div className="min-w-[220px] flex-1">
            <label htmlFor="sbom-selector" className="block text-xs font-medium text-slate-700">
              SBOM Artifact
            </label>
            <select
              id="sbom-selector"
              value={selectedSbomId}
              onChange={(e) => {
                setSelectedSbomId(e.target.value);
                setPage(1);
                setEdgesPage(1);
                setSelectedComponentId(null);
                setNeighborhood(null);
              }}
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
            >
              {sboms.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.format} {s.specVersion ?? ''} ({s.origin}) — {s.componentCount} components
                </option>
              ))}
            </select>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              setPage(1);
              setAppliedSearch(search.trim());
            }}
            className="flex flex-wrap items-end gap-2"
          >
            <div>
              <label htmlFor="sbom-search" className="block text-xs font-medium text-slate-700">
                Search Component
              </label>
              <input
                id="sbom-search"
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="name, purl, or bom-ref"
                className="mt-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
              />
            </div>
            <div>
              <label htmlFor="sbom-scope" className="block text-xs font-medium text-slate-700">
                Scope
              </label>
              <select
                id="sbom-scope"
                value={scopeFilter}
                onChange={(e) => {
                  setScopeFilter(e.target.value as typeof scopeFilter);
                  setPage(1);
                }}
                className="mt-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
              >
                <option value="">All Scopes</option>
                <option value="DIRECT">DIRECT</option>
                <option value="TRANSITIVE">TRANSITIVE</option>
                <option value="UNKNOWN">UNKNOWN</option>
              </select>
            </div>
            <button
              type="submit"
              className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
            >
              Apply
            </button>
          </form>
        </div>

        {error && (
          <div
            role="alert"
            className="mt-3 rounded border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800"
          >
            {error}
          </div>
        )}

        {loading && !detail ? (
          <p className="mt-4 text-xs text-slate-500">Loading SBOM components and edges...</p>
        ) : detail ? (
          <div className="mt-4 space-y-5">
            <div>
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                  Components ({detail.componentsPagination.total})
                </h4>
                <div className="flex items-center gap-2 text-xs">
                  <button
                    type="button"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                  >
                    Prev
                  </button>
                  <span className="text-slate-600">
                    Page {detail.componentsPagination.page} /{' '}
                    {Math.max(1, detail.componentsPagination.totalPages)}
                  </span>
                  <button
                    type="button"
                    disabled={page >= detail.componentsPagination.totalPages}
                    onClick={() => setPage((p) => p + 1)}
                    className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>

              <div className="mt-2 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-1.5 pr-3">Name</th>
                      <th className="py-1.5 pr-3">Version</th>
                      <th className="py-1.5 pr-3">Scope</th>
                      <th className="py-1.5 pr-3">PURL</th>
                      <th className="py-1.5 pr-3">License</th>
                      <th className="py-1.5 text-right">Graph</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {detail.components.map((comp) => (
                      <tr
                        key={comp.id}
                        className={
                          selectedComponentId === comp.id ? 'bg-emerald-50/70' : 'hover:bg-slate-50'
                        }
                      >
                        <td className="py-2 pr-3 font-medium text-slate-900">{comp.name}</td>
                        <td className="py-2 pr-3 font-mono text-[11px] text-slate-700">
                          {comp.version ?? '—'}
                        </td>
                        <td className="py-2 pr-3">
                          <StatusBadge status={comp.dependencyScope ?? 'UNKNOWN'} />
                        </td>
                        <td className="max-w-[220px] truncate py-2 pr-3 font-mono text-[11px] text-slate-600">
                          {comp.purl ?? '—'}
                        </td>
                        <td className="py-2 pr-3 text-slate-700">
                          {comp.licenseConcluded ?? comp.licenseDeclared ?? '—'}
                        </td>
                        <td className="py-2 text-right">
                          <button
                            type="button"
                            onClick={() => void inspectNeighborhood(comp.id)}
                            className="rounded border border-slate-300 px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                          >
                            Neighborhood
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {selectedComponentId && (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/40 p-4 text-xs">
                <div className="flex items-center justify-between">
                  <h5 className="font-semibold text-slate-900">
                    Dependency Neighborhood (bounded 25 parents / 25 children)
                  </h5>
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedComponentId(null);
                      setNeighborhood(null);
                    }}
                    className="text-slate-500 hover:text-slate-800"
                  >
                    Close
                  </button>
                </div>
                {neighborhoodLoading ? (
                  <p className="mt-2 text-slate-600">Loading neighborhood...</p>
                ) : neighborhoodError ? (
                  <p className="mt-2 text-rose-700">{neighborhoodError}</p>
                ) : neighborhood ? (
                  <div className="mt-2 space-y-3">
                    <div className="flex flex-wrap gap-2 text-[11px]">
                      <span className="rounded border border-slate-200 bg-white px-2 py-0.5 text-slate-700">
                        Graph complete:{' '}
                        <strong>
                          {neighborhood.graphComplete === null
                            ? 'Unknown'
                            : neighborhood.graphComplete
                              ? 'Yes'
                              : 'No (incomplete)'}
                        </strong>
                      </span>
                      <span className="rounded border border-slate-200 bg-white px-2 py-0.5 text-slate-700">
                        Cycles in SBOM:{' '}
                        <strong>
                          {neighborhood.cyclesDetectedInSbom === null
                            ? 'Unknown'
                            : neighborhood.cyclesDetectedInSbom
                              ? 'Detected'
                              : 'None'}
                        </strong>
                      </span>
                      <span className="rounded border border-slate-200 bg-white px-2 py-0.5 text-slate-700">
                        Unresolved refs: <strong>{neighborhood.unresolvedRefCount}</strong>
                      </span>
                      <span className="rounded border border-slate-200 bg-white px-2 py-0.5 text-slate-700">
                        Root-referenced:{' '}
                        <strong>{neighborhood.isRootReferenced ? 'Yes' : 'No'}</strong>
                      </span>
                      {neighborhood.hasSelfLoop && (
                        <span className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-medium text-amber-900">
                          Self-loop detected
                        </span>
                      )}
                    </div>
                    <div className="grid gap-4 sm:grid-cols-2">
                      <div>
                        <p className="font-semibold text-slate-800">
                          Upstream Parents ({neighborhood.parents.length} of{' '}
                          {neighborhood.totalParents}
                          {neighborhood.parentsTruncated ? ', truncated at 25' : ''})
                        </p>
                        {neighborhood.parents.length === 0 ? (
                          <p className="mt-1 text-slate-600">
                            {neighborhood.graphComplete === false ||
                            neighborhood.graphComplete === null ||
                            neighborhood.unresolvedRefCount > 0
                              ? 'No recorded upstream parents (dependency graph evidence is incomplete or unverified).'
                              : 'No upstream parent components.'}
                          </p>
                        ) : (
                          <ul className="mt-1 space-y-1">
                            {neighborhood.parents.map((p) => (
                              <li
                                key={p.id}
                                className="break-all font-mono text-[11px] text-slate-700"
                              >
                                {p.name}@{p.version ?? '—'}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                      <div>
                        <p className="font-semibold text-slate-800">
                          Downstream Children ({neighborhood.children.length} of{' '}
                          {neighborhood.totalChildren}
                          {neighborhood.childrenTruncated ? ', truncated at 25' : ''})
                        </p>
                        {neighborhood.children.length === 0 ? (
                          <p className="mt-1 text-slate-600">
                            {neighborhood.graphComplete === false ||
                            neighborhood.graphComplete === null ||
                            neighborhood.unresolvedRefCount > 0
                              ? 'No recorded downstream children (dependency graph evidence is incomplete or unverified).'
                              : 'No downstream child components.'}
                          </p>
                        ) : (
                          <ul className="mt-1 space-y-1">
                            {neighborhood.children.map((c) => (
                              <li
                                key={c.id}
                                className="break-all font-mono text-[11px] text-slate-700"
                              >
                                {c.name}@{c.version ?? '—'}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>
                  </div>
                ) : null}
              </div>
            )}

            <div>
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                  Dependency Edges ({detail.edgesPagination.total})
                </h4>
                <div className="flex items-center gap-2 text-xs">
                  <button
                    type="button"
                    disabled={edgesPage <= 1}
                    onClick={() => setEdgesPage((p) => Math.max(1, p - 1))}
                    className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                  >
                    Prev
                  </button>
                  <span className="text-slate-600">
                    Page {detail.edgesPagination.page} /{' '}
                    {Math.max(1, detail.edgesPagination.totalPages)}
                  </span>
                  <button
                    type="button"
                    disabled={edgesPage >= detail.edgesPagination.totalPages}
                    onClick={() => setEdgesPage((p) => p + 1)}
                    className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
              {detail.edges.length === 0 ? (
                <p className="mt-2 text-xs text-slate-500">No dependency edges recorded.</p>
              ) : (
                <ul className="mt-2 divide-y divide-slate-100 text-xs">
                  {detail.edges.map((edge) => (
                    <li key={edge.id} className="py-1.5 font-mono text-[11px] text-slate-700">
                      {edge.parentBomRef || edge.parentComponentId} →{' '}
                      {edge.childBomRef || edge.childComponentId}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        ) : null}
      </div>

      {sboms.length >= 2 && (
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <h4 className="text-sm font-semibold text-slate-900">Compare SBOM Artifacts</h4>
          <div className="mt-3 flex flex-wrap items-end gap-3 text-xs">
            <div className="min-w-[200px] flex-1">
              <label htmlFor="sbom-compare-left" className="block font-medium text-slate-700">
                Left SBOM
              </label>
              <select
                id="sbom-compare-left"
                value={compareLeftId}
                onChange={(e) => setCompareLeftId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                {sboms.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.format} ({s.origin}) — {s.id.slice(0, 8)}
                  </option>
                ))}
              </select>
            </div>
            <div className="min-w-[200px] flex-1">
              <label htmlFor="sbom-compare-right" className="block font-medium text-slate-700">
                Right SBOM
              </label>
              <select
                id="sbom-compare-right"
                value={compareRightId}
                onChange={(e) => setCompareRightId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                {sboms.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.format} ({s.origin}) — {s.id.slice(0, 8)}
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              disabled={compareLoading}
              onClick={() => void runCompare(1)}
              className="rounded-lg bg-slate-900 px-3.5 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {compareLoading ? 'Comparing...' : 'Compare SBOMs'}
            </button>
          </div>

          {compareError && <p className="mt-2 text-xs text-rose-700">{compareError}</p>}

          {comparison && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-medium text-slate-700">
                  {comparison.comparisonKind.replace(/_/g, ' ')}
                </span>
                <span
                  className={`rounded border px-2 py-0.5 font-medium ${
                    comparison.d5Compatible
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                      : 'border-amber-200 bg-amber-50 text-amber-900'
                  }`}
                >
                  {comparison.d5Compatible ? 'D5-compatible' : 'Not D5-compatible'}
                </span>
              </div>
              <div className="flex flex-wrap gap-2">
                <span className="rounded bg-slate-100 px-2 py-1 font-medium text-slate-800">
                  Shared: {comparison.summary.sharedCount}
                </span>
                <span className="rounded bg-emerald-100 px-2 py-1 font-medium text-emerald-900">
                  Added in Right: {comparison.summary.addedCount}
                </span>
                <span className="rounded bg-rose-100 px-2 py-1 font-medium text-rose-900">
                  Removed from Left: {comparison.summary.removedCount}
                </span>
                <span className="rounded bg-amber-100 px-2 py-1 font-medium text-amber-900">
                  Version Changed: {comparison.summary.versionChangedCount}
                </span>
                <span className="rounded bg-purple-100 px-2 py-1 font-medium text-purple-900">
                  Ambiguous: {comparison.summary.ambiguousCount}
                </span>
              </div>
              {comparison.limitations.length > 0 && (
                <ul className="rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-[11px] text-amber-900 list-disc pl-6 space-y-0.5">
                  {comparison.limitations.map((lim) => (
                    <li key={lim}>{lim}</li>
                  ))}
                </ul>
              )}
              <ul className="divide-y divide-slate-100">
                {comparison.items.map((item) => (
                  <li
                    key={`${item.status}:${item.identity}`}
                    className="flex flex-wrap items-center justify-between gap-2 py-1.5"
                  >
                    <span className="min-w-0 break-all font-mono text-[11px] text-slate-800">
                      {item.identity} ({item.leftVersion ?? '—'} → {item.rightVersion ?? '—'})
                    </span>
                    <StatusBadge status={item.status} />
                  </li>
                ))}
              </ul>
              {comparison.pagination.totalPages > 1 && (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={comparePage <= 1}
                    onClick={() => void runCompare(comparePage - 1)}
                    className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                  >
                    Prev
                  </button>
                  <span>
                    Page {comparison.pagination.page} / {comparison.pagination.totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={comparePage >= comparison.pagination.totalPages}
                    onClick={() => void runCompare(comparePage + 1)}
                    className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
