import { useMemo, useState } from 'react'
import {
  ColumnDef,
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  SortingState,
  useReactTable,
} from '@tanstack/react-table'
import {
  ArrowUpDown,
  Box,
  Download,
  FileJson,
  PackageSearch,
  Search,
  Upload,
} from 'lucide-react'
import type { CycloneDxDocument } from '../../lib/api'
import { normalizeSbomComponents } from '../../lib/analytics'
import type { NormalizedComponent, ProjectSummary } from '../../lib/types'
import {
  EmptyState,
  SeverityBadge,
  SlideDrawer,
  StatusBadge,
  ResourceNotice,
  SurfaceCard,
} from '../ui/Primitives'

export function SbomExplorerPage({
  summaries,
  isDemoActive,
  selectedProjectId,
  onRetry,
  onSelectProject,
}: {
  summaries: ProjectSummary[]
  isDemoActive: boolean
  selectedProjectId: number | null
  onRetry: () => void
  onSelectProject: (id: number) => void
}) {
  const activeSummary = useMemo(
    () => summaries.find((s) => s.project.id === selectedProjectId) ?? summaries[0] ?? null,
    [summaries, selectedProjectId],
  )

  const [uploadedDoc, setUploadedDoc] = useState<CycloneDxDocument | null>(null)
  const [uploadedName, setUploadedName] = useState('')
  const [search, setSearch] = useState('')
  const [ecosystemFilter, setEcosystemFilter] = useState('all')
  const [depTypeFilter, setDepTypeFilter] = useState('all')
  const [riskFilter, setRiskFilter] = useState('all')
  const [sorting, setSorting] = useState<SortingState>([{ id: 'vulnerabilityCount', desc: true }])
  const [selectedComponent, setSelectedComponent] = useState<NormalizedComponent | null>(null)

  const components = useMemo(() => {
    if (uploadedDoc) {
      return normalizeSbomComponents(uploadedDoc, activeSummary?.findings ?? [])
    }
    return activeSummary?.components ?? []
  }, [uploadedDoc, activeSummary])

  const vulnerabilityDataComplete = Boolean(uploadedDoc) || (
    activeSummary?.resources.vulnerabilityFindings.state === 'success' &&
    activeSummary.findingsTotal !== null &&
    activeSummary.findingsTotal <= activeSummary.findings.length
  )

  const ecosystems = useMemo(
    () => Array.from(new Set(components.map((c) => c.ecosystem))).sort(),
    [components],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return components.filter((c) => {
      if (q && !c.name.toLowerCase().includes(q) && !c.version.toLowerCase().includes(q) && !c.license.toLowerCase().includes(q)) {
        return false
      }
      if (ecosystemFilter !== 'all' && c.ecosystem !== ecosystemFilter) return false
      if (depTypeFilter !== 'all' && c.dependencyType !== depTypeFilter) return false
      if (riskFilter !== 'all' && (!vulnerabilityDataComplete || c.highestSeverity !== riskFilter)) return false
      return true
    })
  }, [components, search, ecosystemFilter, depTypeFilter, riskFilter, vulnerabilityDataComplete])

  const stats = useMemo(() => {
    const direct = components.filter((c) => c.dependencyType === 'direct').length
    const transitive = components.filter((c) => c.dependencyType === 'transitive').length
    const vulnerable = components.filter((c) => c.vulnerabilityCount > 0).length
    const licenseCounts = new Map<string, number>()
    components.forEach((c) => {
      licenseCounts.set(c.license, (licenseCounts.get(c.license) ?? 0) + 1)
    })
    const topLicenses = Array.from(licenseCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
    return { total: components.length, direct, transitive, vulnerable, topLicenses }
  }, [components])
  const sbomAvailable = Boolean(uploadedDoc) || activeSummary?.resources.sbom.state === 'success'

  const columns = useMemo<ColumnDef<NormalizedComponent>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Component',
        cell: ({ row }) => (
          <div>
            <p className="font-medium text-slate-100">{row.original.name}</p>
            {row.original.purl && (
              <p className="max-w-xs truncate font-mono text-[10px] text-slate-500">{row.original.purl}</p>
            )}
          </div>
        ),
      },
      {
        accessorKey: 'version',
        header: 'Version',
        cell: ({ row }) => <span className="font-mono text-slate-300">{row.original.version}</span>,
      },
      {
        accessorKey: 'ecosystem',
        header: 'Ecosystem',
        cell: ({ row }) => (
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-violet-300">
            {row.original.ecosystem}
          </span>
        ),
      },
      {
        accessorKey: 'license',
        header: 'License',
        cell: ({ row }) => <span className="text-slate-300">{row.original.license}</span>,
      },
      {
        accessorKey: 'dependencyType',
        header: 'Dependency Type',
        cell: ({ row }) => (
          <span className="capitalize text-slate-400">{row.original.dependencyType}</span>
        ),
      },
      {
        accessorKey: 'vulnerabilityCount',
        header: 'Vulns',
        cell: ({ row }) => (
          <span
            className={`font-mono font-semibold ${
              row.original.vulnerabilityCount > 0 ? 'text-rose-300' : 'text-slate-400'
            }`}
          >
            {vulnerabilityDataComplete ? row.original.vulnerabilityCount : '—'}
          </span>
        ),
      },
      {
        accessorKey: 'highestSeverity',
        header: 'Risk Level',
        cell: ({ row }) => <SeverityBadge severity={vulnerabilityDataComplete ? row.original.highestSeverity : 'unknown'} compact />,
      },
    ],
    [vulnerabilityDataComplete],
  )

  const table = useReactTable({
    data: filtered,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    initialState: { pagination: { pageSize: 12 } },
  })

  async function handleLocalSbomUpload(file?: File) {
    if (!file) return
    try {
      const text = await file.text()
      const parsed = JSON.parse(text) as CycloneDxDocument
      setUploadedDoc(parsed)
      setUploadedName(file.name)
    } catch {
      setUploadedName('Invalid CycloneDX JSON file')
    }
  }

  const matchedVulns = useMemo(() => {
    if (!selectedComponent || !activeSummary) return []
    return activeSummary.findings.filter(
      (f) => f.package_name.toLowerCase() === selectedComponent.name.toLowerCase(),
    )
  }, [selectedComponent, activeSummary])

  return (
    <div className="scx-animate-in space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-violet-400">
            CycloneDX Inventory
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-50">
            SBOM Explorer
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Inspect Syft-generated CycloneDX 1.5 component inventories, license distributions, and transitive depth.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {summaries.length > 0 && (
            <select
              aria-label="Select project for SBOM"
              value={activeSummary?.project.id ?? ''}
              onChange={(e) => {
                setUploadedDoc(null)
                setUploadedName('')
                onSelectProject(Number(e.target.value))
              }}
              className="h-9 rounded-lg border border-slate-400/20 bg-[#23232A] px-3 text-xs text-slate-100 outline-none focus:border-violet-400/60"
            >
              {summaries.map((s) => (
                <option key={s.project.id} value={s.project.id}>
                  {s.project.name}
                </option>
              ))}
            </select>
          )}

          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-400/20 bg-[#292931] px-3 py-2 text-xs font-medium text-slate-200 hover:border-violet-400/40">
            <Upload className="size-3.5 text-violet-300" />
            <span>Preview CycloneDX JSON</span>
            <input
              type="file"
              accept=".json,application/json"
              className="sr-only"
              onChange={(e) => {
                void handleLocalSbomUpload(e.target.files?.[0])
                e.currentTarget.value = ''
              }}
            />
          </label>

          {activeSummary?.latestScan && !isDemoActive && activeSummary.sbomMetadata && (
            <a
              href={`/api/v1/scans/${activeSummary.latestScan.id}/sbom/content`}
              download={`supplychainx-${activeSummary.project.name}.cdx.json`}
              className="inline-flex items-center gap-1.5 rounded-lg bg-violet-500/20 px-3 py-2 text-xs font-semibold text-violet-200 hover:bg-violet-500/30"
            >
              <Download className="size-3.5" /> Download CycloneDX
            </a>
          )}
        </div>
      </div>

      {!uploadedDoc && activeSummary && activeSummary.resources.sbom.state !== 'success' && (
        <ResourceNotice resource={activeSummary.resources.sbom} onRetry={onRetry} />
      )}

      {/* Metadata & KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <SurfaceCard className="p-4">
          <p className="text-[11px] text-slate-400">Total Components</p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-100">{sbomAvailable ? stats.total : '—'}</p>
        </SurfaceCard>
        <SurfaceCard className="p-4">
          <p className="text-[11px] text-slate-400">Direct Dependencies</p>
          <p className="mt-1 font-mono text-2xl font-bold text-violet-300">{sbomAvailable ? stats.direct : '—'}</p>
        </SurfaceCard>
        <SurfaceCard className="p-4">
          <p className="text-[11px] text-slate-400">Transitive Dependencies</p>
          <p className="mt-1 font-mono text-2xl font-bold text-blue-300">{sbomAvailable ? stats.transitive : '—'}</p>
        </SurfaceCard>
        <SurfaceCard className="p-4">
          <p className="text-[11px] text-slate-400">Vulnerable Packages</p>
          <p className="mt-1 font-mono text-2xl font-bold text-rose-300">{vulnerabilityDataComplete ? stats.vulnerable : '—'}</p>
        </SurfaceCard>
        <SurfaceCard className="p-4">
          <p className="text-[11px] text-slate-400">SBOM Status</p>
          <div className="mt-2">
            {uploadedName ? (
              <span className="font-mono text-xs text-violet-300">{uploadedName}</span>
            ) : activeSummary?.sbomMetadata ? (
              <StatusBadge status="completed" />
            ) : (
              <StatusBadge status={activeSummary?.resources.sbom.state === 'error' ? 'error' : activeSummary?.resources.sbom.state === 'unavailable' ? 'unavailable' : 'pending'} />
            )}
          </div>
        </SurfaceCard>
      </div>

      {/* License Distribution */}
      {stats.topLicenses.length > 0 && (
        <SurfaceCard className="p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs font-semibold text-slate-200">License Distribution</p>
            {activeSummary?.sbomMetadata && (
              <p className="font-mono text-[10px] text-slate-400">
                SHA-256: {activeSummary.sbomMetadata.sha256.slice(0, 24)}… · Format: {activeSummary.sbomMetadata.format}
              </p>
            )}
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            {stats.topLicenses.map(([lic, count]) => (
              <span
                key={lic}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-400/15 bg-[#292931] px-3 py-1.5 text-xs"
              >
                <span className="font-medium text-slate-200">{lic}</span>
                <span className="font-mono text-[11px] text-violet-300">{count}</span>
              </span>
            ))}
          </div>
        </SurfaceCard>
      )}

      {/* Search & Filters */}
      <SurfaceCard className="overflow-hidden">
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-400/12 bg-[#292931]/70 p-4">
          <div className="relative min-w-52 flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search component, version, or license…"
              aria-label="Search SBOM components"
              className="h-9 w-full rounded-lg border border-slate-400/15 bg-[#101014] pl-9 pr-3 text-xs text-slate-100 outline-none focus:border-violet-400/50"
            />
          </div>

          <select
            aria-label="Filter by ecosystem"
            value={ecosystemFilter}
            onChange={(e) => setEcosystemFilter(e.target.value)}
            className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
          >
            <option value="all">All Ecosystems</option>
            {ecosystems.map((eco) => (
              <option key={eco} value={eco}>
                {eco}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by dependency type"
            value={depTypeFilter}
            onChange={(e) => setDepTypeFilter(e.target.value)}
            className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
          >
            <option value="all">All Types</option>
            <option value="direct">Direct</option>
            <option value="transitive">Transitive</option>
          </select>

          <select
            aria-label="Filter by risk level"
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="h-9 rounded-lg border border-slate-400/15 bg-[#101014] px-2.5 text-xs text-slate-200"
          >
            <option value="all">All Risk Levels</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        {!sbomAvailable && !uploadedDoc ? (
          <div className="p-8 text-center text-xs text-amber-100" role="alert">SBOM components are unavailable; an empty component list cannot be confirmed.</div>
        ) : filtered.length === 0 ? (
          <div className="p-8">
            <EmptyState
              icon={<PackageSearch className="size-6" />}
              title="No SBOM components match"
              description={components.length === 0 ? 'The loaded SBOM contains no components.' : 'Adjust your search and filter criteria.'}
            />
          </div>
        ) : (
          <>
            <div className="max-h-[520px] overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 z-10 border-b border-slate-400/15 bg-[#292931] text-[10px] uppercase tracking-wider text-slate-400">
                  {table.getHeaderGroups().map((hg) => (
                    <tr key={hg.id}>
                      {hg.headers.map((header) => (
                        <th key={header.id} className="px-4 py-3">
                          <button
                            type="button"
                            onClick={header.column.getToggleSortingHandler()}
                            className="inline-flex items-center gap-1 hover:text-slate-100"
                          >
                            {flexRender(header.column.columnDef.header, header.getContext())}
                            <ArrowUpDown className="size-3 opacity-50" />
                          </button>
                        </th>
                      ))}
                    </tr>
                  ))}
                </thead>
                <tbody className="divide-y divide-slate-400/10">
                  {table.getRowModel().rows.map((row) => (
                    <tr
                      key={row.id}
                      onClick={() => setSelectedComponent(row.original)}
                      className="cursor-pointer transition hover:bg-[#292931]/80"
                    >
                      {row.getVisibleCells().map((cell) => (
                        <td key={cell.id} className="px-4 py-3">
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex items-center justify-between border-t border-slate-400/12 px-4 py-3 text-xs text-slate-400">
              <span>
                Showing {table.getRowModel().rows.length} of {filtered.length} components
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!table.getCanPreviousPage()}
                  onClick={() => table.previousPage()}
                  className="rounded-lg border border-slate-400/15 px-3 py-1 hover:text-slate-100"
                >
                  Previous
                </button>
                <span className="font-mono text-[11px]">
                  Page {table.getState().pagination.pageIndex + 1} / {Math.max(1, table.getPageCount())}
                </span>
                <button
                  type="button"
                  disabled={!table.getCanNextPage()}
                  onClick={() => table.nextPage()}
                  className="rounded-lg border border-slate-400/15 px-3 py-1 hover:text-slate-100"
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </SurfaceCard>

      <SlideDrawer
        open={Boolean(selectedComponent)}
        onClose={() => setSelectedComponent(null)}
        title={selectedComponent?.name ?? ''}
        subtitle={selectedComponent ? `${selectedComponent.ecosystem} · v${selectedComponent.version}` : ''}
      >
        {selectedComponent && (
          <div className="space-y-5 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-xl border border-slate-400/12 bg-[#292931] p-3">
                <p className="text-[10px] text-slate-400">Ecosystem</p>
                <p className="mt-1 font-mono font-semibold text-violet-300">{selectedComponent.ecosystem}</p>
              </div>
              <div className="rounded-xl border border-slate-400/12 bg-[#292931] p-3">
                <p className="text-[10px] text-slate-400">License</p>
                <p className="mt-1 font-semibold text-slate-100">{selectedComponent.license}</p>
              </div>
              <div className="rounded-xl border border-slate-400/12 bg-[#292931] p-3">
                <p className="text-[10px] text-slate-400">Dependency Depth</p>
                <p className="mt-1 capitalize font-semibold text-slate-100">{selectedComponent.dependencyType}</p>
              </div>
              <div className="rounded-xl border border-slate-400/12 bg-[#292931] p-3">
                <p className="text-[10px] text-slate-400">Component Risk</p>
                <div className="mt-1 flex items-center gap-2">
                  <SeverityBadge severity={selectedComponent.highestSeverity} compact />
                  <span className="font-mono text-slate-300">{selectedComponent.riskScore}/100</span>
                </div>
              </div>
            </div>

            {selectedComponent.purl && (
              <div className="rounded-xl border border-slate-400/12 bg-[#19191F] p-3">
                <p className="text-[10px] uppercase tracking-wider text-slate-500">Package URL (PURL)</p>
                <p className="mt-1 break-all font-mono text-[11px] text-slate-200">{selectedComponent.purl}</p>
              </div>
            )}

            <div>
              <h3 className="flex items-center gap-1.5 font-semibold text-slate-100">
                <Box className="size-3.5 text-violet-300" /> Direct Dependencies ({selectedComponent.dependsOn.length})
              </h3>
              {selectedComponent.dependsOn.length === 0 ? (
                <p className="mt-2 text-slate-400">No downstream dependencies declared in CycloneDX graph.</p>
              ) : (
                <ul className="mt-2 space-y-1">
                  {selectedComponent.dependsOn.map((dep) => (
                    <li key={dep} className="rounded bg-[#292931] px-2.5 py-1.5 font-mono text-[11px] text-slate-300">
                      {dep}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <h3 className="flex items-center gap-1.5 font-semibold text-slate-100">
                <FileJson className="size-3.5 text-rose-300" /> Matched Vulnerabilities ({matchedVulns.length})
              </h3>
              {matchedVulns.length === 0 ? (
                <p className="mt-2 text-slate-400">{vulnerabilityDataComplete ? 'No known vulnerabilities matched for this component.' : 'Vulnerability results are unavailable; no clean result can be inferred.'}</p>
              ) : (
                <ul className="mt-2 space-y-2">
                  {matchedVulns.map((v) => (
                    <li key={v.id} className="rounded-xl border border-rose-500/25 bg-rose-500/8 p-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-rose-200">{v.vulnerability_id}</span>
                        <SeverityBadge severity={v.severityBucket} compact />
                      </div>
                      <p className="mt-1 text-slate-200">{v.summary || 'Advisory details available in Findings.'}</p>
                      <p className="mt-1 font-mono text-[11px] text-slate-400">
                        {v.fixed_versions.length ? `Fixed in ${v.fixed_versions.join(', ')}` : 'No fixed version supplied'}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </SlideDrawer>
    </div>
  )
}
