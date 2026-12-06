import { describe, expect, it } from 'vitest'
import {
  buildGlobeTopology,
  computeRiskScore,
  computeSeveritySummary,
  extractCvssAndBucket,
  extractEcosystemFromPurl,
  normalizeSeverity,
  normalizeSecuritySeverity,
  normalizeSbomComponents,
} from './analytics'
import { createDemoWorkspaceData } from './demoData'
import type { CycloneDxDocument, VulnerabilityFinding } from './api'

describe('analytics helpers', () => {
  it('parses ecosystems from CycloneDX purls', () => {
    expect(extractEcosystemFromPurl('pkg:npm/lodash@4.17.20')).toBe('npm')
    expect(extractEcosystemFromPurl('pkg:pypi/fastapi@0.110.0')).toBe('pypi')
    expect(extractEcosystemFromPurl(null)).toBe('generic')
  })

  it('classifies CVSS scores and severity labels accurately', () => {
    const base: VulnerabilityFinding = {
      id: 'f1',
      scan_execution_id: 's1',
      scanner_version: '2.7.1',
      vulnerability_id: 'CVE-2024-0001',
      aliases: [],
      ecosystem: 'npm',
      package_name: 'pkg',
      installed_version: '1.0.0',
      affected_ranges: [],
      fixed_versions: [],
      references: [],
      severity: [{ type: 'CVSS_V3', score: '9.8' }],
      summary: null,
    }
    expect(extractCvssAndBucket(base)).toEqual({ cvssScore: 9.8, severityBucket: 'critical' })
    expect(
      extractCvssAndBucket({ ...base, severity: [{ type: 'CVSS_V3', score: '7.5' }] }),
    ).toEqual({ cvssScore: 7.5, severityBucket: 'high' })
    expect(
      extractCvssAndBucket({ ...base, severity: [{ type: 'LABEL', value: 'medium' }] }),
    ).toEqual({ cvssScore: null, severityBucket: 'medium' })
  })

  it('keeps missing and unrecognized severities unknown and out of high counts', () => {
    expect(normalizeSeverity('CRITICAL')).toBe('critical')
    expect(normalizeSeverity(' High ')).toBe('high')
    expect(normalizeSeverity('Medium')).toBe('medium')
    expect(normalizeSeverity('LOW')).toBe('low')
    expect(normalizeSeverity(undefined)).toBe('unknown')
    expect(normalizeSeverity(null)).toBe('unknown')
    expect(normalizeSeverity({ severity: 'high' })).toBe('unknown')
    expect(normalizeSeverity('blocker')).toBe('unknown')
    expect(normalizeSecuritySeverity('ERROR')).toBe('error')
    expect(normalizeSecuritySeverity('warning')).toBe('warning')
    expect(normalizeSecuritySeverity(null)).toBe('unknown')

    const base: VulnerabilityFinding = {
      id: 'unknown-severity',
      scan_execution_id: 'scan',
      scanner_version: '2.7.1',
      vulnerability_id: 'GHSA-unknown',
      aliases: [],
      ecosystem: null,
      package_name: 'fixture',
      installed_version: '1.0.0',
      affected_ranges: [],
      fixed_versions: [],
      references: [],
      severity: null,
      summary: null,
    }
    const unknown = extractCvssAndBucket(base)
    expect(unknown).toEqual({ cvssScore: null, severityBucket: 'unknown' })
    const counts = computeSeveritySummary([{ severityBucket: unknown.severityBucket }])
    expect(counts.unknown).toBe(1)
    expect(counts.high).toBe(0)
    expect(extractCvssAndBucket({ ...base, severity: [{ value: 'NOT_A_SEVERITY' }] }).severityBucket).toBe('unknown')
  })

  it('normalizes CycloneDX components, direct/transitive edges, and vulnerability counts', () => {
    const doc: CycloneDxDocument = {
      metadata: { component: { 'bom-ref': 'root', name: 'app' } },
      components: [
        { 'bom-ref': 'c1', name: 'express', version: '4.18.2', purl: 'pkg:npm/express@4.18.2', licenses: [{ license: { id: 'MIT' } }] },
        { 'bom-ref': 'c2', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' },
      ],
      dependencies: [
        { ref: 'root', dependsOn: ['c1'] },
        { ref: 'c1', dependsOn: ['c2'] },
      ],
    }
    const findings: VulnerabilityFinding[] = [
      {
        id: 'vf-1',
        scan_execution_id: 's1',
        scanner_version: '2.7.1',
        vulnerability_id: 'GHSA-1',
        aliases: [],
        ecosystem: 'npm',
        package_name: 'lodash',
        installed_version: '4.17.20',
        affected_ranges: [],
        fixed_versions: ['4.17.21'],
        references: [],
        severity: [{ type: 'CVSS_V3', score: '7.2' }],
        summary: 'Test vuln',
      },
    ]
    const normalized = normalizeSbomComponents(doc, findings)
    expect(normalized).toHaveLength(2)
    expect(normalized[0].dependencyType).toBe('direct')
    expect(normalized[1].dependencyType).toBe('transitive')
    expect(normalized[1].vulnerabilityCount).toBe(1)
    expect(normalized[1].highestSeverity).toBe('high')
  })

  it('computes bounded risk scores and globe topology nodes', () => {
    const demo = createDemoWorkspaceData()
    expect(demo.length).toBeGreaterThanOrEqual(3)
    const globe = buildGlobeTopology(demo)
    expect(globe.nodes.some((n) => n.kind === 'project')).toBe(true)
    expect(globe.arcs.length).toBeGreaterThan(0)
    expect(computeRiskScore({ critical: 2, high: 3, medium: 1, low: 0, unknown: 0 }, 1, 10)).toBeGreaterThan(50)
  })
})
