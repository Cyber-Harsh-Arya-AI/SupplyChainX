import type { CycloneDxDocument, Project, SbomMetadata, ScanExecutionDetail, ScanJob, VulnerabilityFinding } from './api'
import { computeRiskScore, computeSeveritySummary, extractCvssAndBucket, normalizeSbomComponents } from './analytics'
import type { EnrichedFinding, EnrichedSecurityFinding, ProjectSummary } from './types'

const now = Date.now()
const hoursAgo = (h: number) => new Date(now - h * 3600 * 1000).toISOString()
const daysAgo = (d: number) => new Date(now - d * 86400 * 1000).toISOString()

function buildDemoSummary(
  project: Project,
  jobs: ScanJob[],
  scans: ScanExecutionDetail[],
  sbomMetadata: SbomMetadata,
  sbomDocument: CycloneDxDocument,
  rawFindings: VulnerabilityFinding[],
  rawSecrets: EnrichedSecurityFinding[],
): ProjectSummary {
  const components = normalizeSbomComponents(sbomDocument, rawFindings)
  const findings: EnrichedFinding[] = rawFindings.map((f) => {
    const { cvssScore, severityBucket } = extractCvssAndBucket(f)
    return {
      ...f,
      projectId: project.id,
      projectName: project.name,
      cvssScore,
      severityBucket,
      detectionSource: `OSV-Scanner ${f.scanner_version}`,
      triageStatus: severityBucket === 'critical' ? 'investigating' : 'open',
    }
  })
  const severityCounts = computeSeveritySummary(findings)
  const riskScore = computeRiskScore(severityCounts, rawSecrets.length, components.length)
  const postureScore = Math.max(5, 100 - riskScore)
  const healthLabel =
    severityCounts.critical > 0 || rawSecrets.length > 0
      ? 'Critical'
      : severityCounts.high > 0
        ? 'Attention'
        : 'Healthy'

  return {
    project,
    jobs,
    scans,
    latestScan: scans[0] ?? null,
    sbomMetadata,
    sbomDocument,
    components,
    findings,
    securityFindings: rawSecrets,
    riskScore,
    postureScore,
    healthLabel,
    severityCounts,
    resources: {
      jobs: { state: 'success' }, scans: { state: 'success' }, scanDetails: { state: 'success' },
      sbom: { state: 'success' }, vulnerabilityFindings: { state: 'success' }, securityFindings: { state: 'success' },
    },
    findingsTotal: findings.length,
    securityFindingsTotal: rawSecrets.length,
    componentTotal: components.length,
  }
}

export function createDemoWorkspaceData(): ProjectSummary[] {
  const gatewayProject: Project = {
    id: 9001,
    name: 'edge-api-gateway',
    repository_url: 'https://github.com/supplychainx-demo/edge-api-gateway',
    created_at: daysAgo(18),
    updated_at: hoursAgo(2),
  }

  const gatewayDoc: CycloneDxDocument = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: hoursAgo(2),
      component: { 'bom-ref': 'root-edge-gateway', type: 'application', name: 'edge-api-gateway', version: '2.4.1' },
    },
    components: [
      { 'bom-ref': 'pkg:npm/express@4.18.2', type: 'library', name: 'express', version: '4.18.2', purl: 'pkg:npm/express@4.18.2', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg:npm/jose@4.14.4', type: 'library', name: 'jose', version: '4.14.4', purl: 'pkg:npm/jose@4.14.4', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg:npm/qs@6.11.0', type: 'library', name: 'qs', version: '6.11.0', purl: 'pkg:npm/qs@6.11.0', licenses: [{ license: { id: 'BSD-3-Clause' } }] },
      { 'bom-ref': 'pkg:npm/semver@7.5.1', type: 'library', name: 'semver', version: '7.5.1', purl: 'pkg:npm/semver@7.5.1', licenses: [{ license: { id: 'ISC' } }] },
      { 'bom-ref': 'pkg:npm/axios@1.5.0', type: 'library', name: 'axios', version: '1.5.0', purl: 'pkg:npm/axios@1.5.0', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg:npm/follow-redirects@1.15.2', type: 'library', name: 'follow-redirects', version: '1.15.2', purl: 'pkg:npm/follow-redirects@1.15.2', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg:npm/lodash@4.17.20', type: 'library', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg:npm/protobufjs@7.2.4', type: 'library', name: 'protobufjs', version: '7.2.4', purl: 'pkg:npm/protobufjs@7.2.4', licenses: [{ license: { id: 'BSD-3-Clause' } }] },
    ],
    dependencies: [
      { ref: 'root-edge-gateway', dependsOn: ['pkg:npm/express@4.18.2', 'pkg:npm/jose@4.14.4', 'pkg:npm/axios@1.5.0', 'pkg:npm/protobufjs@7.2.4'] },
      { ref: 'pkg:npm/express@4.18.2', dependsOn: ['pkg:npm/qs@6.11.0', 'pkg:npm/lodash@4.17.20'] },
      { ref: 'pkg:npm/axios@1.5.0', dependsOn: ['pkg:npm/follow-redirects@1.15.2'] },
      { ref: 'pkg:npm/jose@4.14.4', dependsOn: ['pkg:npm/semver@7.5.1'] },
    ],
  }

  const gatewayFindings: VulnerabilityFinding[] = [
    {
      id: 'demo-f-1',
      scan_execution_id: 'demo-scan-1',
      scanner_version: '2.7.1',
      vulnerability_id: 'GHSA-35jh-r3h4-6jhm',
      aliases: ['CVE-2021-23337'],
      ecosystem: 'npm',
      package_name: 'lodash',
      installed_version: '4.17.20',
      affected_ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
      fixed_versions: ['4.17.21'],
      references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm' }],
      severity: [{ type: 'CVSS_V3', score: '7.2' }],
      summary: 'Command injection in lodash template function',
    },
    {
      id: 'demo-f-2',
      scan_execution_id: 'demo-scan-1',
      scanner_version: '2.7.1',
      vulnerability_id: 'GHSA-h755-8qp9-cq85',
      aliases: ['CVE-2023-36665'],
      ecosystem: 'npm',
      package_name: 'protobufjs',
      installed_version: '7.2.4',
      affected_ranges: [{ type: 'SEMVER', events: [{ introduced: '7.0.0' }, { fixed: '7.2.5' }] }],
      fixed_versions: ['7.2.5'],
      references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-h755-8qp9-cq85' }],
      severity: [{ type: 'CVSS_V3', score: '9.8' }],
      summary: 'Prototype pollution allows arbitrary property overwrite via untrusted input',
    },
    {
      id: 'demo-f-3',
      scan_execution_id: 'demo-scan-1',
      scanner_version: '2.7.1',
      vulnerability_id: 'GHSA-j8xg-fqg3-53r7',
      aliases: ['CVE-2024-28849'],
      ecosystem: 'npm',
      package_name: 'follow-redirects',
      installed_version: '1.15.2',
      affected_ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.15.6' }] }],
      fixed_versions: ['1.15.6'],
      references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-j8xg-fqg3-53r7' }],
      severity: [{ type: 'CVSS_V3', score: '6.5' }],
      summary: 'Improper handling of Proxy-Authorization header across cross-domain redirects',
    },
    {
      id: 'demo-f-4',
      scan_execution_id: 'demo-scan-1',
      scanner_version: '2.7.1',
      vulnerability_id: 'GHSA-c2qf-rxjj-qqgw',
      aliases: ['CVE-2022-25883'],
      ecosystem: 'npm',
      package_name: 'semver',
      installed_version: '7.5.1',
      affected_ranges: [{ type: 'SEMVER', events: [{ introduced: '7.0.0' }, { fixed: '7.5.2' }] }],
      fixed_versions: ['7.5.2'],
      references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-c2qf-rxjj-qqgw' }],
      severity: [{ type: 'CVSS_V3', score: '5.3' }],
      summary: 'Regular expression denial of service in semver range parsing',
    },
  ]

  const gatewaySecrets: EnrichedSecurityFinding[] = [
    {
      id: 'demo-sec-1',
      scan_execution_id: 'demo-scan-1',
      source_scanner: 'gitleaks',
      category: 'secret',
      rule_id: 'generic-api-key',
      title: 'Hardcoded webhook signing token in staging config',
      severity: 'high',
      confidence: 'high',
      file_path: 'config/webhooks.staging.env',
      start_line: 14,
      end_line: 14,
      start_column: 1,
      end_column: 48,
      fingerprint: 'sha256:9f84b2c1a01e',
      sanitized_evidence: { rule: 'generic-api-key', redacted_match: 'whsec_********************8f2a' },
      created_at: hoursAgo(2),
      projectId: gatewayProject.id,
      projectName: gatewayProject.name,
      severityBucket: 'high',
    },
  ]

  const gatewayScan: ScanExecutionDetail = {
    id: 'demo-scan-1',
    upload_id: 'demo-upload-1',
    ingestion_job_id: 'demo-job-1',
    status: 'completed',
    attempt_count: 1,
    error_category: null,
    created_at: hoursAgo(2.2),
    started_at: hoursAgo(2.15),
    finished_at: hoursAgo(2),
    stages: [
      { id: 'st-1', stage_name: 'sbom', scanner_name: 'syft', scanner_version: '1.57.2', status: 'completed', output_format: 'cyclonedx-json', duration_ms: 1420, error_category: null, started_at: hoursAgo(2.15), finished_at: hoursAgo(2.1) },
      { id: 'st-2', stage_name: 'vulnerability', scanner_name: 'osv-scanner', scanner_version: '2.7.1', status: 'completed', output_format: 'json', duration_ms: 2340, error_category: null, started_at: hoursAgo(2.1), finished_at: hoursAgo(2.04) },
      { id: 'st-3', stage_name: 'gitleaks', scanner_name: 'gitleaks', scanner_version: '8.24.0', status: 'completed', output_format: 'json-redacted', duration_ms: 890, error_category: null, started_at: hoursAgo(2.04), finished_at: hoursAgo(2) },
    ],
    finding_count: gatewayFindings.length,
    severity_summary: { critical: 1, high: 1, medium: 2, low: 0, unknown: 0 },
    security_finding_count: 1,
    secret_finding_count: 1,
    security_severity_summary: { critical: 0, high: 1, medium: 0, low: 0, unknown: 0 },
  }

  const mlProject: Project = {
    id: 9002,
    name: 'fraud-scoring-engine',
    repository_url: 'https://github.com/supplychainx-demo/fraud-scoring-engine',
    created_at: daysAgo(12),
    updated_at: hoursAgo(6),
  }

  const mlDoc: CycloneDxDocument = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: hoursAgo(6),
      component: { 'bom-ref': 'root-fraud-engine', type: 'application', name: 'fraud-scoring-engine', version: '1.9.0' },
    },
    components: [
      { 'bom-ref': 'pkg:pypi/fastapi@0.110.0', type: 'library', name: 'fastapi', version: '0.110.0', purl: 'pkg:pypi/fastapi@0.110.0', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg:pypi/starlette@0.36.3', type: 'library', name: 'starlette', version: '0.36.3', purl: 'pkg:pypi/starlette@0.36.3', licenses: [{ license: { id: 'BSD-3-Clause' } }] },
      { 'bom-ref': 'pkg:pypi/cryptography@41.0.3', type: 'library', name: 'cryptography', version: '41.0.3', purl: 'pkg:pypi/cryptography@41.0.3', licenses: [{ license: { id: 'Apache-2.0' } }] },
      { 'bom-ref': 'pkg:pypi/urllib3@1.26.15', type: 'library', name: 'urllib3', version: '1.26.15', purl: 'pkg:pypi/urllib3@1.26.15', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg:pypi/pillow@10.0.1', type: 'library', name: 'pillow', version: '10.0.1', purl: 'pkg:pypi/pillow@10.0.1', licenses: [{ license: { id: 'HPND' } }] },
      { 'bom-ref': 'pkg:pypi/sqlalchemy@2.0.29', type: 'library', name: 'sqlalchemy', version: '2.0.29', purl: 'pkg:pypi/sqlalchemy@2.0.29', licenses: [{ license: { id: 'MIT' } }] },
    ],
    dependencies: [
      { ref: 'root-fraud-engine', dependsOn: ['pkg:pypi/fastapi@0.110.0', 'pkg:pypi/cryptography@41.0.3', 'pkg:pypi/urllib3@1.26.15', 'pkg:pypi/sqlalchemy@2.0.29'] },
      { ref: 'pkg:pypi/fastapi@0.110.0', dependsOn: ['pkg:pypi/starlette@0.36.3'] },
      { ref: 'pkg:pypi/cryptography@41.0.3', dependsOn: ['pkg:pypi/pillow@10.0.1'] },
    ],
  }

  const mlFindings: VulnerabilityFinding[] = [
    {
      id: 'demo-f-5',
      scan_execution_id: 'demo-scan-2',
      scanner_version: '2.7.1',
      vulnerability_id: 'GHSA-3f63-hfp8-52jq',
      aliases: ['CVE-2023-50447'],
      ecosystem: 'PyPI',
      package_name: 'pillow',
      installed_version: '10.0.1',
      affected_ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '10.2.0' }] }],
      fixed_versions: ['10.2.0'],
      references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-3f63-hfp8-52jq' }],
      severity: [{ type: 'CVSS_V3', score: '8.1' }],
      summary: 'Arbitrary code execution via crafted ImageMath.eval expression',
    },
    {
      id: 'demo-f-6',
      scan_execution_id: 'demo-scan-2',
      scanner_version: '2.7.1',
      vulnerability_id: 'GHSA-v845-jxx5-vc9f',
      aliases: ['CVE-2023-49083'],
      ecosystem: 'PyPI',
      package_name: 'cryptography',
      installed_version: '41.0.3',
      affected_ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '38.0.0' }, { fixed: '41.0.6' }] }],
      fixed_versions: ['41.0.6'],
      references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-v845-jxx5-vc9f' }],
      severity: [{ type: 'CVSS_V3', score: '7.5' }],
      summary: 'NULL pointer dereference when loading crafted PKCS7 certificates',
    },
  ]

  const mlScan: ScanExecutionDetail = {
    id: 'demo-scan-2',
    upload_id: 'demo-upload-2',
    ingestion_job_id: 'demo-job-2',
    status: 'completed',
    attempt_count: 1,
    error_category: null,
    created_at: hoursAgo(6.2),
    started_at: hoursAgo(6.15),
    finished_at: hoursAgo(6),
    stages: [
      { id: 'st-4', stage_name: 'sbom', scanner_name: 'syft', scanner_version: '1.57.2', status: 'completed', output_format: 'cyclonedx-json', duration_ms: 1180, error_category: null, started_at: hoursAgo(6.15), finished_at: hoursAgo(6.1) },
      { id: 'st-5', stage_name: 'vulnerability', scanner_name: 'osv-scanner', scanner_version: '2.7.1', status: 'completed', output_format: 'json', duration_ms: 1960, error_category: null, started_at: hoursAgo(6.1), finished_at: hoursAgo(6.04) },
      { id: 'st-6', stage_name: 'gitleaks', scanner_name: 'gitleaks', scanner_version: '8.24.0', status: 'completed', output_format: 'json-redacted', duration_ms: 720, error_category: null, started_at: hoursAgo(6.04), finished_at: hoursAgo(6) },
    ],
    finding_count: mlFindings.length,
    severity_summary: { critical: 0, high: 2, medium: 0, low: 0, unknown: 0 },
    security_finding_count: 0,
    secret_finding_count: 0,
    security_severity_summary: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
  }

  const ledgerProject: Project = {
    id: 9003,
    name: 'settlement-ledger-svc',
    repository_url: 'https://github.com/supplychainx-demo/settlement-ledger-svc',
    created_at: daysAgo(9),
    updated_at: hoursAgo(1),
  }

  const ledgerDoc: CycloneDxDocument = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: daysAgo(1),
      component: { 'bom-ref': 'root-ledger', type: 'application', name: 'settlement-ledger-svc', version: '4.1.0' },
    },
    components: [
      { 'bom-ref': 'pkg:golang/google.golang.org/grpc@1.62.1', type: 'library', name: 'google.golang.org/grpc', version: '1.62.1', purl: 'pkg:golang/google.golang.org/grpc@1.62.1', licenses: [{ license: { id: 'Apache-2.0' } }] },
      { 'bom-ref': 'pkg:golang/golang.org/x/net@0.17.0', type: 'library', name: 'golang.org/x/net', version: '0.17.0', purl: 'pkg:golang/golang.org/x/net@0.17.0', licenses: [{ license: { id: 'BSD-3-Clause' } }] },
      { 'bom-ref': 'pkg:cargo/rustls@0.23.5', type: 'library', name: 'rustls', version: '0.23.5', purl: 'pkg:cargo/rustls@0.23.5', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg:maven/org.apache.logging.log4j/log4j-core@2.23.1', type: 'library', name: 'log4j-core', version: '2.23.1', purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.23.1', licenses: [{ license: { id: 'Apache-2.0' } }] },
    ],
    dependencies: [
      { ref: 'root-ledger', dependsOn: ['pkg:golang/google.golang.org/grpc@1.62.1', 'pkg:cargo/rustls@0.23.5', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.23.1'] },
      { ref: 'pkg:golang/google.golang.org/grpc@1.62.1', dependsOn: ['pkg:golang/golang.org/x/net@0.17.0'] },
    ],
  }

  const ledgerFindings: VulnerabilityFinding[] = [
    {
      id: 'demo-f-7',
      scan_execution_id: 'demo-scan-3',
      scanner_version: '2.7.1',
      vulnerability_id: 'GO-2024-2687',
      aliases: ['CVE-2023-45288'],
      ecosystem: 'Go',
      package_name: 'golang.org/x/net',
      installed_version: '0.17.0',
      affected_ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.23.0' }] }],
      fixed_versions: ['0.23.0'],
      references: [{ type: 'ADVISORY', url: 'https://pkg.go.dev/vuln/GO-2024-2687' }],
      severity: [{ type: 'CVSS_V3', score: '7.5' }],
      summary: 'HTTP/2 CONTINUATION flood causes excessive CPU allocation',
    },
  ]

  const ledgerScan: ScanExecutionDetail = {
    id: 'demo-scan-3',
    upload_id: 'demo-upload-3',
    ingestion_job_id: 'demo-job-3',
    status: 'completed',
    attempt_count: 1,
    error_category: null,
    created_at: daysAgo(1),
    started_at: daysAgo(1),
    finished_at: daysAgo(1),
    stages: [
      { id: 'st-7', stage_name: 'sbom', scanner_name: 'syft', scanner_version: '1.57.2', status: 'completed', output_format: 'cyclonedx-json', duration_ms: 910, error_category: null, started_at: daysAgo(1), finished_at: daysAgo(1) },
      { id: 'st-8', stage_name: 'vulnerability', scanner_name: 'osv-scanner', scanner_version: '2.7.1', status: 'completed', output_format: 'json', duration_ms: 1510, error_category: null, started_at: daysAgo(1), finished_at: daysAgo(1) },
      { id: 'st-9', stage_name: 'gitleaks', scanner_name: 'gitleaks', scanner_version: '8.24.0', status: 'completed', output_format: 'json-redacted', duration_ms: 610, error_category: null, started_at: daysAgo(1), finished_at: daysAgo(1) },
    ],
    finding_count: 1,
    severity_summary: { critical: 0, high: 1, medium: 0, low: 0, unknown: 0 },
    security_finding_count: 0,
    secret_finding_count: 0,
    security_severity_summary: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
  }

  return [
    buildDemoSummary(
      gatewayProject,
      [{ id: 'demo-job-1', project_id: 9001, upload_id: 'demo-upload-1', status: 'completed', error_code: null, created_at: hoursAgo(2.3), started_at: hoursAgo(2.25), finished_at: hoursAgo(2.2) }],
      [gatewayScan],
      { id: 'demo-sbom-1', scan_execution_id: 'demo-scan-1', upload_id: 'demo-upload-1', format: 'cyclonedx-json', scanner_version: '1.57.2', generated_at: hoursAgo(2.1), sha256: '4a7f9c12e854d9a31b00f124c8a62135a4b88e2011cc90e1c4799a12b1008e44', component_count: gatewayDoc.components!.length, content_size_bytes: 18420 },
      gatewayDoc,
      gatewayFindings,
      gatewaySecrets,
    ),
    buildDemoSummary(
      mlProject,
      [{ id: 'demo-job-2', project_id: 9002, upload_id: 'demo-upload-2', status: 'completed', error_code: null, created_at: hoursAgo(6.3), started_at: hoursAgo(6.25), finished_at: hoursAgo(6.2) }],
      [mlScan],
      { id: 'demo-sbom-2', scan_execution_id: 'demo-scan-2', upload_id: 'demo-upload-2', format: 'cyclonedx-json', scanner_version: '1.57.2', generated_at: hoursAgo(6.1), sha256: 'b90e1124f4e71a932c451092a117bcde992014517a4d0981f62199b882a1019c', component_count: mlDoc.components!.length, content_size_bytes: 14210 },
      mlDoc,
      mlFindings,
      [],
    ),
    buildDemoSummary(
      ledgerProject,
      [{ id: 'demo-job-3', project_id: 9003, upload_id: 'demo-upload-3', status: 'completed', error_code: null, created_at: daysAgo(1), started_at: daysAgo(1), finished_at: daysAgo(1) }],
      [ledgerScan],
      { id: 'demo-sbom-3', scan_execution_id: 'demo-scan-3', upload_id: 'demo-upload-3', format: 'cyclonedx-json', scanner_version: '1.57.2', generated_at: daysAgo(1), sha256: '7c3e9182734ba8812d01948aa761e234918c77510a293481726ba102938471ab', component_count: ledgerDoc.components!.length, content_size_bytes: 11890 },
      ledgerDoc,
      ledgerFindings,
      [],
    ),
  ]
}
