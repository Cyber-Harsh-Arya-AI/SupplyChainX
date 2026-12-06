FROM python:3.12-slim AS scanner-tools

ARG SYFT_VERSION=1.57.2
ARG OSV_SCANNER_VERSION=2.7.1
ARG GITLEAKS_VERSION=8.30.1
ARG TARGETARCH

RUN SCX_TARGETARCH="${TARGETARCH:-amd64}" python - <<'PY'
import hashlib
import os
import platform
import tarfile
import urllib.request
from pathlib import Path

target = os.environ["SCX_TARGETARCH"]
if target not in {"amd64", "arm64"}:
    raise SystemExit(f"Unsupported scanner architecture: {target}")
syft_hashes = {
    "amd64": "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b",
    "arm64": "8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6",
}
osv_hashes = {
    "amd64": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
    "arm64": "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
}
gitleaks_hashes = {
    "amd64": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    "arm64": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
}
versions = {
    "syft": os.environ.get("SYFT_VERSION", "1.57.2"),
    "osv": os.environ.get("OSV_SCANNER_VERSION", "2.7.1"),
    "gitleaks": os.environ.get("GITLEAKS_VERSION", "8.30.1"),
}
tmp = Path("/tmp/scanner-tools")
tmp.mkdir(mode=0o700)

def download(url: str, destination: Path, expected_hash: str) -> None:
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=30) as response, destination.open("xb") as output:
        while chunk := response.read(1024 * 1024):
            digest.update(chunk)
            output.write(chunk)
    if digest.hexdigest() != expected_hash:
        raise SystemExit(f"SHA-256 verification failed for {destination.name}")

syft_name = f"syft_{versions['syft']}_linux_{target}.tar.gz"
syft_archive = tmp / syft_name
download(
    f"https://github.com/anchore/syft/releases/download/v{versions['syft']}/{syft_name}",
    syft_archive,
    syft_hashes[target],
)
with tarfile.open(syft_archive, "r:gz") as archive:
    member = next((item for item in archive.getmembers() if item.name == "syft" and item.isfile()), None)
    if member is None:
        raise SystemExit("Syft release archive did not contain the expected binary")
    extracted = archive.extractfile(member)
    if extracted is None:
        raise SystemExit("Syft executable could not be read from its release archive")
    binary = Path("/usr/local/bin/syft")
    with binary.open("xb") as output:
        while chunk := extracted.read(1024 * 1024):
            output.write(chunk)
    binary.chmod(0o755)

osv_name = f"osv-scanner_linux_{target}"
osv_binary = Path("/usr/local/bin/osv-scanner")
download(
    f"https://github.com/google/osv-scanner/releases/download/v{versions['osv']}/{osv_name}",
    osv_binary,
    osv_hashes[target],
)
osv_binary.chmod(0o755)

gitleaks_arch = "x64" if target == "amd64" else "arm64"
gitleaks_name = f"gitleaks_{versions['gitleaks']}_linux_{gitleaks_arch}.tar.gz"
gitleaks_archive = tmp / gitleaks_name
download(
    f"https://github.com/gitleaks/gitleaks/releases/download/v{versions['gitleaks']}/{gitleaks_name}",
    gitleaks_archive,
    gitleaks_hashes[target],
)
with tarfile.open(gitleaks_archive, "r:gz") as archive:
    member = next((item for item in archive.getmembers() if item.name == "gitleaks" and item.isfile()), None)
    if member is None:
        raise SystemExit("Gitleaks release archive did not contain the expected binary")
    extracted = archive.extractfile(member)
    if extracted is None:
        raise SystemExit("Gitleaks executable could not be read from its release archive")
    binary = Path("/usr/local/bin/gitleaks")
    with binary.open("xb") as output:
        while chunk := extracted.read(1024 * 1024):
            output.write(chunk)
    binary.chmod(0o755)

PY

FROM python:3.12-slim AS trivy-tools

ARG TARGETARCH

RUN SCX_TARGETARCH="${TARGETARCH:-amd64}" python - <<'PY'
import hashlib
import os
import tarfile
import urllib.request
from pathlib import Path

target = os.environ["SCX_TARGETARCH"]
if target not in {"amd64", "arm64"}:
    raise SystemExit(f"Unsupported Trivy architecture: {target}")
hashes = {
    "amd64": "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf",
    "arm64": "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3",
}
filename = "trivy_0.76.2_Linux-64bit.tar.gz" if target == "amd64" else "trivy_0.76.2_Linux-ARM64.tar.gz"
archive_path = Path("/tmp") / filename
digest = hashlib.sha256()
url = f"https://github.com/aquasecurity/trivy/releases/download/v0.76.2/{filename}"
with urllib.request.urlopen(url, timeout=30) as response, archive_path.open("xb") as archive_file:
    while chunk := response.read(1024 * 1024):
        digest.update(chunk)
        archive_file.write(chunk)
if digest.hexdigest() != hashes[target]:
    raise SystemExit("SHA-256 verification failed for the pinned Trivy artifact")
with tarfile.open(archive_path, "r:gz") as archive:
    member = next((item for item in archive.getmembers() if item.name == "trivy" and item.isfile()), None)
    if member is None:
        raise SystemExit("Trivy release archive did not contain the expected binary")
    extracted = archive.extractfile(member)
    if extracted is None:
        raise SystemExit("Trivy executable could not be read from its release archive")
    binary = Path("/usr/local/bin/trivy")
    with binary.open("xb") as output:
        while chunk := extracted.read(1024 * 1024):
            output.write(chunk)
    binary.chmod(0o755)
PY

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY --from=scanner-tools /usr/local/bin/syft /usr/local/bin/syft
COPY --from=scanner-tools /usr/local/bin/osv-scanner /usr/local/bin/osv-scanner
COPY --from=scanner-tools /usr/local/bin/gitleaks /usr/local/bin/gitleaks
COPY requirements.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check \
    -r requirements.txt semgrep==1.187.0 starlette==0.46.2
COPY --from=trivy-tools /usr/local/bin/trivy /usr/local/bin/trivy
COPY . ./
RUN install -d -o root -g root -m 0755 /opt/supplychainx \
    && install -o root -g root -m 0444 app/scanners/rules/semgrep.yml /opt/supplychainx/semgrep-rules.yml
RUN syft version && syft scan --help >/dev/null \
    && osv-scanner --version && osv-scanner scan source --help >/dev/null \
    && gitleaks version && gitleaks dir --help >/dev/null \
    && trivy --version | grep -F "Version: 0.76.2" \
    && trivy fs --help | grep -F -- '--misconfig-scanners' >/dev/null \
    && trivy fs --help | grep -F -- '--scanners strings' >/dev/null \
    && trivy fs --help | grep -F -- '--config string' >/dev/null \
    && trivy fs --help | grep -F -- '--ignorefile string' >/dev/null \
    && trivy fs --help | grep -F -- '--skip-check-update' >/dev/null \
    && trivy fs --help | grep -F -- '--offline-scan' >/dev/null \
    && trivy fs --help | grep -F -- '--parallel int' >/dev/null \
    && semgrep --version && semgrep scan --help >/dev/null
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /var/lib/supplychainx /tmp/supplychainx-http-test \
    && chown -R appuser:appuser /app /var/lib/supplychainx /tmp/supplychainx-http-test

LABEL org.supplychainx.syft.version="1.57.2" \
    org.supplychainx.osv-scanner.version="2.7.1" \
    org.supplychainx.gitleaks.version="8.30.1" \
    org.supplychainx.trivy.version="0.76.2" \
    org.supplychainx.semgrep.version="1.187.0" \
    org.supplychainx.semgrep.ruleset="supplychainx-curated-v1"

USER appuser
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2)"]
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
