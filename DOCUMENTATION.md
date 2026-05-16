# Source Analytics Engine — Documentation

## Table of Contents
1. [What It Is](#1-what-it-is)
2. [Architecture](#2-architecture)
3. [Analysis Pillars](#3-analysis-pillars)
4. [CLI Usage](#4-cli-usage)
5. [API Reference (for Kubernetes backend)](#5-api-reference)
6. [Kubernetes Deployment Guide](#6-kubernetes-deployment)
7. [Configuration Reference](#7-configuration-reference)
8. [Language Support Matrix](#8-language-support-matrix)

---

## 1. What It Is

**Source Analytics Engine** is a stateless, horizontally-scalable code analysis service that analyzes any public GitHub repository on demand. It produces a structured report covering four pillars:

| Pillar | What it measures |
|---|---|
| **Code Quality** | LOC, cyclomatic complexity, maintainability index, duplicate code, dead code, code smells |
| **Time Complexity** | Big-O notation per function, worst/average case, space complexity, recursion/loop analysis |
| **Dependency Analytics** | Manifest parsing, OSV vulnerability enrichment, unused package detection, dependency graph |
| **Security Analytics** | Hardcoded secrets, unsafe patterns (SQLi, eval, shell injection), per-language CVE rules |

The engine is designed to run as a **Kubernetes pod** — stateless per analysis, with results streamed back to a calling backend service.

---

## 2. Architecture

```
                  ┌─────────────────────────────────────────┐
                  │         Your Backend Service             │
                  │  (sends analysis requests, reads results) │
                  └───────────────┬─────────────────────────┘
                                  │ HTTP POST /analyze
                                  ▼
                  ┌───────────────────────────────────────────────┐
                  │         Kubernetes Cluster                     │
                  │                                               │
                  │  ┌──────────────┐  ┌──────────────┐          │
                  │  │  SAE Pod 1   │  │  SAE Pod 2   │   ...    │
                  │  │  (worker)    │  │  (worker)    │          │
                  │  └──────┬───────┘  └──────┬───────┘          │
                  │         │ GitHub API        │                  │
                  │         ▼                   ▼                  │
                  │  ┌─────────────────────────────────────┐      │
                  │  │     Shared PersistentVolume          │      │
                  │  │  blob_store/  (git blob cache)       │      │
                  │  │  git_eye.db   (metadata SQLite)      │      │
                  │  │  .cache/osv/  (CVE cache)            │      │
                  │  └─────────────────────────────────────┘      │
                  └───────────────────────────────────────────────┘
```

### Internal Module Layout

```
source_analytics_engine/
├── main.py                     # CLI entry point
├── GitEye/                     # GitHub data layer
│   ├── client.py               # GitHub API client (tree + blob fetch, rate limit handling)
│   ├── config.py               # Token, paths, limits (reads .env automatically)
│   ├── database.py             # SQLite metadata store (file → SHA mapping)
│   ├── blob.py                 # Blob cache (content-addressed file storage)
│   └── main.py                 # CLI command wiring + report printer
│
└── Analyzer/                   # Analysis engine
    ├── runner.py               # Orchestrator — runs all pillars, writes results
    ├── database.py             # Analysis results schema
    ├── core/
    │   ├── languages.py        # Extension → parser config (14 languages)
    │   └── ignore.py           # gitignore-style path filter
    ├── code_quality/           # LOC, CC, MI, duplicate detection, smells
    ├── time_complexity/        # Big-O estimator, space complexity, inefficiency detector
    ├── dependencies/
    │   ├── scanner.py          # Manifest parser (13 file formats)
    │   ├── graph.py            # Import usage tracker (unused dep detection)
    │   ├── osv.py              # OSV.dev API client with disk cache
    │   └── models.py           # DependencyInfo, VulnerabilityInfo, DependencyReport
    └── security/
        ├── scanner.py          # Orchestrator: built-in + Semgrep + Gitleaks adapters
        ├── models.py           # SecurityFinding, SecurityReport
        └── detectors/
            ├── secrets.py      # 10 secret patterns (AWS, GCP, GitHub, JWT…)
            └── code_patterns.py # 80+ language-specific rules (14 languages)
```

---

## 3. Analysis Pillars

### 3.1 Code Quality
Runs on every source file via Python `ast` (Python) or Tree-sitter (all other languages).

| Metric | How computed |
|---|---|
| Lines of Code | Non-blank, non-comment lines |
| Function count | AST function definition nodes |
| Avg function length | Total function LOC / function count |
| Cyclomatic Complexity | Decision point counting (if/for/while/case) |
| Maintainability Index | `171 - 5.2*ln(HV) - 0.23*CC - 16.2*ln(LOC)` (Microsoft formula) |
| Duplicate code % | Cross-file 5-line sliding window hash comparison |
| Code smells | Long functions (>50 lines), deep nesting (>4), missing docstrings |

### 3.2 Time Complexity
Heuristic Big-O estimation without executing code.

| Output | Description |
|---|---|
| Time complexity | O(1) / O(n) / O(n²) / O(n log n) / O(2ⁿ) per function |
| Space complexity | O(1) / O(n) / O(n²) based on data structure allocations |
| Worst/avg case | Derived from loop nesting depth + recursion detection |
| Inefficiencies | Nested loops on same data, redundant sorting, O(n) list lookups |

### 3.3 Dependency Analytics
Parses manifests, maps imports to packages, queries OSV.dev for CVEs.

**Supported manifest formats:**

| Ecosystem | Files |
|---|---|
| Python/pip | `requirements*.txt`, `pyproject.toml` |
| Node.js/npm | `package.json` |
| Go | `go.mod` |
| Rust/Cargo | `Cargo.toml` |
| Java/Maven | `pom.xml` |
| Java/Gradle | `build.gradle`, `build.gradle.kts` |
| Ruby | `Gemfile` |
| C#/NuGet | `*.csproj` |
| C/C++/CMake | `CMakeLists.txt` |
| C/C++/Conan | `conanfile.txt`, `conanfile.py` |
| C/C++/vcpkg | `vcpkg.json` |
| C/C++/Meson | `meson.build` |
| Swift/SPM | `Package.swift` |

**OSV integration:**
CVE data is fetched from `https://api.osv.dev/v1/query` and cached in `.cache/osv/` for 24h.
Set `DISABLE_OSV=1` to skip network CVE lookups entirely.

### 3.4 Security Analytics
Two-layer scanning: built-in regex/AST detectors + optional CLI adapters.

**Built-in detectors always run — no external tools needed:**

| Layer | Rules | Languages |
|---|---|---|
| Secrets detector | 10 patterns (AWS keys, GCP keys, GitHub tokens, JWTs, DB URLs…) | All |
| Code pattern detector | 80+ rules | 14 languages |
| Python AST checks | Dynamic import, assert-as-security-check | Python only |

**Optional CLI adapters (silently skipped if not installed):**

| Tool | Install | What it adds |
|---|---|---|
| Gitleaks | `devbox add gitleaks` | Deep git history secret scanning |
| Semgrep | `pip install semgrep` | 1000+ rules from `p/security` ruleset |
| Trivy | `devbox add trivy` | Ecosystem CVE scanning (complements OSV) |

---

## 4. CLI Usage

### Basic

```bash
# Analyze a public repo (all 4 pillars)
python main.py torvalds/linux

# Specific branch
python main.py facebook/react --branch canary

# Select specific pillars
python main.py owner/repo --features code complexity
python main.py owner/repo --features deps security
python main.py owner/repo --features deps
python main.py owner/repo --features security

# Use cached data only (no GitHub fetch)
python main.py owner/repo --lazy
```

### Available `--features` values

| Value | Pillar |
|---|---|
| `code` | Code Quality Analytics |
| `complexity` | Time & Space Complexity |
| `deps` | Dependency Analytics (+ OSV CVE lookup) |
| `security` | Security Analytics |
| `all` | All four pillars (default) |

### Environment Setup

```bash
# .env file at project root (loaded automatically)
GITHUB_TOKEN=ghp_your_token_here   # Required for production (5000 req/hr vs 60)
DISABLE_OSV=1                       # Optional: skip CVE lookups
```

---

## 5. API Reference

> The engine currently has a CLI interface. To expose it for your Kubernetes backend, wrap `runner.py` with a FastAPI server (`api.py`).

### `POST /analyze`

**Request:**
```json
{
  "repo": "owner/repo",
  "branch": "main",
  "features": ["code", "complexity", "deps", "security"],
  "lazy": false
}
```

**Response:**
```json
{
  "repo": "owner/repo",
  "branch": "main",
  "analysed_at": "2024-01-15T10:30:00Z",
  "code": {
    "total_files": 41,
    "total_loc": 3449,
    "total_functions": 187,
    "avg_function_length": 15.2,
    "avg_cyclomatic_complexity": 2.78,
    "avg_maintainability_index": 46.5,
    "duplicate_percentage": 45.3
  },
  "dependencies": {
    "total": 66,
    "ecosystems": {"pip": 44, "npm": 22},
    "vulnerable": 12,
    "unused": 8,
    "packages": [...],
    "vulnerabilities": [...]
  },
  "security": {
    "total_findings": 10,
    "attack_surface_score": 38,
    "by_severity": {"CRITICAL": 0, "HIGH": 7, "MEDIUM": 0, "LOW": 3},
    "tools_used": ["built-in", "gitleaks"],
    "findings": [...]
  }
}
```

### `GET /health`
Kubernetes liveness probe.
```json
{"status": "ok"}
```

### `GET /ready`
Kubernetes readiness probe.
```json
{"status": "ready", "db": "ok", "blob_store": "ok"}
```

---

## 6. Kubernetes Deployment

### Cluster Architecture

```
                   Internet
                       │
              ┌────────▼────────┐
              │   Ingress / LB   │
              └────────┬────────┘
                       │
              ┌────────▼────────┐
              │  Your Backend   │  ← sends POST /analyze requests
              └────────┬────────┘
                       │  http://sae-service.sae.svc.cluster.local/analyze
              ┌────────▼──────────────────────────────────────┐
              │            SAE ClusterIP Service               │
              └──────┬───────────────────────┬────────────────┘
                     │                       │
            ┌────────▼──────┐      ┌─────────▼──────┐
            │  SAE Pod 1    │      │  SAE Pod 2     │  ← HPA scales 1→N
            └────────┬──────┘      └─────────┬──────┘
                     │                       │
            ┌────────▼───────────────────────▼────────┐
            │   PersistentVolumeClaim (ReadWriteMany)   │
            │   blob_store/   .cache/osv/   git_eye.db  │
            └──────────────────────────────────────────┘
```

> [!IMPORTANT]
> Use `ReadWriteMany` (RWX) storage — NFS, Azure Files, AWS EFS, or Ceph — so all pods share the blob and OSV cache. Without RWX, each pod fetches everything from GitHub independently, burning your rate limit.

### Namespace
```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: sae
```

### Secret (GitHub token)
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: sae-secrets
  namespace: sae
type: Opaque
stringData:
  GITHUB_TOKEN: "ghp_your_token_here"
```

### PersistentVolumeClaim
```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: sae-cache
  namespace: sae
spec:
  accessModes:
    - ReadWriteMany
  resources:
    requests:
      storage: 20Gi
  storageClassName: nfs      # Replace with your RWX storage class
```

### Deployment
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sae
  namespace: sae
spec:
  replicas: 2
  selector:
    matchLabels:
      app: sae
  template:
    metadata:
      labels:
        app: sae
    spec:
      containers:
        - name: sae
          image: your-registry/sae:latest
          ports:
            - containerPort: 8000
          env:
            - name: GITHUB_TOKEN
              valueFrom:
                secretKeyRef:
                  name: sae-secrets
                  key: GITHUB_TOKEN
          volumeMounts:
            - name: cache
              mountPath: /app/blob_store
              subPath: blob_store
            - name: cache
              mountPath: /app/.cache
              subPath: .cache
          resources:
            requests:
              cpu: "500m"
              memory: "512Mi"
            limits:
              cpu: "2000m"
              memory: "2Gi"
          livenessProbe:
            httpGet:
              path: /health
              port: 8000
            initialDelaySeconds: 10
            periodSeconds: 30
          readinessProbe:
            httpGet:
              path: /ready
              port: 8000
            initialDelaySeconds: 5
            periodSeconds: 10
      volumes:
        - name: cache
          persistentVolumeClaim:
            claimName: sae-cache
```

### Service (ClusterIP)
```yaml
apiVersion: v1
kind: Service
metadata:
  name: sae-service
  namespace: sae
spec:
  selector:
    app: sae
  ports:
    - port: 80
      targetPort: 8000
  type: ClusterIP
```

### HorizontalPodAutoscaler
```yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: sae-hpa
  namespace: sae
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: sae
  minReplicas: 1
  maxReplicas: 20
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 60
```

### Dockerfile
```dockerfile
FROM python:3.12-slim

RUN apt-get update && apt-get install -y curl && \
    # Gitleaks
    curl -sSL https://github.com/gitleaks/gitleaks/releases/latest/download/gitleaks_linux_amd64.tar.gz \
    | tar -xz -C /usr/local/bin && \
    # Trivy
    curl -sSL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p blob_store .cache/osv

EXPOSE 8000
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
```

### How Your Backend Calls SAE

```python
import httpx

async def analyze_repo(owner: str, repo: str, features: list[str]) -> dict:
    async with httpx.AsyncClient(timeout=300) as client:
        resp = await client.post(
            "http://sae-service.sae.svc.cluster.local/analyze",
            json={
                "repo": f"{owner}/{repo}",
                "branch": "main",
                "features": features,
            }
        )
        resp.raise_for_status()
        return resp.json()
```

### Scaling Considerations

| Concern | Recommendation |
|---|---|
| GitHub rate limits | 5000 req/hr with a token. For high-throughput: use a token pool (one token per pod). |
| SQLite concurrency | Works for single-writer. For N writers: migrate to PostgreSQL or export results to Redis. |
| Cold pod startup | First analysis fetches all blobs (~10–60s). Subsequent runs instant via shared PVC cache. |
| Long analyses | Large repos (10k+ files) take 60–120s. Consider async job queue (ARQ/Celery) + polling pattern. |
| OSV cache | Shared via RWX PVC — all pods benefit from cache warmed by any other pod. |

---

## 7. Configuration Reference

| Variable | Default | Description |
|---|---|---|
| `GITHUB_TOKEN` | *(empty)* | GitHub PAT. Without it: 60 req/hr. With it: 5000 req/hr. **Required for production.** |
| `DISABLE_OSV` | `0` | Set `1` to skip OSV.dev CVE lookups |
| `DB_PATH` | `git_eye.db` | Path to SQLite metadata database |
| `BLOB_ROOT` | `blob_store/` | Directory for content-addressed file cache |
| `MAX_FILE_SIZE` | `500000` | Skip files larger than this (bytes) |
| `MAX_RETRIES` | `3` | GitHub API retry count |
| `RATE_LIMIT_PAUSE` | `2.0` | Base sleep (seconds) on rate limit |

---

## 8. Language Support Matrix

| Language | Extensions | Code Quality | Complexity | Security Rules | Dep Tracking | Manifest |
|---|---|---|---|---|---|---|
| Python | `.py` | ✅ AST | ✅ | 12 + AST | ✅ | requirements.txt, pyproject.toml |
| JavaScript | `.js .jsx .mjs` | ✅ tree-sitter | ✅ | 9 | ✅ | package.json |
| TypeScript | `.ts .tsx` | ✅ tree-sitter | ✅ | 9 | ✅ | package.json |
| Java | `.java` | ✅ tree-sitter | ✅ | 9 | ✅ | pom.xml, build.gradle |
| Kotlin | `.kt` | ✅ | ✅ | 9 | ✅ | build.gradle.kts |
| Go | `.go` | ✅ tree-sitter | ✅ | 7 | ✅ | go.mod |
| Rust | `.rs` | ✅ tree-sitter | ✅ | 6 | ✅ | Cargo.toml |
| Ruby | `.rb` | ✅ tree-sitter | ✅ | 8 | ✅ | Gemfile |
| C | `.c .h` | ✅ tree-sitter | ✅ | 7 | — | CMakeLists.txt, conanfile.*, vcpkg.json, meson.build |
| C++ | `.cpp .hpp .cc .cxx` | ✅ tree-sitter | ✅ | 7 | — | (same as C) |
| C# | `.cs` | ✅ | ✅ | 8 | ✅ | *.csproj |
| Swift | `.swift` | ✅ | ✅ | 7 | ✅ | Package.swift |
| Shell | `.sh .bash` | ✅ | — | 6 | — | — |
| Markdown | `.md` | ✅ LOC | — | — | — | — |
| PHP | `.php` | — | — | 9 | — | — |
