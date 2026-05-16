"""
Manifest scanner — parses dependency files from in-memory source text.

Supported manifests:
  - requirements.txt / requirements-*.txt  (pip)
  - pyproject.toml                          (pip / PEP 517)
  - package.json                            (npm)
  - go.mod                                  (go modules)
  - Cargo.toml                              (Rust/cargo)
  - pom.xml                                 (Maven, basic)
"""
import re
import json
import logging
from pathlib import Path
from typing import Optional

from Analyzer.dependencies.models import DependencyInfo

log = logging.getLogger(__name__)

# ── Helpers ───────────────────────────────────────────────────────────────────

_VERSION_RE = re.compile(r"[><=!~^*]+")


def _clean_version(v: str) -> str:
    """Strip operators so we get just the version number."""
    return _VERSION_RE.sub("", v).strip().lstrip("v")


# ── Per-manifest parsers ──────────────────────────────────────────────────────

def _parse_requirements_txt(source: str) -> list[DependencyInfo]:
    deps = []
    for line in source.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Handle inline comments
        line = line.split("#")[0].strip()
        # Handle extras: requests[security]==2.28.0
        m = re.match(r"^([A-Za-z0-9_\-\.]+)(?:\[.*?\])?([><=!~^,\s]+[\d.*]+)?", line)
        if m:
            name = m.group(1).lower()
            raw_ver = (m.group(2) or "").strip()
            # Take only the last version in a comma-separated constraint e.g. ">=1.0,<2.0"
            version = _clean_version(raw_ver.split(",")[-1]) if raw_ver else ""
            deps.append(DependencyInfo(name=name, version=version, ecosystem="pip"))
    return deps


def _parse_pyproject_toml(source: str) -> list[DependencyInfo]:
    deps: list[DependencyInfo] = []
    try:
        # Python 3.11+ has tomllib in stdlib; fall back gracefully
        try:
            import tomllib
            data = tomllib.loads(source)
        except ImportError:
            try:
                import tomli as tomllib  # type: ignore
                data = tomllib.loads(source)
            except ImportError:
                log.debug("tomllib/tomli not available, skipping pyproject.toml")
                return []

        # PEP 621 [project] dependencies
        project_deps = data.get("project", {}).get("dependencies", [])
        for raw in project_deps:
            m = re.match(r"^([A-Za-z0-9_\-\.]+)(.*)?", raw.strip())
            if m:
                deps.append(DependencyInfo(
                    name=m.group(1).lower(),
                    version=_clean_version(m.group(2) or ""),
                    ecosystem="pip",
                ))

        # Poetry [tool.poetry.dependencies]
        poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        for name, spec in poetry_deps.items():
            if name.lower() == "python":
                continue
            is_dev = False
            version = spec if isinstance(spec, str) else ""
            deps.append(DependencyInfo(
                name=name.lower(),
                version=_clean_version(version),
                ecosystem="pip",
                is_dev=is_dev,
            ))
        # Poetry dev deps
        dev_deps = data.get("tool", {}).get("poetry", {}).get("dev-dependencies", {})
        for name, spec in dev_deps.items():
            version = spec if isinstance(spec, str) else ""
            deps.append(DependencyInfo(
                name=name.lower(),
                version=_clean_version(version),
                ecosystem="pip",
                is_dev=True,
            ))
    except Exception as exc:
        log.warning("Failed to parse pyproject.toml: %s", exc)
    return deps


def _parse_package_json(source: str) -> list[DependencyInfo]:
    deps: list[DependencyInfo] = []
    try:
        data = json.loads(source)
        for name, ver in data.get("dependencies", {}).items():
            deps.append(DependencyInfo(name=name, version=_clean_version(ver), ecosystem="npm"))
        for name, ver in data.get("devDependencies", {}).items():
            deps.append(DependencyInfo(name=name, version=_clean_version(ver), ecosystem="npm", is_dev=True))
        for name, ver in data.get("peerDependencies", {}).items():
            deps.append(DependencyInfo(name=name, version=_clean_version(ver), ecosystem="npm"))
    except Exception as exc:
        log.warning("Failed to parse package.json: %s", exc)
    return deps


def _parse_go_mod(source: str) -> list[DependencyInfo]:
    deps: list[DependencyInfo] = []
    for line in source.splitlines():
        line = line.strip()
        if line.startswith("require"):
            continue
        m = re.match(r"^([a-zA-Z0-9._/\-]+)\s+(v[\d.]+[\w\-]*)", line)
        if m:
            deps.append(DependencyInfo(
                name=m.group(1),
                version=m.group(2),
                ecosystem="go",
            ))
    return deps


def _parse_cargo_toml(source: str) -> list[DependencyInfo]:
    deps: list[DependencyInfo] = []
    try:
        try:
            import tomllib
            data = tomllib.loads(source)
        except ImportError:
            try:
                import tomli as tomllib  # type: ignore
                data = tomllib.loads(source)
            except ImportError:
                return []
        for section, is_dev in [("dependencies", False), ("dev-dependencies", True), ("build-dependencies", True)]:
            for name, spec in data.get(section, {}).items():
                version = ""
                if isinstance(spec, str):
                    version = _clean_version(spec)
                elif isinstance(spec, dict):
                    version = _clean_version(spec.get("version", ""))
                deps.append(DependencyInfo(name=name, version=version, ecosystem="cargo", is_dev=is_dev))
    except Exception as exc:
        log.warning("Failed to parse Cargo.toml: %s", exc)
    return deps


def _parse_pom_xml(source: str) -> list[DependencyInfo]:
    """Very lightweight Maven pom.xml parser (no lxml needed)."""
    deps: list[DependencyInfo] = []
    for block in re.findall(r"<dependency>(.*?)</dependency>", source, re.DOTALL):
        artifact = re.search(r"<artifactId>(.*?)</artifactId>", block)
        version   = re.search(r"<version>(.*?)</version>", block)
        scope     = re.search(r"<scope>(.*?)</scope>", block)
        if artifact:
            name = artifact.group(1).strip()
            ver  = version.group(1).strip() if version else ""
            is_dev = scope and scope.group(1).strip() in ("test", "provided")
            deps.append(DependencyInfo(
                name=name, version=_clean_version(ver),
                ecosystem="maven", is_dev=bool(is_dev),
            ))
    return deps


def _parse_gemfile(source: str) -> list[DependencyInfo]:
    """Parse Ruby Gemfile: gem 'name', '~> version'."""
    deps: list[DependencyInfo] = []
    for line in source.splitlines():
        line = line.strip().split("#")[0].strip()
        m = re.match(r"gem\s+['\"]([\w\-\.]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?", line)
        if m:
            name = m.group(1).lower()
            ver  = _clean_version(m.group(2) or "")
            is_dev = bool(re.search(r'group\s*:\s*(?::development|:test)', line))
            deps.append(DependencyInfo(name=name, version=ver, ecosystem="gem", is_dev=is_dev))
    return deps


def _parse_build_gradle(source: str) -> list[DependencyInfo]:
    """Parse Gradle build.gradle: implementation 'group:artifact:version'."""
    deps: list[DependencyInfo] = []
    pattern = re.compile(
        r'(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly)'
        r"\s*['\"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['\"]\s*"
    )
    for m in pattern.finditer(source):
        artifact = m.group(2)
        version  = _clean_version(m.group(3))
        config   = m.group(0).split("(")[0].strip()
        is_dev   = "test" in config.lower()
        deps.append(DependencyInfo(name=artifact, version=version, ecosystem="maven", is_dev=is_dev))
    return deps


def _parse_csproj(source: str) -> list[DependencyInfo]:
    """Parse .csproj NuGet references."""
    deps: list[DependencyInfo] = []
    for m in re.finditer(r'<PackageReference\s+Include=["\']([^"\']+)["\']\s+Version=["\']([^"\']+)["\']', source):
        deps.append(DependencyInfo(
            name=m.group(1).lower(),
            version=_clean_version(m.group(2)),
            ecosystem="nuget",
        ))
    return deps


def _parse_cmakelists(source: str) -> list[DependencyInfo]:
    """Parse CMakeLists.txt for find_package() and FetchContent_Declare()."""
    deps: list[DependencyInfo] = []
    # find_package(OpenSSL REQUIRED) / find_package(Boost 1.78 REQUIRED)
    for m in re.finditer(
        r'find_package\s*\(\s*([\w\-]+)(?:\s+([\d.]+))?', source, re.I
    ):
        name = m.group(1).lower()
        ver  = _clean_version(m.group(2) or "")
        deps.append(DependencyInfo(name=name, version=ver, ecosystem="cmake"))
    # FetchContent_Declare(fmt GIT_REPOSITORY ...)
    for m in re.finditer(
        r'FetchContent_Declare\s*\(\s*([\w\-]+)', source, re.I
    ):
        deps.append(DependencyInfo(name=m.group(1).lower(), version="", ecosystem="cmake"))
    return deps


def _parse_conanfile_txt(source: str) -> list[DependencyInfo]:
    """Parse Conan conanfile.txt [requires] section."""
    deps: list[DependencyInfo] = []
    in_requires = False
    for line in source.splitlines():
        line = line.strip()
        if line == "[requires]":
            in_requires = True
            continue
        if line.startswith("["):
            in_requires = False
            continue
        if in_requires and line and not line.startswith("#"):
            # format: libname/version or libname/version@user/channel
            name_ver = line.split("@")[0]
            parts = name_ver.split("/")
            name = parts[0].lower()
            ver  = _clean_version(parts[1]) if len(parts) > 1 else ""
            deps.append(DependencyInfo(name=name, version=ver, ecosystem="conan"))
    return deps


def _parse_conanfile_py(source: str) -> list[DependencyInfo]:
    """Parse Conan conanfile.py: self.requires('name/version')."""
    deps: list[DependencyInfo] = []
    for m in re.finditer(
        r'self\.requires\s*\(\s*["\']([\w\-]+)/([\d.]+)["\']', source, re.I
    ):
        deps.append(DependencyInfo(
            name=m.group(1).lower(),
            version=_clean_version(m.group(2)),
            ecosystem="conan",
        ))
    return deps


def _parse_vcpkg_json(source: str) -> list[DependencyInfo]:
    """Parse vcpkg.json dependency list."""
    deps: list[DependencyInfo] = []
    try:
        data = json.loads(source)
        for entry in data.get("dependencies", []):
            if isinstance(entry, str):
                deps.append(DependencyInfo(name=entry.lower(), version="", ecosystem="vcpkg"))
            elif isinstance(entry, dict):
                name = entry.get("name", "").lower()
                if name:
                    deps.append(DependencyInfo(name=name, version="", ecosystem="vcpkg"))
    except Exception as exc:
        log.warning("Failed to parse vcpkg.json: %s", exc)
    return deps


def _parse_meson_build(source: str) -> list[DependencyInfo]:
    """Parse meson.build: dependency('libname', version: '>= x.y')."""
    deps: list[DependencyInfo] = []
    for m in re.finditer(
        r"dependency\s*\(\s*['\"]([\w\-]+)['\"](?:.*?version\s*:\s*['\"]([^'\"]+)['\"])?",
        source, re.I | re.DOTALL,
    ):
        name = m.group(1).lower()
        ver  = _clean_version(m.group(2) or "")
        deps.append(DependencyInfo(name=name, version=ver, ecosystem="cmake"))
    return deps


def _parse_package_swift(source: str) -> list[DependencyInfo]:
    """Parse Swift Package.swift: .package(url: '...', from: 'x.y.z')."""
    deps: list[DependencyInfo] = []
    for m in re.finditer(
        r'\.package\s*\(\s*url:\s*["\']([^"\']+)["\'].*?(?:from|exact|upToNextMajor):\s*["\']([\d.]+)["\']',
        source, re.I | re.DOTALL,
    ):
        url = m.group(1)
        # Derive package name from URL last segment, strip .git
        name = url.rstrip("/").split("/")[-1].replace(".git", "").lower()
        ver  = _clean_version(m.group(2))
        deps.append(DependencyInfo(name=name, version=ver, ecosystem="swiftpm"))
    return deps


# ── Manifest filename → parser mapping ───────────────────────────────────────

_MANIFEST_PARSERS: dict[str, callable] = {
    "requirements.txt": _parse_requirements_txt,
    "pyproject.toml":   _parse_pyproject_toml,
    "package.json":     _parse_package_json,
    "go.mod":           _parse_go_mod,
    "cargo.toml":       _parse_cargo_toml,
    "pom.xml":          _parse_pom_xml,
    "gemfile":          _parse_gemfile,
    "build.gradle":     _parse_build_gradle,
    "build.gradle.kts": _parse_build_gradle,
    # C / C++
    "cmakelists.txt":   _parse_cmakelists,
    "conanfile.txt":    _parse_conanfile_txt,
    "conanfile.py":     _parse_conanfile_py,
    "vcpkg.json":       _parse_vcpkg_json,
    "meson.build":      _parse_meson_build,
    # Swift
    "package.swift":    _parse_package_swift,
}


def detect_manifest(path: str) -> Optional[callable]:
    """Return the correct parser for a given file path, or None."""
    filename = Path(path).name.lower()
    # requirements-dev.txt etc.
    if filename.startswith("requirements") and filename.endswith(".txt"):
        return _parse_requirements_txt
    # NuGet .csproj
    if filename.endswith(".csproj"):
        return _parse_csproj
    # vcpkg.json is different from package.json — must check full name
    if filename == "vcpkg.json":
        return _parse_vcpkg_json
    # conanfile.py — don't confuse with other .py files
    if filename == "conanfile.py":
        return _parse_conanfile_py
    return _MANIFEST_PARSERS.get(filename)


def scan_manifests(file_map: dict[str, str]) -> list[DependencyInfo]:
    """
    Given a mapping of {path: source_text} for ALL files in the repo,
    detect and parse every manifest and return a deduplicated list of dependencies.
    """
    all_deps: dict[str, DependencyInfo] = {}  # keyed by (ecosystem, name)
    for path, source in file_map.items():
        parser = detect_manifest(path)
        if parser is None:
            continue
        log.info("Parsing manifest: %s", path)
        for dep in parser(source):
            key = f"{dep.ecosystem}:{dep.name}"
            # prefer the one that already has a version
            if key not in all_deps or (not all_deps[key].version and dep.version):
                all_deps[key] = dep
    return list(all_deps.values())
