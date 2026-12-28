"""SetupDoctor CLI: inspect configuration without executing project code."""
import argparse
import ast
import configparser
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tomllib
import warnings

from . import __version__

MAX_FILE = 512 * 1024
MAX_FILES = 400
MAX_PROJECTS = 40
MAX_DISCOVERY_DIRS = 1000
MAX_DISCOVERY_DEPTH = 4
MAX_REQUIREMENTS_FILES = 100
MAX_REQUIREMENTS_DEPTH = 10
PROJECT_MANIFESTS = {'package.json', 'pyproject.toml', 'requirements.txt', 'setup.py', 'setup.cfg', 'Pipfile', 'Pipfile.lock'}
EXCLUDED = {'.git', '.venv', 'venv', 'node_modules', 'dist', 'build', '.next',
            '__pycache__', '.pytest_cache', '.mypy_cache', 'vendor', 'coverage'}
SOURCE_SUFFIXES = {'.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'}
NAMES = re.compile(r"""^(?:export\s+)?([A-Za-z_]\w*)\s*=""", re.ASCII)
ENV_REF = re.compile(
    r"""\bprocess\.env(?:\.([A-Za-z_]\w*)|\[['"]([A-Za-z_]\w*)['"]\])|"""
    r"""\bos\.(?:getenv\(|environ\.get\(|environ\[)\s*['"]([A-Za-z_]\w*)['"]""",
    re.ASCII,
)
JS_SUFFIXES = {'.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'}
# Vite exposes import.meta.env. Its five documented built-ins are not project settings.
VITE_DOT = re.compile(r"\bimport\.meta\.env\.([A-Za-z_]\w*)", re.ASCII)
VITE_BRACKET = re.compile(r"\bimport\.meta\.env\s*\[\s*\Z", re.ASCII)
VITE_BUILT_INS = {'BASE_URL', 'MODE', 'DEV', 'PROD', 'SSR'}
NAME = re.compile(r"[A-Za-z_]\w*\Z", re.ASCII)
TOOL_NAMES = ('python', 'node', 'npm', 'pnpm', 'yarn', 'bun', 'uv', 'poetry', 'pipenv', 'docker')
PINS = {'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm',
        'pnpm-lock.yaml': 'pnpm', 'yarn.lock': 'yarn', 'bun.lock': 'bun',
        'bun.lockb': 'bun'}
NODE_PIN = re.compile(r'v?((?:(?:0|[1-9][0-9]*)\.){2}(?:0|[1-9][0-9]*))')
PY_PINS = {'uv.lock': 'uv', 'poetry.lock': 'poetry'}

@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    message: str
    evidence: str
    action: str

class Scan:
    def __init__(self, root, *, workspace_root=None, exclude_projects=(), shared_node_lock=None):
        self.root = root.resolve()
        self.workspace_root = workspace_root or self.root
        self.exclude_projects = set(exclude_projects)
        self.shared_node_lock = shared_node_lock
        self.findings = []
        self.tools = {name: shutil.which(name) is not None for name in TOOL_NAMES}
        self.checked = 0

    def emit(self, severity, code, message, evidence, action):
        self.findings.append(Finding(severity, code, message, evidence, action))

    def exists(self, name):
        path = self.root / name
        return path.is_file() and not path.is_symlink()

    def read(self, name):
        path = self.root / name
        try:
            if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(self.root):
                return None
            if path.stat().st_size > MAX_FILE:
                self.emit('warning', 'file-limit', 'File skipped: larger than diagnostic limit.', name,
                          'Review this file manually.')
                return None
            with path.open('rb') as f:
                data = f.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                return None
            return data.decode('utf-8-sig')
        except (OSError, UnicodeError):
            self.emit('warning', 'read-error', 'File could not be read as UTF-8.', name, 'Review it manually.')
            return None

    def manifest(self, name, parser):
        text = self.read(name)
        if text is None:
            return None
        try:
            result = parser(text)
            if not isinstance(result, dict):
                raise ValueError
            return result
        except (ValueError, TypeError):
            # Deliberately do not show exceptions that could quote sensitive values.
            self.emit('error', 'manifest-invalid', 'Manifest is malformed or not an object.', name,
                      'Validate its syntax before attempting setup.')
            return None

    def need(self, tool, evidence):
        if not self.tools.get(tool, False):
            self.emit('error', 'tool-missing', f'{tool} was not found on PATH.', evidence,
                      f'Install or activate {tool} according to the repository instructions.')
        else:
            self.emit('info', 'tool-present', f'{tool} is discoverable on PATH; version not executed.',
                      evidence, 'Check the selected executable and version manually if needed.')

    def node_main_exists(self, entry):
        """Check Node's file and index candidates without loading the package."""
        relative = Path(os.path.normpath(entry))
        if relative.anchor or '..' in relative.parts:
            return False

        def matches(path, kind):
            try:
                info = path.lstat()
            except OSError:
                return False
            # lstat excludes symlinks, but Windows junctions can look like directories.
            return kind(info.st_mode) and not getattr(info, 'st_reparse_tag', 0)

        parent = self.root
        for part in relative.parts[:-1]:
            parent = parent / part
            if not matches(parent, stat.S_ISDIR):
                return False

        path = self.root / relative
        suffixes = ('.js', '.json', '.node')
        if relative.name and any(matches(parent / (path.name + ext), stat.S_ISREG)
                                 for ext in ('', *suffixes)):
            return True
        return matches(path, stat.S_ISDIR) and any(
            matches(path / ('index' + ext), stat.S_ISREG) for ext in suffixes)

    def node(self):
        if not self.exists('package.json'):
            return False
        manifest = self.manifest('package.json', json.loads)
        if manifest is None:
            return True
        self.need('node', 'package.json')
        detected = {manager for name, manager in PINS.items() if self.exists(name)}
        declared = manifest.get('packageManager')
        declared_manager = None
        if 'packageManager' in manifest:
            # Recognize a manager and nonempty version; do not evaluate the version.
            match = re.fullmatch(r'(npm|pnpm|yarn|bun)@\S+', declared) if isinstance(declared, str) else None
            if match:
                declared_manager = match.group(1)
            else:
                self.emit('error', 'node-manager-invalid', 'Malformed or unsupported package manager declaration.',
                          'package.json:packageManager',
                          'Use npm, pnpm, yarn or bun with a version (manager@version); confirm the intended manager.')
        if len(detected) > 1:
            self.emit('warning', 'node-lock-conflict', 'Multiple package manager lockfile formats exist.',
                      ', '.join(name for name in PINS if self.exists(name)),
                      'Determine the intended manager from the contribution guide; do not delete lockfiles automatically.')
        if declared_manager and detected and declared_manager not in detected:
            self.emit('error', 'node-manager-mismatch', 'Declared package manager conflicts with lockfile format.',
                      'package.json:packageManager; '+', '.join(name for name in PINS if self.exists(name)),
                      'Verify which manager is intended; align manifest and lockfile before installing.')
        inherited = PINS.get(self.shared_node_lock) if self.shared_node_lock else None
        if not detected and inherited and declared_manager and declared_manager != inherited:
            self.emit('error', 'workspace-manager-mismatch', 'Workspace member uses a different manager than the root lockfile.',
                      'package.json:packageManager; workspace root lockfile',
                      'Confirm the member and workspace root use the same package manager.')
        effective = declared_manager
        if not effective and len(detected) == 1:
            effective = next(iter(detected))
        elif not effective and not detected:
            effective = inherited
            if not effective and 'packageManager' not in manifest:
                effective = 'npm'
        if effective:
            self.need(effective, 'package.json / lockfile')
        if not detected and self.shared_node_lock:
            self.emit('info', 'node-lock-inherited', 'Declared workspace member can use its root lockfile.',
                      self.shared_node_lock, 'Run dependency installation from the workspace root according to its README.')
        elif not detected:
            self.emit('warning', 'node-lock-missing', 'No recognized Node lockfile found.', 'package.json',
                      'If this is an application, confirm the expected reproducible dependency lockfile.')
        engines = manifest.get('engines')
        pins = [name for name in ('.nvmrc', '.node-version') if self.exists(name)]
        exact = []
        for name in pins:
            text = self.read(name)
            if text is not None and (match := NODE_PIN.fullmatch(text.strip())):
                exact.append(match[1])
        if len(exact) == 2 and exact[0] != exact[1]:
            self.emit('warning', 'node-version-conflict', 'Node version pin files disagree.',
                      ', '.join(pins), 'Align both files on the intended Node version.')
        elif (isinstance(engines, dict) and 'node' in engines) or pins:
            self.emit('warning', 'node-version-unverified', 'Repository declares a Node version; local version was not executed.',
                      'package.json:engines.node' if isinstance(engines, dict) and 'node' in engines else 'Node version pin file',
                      'Compare node --version with the repository pin manually.')
        entry = manifest.get('main')
        if (isinstance(entry, str) and re.fullmatch(r'[A-Za-z0-9_./-]{1,200}', entry)
                and not self.node_main_exists(entry)):
            self.emit('warning', 'node-main-unresolved', 'Declared main entry file is not present in the checkout.',
                      'package.json:main', 'Check whether the entry is generated by a build or the declaration needs correction.')
        scripts = manifest.get('scripts', {})
        names = [n for n in ('dev', 'start', 'build', 'test') if isinstance(scripts, dict) and n in scripts]
        if names:
            self.emit('info', 'node-entrypoints', 'Recognized scripts: '+', '.join(names)+'.',
                      'package.json:scripts', 'Read the scripts before running the relevant package manager command.')
        elif isinstance(scripts, dict):
            self.emit('warning', 'node-entrypoint-unknown', 'No standard dev/start/build/test script found.',
                      'package.json:scripts', 'Read the README for the supported entry point.')
        return True

    def python(self):
        files = [name for name in ('pyproject.toml', 'requirements.txt', 'setup.py', 'setup.cfg', 'Pipfile', 'Pipfile.lock') if self.exists(name)]
        if not files:
            return False
        self.emit('info', 'tool-present', 'SetupDoctor is running on a Python interpreter.',
                  ', '.join(files), 'Activate the intended project interpreter before rerunning if different.')
        manifest = self.manifest('pyproject.toml', tomllib.loads) if 'pyproject.toml' in files else {}
        if manifest is not None:
            project = manifest.get('project', {})
            if not isinstance(project, dict):
                project = {}
            requirement = project.get('requires-python')
            if isinstance(requirement, str):
                self.python_requirement(requirement, 'pyproject.toml:project.requires-python', 'requires-python')
            elif 'requires-python' not in project:
                dependencies = manifest
                for section in ('tool', 'poetry', 'dependencies'):
                    dependencies = dependencies.get(section, {}) if isinstance(dependencies, dict) else {}
                if isinstance(dependencies, dict) and 'python' in dependencies:
                    self.python_requirement(dependencies['python'],
                                            'pyproject.toml:tool.poetry.dependencies.python',
                                            'tool.poetry.dependencies.python')
            if isinstance(project.get('scripts'), dict) and project['scripts']:
                self.emit('info', 'python-entrypoint', 'Project declares console entry points.', 'pyproject.toml:project.scripts',
                          'Read the declared entry points before invoking them.')
        if 'setup.cfg' in files:
            self.setup_cfg_requirement()
        pins = [name for name in PY_PINS if self.exists(name)]
        if len(pins) > 1:
            self.emit('warning', 'python-lock-conflict', 'Multiple Python lockfile formats exist.', ', '.join(pins),
                      'Confirm the intended Python dependency manager.')
        elif len(pins) == 1:
            self.need(PY_PINS[pins[0]], pins[0])
        if self.exists('requirements.txt'):
            self.requirements_includes()
        if self.exists('Pipfile') or self.exists('Pipfile.lock'):
            evidence = 'Pipfile' if self.exists('Pipfile') else 'Pipfile.lock'
            self.need('pipenv', evidence)
            if self.exists('Pipfile') and not self.exists('Pipfile.lock'):
                self.emit('warning', 'pipenv-lock-missing', 'Pipfile found but Pipfile.lock is missing.',
                          'Pipfile', 'If this project uses Pipenv, confirm whether a lockfile is expected.')
            elif self.exists('Pipfile.lock'):
                self.emit('info', 'pipenv-lock-present', 'Pipenv lockfile is present; lock contents were not parsed.',
                          'Pipfile.lock', 'Use the lockfile according to the repository instructions.')
        return True

    def python_requirement(self, requirement, evidence, field):
        """Compare the running interpreter with a declared version requirement."""
        result = compare_python(requirement) if isinstance(requirement, str) else None
        if result is False:
            self.emit('error', 'python-version', 'Current SetupDoctor Python does not satisfy a supported version constraint.',
                      evidence, f'Inspect {field} and activate a compatible Python interpreter; rerun SetupDoctor there.')
        elif result is True:
            self.emit('info', 'python-version', 'Current SetupDoctor Python satisfies the supported version constraints.',
                      evidence, 'Use this interpreter for local setup.')
        else:
            self.emit('warning', 'python-version-unknown', 'Complex Python version requirement was not evaluated.',
                      evidence, 'Compare python --version with the declared requirement manually.')

    def setup_cfg_requirement(self):
        """Read the static [options] python_requires of a legacy setup.cfg: no interpolation, no setup.py."""
        text = self.read('setup.cfg')
        if text is None:
            return
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(text)
        except configparser.Error:
            # Deliberately do not show exceptions that could quote sensitive values.
            self.emit('error', 'manifest-invalid', 'Manifest is malformed or not an object.', 'setup.cfg',
                      'Validate its syntax before attempting setup.')
            return
        requirement = parser.get('options', 'python_requires', fallback=None)
        if requirement and requirement.strip():
            self.python_requirement(requirement, 'setup.cfg:options.python_requires', 'python_requires')

    def requirements_includes(self):
        """Follow bounded, simple local pip requirement/constraint includes."""
        visited = set()
        active = set()
        limited = False
        root = self.workspace_root.resolve()
        # Parse only simple local paths; never resolve URL includes or shell syntax.
        include = re.compile(
            r'^\s*(?:-(?:r|c)\s*|--(?:requirement|constraint)(?:\s+|=))'
            r'([-A-Za-z0-9_./]+|"[-A-Za-z0-9_./ ]+"|'
            r"'[-A-Za-z0-9_./ ]+')(?:\s+#.*)?\s*$"
        )
        prefix = re.compile(r'^\s*(?:-[rc](?:\S|\s|$)|--(?:requirement|constraint)(?:\s|=|$))')

        def relative(path):
            return path.relative_to(root).as_posix()

        def visit(path, depth):
            nonlocal limited
            if path in visited:
                return
            if depth > MAX_REQUIREMENTS_DEPTH or len(visited) >= MAX_REQUIREMENTS_FILES:
                limited = True
                return
            visited.add(path)
            active.add(path)
            try:
                if path.stat().st_size > MAX_FILE:
                    self.emit('warning', 'file-limit', 'File skipped: larger than diagnostic limit.',
                              relative(path), 'Review this file manually.')
                    return
                with path.open('rb') as handle:
                    data = handle.read(MAX_FILE + 1)
                if len(data) > MAX_FILE:
                    self.emit('warning', 'file-limit', 'File skipped: larger than diagnostic limit.',
                              relative(path), 'Review this file manually.')
                    return
                data = data.decode('utf-8-sig')
                for n, line in enumerate(data.splitlines(), 1):
                    evidence = f'{relative(path)}:{n}'
                    match = include.fullmatch(line)
                    if not match:
                        if prefix.match(line):
                            self.emit('warning', 'requirements-include-unverified',
                                      'Include syntax is not a supported simple local path.',
                                      evidence, 'Inspect this include manually; URLs and complex paths are never followed.')
                        continue
                    # Strip matching quotes only; no shell parsing or expansion.
                    raw = Path(match.group(1).strip("'\""))
                    ref = path.parent / raw
                    try:
                        # Absolute paths are not portable even inside the checkout.
                        if raw.is_absolute():
                            raise OSError
                        # Check the lexical path before resolving away any symlink.
                        cursor = root
                        for part in ref.relative_to(root).parts:
                            cursor = cursor.parent if part == '..' else cursor / part
                            if not cursor.is_relative_to(root):
                                raise OSError
                            if cursor.is_symlink():
                                break
                        else:
                            target = cursor
                            if not target.is_file():
                                raise OSError
                            if target in active:
                                self.emit('error', 'requirements-include-cycle',
                                          'Requirements include forms a cycle.',
                                          evidence, 'Remove the circular include before installing dependencies.')
                            else:
                                visit(target, depth + 1)
                            continue
                        self.emit('warning', 'requirements-include-unverified',
                                  'Requirements include crosses a symlink; target was not read.',
                                  evidence, 'Check the symlink target manually.')
                    except (OSError, RuntimeError, ValueError):
                        self.emit('error', 'requirements-include',
                                  'Included requirements/constraint file is missing or outside checkout.',
                                  evidence, 'Correct the local include path; external paths are not followed.')
            except (OSError, UnicodeError):
                self.emit('warning', 'read-error', 'File could not be read as UTF-8.',
                          relative(path), 'Review it manually.')
            finally:
                active.remove(path)

        visit(self.root / 'requirements.txt', 0)
        if limited:
            self.emit('warning', 'requirements-scan-limit',
                      'Requirements include scan reached its file or depth limit.',
                      'requirements traversal', 'Inspect remaining includes manually.')

    def environment(self):
        examples = [f for f in ('.env.example', '.env.sample', '.env.template', '.env.dist') if self.exists(f)]
        templates = {}
        configured = set(os.environ.keys())
        for name in ('.env', '.env.local', '.env.development', '.env.development.local'):
            data = self.read(name)
            if data:
                configured.update(m.group(1) for line in data.splitlines() if (m := NAMES.match(line.strip())))
        for name in examples:
            data = self.read(name)
            if data:
                for n, line in enumerate(data.splitlines(), 1):
                    match = NAMES.match(line.strip())
                    if match:
                        templates.setdefault(match.group(1), f'{name}:{n}')
        for key, origin in sorted(templates.items()):
            if key not in configured:
                self.emit('warning', 'env-not-configured', f'Example key {key} has no recognized local definition.',
                          origin, 'Follow the README to configure it if required; value was neither inspected for validity nor reported.')
        references = {}
        unparsed = []
        capped = False
        for directory, dirs, files in os.walk(self.root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not d.startswith('.') and not (Path(directory)/d).is_symlink()
                              and (Path(directory)/d) not in self.exclude_projects)
            for file in sorted(files):
                path = Path(directory) / file
                if path.suffix not in SOURCE_SUFFIXES or path.is_symlink():
                    continue
                if self.checked >= MAX_FILES:
                    capped = True
                    break
                self.checked += 1
                rel = str(path.relative_to(self.root))
                data = self.read(rel)
                if data and path.suffix == '.py':
                    names = python_env_names(data)
                    if names is None:
                        unparsed.append(rel)
                    for key, n in names or ():
                        references.setdefault(key, f'{rel}:{n}')
                    continue
                if data:
                    vite = path.suffix in JS_SUFFIXES
                    open_tokens = []
                    for n, line in enumerate(data.splitlines(), 1):
                        for match in ENV_REF.finditer(line):
                            key = next(g for g in match.groups() if g)
                            references.setdefault(key, f'{rel}:{n}')
                        if vite:
                            for key in vite_names(js_tokens(line, open_tokens)):
                                if key not in VITE_BUILT_INS:
                                    references.setdefault(key, f'{rel}:{n}')
            if capped:
                break
        if capped:
            self.emit('warning', 'scan-limit', f'Source scan capped at {MAX_FILES} files.', 'source traversal',
                      'Inspect any remaining source directories manually.')
        if unparsed:
            count = len(unparsed)
            self.emit('warning', 'python-syntax',
                      f'Could not parse {count} Python file{"s" if count != 1 else ""} during the environment scan.',
                      ', '.join(unparsed[:5]) + (', ...' if len(unparsed) > 5 else ''),
                      'Review these files manually; they may be invalid or need a different Python version.')
        for key, location in sorted(references.items()):
            if key not in configured and key not in templates:
                self.emit('warning', 'env-undocumented', f'Source references {key}, not found in examples or recognized local definitions.',
                          location, 'Determine whether optional or required; if required, document its name in an example file.')
        self.emit('info', 'env-scope', 'Environment check is name-only; it does not validate secret values or app loading.',
                  'environment names / standard .env files / static source patterns',
                  'Custom config loaders, aliases, dynamic references, regular-expression literals and service connectivity require manual review.')

    def result(self):
        node = self.node()
        python = self.python()
        docker_files = [name for name in ('Dockerfile', 'compose.yaml', 'compose.yml',
                                         'docker-compose.yaml', 'docker-compose.yml')
                        if self.exists(name)]
        if docker_files:
            self.need('docker', ', '.join(docker_files))
        if not node and not python:
            self.emit('warning', 'stack-unknown', 'No supported top-level Node or Python manifest detected.', '.',
                      'Point SetupDoctor at the application directory; other ecosystems are not supported yet.')
        self.environment()
        return {
            'schema_version': 2,
            'setupdoctor_version': __version__,
            'scan_mode': 'read-only; no project commands executed',
            'scope': 'root manifests; bounded recursive static env reference scan',
            'python_version': '.'.join(map(str, sys.version_info[:3])),
            'source_files_examined': self.checked,
            'findings': [asdict(f) for f in self.findings],
            'summary': {s: sum(f.severity == s for f in self.findings) for s in ('error', 'warning', 'info')},
        }


def python_env_names(source):
    """Return literal environment names in source order, or None for unparseable Python."""
    try:
        with warnings.catch_warnings():
            # Syntax warnings may print project source lines to stderr.
            warnings.simplefilter('ignore')
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    imports_getenv = any(
        isinstance(node, ast.ImportFrom) and node.module == 'os' and node.level == 0
        and any(item.name == 'getenv' and item.asname is None for item in node.names)
        for node in ast.walk(tree))

    def os_attr(expr, name):
        return (isinstance(expr, ast.Attribute) and expr.attr == name
                and isinstance(expr.value, ast.Name) and expr.value.id == 'os')

    def is_getter(func):
        return (os_attr(func, 'getenv')
                or (isinstance(func, ast.Attribute) and func.attr == 'get' and os_attr(func.value, 'environ'))
                or (imports_getenv and isinstance(func, ast.Name) and func.id == 'getenv'))

    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args and is_getter(node.func):
            key = node.args[0]
        elif isinstance(node, ast.Subscript) and os_attr(node.value, 'environ'):
            key = node.slice
        else:
            continue
        if (isinstance(key, ast.Constant) and isinstance(key.value, str)
                and re.fullmatch(r'[A-Za-z_]\w*', key.value, re.ASCII)):
            names.append((key.value, node.lineno))
    # ast.walk can visit a later top-level call before an earlier nested one.
    return sorted(names, key=lambda item: item[1])


def discover_projects(root):
    """Find manifest directories without following symlinks or crossing a bound."""
    root = root.resolve()
    projects, dirs_seen, capped = [], 0, False
    for directory, dirs, files in os.walk(root, followlinks=False):
        current = Path(directory)
        dirs_seen += 1
        if dirs_seen > MAX_DISCOVERY_DIRS:
            capped = True
            break
        depth = len(current.relative_to(root).parts)
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not d.startswith('.')
                         and not (current / d).is_symlink())
        if depth >= MAX_DISCOVERY_DEPTH:
            if dirs:
                capped = True
            dirs[:] = []
        if current != root and any(name in PROJECT_MANIFESTS and not (current/name).is_symlink()
                                   for name in files):
            if len(projects) >= MAX_PROJECTS:
                capped = True
                break
            projects.append(current)
    return projects, capped

def _workspace_patterns(root):
    """Read simple npm/Yarn/Bun workspace globs from JSON, no arbitrary evaluation.

    Returns the supported patterns and whether the declaration also holds entries discovery
    cannot apply, such as recursive or negated globs. Those entries are dropped, not echoed."""
    scan = Scan(root)
    if not scan.exists('package.json'):
        return (), False
    manifest = scan.manifest('package.json', json.loads)
    if manifest is None:
        return (), False
    config = manifest.get('workspaces', [])
    if isinstance(config, dict):
        config = config.get('packages', [])
    if not isinstance(config, list):
        return (), config != []
    supported = []
    unverified = False
    for pattern in config:
        if (isinstance(pattern, str) and re.fullmatch(r'[A-Za-z0-9_./*?-]{1,160}', pattern)
                and not pattern.startswith('/') and '..' not in pattern.split('/')
                and '**' not in pattern and not pattern.startswith('.')):
            supported.append(pattern)
        else:
            unverified = True
    return tuple(supported), unverified

def _pnpm_workspace_patterns(root):
    """Read only a standalone packages block list. One exclusion can change the entire list."""
    text = Scan(root).read('pnpm-workspace.yaml')
    if text is None or not re.sub(r'[\r\n\t]', '', text).isprintable():
        return None
    # Strip only comments separated from the scalar by whitespace.
    lines = (re.sub(r'(?<!\S)#.*', '', line).rstrip(' ') for line in text.splitlines())
    lines = filter(None, lines)
    if next(lines, None) != 'packages:':
        return None
    patterns = []
    indent = None
    for line in lines:
        match = re.fullmatch(r"""( *)- +(['"]?)([A-Za-z0-9_./*?-]{1,160})\2""", line)
        if not match:
            return None
        spaces, quote, pattern = match.groups()
        if indent is not None and spaces != indent:
            return None
        indent = spaces
        if '**' in pattern or any(part in ('', '.', '..') for part in pattern.split('/')):
            return None
        # Don't treat aliases or implicitly typed YAML scalars as path strings.
        if not quote and (not pattern[0].isalpha() or pattern.lower() in ('true', 'false', 'null')):
            return None
        patterns.append(pattern)
    return tuple(patterns) or None

def _declared_member(relative, patterns):
    """Match supported simple workspace globs, one path segment at a time."""
    from fnmatch import fnmatchcase
    parts = relative.parts
    return any(len(parts) == len(pattern.split('/'))
               and all(fnmatchcase(part, segment) for part, segment in zip(parts, pattern.split('/')))
               for pattern in patterns)

def scan_workspace(root):
    root = root.resolve()
    members, capped = discover_projects(root)
    patterns, patterns_unverified = _workspace_patterns(root)
    manager_locks = [name for name in PINS if (root/name).is_file()
                     and not (root/name).is_symlink()]
    root_lock = manager_locks[0] if len(manager_locks) == 1 else None
    pnpm_file = root / 'pnpm-workspace.yaml'
    pnpm_patterns = ()
    if not pnpm_file.is_symlink() and pnpm_file.is_file():
        pnpm_patterns = _pnpm_workspace_patterns(root)
        # Only a pnpm lockfile can be shared through a pnpm declaration.
        if root_lock == 'pnpm-lock.yaml':
            patterns = pnpm_patterns or ()
        elif root_lock is None and pnpm_patterns:
            patterns += pnpm_patterns
    projects = []
    all_roots = [root] + members
    for path in all_roots:
        declared = path != root and _declared_member(path.relative_to(root), patterns)
        direct_exclusions = [p for p in members if p != path and p.is_relative_to(path)]
        scan = Scan(path, workspace_root=root, exclude_projects=direct_exclusions,
                    shared_node_lock=root_lock if declared else None)
        report = scan.result()
        projects.append({'project': path.relative_to(root).as_posix(),
                         'declared_node_workspace_member': declared,
                         **report})
    findings = []
    if capped:
        findings.append(asdict(Finding('warning', 'workspace-limit',
            'Workspace discovery stopped or reached its configured depth; some projects may be omitted.',
            'workspace traversal', 'Scan an omitted application directory directly.')))
    if pnpm_patterns is None:
        findings.append(asdict(Finding('info', 'workspace-pnpm-unparsed',
            'pnpm workspace declaration detected; YAML patterns were not parsed.',
            'pnpm-workspace.yaml', 'Review membership and the shared root lockfile manually.')))
    if patterns_unverified:
        findings.append(asdict(Finding('warning', 'workspace-patterns-unsupported',
            'Some Node workspace patterns are not supported; the members they name were not verified.',
            'package.json:workspaces',
            'Scan the affected application directories directly, or use simple globs such as apps/*.')))
    summary = {s: sum(p['summary'][s] for p in projects)
               + sum(f['severity'] == s for f in findings) for s in ('error','warning','info')}
    return {'schema_version': 2, 'setupdoctor_version': __version__,
            'python_version': '.'.join(map(str, sys.version_info[:3])),
            'scan_mode': 'read-only; no project commands executed',
            'scope': 'bounded workspace manifest discovery; per-project source scans',
            'projects': projects, 'workspace_findings': findings,
            'summary': summary, 'discovery_capped': capped}

def js_tokens(line, open_tokens):
    """One JS/TS line as ('code', text) and ('string', text) tokens; comments are dropped.
    The `${...}` of a template literal is code again. `open_tokens` carries an unclosed block
    comment, string continued by a trailing backslash, or template literal over to the next line.
    Each `${...}` entry also counts the braces opened inside it, so an object literal does not
    end the expression. The text of a template literal that interpolates anything is
    ('computed', text) rather than ('string', text): only part of the key is known then."""
    tokens = []
    start = 0
    i = 0
    while i < len(line):
        c, pair = line[i], line[i:i + 2]
        top = open_tokens[-1] if open_tokens else None
        if top == '/*':
            end = line.find('*/', i)
            if end < 0:
                start = len(line)
                break
            open_tokens.pop()
            i = start = end + 2
            continue
        in_text = isinstance(top, str) and top in ('"', "'", '`', '`+')
        if in_text and c == '\\':
            # A backslash escapes the next character.
            i += 2
        elif in_text and (c == top or (top == '`+' and c == '`')):
            open_tokens.pop()
            tokens.append(('computed' if top == '`+' else 'string', line[start:i]))
            i = start = i + 1
        elif in_text and top in ('`', '`+') and pair == '${':
            # Interpolation: the text before it is only part of the key.
            tokens.append(('computed', line[start:i]))
            open_tokens.append(['${', 0])
            i = start = i + 2
        elif not in_text and pair == '/*':
            tokens.append(('code', line[start:i]))
            open_tokens.append('/*')
            i = start = i + 2
        elif not in_text and pair == '//':
            break
        elif not in_text and c in '"\'`':
            tokens.append(('code', line[start:i]))
            open_tokens.append(c)
            i = start = i + 1
        elif not in_text and isinstance(top, list):
            if c == '{':
                top[1] += 1
            elif c == '}':
                if top[1]:
                    top[1] -= 1
                else:
                    tokens.append(('code', line[start:i]))
                    open_tokens.pop()
                    if open_tokens and open_tokens[-1] == '`':
                        open_tokens[-1] = '`+'
                    start = i + 1
            i += 1
        else:
            i += 1
    top = open_tokens[-1] if open_tokens else None
    kind = 'computed' if top == '`+' else ('string' if top in ('"', "'", '`') else 'code')
    # A quoted string cannot span lines unless a backslash continues it.
    if isinstance(top, str) and top in ('"', "'") and i <= len(line):
        open_tokens.pop()
    tokens.append((kind, line[start:i]))
    return [token for token in tokens if token[1]]


def vite_names(tokens):
    """The names that import.meta.env reads in one line: `.NAME` in code, or a string
    directly inside `env[...]`. A key that is computed is not read: neither an expression
    nor a template literal that interpolates anything (`env[`NAME${x}`]`). Whitespace-only
    code tokens are skipped, so a comment between the bracket and the key is harmless."""
    tokens = [(kind, text) for kind, text in tokens if kind == 'string' or text.strip()]
    names = []
    for n, (kind, text) in enumerate(tokens):
        if kind != 'code':
            continue
        names.extend(VITE_DOT.findall(text))
        after = tokens[n + 1:n + 3]
        if (VITE_BRACKET.search(text) and len(after) == 2 and after[0][0] == 'string'
                and after[1][0] == 'code' and after[1][1].lstrip().startswith(']')
                and NAME.fullmatch(after[0][1])):
            names.append(after[0][1])
    return names


def compare_python(spec):
    """Evaluate only simple numeric comma-separated comparisons; otherwise unknown."""
    current = sys.version_info[:3]
    clauses = []
    for clause in spec.split(','):
        match = re.fullmatch(r'\s*(>=|<=|==|!=|~=|>|<)\s*([0-9]+(?:\.[0-9]+){0,2})(\.\*)?\s*', clause)
        if not match:
            return None
        op, version, wildcard = match.groups()
        try:
            parts = tuple(map(int, version.split('.')))
        except ValueError:
            return None
        if wildcard:
            if op not in ('==', '!='):
                return None
            matches = current[:len(parts)] == parts
            clauses.append(matches if op == '==' else not matches)
            continue
        target = parts + (0,) * (3-len(parts))
        if op == '~=':
            if len(parts) < 2:
                return None
            # The last specified component may advance within the preceding prefix.
            clauses.append(current >= target and current[:len(parts) - 1] == parts[:-1])
            continue
        clauses.append({'>=': current >= target, '<=': current <= target,
                        '>': current > target, '<': current < target,
                        '==': current == target, '!=': current != target}[op])
    return all(clauses)

def main(argv=None):
    parser = argparse.ArgumentParser(description='Read-only local checkout setup diagnostics')
    parser.add_argument('path', nargs='?', default='.', help='project root to inspect')
    parser.add_argument('--version', action='version', version=f'SetupDoctor {__version__}',
                        help='show SetupDoctor version and exit without scanning')
    parser.add_argument('--json', action='store_true', help='machine-readable report')
    parser.add_argument('--workspace', action='store_true', help='discover nested Python and Node packages')
    parser.add_argument('--fail-on', choices=('error', 'warning'), default='error',
                        help='minimum severity that exits with status 1 (default: error)')
    args = parser.parse_args(argv)
    root = Path(args.path)
    if not root.is_dir():
        parser.error('project root must be an existing directory')
    report = scan_workspace(root) if args.workspace else Scan(root).result()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f'SetupDoctor {__version__} | local, read-only | Python + Node')
        print('No project commands executed. Environment names only.\n')
        groups = [(p['project'], p['findings']) for p in report['projects']] if args.workspace else [('.', report['findings'])]
        if args.workspace and report['workspace_findings']:
            groups.insert(0, ('workspace', report['workspace_findings']))
        for project, findings in groups:
            if args.workspace:
                print(f'== {project} ==')
            for item in findings:
                print(f"[{item['severity'].upper():7}] {item['message']}")
                print(f"          Evidence: {item['evidence']}")
                print(f"          Next: {item['action']}")
        print('\nSummary: ' + ', '.join(f'{v} {k}' for k,v in report['summary'].items()))
    summary = report['summary']
    return int(summary['error'] > 0 or (args.fail_on == 'warning' and summary['warning'] > 0))

if __name__ == '__main__':
    raise SystemExit(main())
