import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings

from setupdoctor import __version__
from setupdoctor.cli import Scan, compare_python, main, scan_workspace

class TestSetupDoctor(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, content):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding='utf-8')

    def scan(self):
        return Scan(self.root).result()

    def codes(self, report):
        return {item['code'] for item in report['findings']}

    def test_manifest_and_lock_mismatch(self):
        self.write('package.json', '{"packageManager":"pnpm@9","scripts":{"dev":"node x"}}')
        self.write('package-lock.json', '{}')
        report = self.scan()
        self.assertIn('node-manager-mismatch', self.codes(report))
        self.assertIn('node-entrypoints', self.codes(report))
        self.assertGreater(report['summary']['error'], 0)

    def manager_findings(self, report):
        return [f for f in report['findings'] if f['code'] in ('tool-present', 'tool-missing')
                and f['evidence'] == 'package.json / lockfile']

    def test_invalid_package_manager_does_not_default_to_npm(self):
        declarations = ('pmpm@9', 'npm', 'npm@', 'npm@  ', 'npm@9 extra', '', None, 9, [], {},
                        'unknown@PRIVATE_VALUE')
        for value in declarations:
            with self.subTest(value=value):
                self.write('package.json', json.dumps({'packageManager': value}))
                out = io.StringIO()
                with patch('setupdoctor.cli.shutil.which', return_value='/bin/tool'), contextlib.redirect_stdout(out):
                    status = main([str(self.root), '--json'])
                report = json.loads(out.getvalue())
                self.assertEqual(status, 1)
                invalid = [f for f in report['findings'] if f['code'] == 'node-manager-invalid']
                self.assertEqual(len(invalid), 1)
                self.assertEqual(invalid[0]['evidence'], 'package.json:packageManager')
                self.assertEqual(invalid[0]['severity'], 'error')
                self.assertEqual(self.manager_findings(report), [])
                self.assertNotIn('PRIVATE_VALUE', out.getvalue())

    def test_valid_package_manager_is_preserved(self):
        for value in ('npm@10', 'pnpm@9.0.0', 'yarn@4.1.0+sha224.hash', 'bun@1.1.0'):
            with self.subTest(value=value):
                self.write('package.json', json.dumps({'packageManager': value}))
                with patch('setupdoctor.cli.shutil.which', return_value='/bin/tool'):
                    report = self.scan()
                self.assertNotIn('node-manager-invalid', self.codes(report))
                self.assertEqual(len(self.manager_findings(report)), 1)
                self.assertTrue(self.manager_findings(report)[0]['message'].startswith(value.split('@')[0]+' '))

    def test_absent_package_manager_defaults_to_npm(self):
        self.write('package.json', '{}')
        with patch('setupdoctor.cli.shutil.which', return_value='/bin/tool'):
            report = self.scan()
        self.assertNotIn('node-manager-invalid', self.codes(report))
        self.assertEqual(len(self.manager_findings(report)), 1)
        self.assertTrue(self.manager_findings(report)[0]['message'].startswith('npm '))

    def test_invalid_package_manager_preserves_lockfile_evidence(self):
        self.write('package.json', '{"packageManager":"pmpm@9"}')
        self.write('pnpm-lock.yaml', '')
        with patch('setupdoctor.cli.shutil.which', return_value='/bin/tool'):
            report = self.scan()
        self.assertIn('node-manager-invalid', self.codes(report))
        self.assertNotIn('node-lock-missing', self.codes(report))
        self.assertEqual(len(self.manager_findings(report)), 1)
        self.assertTrue(self.manager_findings(report)[0]['message'].startswith('pnpm '))

    def test_invalid_workspace_manager_preserves_inherited_lockfile(self):
        self.write('package.json', '{"workspaces":["apps/*"]}')
        self.write('yarn.lock', '')
        self.write('apps/web/package.json', '{"packageManager":null}')
        with patch('setupdoctor.cli.shutil.which', return_value='/bin/tool'):
            report = scan_workspace(self.root)['projects'][1]
        self.assertIn('node-manager-invalid', self.codes(report))
        self.assertIn('node-lock-inherited', self.codes(report))
        self.assertEqual(len(self.manager_findings(report)), 1)
        self.assertTrue(self.manager_findings(report)[0]['message'].startswith('yarn '))

    def test_node_version_pins(self):
        self.write('package.json', '{}')
        self.write('.nvmrc', '  v18.20.0\n')
        self.write('.node-version', '18.20.0\n')
        codes = self.codes(self.scan())
        self.assertNotIn('node-version-conflict', codes)
        self.assertIn('node-version-unverified', codes)

        self.write('.node-version', '20.11.0')
        with patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
            report = self.scan()
        conflict = next(f for f in report['findings'] if f['code'] == 'node-version-conflict')
        self.assertEqual(conflict['severity'], 'warning')
        self.assertEqual(conflict['evidence'], '.nvmrc, .node-version')
        self.assertNotIn('18.20.0', json.dumps(report))
        self.assertNotIn('20.11.0', json.dumps(report))

    def test_unverified_node_version_pins(self):
        self.write('package.json', '{}')
        self.write('.nvmrc', 'v18.20.0')
        self.assertIn('node-version-unverified', self.codes(self.scan()))
        for value in ('lts/*', '>=20', '20.11', '020.11.0', '20.11.0\n18.20.0', 'v20.11.0-beta', ''):
            with self.subTest(value=value):
                self.write('.node-version', value)
                codes = self.codes(self.scan())
                self.assertIn('node-version-unverified', codes)
                self.assertNotIn('node-version-conflict', codes)

    def test_python_version_requirements(self):
        self.write('pyproject.toml', '[project]\nrequires-python = ">=99"\n')
        self.write('requirements.txt', '-r missing.txt')
        report = self.scan()
        self.assertIn('requirements-include', self.codes(report))
        self.assertTrue(any(f['code']=='python-version' and f['severity']=='error' for f in report['findings']))

    def test_compatible_releases_and_wildcards(self):
        cases = (
            ('~=3.11', (3, 10, 9), False),
            ('~=3.11', (3, 11, 0), True),
            ('~=3.11', (3, 12, 0), True),
            ('~=3.11', (4, 0, 0), False),
            ('~=3.11.2', (3, 11, 1), False),
            ('~=3.11.2', (3, 11, 2), True),
            ('~=3.11.2', (3, 11, 9), True),
            ('~=3.11.2', (3, 12, 0), False),
            ('==3.12.*', (3, 12, 0), True),
            ('==3.12.*', (3, 13, 0), False),
            ('!=3.12.*', (3, 12, 8), False),
            ('!=3.12.*', (3, 13, 0), True),
            ('~= 3.11, != 3.12.*', (3, 11, 4), True),
            ('~= 3.11, != 3.12.*', (3, 12, 4), False),
        )
        for spec, current, expected in cases:
            with self.subTest(spec=spec, current=current), patch('setupdoctor.cli.sys.version_info', current):
                self.assertIs(compare_python(spec), expected)

    def test_unsupported_python_constraints_remain_unknown(self):
        for spec in ('~=3', '~=3.11.*', '>=3.*', '==3.*.1', '!=*', '==3.12*', '~=3.11rc1',
                     '==3.11.post1', '!=3.11+local', '<1, ==3.11.dev1', '==3.12.*,'):
            with self.subTest(spec=spec):
                self.assertIsNone(compare_python(spec))

    def test_legacy_poetry_python_requires(self):
        cases = (
            ('">=3.11, <4"', 'python-version', 'info', 0),
            ('"<3.0"', 'python-version', 'error', 1),
            ('"^3.11"', 'python-version-unknown', 'warning', 0),
            ('">=3.11 || <3"', 'python-version-unknown', 'warning', 0),
            ('{version = ">=3.11"}', 'python-version-unknown', 'warning', 0),
            ('""', 'python-version-unknown', 'warning', 0),
        )
        for value, code, severity, status in cases:
            with self.subTest(value=value):
                self.write('pyproject.toml', '[tool.poetry.dependencies]\npython = ' + value + '\n')
                output = io.StringIO()
                with contextlib.redirect_stdout(output), patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
                    self.assertEqual(main([str(self.root), '--json']), status)
                findings = json.loads(output.getvalue())['findings']
                found = [(f['code'], f['severity'], f['evidence']) for f in findings
                         if f['code'] in ('python-version', 'python-version-unknown')]
                self.assertEqual(found, [(code, severity, 'pyproject.toml:tool.poetry.dependencies.python')])

    def test_legacy_poetry_requirement_only_when_pep621_is_absent(self):
        for project, severity, evidence in (
            ('[project]\nname = "demo"\n', 'error', 'pyproject.toml:tool.poetry.dependencies.python'),
            ('[project]\nrequires-python = ">=3.11"\n', 'info', 'pyproject.toml:project.requires-python'),
            ('[project]\nrequires-python = "^3.11"\n', 'warning', 'pyproject.toml:project.requires-python'),
        ):
            with self.subTest(project=project):
                self.write('pyproject.toml', project + '\n[tool.poetry.dependencies]\npython = "<3.0"\n')
                found = [f for f in self.scan()['findings'] if f['code'] in ('python-version', 'python-version-unknown')]
                self.assertEqual([(f['severity'], f['evidence']) for f in found], [(severity, evidence)])

    def test_legacy_poetry_dependencies_without_python(self):
        for declaration in ('[tool.poetry.dependencies]\nrequests = "*"\n',
                            '[tool.poetry]\ndependencies = []\n',
                            'tool = "invalid shape"\n'):
            with self.subTest(declaration=declaration):
                self.write('pyproject.toml', declaration)
                self.assertFalse({'python-version', 'python-version-unknown'} & self.codes(self.scan()))

    def test_setup_cfg_python_requires(self):
        for value, code, severity in (('>=99', 'python-version', 'error'), ('>=3.11, <4', 'python-version', 'info'),
                                      ('~=3.11', 'python-version', 'info'),
                                      ('~=3.11rc1', 'python-version-unknown', 'warning')):
            with self.subTest(value=value):
                self.write('setup.cfg', f'[metadata]\nname = demo\n\n[options]\npython_requires = {value}\n')
                found = [f for f in self.scan()['findings'] if f['code'] in ('python-version', 'python-version-unknown')]
                self.assertEqual([(f['code'], f['severity'], f['evidence']) for f in found],
                                 [(code, severity, 'setup.cfg:options.python_requires')])

    def test_setup_cfg_python_requires_next_to_pyproject(self):
        self.write('pyproject.toml', '[project]\nrequires-python = ">=3.11"\n')
        self.write('setup.cfg', '[options]\npython_requires = >=99\n')
        found = [f for f in self.scan()['findings'] if f['code'] == 'python-version']
        self.assertEqual(sorted((f['severity'], f['evidence']) for f in found),
                         [('error', 'setup.cfg:options.python_requires'), ('info', 'pyproject.toml:project.requires-python')])

    def test_setup_cfg_without_python_requires(self):
        for text in ('[metadata]\nname = demo\n', '[options]\npackages = find:\n', '[options]\npython_requires =\n'):
            with self.subTest(text=text):
                self.write('setup.cfg', text)
                codes = self.codes(self.scan())
                self.assertNotIn('python-version', codes)
                self.assertNotIn('python-version-unknown', codes)

    def test_setup_cfg_python_requires_is_read_statically(self):
        self.write('setup.cfg', '[options]\npython_requires = >=99 %s %(token)s\n')
        self.write('setup.py', 'from pathlib import Path; Path("DO_NOT_CREATE").touch()')
        with patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
            report = self.scan()
        self.assertFalse((self.root / 'DO_NOT_CREATE').exists())
        unknown = [f for f in report['findings'] if f['code'] == 'python-version-unknown']
        self.assertEqual([f['evidence'] for f in unknown], ['setup.cfg:options.python_requires'])

    def test_malformed_setup_cfg_does_not_echo_content(self):
        self.write('setup.cfg', '[options]\npython_requires = >=99\npython_requires = >=98\nDO_NOT_ECHO = 1\n')
        report = self.scan()
        self.assertIn('manifest-invalid', self.codes(report))
        self.assertNotIn('DO_NOT_ECHO', json.dumps(report))
        self.assertNotIn('python-version', self.codes(report))

    def test_environment_names_never_values(self):
        self.write('.env.example', 'SD_MISSING_TOKEN=example_secret_literal\nSD_DEFINED_TOKEN=dummy1\n')
        self.write('.env', 'SD_DEFINED_TOKEN=definitely-not-a-real-secret\n')
        self.write('main.py', 'import os\nkey=os.getenv("SD_UNDOC_TOKEN")\n')
        report = json.dumps(self.scan())
        self.assertIn('SD_MISSING_TOKEN', report)
        self.assertIn('SD_UNDOC_TOKEN', report)
        self.assertNotIn('example_secret_literal', report)
        self.assertNotIn('definitely-not-a-real-secret', report)
        self.assertNotIn('SD_DEFINED_TOKEN', report)

    def assert_undocumented(self, report, expected):
        self.assertCountEqual(
            [(f['message'], f['evidence']) for f in report['findings'] if f['code'] == 'env-undocumented'],
            [(f'Source references {key}, not found in examples or recognized local definitions.', evidence)
             for key, evidence in expected])

    def test_python_env_references_use_syntax(self):
        self.write('app.py', (
            '"""Example: os.getenv("SD_MODULE_DOC")"""\n'
            'import os\n'
            'from os import getenv\n'
            'a = getenv("SD_IMPORTED")\n'
            'b = os.getenv("SD_GETENV", "sd-private-default")\n'
            'c = os.environ.get("SD_GET")\n'
            'd = os.environ["SD_ITEM"]\n'
            '# os.getenv("SD_COMMENT_ONLY")\n'
            'e = 1  # os.environ["SD_TRAILING_COMMENT"]\n'
            'def f():\n'
            '    """os.environ.get("SD_FUNCTION_DOC")"""\n'
            '    return os.getenv(\n'
            '        "SD_SPLIT",\n'
            '    )\n'
            'g = os.getenv("SD_" + a), os.getenv(a), os.getenv(), os.environ["not a name"]\n'
            'h = os.getenv("SD_SPLIT")\n'
        ))
        report = self.scan()
        self.assert_undocumented(report, {
            ('SD_IMPORTED', 'app.py:4'), ('SD_GETENV', 'app.py:5'), ('SD_GET', 'app.py:6'),
            ('SD_ITEM', 'app.py:7'), ('SD_SPLIT', 'app.py:12')})
        self.assertNotIn('python-syntax', self.codes(report))
        self.assertNotIn('sd-private-default', json.dumps(report))

    def test_bare_getenv_requires_import_from_os(self):
        self.write('local.py', 'def getenv(name): pass\ngetenv("SD_LOCAL")\n')
        self.write('other.py', 'from settings import getenv\ngetenv("SD_OTHER")\n')
        self.assert_undocumented(self.scan(), [])

    def test_unparsed_python_is_reported_once_without_content(self):
        for n in range(7):
            self.write(f'bad{n}.py', 'print "sd-private-text"\nos.getenv("SD_SKIP")\n')
        self.write('null.py', '\x00')
        self.write('good.py', 'import os\nos.getenv("SD_GOOD")\n')
        report = self.scan()
        self.assertEqual([(f['severity'], f['message'], f['evidence']) for f in report['findings']
                          if f['code'] == 'python-syntax'],
                         [('warning', 'Could not parse 8 Python files during the environment scan.',
                           'bad0.py, bad1.py, bad2.py, bad3.py, bad4.py, ...')])
        self.assert_undocumented(report, {('SD_GOOD', 'good.py:2')})
        self.assertNotIn('sd-private-text', json.dumps(report))

    def test_python_syntax_warnings_do_not_echo_source(self):
        self.write('app.py', 'import os\nx = "sd-private-text\\d"\nos.getenv("SD_ESCAPE")\n')
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            report = self.scan()
        self.assertEqual(caught, [])
        self.assert_undocumented(report, {('SD_ESCAPE', 'app.py:3')})

    def test_python_scan_preserves_size_and_count_limits_and_js_references(self):
        self.write('a.py', 'os.getenv("SD_LARGE")\n' + '#' * 100)
        self.write('b.py', 'from os import getenv\ngetenv("SD_IN_LIMIT")\n')
        self.write('c.js', 'const x = process.env.SD_JS;\n')
        self.write('d.ts', 'const y = process.env["SD_TS"];\n')
        self.write('e.py', 'os.getenv("SD_OVER_LIMIT")\n')
        with patch('setupdoctor.cli.MAX_FILE', 100), patch('setupdoctor.cli.MAX_FILES', 4):
            report = self.scan()
        self.assertEqual(report['source_files_examined'], 4)
        self.assertIn('file-limit', self.codes(report))
        self.assertIn('scan-limit', self.codes(report))
        self.assertNotIn('python-syntax', self.codes(report))
        self.assert_undocumented(report, {('SD_IN_LIMIT', 'b.py:2'), ('SD_JS', 'c.js:1'), ('SD_TS', 'd.ts:1')})

    def test_env_dist_recognized_as_example_template(self):
        self.write('.env.example', 'SD_DUP_TOKEN=example_val\n')
        self.write('.env.dist', (
            'SD_DUP_TOKEN=dist_dup_secret_literal\n'
            'SD_DIST_MISSING=dist_missing_secret_literal\n'
            'SD_DIST_DEFINED=dist_defined_secret_literal\n'
        ))
        self.write('.env', 'SD_DIST_DEFINED=local_defined_secret_literal\n')
        self.write('main.py', 'import os\na=os.getenv("SD_DIST_MISSING")\n')
        report = self.scan()
        raw = json.dumps(report)
        missing = [f for f in report['findings'] if f['code'] == 'env-not-configured']
        undoc = [f for f in report['findings'] if f['code'] == 'env-undocumented']
        self.assertEqual(
            [(f['message'], f['evidence']) for f in missing],
            [
                ('Example key SD_DIST_MISSING has no recognized local definition.', '.env.dist:2'),
                ('Example key SD_DUP_TOKEN has no recognized local definition.', '.env.example:1'),
            ],
        )
        self.assertEqual(undoc, [])
        self.assertNotIn('SD_DIST_DEFINED', raw)
        self.assertNotIn('dist_dup_secret_literal', raw)
        self.assertNotIn('dist_missing_secret_literal', raw)
        self.assertNotIn('dist_defined_secret_literal', raw)
        self.assertNotIn('local_defined_secret_literal', raw)

    def test_vite_import_meta_env_references(self):
        self.write('.env.example', 'VITE_EXAMPLE_URL=https://example.invalid\n')
        self.write('.env', 'VITE_LOCAL=not-a-real-secret\n')
        self.write('app.ts', (
            "const a = import.meta.env.VITE_DOT\n"                               # 1: found
            "const b = import.meta.env['VITE_BRACKET']\n"                        # 2: found
            'const c = import.meta.env["VITE_QUOTED"]\n'                         # 3: found
            "const d = import.meta.env.VITE_EXAMPLE_URL\n"                       # 4: documented
            "const e = import.meta.env[name]\n"                                  # 5: dynamic key
            "const f = import.meta.env.MODE\n"                                   # 6: Vite built-in
            "const g = import.meta.env['BASE_URL']\n"                            # 7: Vite built-in
            "// import.meta.env.VITE_LINE_COMMENT\n"                             # 8: comment
            "const h = import.meta.env.VITE_BEFORE // import.meta.env.VITE_AFTER\n"  # 9: code, then comment
            "/* import.meta.env.VITE_BLOCK */ const i = import.meta.env.VITE_AFTER_BLOCK\n"  # 10
            "/*\n"                                                               # 11: block comment
            "import.meta.env.VITE_IN_BLOCK\n"                                    # 12: block comment
            "*/\n"
            "const j = 'import.meta.env.VITE_IN_STRING'\n"                       # 14: string
            'const k = "import.meta.env.VITE_IN_STRING"\n'                       # 15: string
            "const l = `import.meta.env.VITE_IN_TEMPLATE`\n"                     # 16: template text
            "const m = `${import.meta.env.VITE_INTERPOLATED}/x`\n"               # 17: found in ${}
            "const n = import.meta.env.VITE_LOCAL\n"                             # 18: configured
            "const o = import.meta.env['VITE_' + suffix]\n"                      # 19: computed key
            'const p = "import.meta.env[\'VITE_IN_STRING\']"\n'                  # 20: string
            'const q = "https://example.invalid/x"; fetch(import.meta.env.VITE_AFTER_URL)\n'  # 21: found
            "const r = /['\"]/   // a quote inside a regular expression\n"           # 22: ends with the line
            "const s = import.meta.env.VITE_AFTER_REGEX\n"                     # 23: found
        ))
        self.write('tool.py', '# import.meta.env.VITE_IN_PYTHON_COMMENT\n')
        with patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
            report = self.scan()
        undocumented = sorted((f['message'], f['evidence']) for f in report['findings'] if f['code'] == 'env-undocumented')
        self.assertEqual(undocumented, sorted(
            (f'Source references {key}, not found in examples or recognized local definitions.', f'app.ts:{line}')
            for key, line in (('VITE_DOT', 1), ('VITE_BRACKET', 2), ('VITE_QUOTED', 3), ('VITE_BEFORE', 9),
                              ('VITE_AFTER_BLOCK', 10), ('VITE_INTERPOLATED', 17), ('VITE_AFTER_URL', 21),
                              ('VITE_AFTER_REGEX', 23))))
        # Only names are reported, never a value.
        raw = json.dumps(report)
        self.assertNotIn('not-a-real-secret', raw)
        self.assertNotIn('https://example.invalid', raw)

    def test_vite_tokenizer_handles_line_continuations_and_nested_braces(self):
        self.write('app.ts', (
            'const continued = "text \\\n'                                       # 1: string continues
            'import.meta.env.VITE_NOT_CODE";\n'                                  # 2: still in the string
            'const nested = `${({x: 1}).x + import.meta.env.VITE_NESTED}`;\n'    # 3: found in ${}
            'const bracket = import.meta.env[ /* comment */ "VITE_COMMENTED"];\n'  # 4: found
        ))
        with patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
            report = self.scan()
        undocumented = sorted((f['message'], f['evidence']) for f in report['findings'] if f['code'] == 'env-undocumented')
        self.assertEqual(undocumented, sorted(
            (f'Source references {key}, not found in examples or recognized local definitions.', f'app.ts:{line}')
            for key, line in (('VITE_NESTED', 3), ('VITE_COMMENTED', 4))))

    def test_vite_computed_template_key_is_not_read(self):
        self.write('app.ts', (
            "const computed = import.meta.env[`VITE_TEST${''}`];\n"              # 1: interpolated, not read
            "const plain = import.meta.env[`VITE_PLAIN`];\n"                      # 2: literal, found
            "const suffix = import.meta.env[`VITE_${kind}`];\n"                   # 3: interpolated, not read
        ))
        with patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
            report = self.scan()
        undocumented = sorted((f['message'], f['evidence']) for f in report['findings'] if f['code'] == 'env-undocumented')
        self.assertEqual(undocumented, [
            ('Source references VITE_PLAIN, not found in examples or recognized local definitions.', 'app.ts:2')])

    def test_project_code_never_executed(self):
        self.write('package.json', '{"scripts":{"dev":"touch DO_NOT_CREATE"}}')
        self.write('setup.py', 'from pathlib import Path; Path("DO_NOT_CREATE").touch()')
        with patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
            self.scan()
        self.assertFalse((self.root / 'DO_NOT_CREATE').exists())

    def test_invalid_manifest_does_not_echo_content(self):
        self.write('package.json', '{"secret":"DO_NOT_ECHO"')
        report = self.scan()
        self.assertIn('manifest-invalid', self.codes(report))
        self.assertNotIn('DO_NOT_ECHO', json.dumps(report))

    def test_symlink_skipped(self):
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / 'secret.py'
            target.write_text('import os; os.getenv("SD_LINK_TOKEN")')
            (self.root / 'link.py').symlink_to(target)
            (self.root / 'linkdir').symlink_to(Path(outside), target_is_directory=True)
            self.assertNotIn('SD_LINK_TOKEN', json.dumps(self.scan()))

    def test_docker_detects_each_standard_compose_filename(self):
        names = ('Dockerfile', 'compose.yaml', 'compose.yml',
                 'docker-compose.yaml', 'docker-compose.yml')
        for name in names:
            for present in (False, True):
                with self.subTest(name=name, present=present):
                    self.write(name, '')
                    try:
                        with patch('setupdoctor.cli.shutil.which',
                                   side_effect=lambda tool: '/bin/docker' if present and tool == 'docker' else None):
                            findings = self.scan()['findings']
                        docker = [f for f in findings if f['message'].startswith('docker ')]
                        self.assertEqual(len(docker), 1)
                        self.assertEqual(docker[0]['code'], 'tool-present' if present else 'tool-missing')
                        self.assertEqual(docker[0]['severity'], 'info' if present else 'error')
                        self.assertEqual(docker[0]['evidence'], name)
                    finally:
                        (self.root / name).unlink()

    def test_docker_multiple_files_have_one_check_with_relative_evidence(self):
        for name in ('docker-compose.yml', 'compose.yml', 'Dockerfile', 'compose.yaml'):
            self.write(name, '')
        with patch('setupdoctor.cli.shutil.which', return_value=None):
            docker = [f for f in self.scan()['findings'] if f['message'].startswith('docker ')]
        self.assertEqual(len(docker), 1)
        self.assertEqual(docker[0]['evidence'], 'Dockerfile, compose.yaml, compose.yml, docker-compose.yml')
        self.assertEqual(docker[0]['code'], 'tool-missing')

    def test_docker_unrelated_directory_and_symlink_files_are_ignored(self):
        self.write('docker-compose.override.yml', '')
        self.write('nested/compose.yml', '')
        (self.root / 'docker-compose.yaml').mkdir()
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / 'external.yml'
            target.write_text('services: {}')
            (self.root / 'compose.yaml').symlink_to(target)
            (self.root / 'Dockerfile').symlink_to(target)
            with patch('setupdoctor.cli.shutil.which', return_value=None):
                self.assertFalse(any(f['message'].startswith('docker ') for f in self.scan()['findings']))
                self.write('compose.yml', '')
                docker = [f for f in self.scan()['findings'] if f['message'].startswith('docker ')]
                self.assertEqual(len(docker), 1)
                self.assertEqual(docker[0]['evidence'], 'compose.yml')
                self.assertNotIn(str(target), json.dumps(docker))

    def test_clean_cli_exit(self):
        self.write('pyproject.toml', '[project]\nrequires-python = ">=3.11"\n')
        self.write('main.py', 'print("hello")')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = main([str(self.root), '--json'])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(out.getvalue())['summary']['error'], 0)

    def test_node_main_unresolved(self):
        self.write('package.json', '{"main":"dist/index.js"}')
        self.assertIn('node-main-unresolved', self.codes(self.scan()))

    def test_node_main_file_and_directory_forms(self):
        for entry, target in (('./app.cjs', 'app.cjs'), ('bin/run', 'bin/run'),
                              ('src/app', 'src/app.js'), ('data', 'data.json'),
                              ('addon', 'addon.node'), ('lib', 'lib/index.js'),
                              ('config/', 'config/index.json'), ('.', 'index.node')):
            with self.subTest(entry=entry):
                self.write('package.json', json.dumps({'main': entry}))
                self.write(target, '')
                self.assertNotIn('node-main-unresolved', self.codes(self.scan()))

    def test_node_main_stays_in_package(self):
        self.write('outside.js', '')
        self.write('pkg/index.js', '')
        self.write('pkg/src/unrelated.js', '')
        for entry in ('../outside', 'missing', 'src'):
            with self.subTest(entry=entry):
                self.write('pkg/package.json', json.dumps({'main': entry}))
                self.assertIn('node-main-unresolved', self.codes(Scan(self.root / 'pkg').result()))

    def test_node_main_skips_symlinks(self):
        self.write('real/index.js', '')
        (self.root / 'lib').mkdir()
        try:
            (self.root / 'linked').symlink_to(self.root / 'real', target_is_directory=True)
            (self.root / 'app.js').symlink_to(self.root / 'real/index.js')
            (self.root / 'lib/index.js').symlink_to(self.root / 'real/index.js')
        except OSError as exc:
            if getattr(exc, 'winerror', None) != 1314:
                raise
            self.skipTest('Windows symlink privilege unavailable')
        for entry in ('linked', 'linked/index.js', 'app', 'app.js', 'lib'):
            with self.subTest(entry=entry):
                self.write('package.json', json.dumps({'main': entry}))
                self.assertIn('node-main-unresolved', self.codes(self.scan()))

    def test_workspace_detects_members_and_deduplicates_source(self):
        self.write('package.json', '{"workspaces":["apps/*"]}')
        self.write('package-lock.json', '{}')
        self.write('apps/web/package.json', '{"scripts":{"dev":"node app.js"}}')
        self.write('apps/web/app.js', 'const x = process.env.SD_WEB_ONLY;')
        self.write('apps/api/pyproject.toml', '[project]\nrequires-python = ">=99"\n')
        self.write('node_modules/fake/package.json', '{}')
        result = scan_workspace(self.root)
        self.assertEqual([p['project'] for p in result['projects']], ['.', 'apps/api', 'apps/web'])
        web = result['projects'][2]
        self.assertIn('node-lock-inherited', self.codes(web))
        self.assertNotIn('node-lock-missing', self.codes(web))
        self.assertEqual(json.dumps(result).count('SD_WEB_ONLY'), 1)
        self.assertGreater(result['summary']['error'], 0)

    def test_workspace_manager_mismatch(self):
        self.write('package.json', '{"workspaces":{"packages":["apps/*"]}}')
        self.write('package-lock.json', '{}')
        self.write('apps/web/package.json', '{"packageManager":"pnpm@9"}')
        result = scan_workspace(self.root)
        self.assertIn('workspace-manager-mismatch', self.codes(result['projects'][1]))

    def test_pnpm_workspace_members(self):
        self.write('package.json', '{"packageManager":"pnpm@9"}')
        self.write('pnpm-lock.yaml', 'lockfileVersion: 9\n')
        self.write('pnpm-workspace.yaml', "# members\npackages:\n  - 'apps/*' # one level\n  - tools/cli\n")
        self.write('apps/web/package.json', '{}')
        self.write('tools/cli/package.json', '{"packageManager":"npm@10"}')
        self.write('apps/web/demo/package.json', '{}')
        self.write('tools/other/package.json', '{}')
        result = scan_workspace(self.root)
        self.assertEqual(result['workspace_findings'], [])
        projects = {p['project']: p for p in result['projects']}
        self.assertTrue(projects['apps/web']['declared_node_workspace_member'])
        self.assertIn('node-lock-inherited', self.codes(projects['apps/web']))
        self.assertNotIn('node-lock-missing', self.codes(projects['apps/web']))
        self.assertIn('workspace-manager-mismatch', self.codes(projects['tools/cli']))
        for name in ('apps/web/demo', 'tools/other'):
            self.assertFalse(projects[name]['declared_node_workspace_member'])
            self.assertIn('node-lock-missing', self.codes(projects[name]))

    def test_pnpm_workspace_does_not_inherit_other_managers_lockfiles(self):
        self.write('pnpm-workspace.yaml', 'packages:\n  - "apps/*"\n')
        self.write('apps/web/package.json', '{}')
        self.write('package-lock.json', '{}')
        self.assertIn('node-lock-missing', self.codes(scan_workspace(self.root)['projects'][1]))

    def test_pnpm_workspace_unverified_list_does_not_confirm_membership(self):
        self.write('package.json', '{"workspaces":["apps/*"]}')
        self.write('pnpm-lock.yaml', '')
        self.write('apps/web/package.json', '{}')
        for entry in ("'!apps/web'", 'apps/**', '../outside', '["apps/*"]', "'unterminated",
                      '*alias', '!!str PRIVATE_VALUE', 'apps/*\nother: true',
                      "apps/* # comment\r  - '!apps/web'", 'apps/* # invalid\x00'):
            with self.subTest(entry=entry):
                self.write('pnpm-workspace.yaml', f'packages:\n  - apps/*\n  - {entry}\n')
                result = scan_workspace(self.root)
                self.assertIn('workspace-pnpm-unparsed', [f['code'] for f in result['workspace_findings']])
                self.assertFalse(result['projects'][1]['declared_node_workspace_member'])
                self.assertNotIn('PRIVATE_VALUE', json.dumps(result))

    def test_pnpm_workspace_symlink_is_skipped(self):
        self.write('pnpm-lock.yaml', '')
        self.write('apps/web/package.json', '{}')
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / 'workspace.yaml'
            target.write_text('packages:\n  - apps/*\n', encoding='utf-8')
            try:
                (self.root / 'pnpm-workspace.yaml').symlink_to(target)
            except OSError as exc:
                if getattr(exc, 'winerror', None) != 1314:
                    raise
                self.skipTest('Windows symlink privilege unavailable')
            self.assertIn('node-lock-missing', self.codes(scan_workspace(self.root)['projects'][1]))

    def test_workspace_cross_package_requirements(self):
        self.write('requirements-common.txt', 'example-package')
        self.write('apps/api/requirements.txt', '-r ../../requirements-common.txt')
        result = scan_workspace(self.root)
        self.assertNotIn('requirements-include', self.codes(result['projects'][1]))

    def test_workspace_symlink_and_scope(self):
        self.write('apps/web/package.json', '{}')
        with tempfile.TemporaryDirectory() as outside:
            other = Path(outside)
            (other/'package.json').write_text('{}')
            (self.root/'linked').symlink_to(other, target_is_directory=True)
            result = scan_workspace(self.root)
        self.assertEqual([p['project'] for p in result['projects']], ['.', 'apps/web'])

    def test_workspace_unsupported_patterns_are_reported_without_echoing_them(self):
        marker = 'SD_UNTRUSTED_TEXT'
        self.write('package.json', json.dumps(
            {'workspaces': ['apps/*', 'apps/**', marker + '/**']}))
        self.write('package-lock.json', '{}')
        self.write('apps/web/package.json', '{}')
        self.write('apps/nested/deep/package.json', '{}')
        result = scan_workspace(self.root)
        self.assertIn('workspace-patterns-unsupported',
                      [f['code'] for f in result['workspace_findings']])
        self.assertNotIn(marker, json.dumps(result))
        projects = {p['project']: p for p in result['projects']}
        # The supported sibling still declares its member.
        self.assertTrue(projects['apps/web']['declared_node_workspace_member'])
        # The recursive pattern is not applied, so this member's membership stays unverified.
        self.assertFalse(projects['apps/nested/deep']['declared_node_workspace_member'])

    def test_workspace_malformed_declarations_warn_and_plain_roots_do_not(self):
        self.write('apps/web/package.json', '{}')
        for workspaces, declared in (('apps/*', False), ({'packages': 'apps/*'}, False),
                                     (42, False), ([42, 'apps/*'], True)):
            with self.subTest(workspaces=workspaces):
                self.write('package.json', json.dumps({'workspaces': workspaces}))
                result = scan_workspace(self.root)
                self.assertIn('workspace-patterns-unsupported',
                              [f['code'] for f in result['workspace_findings']])
                web = [p for p in result['projects'] if p['project'] == 'apps/web'][0]
                self.assertEqual(web['declared_node_workspace_member'], declared)
        # A root scan without --workspace reports nothing about workspace patterns.
        self.write('package.json', json.dumps({'workspaces': ['apps/**']}))
        self.assertNotIn('workspace-patterns-unsupported', self.codes(self.scan()))
        # An absent or empty declaration is not a warning either.
        self.write('package.json', '{}')
        self.assertEqual([f['code'] for f in scan_workspace(self.root)['workspace_findings']
                          if f['code'].startswith('workspace-patterns')], [])

    def test_nested_requirements_resolve_from_including_file(self):
        self.write('requirements.txt', '-r deps/main.txt\n')
        self.write('deps/main.txt', '--constraint=constraints.txt # pinned\n-r absent.txt\n')
        self.write('deps/constraints.txt', 'example-package==1.0\n')
        findings = [f for f in self.scan()['findings'] if f['code'] == 'requirements-include']
        self.assertEqual([f['evidence'] for f in findings], ['deps/main.txt:2'])

    def test_requirements_quoted_local_paths(self):
        self.write('requirements.txt', (
            '-r "dev requirements.txt"\n'
            "-c'shared constraints.txt'\n"
            "--requirement='single quoted.txt' # comment\n"
            '--constraint "double quoted.txt"\n'
            '-r ordinary.txt\n'
        ))
        for name in ('dev requirements.txt', 'shared constraints.txt',
                     'single quoted.txt', 'double quoted.txt', 'ordinary.txt'):
            self.write(name, 'example-package==1.0\n')
        with patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
            findings = self.scan()['findings']
        self.assertEqual([f for f in findings if f['code'].startswith('requirements-')], [])

    def test_requirements_quoted_nested_and_missing_paths(self):
        self.write('requirements.txt', '-r "nested dir/main file.txt"\n-r "missing file.txt"\n')
        self.write('nested dir/main file.txt',
                   "--constraint='pinned deps.txt'\n-r 'absent deps.txt'\n")
        self.write('nested dir/pinned deps.txt', 'example-package\n')
        findings = [f for f in self.scan()['findings'] if f['code'].startswith('requirements-')]
        self.assertEqual([(f['code'], f['evidence']) for f in findings], [
            ('requirements-include', 'nested dir/main file.txt:2'),
            ('requirements-include', 'requirements.txt:2'),
        ])

    def test_requirements_quoted_unsupported_syntax(self):
        lines = (
            '-r "https://example.invalid/SECRET_URL_MARKER"',
            '-r "$HOME/SECRET_ENV_MARKER.txt"',
            "-r '${SECRET_ENV_MARKER}.txt'",
            '-r "$(echo SECRET_COMMAND_MARKER)"',
            '-r "file;SECRET_COMMAND_MARKER.txt"',
            '-r "file*.txt"',
            '-r "bad\'quote.txt"',
            '-r "unmatched.txt',
            "-r 'unmatched.txt\"",
            '-r "quoted.txt" extra.txt',
            '-r ""',
            '-r unquoted path.txt',
        )
        self.write('requirements.txt', '\n'.join(lines))
        with patch('subprocess.run', side_effect=AssertionError('unexpected execution')):
            report = self.scan()
        findings = [f for f in report['findings'] if f['code'].startswith('requirements-')]
        self.assertEqual([(f['code'], f['evidence']) for f in findings], [
            ('requirements-include-unverified', f'requirements.txt:{n}')
            for n in range(1, len(lines) + 1)
        ])
        self.assertNotIn('SECRET_', json.dumps(report))

    def test_requirements_quoted_external_and_symlinks_not_read(self):
        with tempfile.TemporaryDirectory() as outside:
            external = Path(outside) / 'private file.txt'
            external.write_text('-r PRIVATE_MARKER.txt\n')
            (self.root / 'linked file.txt').symlink_to(external)
            (self.root / 'linked dir').symlink_to(external.parent, target_is_directory=True)
            self.write('requirements.txt',
                       f'-r "{external}"\n-c "../outside file.txt"\n'
                       "-r 'linked file.txt'\n-r 'linked dir/private file.txt'\n")
            report = self.scan()
        findings = [f for f in report['findings'] if f['code'].startswith('requirements-')]
        self.assertEqual([(f['code'], f['evidence']) for f in findings], [
            ('requirements-include', 'requirements.txt:1'),
            ('requirements-include', 'requirements.txt:2'),
            ('requirements-include-unverified', 'requirements.txt:3'),
            ('requirements-include-unverified', 'requirements.txt:4'),
        ])
        data = json.dumps(report)
        self.assertNotIn(str(external), data)
        self.assertNotIn('PRIVATE_MARKER', data)

    def test_requirements_quoted_cycle_and_bounds(self):
        self.write('requirements.txt', '-r "first file.txt"\n')
        self.write('first file.txt', '-r "second file.txt"\n')
        self.write('second file.txt', "-r 'first file.txt'\n")
        findings = [f for f in self.scan()['findings'] if f['code'].startswith('requirements-')]
        self.assertEqual([(f['code'], f['evidence']) for f in findings], [
            ('requirements-include-cycle', 'second file.txt:1')
        ])
        for bound in ('MAX_REQUIREMENTS_DEPTH', 'MAX_REQUIREMENTS_FILES'):
            with self.subTest(bound=bound), patch('setupdoctor.cli.'+bound, 1):
                codes = self.codes(self.scan())
                self.assertIn('requirements-scan-limit', codes)
                self.assertNotIn('requirements-include-cycle', codes)
                self.assertNotIn('requirements-include-unverified', codes)

    def test_requirements_cycle_and_shared_file(self):
        self.write('requirements.txt', '-r a.txt\n-r b.txt\n')
        self.write('a.txt', '-r common.txt\n-r b.txt\n')
        self.write('b.txt', '-r common.txt\n-r a.txt\n')
        self.write('common.txt', 'example-package\n')
        findings = [f for f in self.scan()['findings'] if f['code'] == 'requirements-include-cycle']
        self.assertEqual([f['evidence'] for f in findings], ['b.txt:2'])

    def test_requirements_diamond_has_no_cycle(self):
        self.write('requirements.txt', '-r a.txt\n-r b.txt\n')
        self.write('a.txt', '-r common.txt\n')
        self.write('b.txt', '-r common.txt\n')
        self.write('common.txt', '-c absent.txt\n')
        findings = self.scan()['findings']
        self.assertFalse(any(f['code'] == 'requirements-include-cycle' for f in findings))
        self.assertEqual([f['evidence'] for f in findings if f['code'] == 'requirements-include'],
                         ['common.txt:1'])

    def test_requirements_external_and_symlinks_not_read(self):
        with tempfile.TemporaryDirectory() as outside:
            external = Path(outside) / 'private.txt'
            external.write_text('-r private-marker.txt\n')
            (self.root / 'link.txt').symlink_to(external)
            (self.root / 'linked').symlink_to(external.parent, target_is_directory=True)
            self.write('requirements.txt',
                       f'-r {external}\n-r link.txt\n-r linked/private.txt\n'
                       '-r https://example.invalid/SECRET_URL_MARKER\n')
            report = self.scan()
        data = json.dumps(report)
        self.assertNotIn(str(external), data)
        self.assertNotIn('SECRET_URL_MARKER', data)
        self.assertNotIn('private-marker', data)
        self.assertEqual([f['evidence'] for f in report['findings'] if
                          f['code'] == 'requirements-include-unverified'],
                         ['requirements.txt:2', 'requirements.txt:3', 'requirements.txt:4'])
        self.assertEqual([f['evidence'] for f in report['findings'] if
                          f['code'] == 'requirements-include'], ['requirements.txt:1'])

    def test_requirements_bounds(self):
        self.write('requirements.txt', '-r first.txt\n')
        self.write('first.txt', '-r second.txt\n')
        self.write('second.txt', '-r third.txt\n')
        self.write('third.txt', '-r absent.txt\n')
        for bound in ('MAX_REQUIREMENTS_DEPTH', 'MAX_REQUIREMENTS_FILES'):
            with self.subTest(bound=bound), patch('setupdoctor.cli.'+bound, 1):
                report = self.scan()
                self.assertIn('requirements-scan-limit', self.codes(report))
                self.assertNotIn('requirements-include', self.codes(report))

    def test_requirements_workspace_relative_include_evidence(self):
        self.write('apps/api/requirements.txt', '-r ../../common/base.txt\n')
        self.write('common/base.txt', '-r missing.txt\n')
        report = scan_workspace(self.root)['projects'][1]
        self.assertEqual([f['evidence'] for f in report['findings'] if
                          f['code'] == 'requirements-include'], ['common/base.txt:1'])

    def test_cli_failure_threshold(self):
        for severity in ('info', 'warning', 'error'):
            counts = dict.fromkeys(('error', 'warning', 'info'), 0)
            counts[severity] = 1
            report = dict(summary=counts, findings=[], projects=[], workspace_findings=[])
            for mode in ([], ['--json'], ['--workspace'], ['--workspace', '--json']):
                for threshold in ([], ['--fail-on', 'warning']):
                    with self.subTest(severity=severity, mode=mode, threshold=threshold):
                        with patch('setupdoctor.cli.Scan.result', return_value=report), \
                                patch('setupdoctor.cli.scan_workspace', return_value=report), \
                                contextlib.redirect_stdout(io.StringIO()) as output:
                            status = main([str(self.root), *mode, *threshold])
                        expected = severity == 'error' or (severity == 'warning' and bool(threshold))
                        self.assertEqual(status, int(expected))
                        if '--json' in mode:
                            self.assertEqual(json.loads(output.getvalue()), report)

    def test_version_exits_without_scanning_or_validating_path(self):
        output = io.StringIO()
        with patch('setupdoctor.cli.Scan', side_effect=AssertionError('unexpected scan')), \
                patch('setupdoctor.cli.scan_workspace', side_effect=AssertionError('unexpected scan')), \
                contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as exc:
                main([str(self.root / 'nonexistent'), '--workspace', '--version'])
        self.assertEqual(exc.exception.code, 0)
        self.assertEqual(output.getvalue().strip(), f'SetupDoctor {__version__}')

    def test_report_version_metadata_in_both_modes(self):
        self.write('pyproject.toml', '[project]\nrequires-python = ">=3.11"\n')
        self.write('apps/api/pyproject.toml', '[project]\nname = "api"\n')
        for mode in ([], ['--workspace']):
            with self.subTest(mode=mode):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    status = main([str(self.root), *mode, '--json'])
                report = json.loads(output.getvalue())
                self.assertEqual(status, 0)
                self.assertEqual(report['schema_version'], 2)
                self.assertEqual(report['setupdoctor_version'], __version__)
                self.assertEqual(report['python_version'], self.scan()['python_version'])
                if mode:
                    for project in report['projects']:
                        self.assertEqual(project['setupdoctor_version'], report['setupdoctor_version'])
                        self.assertEqual(project['python_version'], report['python_version'])

    def test_cli_json_and_exit_code(self):
        self.write('package.json', '{invalid')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = main([str(self.root), '--json'])
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(out.getvalue())['summary']['error'], 1)

    def test_pipenv_manifest_and_lockfile(self):
        self.write('Pipfile', '[packages]\nrequests = "*"\n')
        report = self.scan()
        self.assertNotIn('stack-unknown', self.codes(report))
        self.assertIn('pipenv-lock-missing', self.codes(report))

        self.write('Pipfile.lock', '{"default": {}}')
        with patch('setupdoctor.cli.shutil.which', side_effect=lambda name: '/usr/bin/pipenv' if name == 'pipenv' else None):
            report = self.scan()
        codes = self.codes(report)
        self.assertNotIn('stack-unknown', codes)
        self.assertNotIn('pipenv-lock-missing', codes)
        self.assertIn('pipenv-lock-present', codes)
        pipenv = [f for f in report['findings'] if f['evidence'] in ('Pipfile', 'Pipfile.lock') and f['code'] in ('tool-present', 'tool-missing')]
        self.assertTrue(any(f['code'] == 'tool-present' and 'pipenv' in f['message'] for f in pipenv))

        with patch('setupdoctor.cli.shutil.which', return_value=None):
            report = self.scan()
        self.assertTrue(any(f['code'] == 'tool-missing' and 'pipenv' in f['message'] for f in report['findings']))

    def test_pipenv_lockfile_only_is_a_python_stack(self):
        self.write('Pipfile.lock', '{}')
        report = self.scan()
        self.assertNotIn('stack-unknown', self.codes(report))
        self.assertIn('pipenv-lock-present', self.codes(report))

    def test_pipenv_workspace_member_is_discovered(self):
        self.write('apps/api/Pipfile', '[packages]\n')
        self.write('apps/api/Pipfile.lock', '{}')
        report = scan_workspace(self.root)
        projects = {p['project']: p for p in report['projects']}
        self.assertIn('apps/api', projects)
        codes = {f['code'] for f in projects['apps/api']['findings']}
        self.assertNotIn('stack-unknown', codes)
        self.assertIn('pipenv-lock-present', codes)

    def test_existing_python_lockfiles_still_checked(self):
        self.write('pyproject.toml', '[project]\nname = "demo"\n')
        self.write('poetry.lock', '')
        report = self.scan()
        self.assertTrue(any(f['evidence'] == 'poetry.lock' for f in report['findings']))
        self.assertNotIn('pipenv-lock-present', self.codes(report))

if __name__ == '__main__':
    unittest.main()
