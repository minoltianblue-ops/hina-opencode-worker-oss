"""Closure regressions: real A3 wiring against frozen schemas, no inference."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch
from _p4_support import (FakeBackend, Supervisor, SupervisorConfig, ModelCatalog,
                         assert_envelope, output_schema, validate_against)
from hina_opencode_worker.supervisor import LiveBackend, WorkerError

ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location('a3_live_contract',ROOT/'experiments/m4/a3/live_entry.py')
ENTRY=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(ENTRY)
PROBE=types.SimpleNamespace(version='opencode v2.0.30',sha256='d'*64,mapping_revision='test-pin')
MODELS = ['opencode-go/muse-spark-1.3-contributor', 'opencode-go/deepseek-v4.1-flash',
          'basalt/basalt-qwen-dq8']

class CatalogContract(unittest.TestCase):
    def catalog(self,model='opencode-go/muse-spark-1.3-contributor'):
        with patch.dict(os.environ, {'OPENCODE_PASSWORD':'DUMMY-PW-FOR-TESTS'}), \
                patch('hina_opencode_worker.opencode_v2.probe',return_value=PROBE):
            return ENTRY.build_live_backend('/not-executed','http://127.0.0.1:49374',model,'unverified')[1]

    def test_csv_catalog_contains_only_approved_models(self):
        cat = self.catalog(','.join(MODELS))
        with tempfile.TemporaryDirectory() as root:
            sup = Supervisor(SupervisorConfig(root=root), backend=FakeBackend(), catalog=cat)
            try:
                out = sup.handle('worker_catalog', {'refresh': False}, principal='local:%d' % os.getuid())
            finally:
                sup.close()
        assert_envelope(self, out, 'worker_catalog')
        rows = out['data']['models']
        self.assertCountEqual([row['id'] for row in rows], MODELS)
        for row in rows:
            self.assertEqual(row['billing_class'], 'unknown')
            self.assertIs(row['enabled'], True)
            self.assertEqual(row['probe_status'], 'unverified')
            cat.check(row['id'])
        with self.assertRaises(WorkerError) as caught:
            cat.check('other/unlisted')
        self.assertEqual(caught.exception.code, 'MODEL_NOT_ALLOWED')

    def test_repeated_model_flags_preserve_order_in_startup_event(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as root, \
                patch.dict(os.environ, {ENTRY.LIVE_ENV: '1', 'OPENCODE_PASSWORD': 'DUMMY-PW-FOR-TESTS'}), \
                patch('hina_opencode_worker.opencode_v2.probe', return_value=PROBE), \
                patch.object(ENTRY, 'Supervisor') as supervisor, \
                patch.object(ENTRY, 'threading') as threading, \
                patch.object(ENTRY.signal, 'signal'), redirect_stdout(out):
            (Path(root) / 'run').mkdir()
            supervisor.return_value.start_uds.return_value = 'synthetic.sock'
            threading.Event.return_value.is_set.return_value = True
            args = ['--root', root, '--server-url', 'http://localhost', '--binary', '/not-executed']
            for model in MODELS:
                args.extend(['--model', model])
            self.assertEqual(ENTRY.main(args), 0)
        cat = supervisor.call_args.kwargs['catalog']
        self.assertCountEqual([row['id'] for row in cat.rows()], MODELS)
        event = json.loads(out.getvalue().splitlines()[0])
        self.assertEqual(event['evt'], 'supervisor_up')
        self.assertEqual(event['model'], MODELS[0])
        self.assertEqual(event['models'], MODELS)

    def test_model_input_validation(self):
        self.assertEqual(ENTRY.parse_models(('a/b,c/d', 'e/f')), ['a/b', 'c/d', 'e/f'])
        for raw in (None, [], (), ['a/b', None], '', 'a/b,', ',a/b', 'a/b,,c/d',
                    'a/b,a/b', ['a/b', 'c/d,a/b'], 'badmodel', 'a/b/c', ' a/b', 'a/b\n'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.catalog(raw)

    def test_bad_model_cli_refused_before_password_recovery(self):
        err = io.StringIO()
        with patch.dict(os.environ, {ENTRY.LIVE_ENV: '1'}), redirect_stderr(err), \
                patch.object(ENTRY.a3_stack, 'ensure_opencode_password_env') as recover:
            self.assertEqual(ENTRY.main(['--root', '/unused', '--server-url', 'http://localhost',
                                        '--model', 'a/b,']), 3)
        self.assertIn('invalid model ID', err.getvalue())
        recover.assert_not_called()

    def test_live_catalog_boolean_capabilities(self):
        cat=self.catalog()
        self.assertTrue(cat.capabilities)
        self.assertTrue(all(type(value) is bool for value in cat.capabilities.values()))

    def test_gate_defaults_to_blocked_with_no_job_capabilities(self):
        cat=self.catalog()
        self.assertEqual(cat.gate,'BLOCKED')
        self.assertEqual(cat.capabilities,{'inspect':False,'launch':False,'interrupt':False})

    def build_with_gate(self,gate):
        with patch.dict(os.environ, {'OPENCODE_PASSWORD':'DUMMY-PW-FOR-TESTS'}), \
                patch('hina_opencode_worker.opencode_v2.probe',return_value=PROBE):
            return ENTRY.build_live_backend('/not-executed','http://127.0.0.1:48374',
                                            'opencode-go/muse-spark-1.3-contributor','unverified',gate)[1]

    def test_gate_pass_must_be_explicit(self):
        cat=self.build_with_gate('PASS')
        self.assertEqual(cat.gate,'PASS')
        self.assertEqual(cat.capabilities,{'inspect':True})

    def test_unknown_gate_value_refused(self):
        for value in ('pass','','OPEN',None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError,'bad gate'):
                    self.build_with_gate(value)

    def test_blocked_gate_reaches_worker_catalog_output(self):
        with tempfile.TemporaryDirectory() as root:
            sup=Supervisor(SupervisorConfig(root=root,profiles=('inspect',)),
                           backend=FakeBackend(),catalog=self.catalog())
            try:out=sup.handle('worker_catalog',{'refresh':False},principal='local:%d'%os.getuid())
            finally:sup.close()
        self.assertEqual(out['data']['gate'],'BLOCKED')
        for name in ('inspect','launch','interrupt'):
            self.assertIs(out['data']['capabilities'][name],False)

    def test_cli_rejects_unknown_gate(self):
        with self.assertRaises(SystemExit):
            ENTRY.main(['--root','/nonexistent','--server-url','http://127.0.0.1:48374','--gate','OPEN'])

    def test_unclassified_sut_never_claimed_free(self):
        for model in ('opencode-go/muse-spark-1.3-contributor','provider/arbitrary'):
            cat=self.catalog(model)
            self.assertEqual(cat.rows()[0]['billing_class'],'unknown')
            self.assertEqual(cat.rows()[0]['id'],model)
            self.assertEqual(cat.rows()[0]['probe_status'],'unverified')

    def test_actual_entry_catalog_full_output_schema(self):
        with tempfile.TemporaryDirectory() as root:
            sup=Supervisor(SupervisorConfig(root=root,profiles=('inspect',)),
                           backend=FakeBackend(),catalog=self.catalog())
            try:env=sup.handle('worker_catalog',{'refresh':False},principal='local:%d'%os.getuid())
            finally:sup.close()
        self.assertIn('data',env)
        assert_envelope(self,env,'worker_catalog')

    def test_typed_additional_properties_validator_rejects_object(self):
        schema=output_schema('worker_catalog')['properties']['data']['properties']['capabilities']
        self.assertTrue(validate_against(schema,{'inspect':{'enforced':True}}))
        self.assertEqual(validate_against(schema,{'inspect':True,'approval_channel':False}),[])

    def test_catalog_rejects_non_boolean_capability_configuration(self):
        for value in ({'enforced':True},1,'yes',None):
            with self.assertRaises(ValueError):ModelCatalog(capabilities={'inspect':value})

    def test_live_backend_refresh_uses_actual_probe_result_fields(self):
        backend=LiveBackend(binary='/not-executed',server_url='http://127.0.0.1:49374',adapter=None)
        with patch.object(backend,'_probe',return_value=PROBE):
            actual=backend.probe()
        self.assertEqual(actual['binary_sha256'],PROBE.sha256)
        self.assertEqual(actual['version'],PROBE.version)

if __name__=='__main__':unittest.main()
