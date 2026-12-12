import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
from validate_vivoapk_audit import inspect, in_scope, validate, InvalidAudit, decode

TOOL = 'capture_process_scenario'

class AuditResultTests(unittest.TestCase):
    def setUp(self):
        self.job = {'id': 'vivoapk-postinstall-readonly-test', 'kind': 'rea-mcp',
                    'mcp_requests': [{'method': 'tools/call', 'params': {'name': TOOL}}]}
        self.report = {'id': self.job['id'], 'kind': 'rea-mcp', 'status': 'completed', 'operation': 'rea-mcp'}
        self.n = {'exit': {'code': 0, 'signal': 0, 'reason': 'exited'}, 'truncated': False,
                  'settlement': {'state': 'quiesced'}, 'frames': [{'sequence': 0, 'data': '{"checks":{"binary":true,"web":true},'}, {'sequence': 1, 'data': '"pass":true}\r\n'}]}
        self.result = {'structuredContent': {'operation': TOOL, 'normalized_result': self.n}}
        self.reply = {'jsonrpc': '2.0', 'id': 2, 'result': self.result}
        self.payload = {'responses': [{'method': 'tools/call', 'name': TOOL, 'response': self.reply}]}

    def verify(self, duplicate=False):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            archive.writestr('report.json', json.dumps(self.report))
            archive.writestr('artifacts/rea-mcp-result.json', json.dumps(self.payload))
            if duplicate:
                archive.writestr('report.json', '{}')
        with zipfile.ZipFile(buf) as archive:
            return inspect(self.job, archive)

    def test_pass_fragmented_frames(self):
        self.assertEqual(self.verify(), 1)

    def test_nonzero_process_behind_completed_transport(self):
        self.n['exit']['code'] = 1
        with self.assertRaisesRegex(InvalidAudit, 'exit is not zero'):
            self.verify()

    def test_exit_boolean_not_integer(self):
        self.n['exit']['code'] = False
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_signalled_process(self):
        self.n['exit']['signal'] = 9
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_truncated_result(self):
        self.n['truncated'] = True
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_not_quiesced(self):
        self.n['settlement']['state'] = 'running'
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_wrong_report_identity(self):
        self.report['id'] = 'vivoapk-other-audit'
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_mcp_error(self):
        self.result['isError'] = True
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_wrong_rpc_id(self):
        self.reply['id'] = 3
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_missing_response(self):
        self.payload['responses'] = []
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_missing_evidence(self):
        self.result.pop('structuredContent')
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_negative_verdict_even_if_exit_zero(self):
        self.n['frames'] = [{'sequence': 0, 'data': '{"pass":false,"checks":{"binary":true}}'}]
        with self.assertRaisesRegex(InvalidAudit, 'verdict is not PASS'):
            self.verify()

    def test_failed_check_even_if_pass_true(self):
        self.n['frames'] = [{'sequence': 0, 'data': '{"pass":true,"checks":{"web":false}}'}]
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_empty_checks(self):
        self.n['frames'] = [{'sequence': 0, 'data': '{"pass":true,"checks":{}}'}]
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_frame_sequence(self):
        self.n['frames'][1]['sequence'] = 7
        with self.assertRaises(InvalidAudit):
            self.verify()

    def test_bad_json(self):
        self.n['frames'] = [{'sequence': 0, 'data': 'not JSON'}]
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate_json_key(self):
        with self.assertRaises(InvalidAudit):
            decode('{"pass":false,"pass":true}')

    def test_other_project_not_applicable(self):
        self.assertFalse(in_scope({'id': 'other-project-readonly-audit', 'kind': 'rea-mcp'}))
        with tempfile.TemporaryDirectory() as root:
            job = Path(root) / 'job.json'
            job.write_text('{"id":"other-project-readonly-audit","kind":"rea-mcp"}')
            self.assertIsNone(validate(job, Path(root) / 'nonexistent.zip'))

    def test_non_audit_vivoapk_unchanged(self):
        self.assertFalse(in_scope({'id': 'vivoapk-native-install', 'kind': 'rea-mcp'}))


    def full_audit(self, checks=None, scope='VivoAPK fresh read-only integrity, hygiene and resources audit', canonical_id=True):
        if canonical_id:
            self.job['id'] = 'vivoapk-fresh-readonly-audit-test'
            self.report['id'] = self.job['id']
        # The contract is deliberately stated independently of the validator.
        if checks is None:
            checks = dict.fromkeys((
                'active_binary_exact',
                'canonical_root',
                'catalogue_and_pg_role_readonly',
                'local_public_https_identity',
                'native_web_exact_strict_anchors',
                'nginx_active',
                'no_git_checkout',
                'no_old_paths_units_aliases_staging',
                'old_pink_services_inactive',
                'postgresql_active',
                'resource_inventory',
                'rollback_0452f6d',
                'rollback_937214b',
                'rollback_a5510e5',
                'rollback_ad8e7e5',
                'rollback_b4e981e',
                'rollback_ca49164',
                'rollback_e0e3826',
                'rollback_e3bbd2a',
                'vivoapk_active',
            ), True)
        self.n['frames'] = [{'sequence': 0, 'data': json.dumps({'scope': scope, 'pass': True, 'checks': checks})}]
        return checks

    def test_complete_physical_contract_passes(self):
        self.full_audit()
        self.assertEqual(self.verify(), 1)

    def test_each_of_twenty_missing_mandatory_checks_fails(self):
        all_checks = self.full_audit()
        self.assertEqual(len(all_checks), 20)
        for missing in all_checks:
            with self.subTest(missing=missing):
                checks = dict(all_checks)
                del checks[missing]
                self.full_audit(checks)
                with self.assertRaisesRegex(InvalidAudit, 'missing mandatory physical checks: ' + missing):
                    self.verify()

    def test_successful_unrelated_checks_cannot_replace_physical_web(self):
        checks = self.full_audit()
        del checks['native_web_exact_strict_anchors']
        checks['public_https_only'] = True
        self.full_audit(checks)
        with self.assertRaisesRegex(InvalidAudit, 'native_web_exact_strict_anchors'):
            self.verify()

    def test_additional_successful_checks_allowed(self):
        checks = self.full_audit()
        checks['additional_diagnostic'] = True
        self.full_audit(checks)
        self.assertEqual(self.verify(), 1)

    def test_full_audit_wrong_scope_fails(self):
        self.full_audit(scope='unrelated limited audit')
        with self.assertRaisesRegex(InvalidAudit, 'canonical audit scope mismatch'):
            self.verify()

    def test_full_audit_scope_enforced_even_with_historical_id(self):
        self.full_audit({'binary': True}, canonical_id=False)
        with self.assertRaisesRegex(InvalidAudit, 'missing mandatory physical checks'):
            self.verify()

if __name__ == '__main__':
    unittest.main()
