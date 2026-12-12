"""Verify the VivoAPK audit assertion, not just Ferrari transport success."""
import json
import sys
import zipfile
from pathlib import Path

MAX_MEMBER = 16 * 1024 * 1024
TOOL = 'capture_process_scenario'

# Contract of the canonical full read-only audit, derived from receipt 16636509394.
# Other bounded historical VivoAPK audits retain their original contract.
FULL_AUDIT_SCOPE = 'VivoAPK fresh read-only integrity, hygiene and resources audit'
FULL_AUDIT_PREFIX = 'vivoapk-fresh-readonly-audit-'
FULL_AUDIT_CHECKS = frozenset({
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
})

class InvalidAudit(ValueError):
    pass

def require(condition, label):
    if not condition:
        raise InvalidAudit(label)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result

def decode(data):
    return json.loads(data, object_pairs_hook=unique_object)

def member(archive, name):
    matches = [item for item in archive.infolist() if item.filename == name]
    require(len(matches) == 1, 'missing or duplicate archive member')
    info = matches[0]
    require(not info.is_dir() and 0 < info.file_size <= MAX_MEMBER, 'invalid archive member size')
    with archive.open(info) as stream:
        data = stream.read(MAX_MEMBER + 1)
    require(len(data) == info.file_size, 'archive member length mismatch')
    return data

def in_scope(job):
    identity = job.get('id', '')
    return isinstance(identity, str) and identity.startswith('vivoapk-') and job.get('kind') == 'rea-mcp' and bool({'audit', 'readonly', 'postinstall'} & set(identity.split('-')) or 'read-only' in identity)

def inspect(job, archive):
    require(in_scope(job), 'invalid VivoAPK audit scope')
    requests = job.get('mcp_requests')
    require(isinstance(requests, list) and bool(requests), 'missing audit requests')
    expected = [(item.get('method'), item.get('params', {}).get('name')) for item in requests]
    require(('tools/call', TOOL) in expected, 'missing process assertion')
    report = decode(member(archive, 'report.json'))
    require(report.get('id') == job['id'] and report.get('kind') == 'rea-mcp', 'receipt identity mismatch')
    require(report.get('status') == 'completed' and report.get('operation') == 'rea-mcp', 'Ferrari job did not complete')
    payload = decode(member(archive, 'artifacts/rea-mcp-result.json'))
    responses = payload.get('responses')
    require(isinstance(responses, list) and len(responses) == len(expected), 'response count mismatch')
    captures = 0
    for index, (entry, pair) in enumerate(zip(responses, expected), start=2):
        require((entry.get('method'), entry.get('name')) == pair, 'response method mismatch')
        reply = entry.get('response', {})
        require(reply.get('jsonrpc') == '2.0' and type(reply.get('id')) is int and reply['id'] == index and 'error' not in reply, 'invalid JSON-RPC response')
        result = reply.get('result', {})
        require(isinstance(result, dict) and result.get('isError', False) is False, 'MCP tool failure')
        if pair != ('tools/call', TOOL):
            continue
        captures += 1
        evidence = result.get('structuredContent', {})
        require(evidence.get('operation') == TOOL, 'wrong evidence operation')
        normalized = evidence.get('normalized_result', {})
        exit_info = normalized.get('exit', {})
        require(type(exit_info.get('code')) is int and exit_info['code'] == 0, 'audit process exit is not zero')
        require(type(exit_info.get('signal')) is int and exit_info['signal'] == 0 and exit_info.get('reason') == 'exited', 'audit process not cleanly exited')
        require(normalized.get('truncated') is False and normalized.get('settlement', {}).get('state') == 'quiesced', 'incomplete process evidence')
        frames = normalized.get('frames')
        require(isinstance(frames, list) and bool(frames), 'missing process frames')
        require(all(type(frame.get('sequence')) is int and frame['sequence'] == i and isinstance(frame.get('data'), str) for i, frame in enumerate(frames)), 'invalid frame sequence')
        audit = decode(''.join(frame['data'] for frame in frames).strip())
        require(isinstance(audit, dict) and audit.get('pass') is True, 'audit verdict is not PASS')
        checks = audit.get('checks')
        require(isinstance(checks, dict) and bool(checks) and all(value is True for value in checks.values()), 'audit has missing or failed checks')
        if job['id'].startswith(FULL_AUDIT_PREFIX) or audit.get('scope') == FULL_AUDIT_SCOPE:
            require(audit.get('scope') == FULL_AUDIT_SCOPE, 'canonical audit scope mismatch')
            missing = FULL_AUDIT_CHECKS.difference(checks)
            require(not missing, 'missing mandatory physical checks: ' + ', '.join(sorted(missing)))
    return captures

def validate(job_path, zip_path):
    raw = Path(job_path).read_bytes()
    if not in_scope(json.loads(raw)):
        return None
    job = decode(raw)
    with zipfile.ZipFile(zip_path) as archive:
        return inspect(job, archive)

def main():
    if len(sys.argv) != 3:
        return 2
    try:
        captures = validate(sys.argv[1], sys.argv[2])
    except InvalidAudit as error:
        print('VIVOAPK_AUDIT_RESULT=FAIL: ' + str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, AttributeError, zipfile.BadZipFile, RuntimeError):
        print('VIVOAPK_AUDIT_RESULT=FAIL: invalid or unreadable evidence', file=sys.stderr)
        return 1
    if captures is None:
        print('VIVOAPK_AUDIT_RESULT=NOT_APPLICABLE')
    else:
        print(f'VIVOAPK_AUDIT_RESULT=PASS; captures={captures}')
    return 0

if __name__ == '__main__':
    sys.exit(main())
