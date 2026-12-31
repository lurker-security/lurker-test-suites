import json
import os
import platform
import signal
import subprocess
import tempfile
from pathlib import Path


def _strict_equal(actual, expected):
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _strict_equal(actual[key], expected[key]) for key in expected
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _strict_equal(a, b) for a, b in zip(actual, expected)
        )
    return actual == expected


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON member')
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError('Non-JSON numeric constant')


def _invoke(executable, arguments, work, environment):
    child = subprocess.Popen(
        [str(executable), *arguments], cwd=work, env=environment,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True,
    )
    try:
        stdout, stderr = child.communicate(timeout=15)
        return child.returncode, stdout, stderr
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.communicate(timeout=5)
        raise


def exercise(probe):
    arguments_by_variant = {
        'default': ['capabilities'],
        'as-root': ['--as-root', 'capabilities'],
        'as-root-readiness': ['--as-root', 'capabilities', '--userspace-readiness'],
    }
    arguments = arguments_by_variant[probe.variant]
    assert probe.inputs['argv'] == arguments
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        return probe.blocked('accepted-status', 'This implementation requires the supplied Linux x86_64 helper build.')
    if os.geteuid() == 0:
        return probe.blocked('accepted-status', 'An ordinary-user worker is required; --as-root must not elevate the process.')
    executable = probe.product / 'lurker-helper'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('accepted-status', 'The supplied executable /product/lurker-helper is unavailable or not executable.')
    identity = executable.stat()
    with tempfile.TemporaryDirectory(prefix='capabilities-', dir=probe.tmp) as root_text:
        root = Path(root_text)
        paths = {name: root / name for name in ('work', 'home', 'config', 'data', 'cache')}
        for path in paths.values():
            path.mkdir(mode=0o700)
        environment = {
            'HOME': str(paths['home']),
            'XDG_CONFIG_HOME': str(paths['config']),
            'XDG_DATA_HOME': str(paths['data']),
            'XDG_CACHE_HOME': str(paths['cache']),
            'PATH': '/usr/bin:/bin',
            'LANG': 'C',
        }
        status, stdout, stderr = _invoke(executable, arguments, paths['work'], environment)
        probe.capture('query', 'process', {
            'host': dict(platform.uname()._asdict()),
            'executable': str(executable),
            'device': identity.st_dev, 'inode': identity.st_ino,
            'argv': arguments, 'status': status,
            'stdout_bytes': list(stdout), 'stderr_bytes': list(stderr),
        })
        probe.check('accepted-status', status)
        capabilities = None
        try:
            capabilities = json.loads(
                stdout.decode('utf-8'), object_pairs_hook=_object,
                parse_constant=_invalid_constant,
            )
            single_object = type(capabilities) is dict
        except (UnicodeDecodeError, ValueError, RecursionError):
            single_object = False
        probe.check('single-object', single_object)
        assert single_object, 'Capability output must be exactly one JSON object'
        probe.capture('query', 'capabilities', capabilities)
        common_expected = {
            'directory_backends': True,
            'folder_supervision_protocol': 1,
            'keyfile_authentication': True,
            'maintenance_protocol': 1,
            'protocol_version': 3,
            'session_protocol': 1,
            'unlock_protocol': 1,
        }
        common = {key: capabilities[key] for key in common_expected if key in capabilities}
        probe.check('common-declarations', common, _strict_equal(common, common_expected))
        host_fields = [
            'native_volume_listing', 'dragonfly_directory_protocol',
            'cryptomator_fence_protocol', 'cryptomator_managed_close_protocol',
            'freebsd_native_guardian_protocol', 'macos_native_guardian_protocol',
            'dragonfly_veracrypt_filesystem', 'noninteractive_sudo',
            'trusted_privileged_tools', 'unprivileged_veracrypt',
            'luks_session_protocol', 'userspace_backend_protocol',
            'linux_loop_lease_protocol', 'luks_keyslots',
        ]
        host_expected = [None, None, None, None, None, None, False, True, True, True, 2, 5, 1, True]
        host_projection = [capabilities[key] if key in capabilities else {'missing': key} for key in host_fields]
        probe.capture('inspect-declarations', 'host-projection', host_projection)
        probe.check('host-declarations', _strict_equal(host_projection, host_expected))
        if 'vault_mode_protocol' not in capabilities:
            vault_type = 'missing'
        else:
            value = capabilities['vault_mode_protocol']
            if type(value) in (int, float):
                vault_type = 'number'
            elif value is None:
                vault_type = 'null'
            elif type(value) is bool:
                vault_type = 'boolean'
            elif type(value) is str:
                vault_type = 'string'
            elif type(value) is list:
                vault_type = 'array'
            else:
                vault_type = 'object'
        probe.check('vault-protocol-type', vault_type)
        readiness_types = (
            'userspace_backend_ready' in capabilities
            and 'userspace_backend_error' in capabilities
            and (capabilities['userspace_backend_ready'] is None
                 or type(capabilities['userspace_backend_ready']) is bool)
            and (capabilities['userspace_backend_error'] is None
                 or type(capabilities['userspace_backend_error']) is str)
        )
        probe.check('readiness-types', readiness_types)


import json as _json
from pathlib import Path as _Path
import sys as _sys
import pytest as _pytest

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "support"))
from probe_2df251d101a2 import Probe as _Probe

_rows = _json.loads(_Path(__file__).with_name("rows.json").read_text(encoding="utf-8"))


@_pytest.mark.parametrize("variant", list(_rows))
def test_case(variant, request, tmp_path):
    exercise(_Probe(request.node.nodeid, _rows[variant], tmp_path))
