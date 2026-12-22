"""Build all eight SDK profiles and exercise fresh, versioned CMake installs."""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PROFILES = ('full', 'terminal', 'gateway', 'nearby', 'client', 'custom',
            'rendezvous-client', 'rendezvous-server')


def run(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise SystemExit(result.stdout)


def verify(profile, work, disabled=()):
    build, sdk, ext = work / 'build', work / 'sdk', work / 'consumer'
    modules = 'tasks;forward;punch' if profile == 'custom' else ''
    run('cmake', '-S', ROOT, '-B', build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
        '-DVLINK_PROFILE=' + profile, '-DVLINK_MODULES=' + modules, '-DVLINK_BUILD_TESTS=ON',
        *('-DVLINK_BUILD_APPLE_' + name.upper() + '=OFF' for name in disabled))
    run('cmake', '--build', build)
    run('ctest', '--test-dir', build, '--output-on-failure')
    run('cmake', '--install', build, '--prefix', sdk)
    configs = list(sdk.rglob('verylinkConfig.cmake'))
    if len(configs) != 1 or not configs[0].with_name('verylinkConfigVersion.cmake').is_file():
        raise SystemExit('missing or ambiguous CMake package: ' + profile)
    expected = []
    for name in ('stream', 'network'):
        enabled = sys.platform == 'darwin' and not profile.startswith('rendezvous-') and name not in disabled
        if enabled:
            expected.append(name)
        for pattern in ('vlink_apple/' + name + '.h', 'libvlink_apple_' + name + '.a'):
            if len(list(sdk.rglob(pattern))) != int(enabled):
                raise SystemExit(f'{profile}: unexpected install for {pattern}, enabled={enabled}')
    run('cmake', '-S', ROOT / 'tests/modules', '-B', ext, '-G', 'Ninja',
        '-Dverylink_DIR=' + str(configs[0].parent), '-DEXPECTED_MODULES=' + modules.replace(';', ','),
        '-DEXPECTED_APPLE=' + ';'.join(expected))
    run('cmake', '--build', ext)
    run('ctest', '--test-dir', ext, '--output-on-failure')
    if sys.platform == 'darwin' and not profile.startswith('rendezvous-'):
        links = subprocess.check_output(['otool', '-L', ext / ('check_' + profile)], text=True)
        if 'CoreFoundation.framework/' in links or 'Network.framework/' in links:
            raise SystemExit(f'{profile}: unexpected framework dependency in node consumer: {links}')
    print(profile, 'build + installed consumer passed, Apple:', expected, flush=True)


def verify_ios(work):
    """Compile and link only. Do not sign, deploy, or execute device binaries."""
    build, sdk, ext = work / 'build', work / 'sdk', work / 'consumer'
    sysroot = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    flags = ('-G', 'Ninja', '-DCMAKE_SYSTEM_NAME=iOS', '-DCMAKE_OSX_SYSROOT=' + sysroot,
             '-DCMAKE_OSX_ARCHITECTURES=arm64', '-DCMAKE_OSX_DEPLOYMENT_TARGET=15.0',
             '-DCMAKE_BUILD_TYPE=Release')
    run('cmake', '-S', ROOT, '-B', build, *flags, '-DVLINK_PROFILE=terminal',
        '-DVLINK_BUILD_TESTS=OFF', '-DVLINK_BUILD_TOOLS=OFF')
    run('cmake', '--build', build)
    run('cmake', '--install', build, '--prefix', sdk)
    run('cmake', '-S', ROOT / 'tests/modules', '-B', ext, *flags, '-DEXPECTED_APPLE=stream;network',
        '-Dverylink_DIR=' + str(sdk / 'lib/cmake/verylink'))
    run('cmake', '--build', ext)
    for name, expected in [('terminal', set()), ('apple_stream', {'CoreFoundation'}), ('apple_network', {'Network'})]:
        target = 'check_' + name
        exe = ext / (target + '.app') / target
        links = subprocess.check_output(['otool', '-L', exe], text=True)
        frameworks = {f for f in ('CoreFoundation', 'Network') if f + '.framework/' in links}
        if frameworks != expected:
            raise SystemExit(f'iOS {name}: unexpected frameworks: {links}')
    print('iOS arm64: installed terminal and both adapter consumers linked; not executed')


if __name__ == '__main__':
    if sys.argv[1:] == ['--ios']:
        with tempfile.TemporaryDirectory(prefix='vlink-ios-') as folder:
            verify_ios(Path(folder))
        sys.exit(0)
    if sys.argv[1:]:
        raise SystemExit('usage: packages.py [--ios]')
    for role in PROFILES:
        with tempfile.TemporaryDirectory(prefix='vlink-' + role + '-') as folder:
            verify(role, Path(folder))
    if sys.platform == 'darwin':
        for omitted in (('network',), ('stream',), ('network', 'stream')):
            with tempfile.TemporaryDirectory(prefix='vlink-adapters-') as folder:
                verify('terminal', Path(folder), omitted)
