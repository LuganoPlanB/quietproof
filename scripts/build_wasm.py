#!/usr/bin/env python3
"""Cross-build the pinned SDK and Quietproof in separate WASI-only roots."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import shlex
import subprocess

PINS = json.loads(Path(__file__).with_name('build-pins.json').read_text())
SDK_COMMIT = PINS['longfellowCommit']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk-source', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--wasi-sdk', type=Path,
                        default=Path(os.environ.get('WASI_SDK_PATH', '/opt/wasi-sdk')))
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--signature-mode', action=argparse.BooleanOptionalAction, default=True,
                        help='Enable wallet-signature proofs (default); --no-signature-mode builds a disabled reactor for capability tests')
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    source = Path(__file__).resolve().parents[1]
    sdk = args.sdk_source.resolve()
    work = args.work_dir.resolve()
    wasi = args.wasi_sdk.resolve()
    actual = subprocess.check_output(['git', '-C', str(sdk), 'rev-parse', 'HEAD'],
                                     text=True).strip()
    if actual != SDK_COMMIT:
        parser.error(f'SDK must be pinned to {SDK_COMMIT}; found {actual}')
    if subprocess.run(['git', '-C', str(sdk), 'diff', '--quiet', 'HEAD']).returncode:
        parser.error('SDK tracked sources must be clean')
    if not (wasi / 'bin/clang++').is_file():
        parser.error(f'WASI clang++ missing below {wasi}')
    if (wasi / 'VERSION').read_text().splitlines()[0] != PINS['wasiVersion']:
        parser.error(f'WASI SDK must be version {PINS["wasiVersion"]}')
    # CMake retains the detected compiler when WASI_SDK_PATH changes. Never
    # attribute a cached compiler from a different installation to this pin.
    for name in ['sdk-build', 'quietproof-build']:
        for path in (work / name / 'CMakeFiles').glob('*/CMakeCXXCompiler.cmake'):
            match = re.search(r'set\(CMAKE_CXX_COMPILER "([^"]+)"\)', path.read_text())
            if match and Path(match[1]).resolve() != (wasi / 'bin/clang++').resolve():
                parser.error('existing cross build uses another compiler installation; use a fresh --work-dir')
    work.mkdir(parents=True, exist_ok=True)
    toolchain = source / 'cmake/toolchains/wasi.cmake'
    prefix = work / 'sdk-prefix'
    common = ['-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', '-DBUILD_TESTING=OFF',
              f'-DCMAKE_TOOLCHAIN_FILE={toolchain}', f'-DWASI_SDK_PATH={wasi}',
              '-DCMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG ' + ' '.join(shlex.quote(flag) for flag in [
                  f'-ffile-prefix-map={source}=/src/quietproof',
                  f'-ffile-prefix-map={sdk}=/src/longfellow-zk',
                  f'-ffile-prefix-map={work}=/build',
                  f'-ffile-prefix-map={wasi}=/wasi-sdk'])]
    if shutil.which('ccache'):
        common += ['-DCMAKE_CXX_COMPILER_LAUNCHER=ccache']

    def run(*command):
        subprocess.run(command, check=True)

    run('cmake', '-S', str(sdk), '-B', str(work / 'sdk-build'), *common,
        '-DLONGFELLOW_ZK_BUILD_TESTING=OFF', f'-DCMAKE_INSTALL_PREFIX={prefix}')
    run('cmake', '--build', str(work / 'sdk-build'), '--parallel', str(args.jobs))
    run('cmake', '--install', str(work / 'sdk-build'))
    run('cmake', '-S', str(source), '-B', str(work / 'quietproof-build'), *common,
        f'-DCMAKE_PREFIX_PATH={prefix}',
        f'-DCMAKE_FIND_ROOT_PATH={prefix};{wasi / "share/wasi-sysroot"}',
        '-DQUIETPROOF_BUILD_CLI=OFF',
        '-DQUIETPROOF_BUILD_RPC=OFF', '-DQUIETPROOF_BUILD_WASM=ON',
        f'-DQUIETPROOF_BUILD_SIGNATURE_MODE={"ON" if args.signature_mode else "OFF"}')
    run('cmake', '--build', str(work / 'quietproof-build'), '--parallel', str(args.jobs))
    inspection = json.loads(subprocess.check_output(['node', str(source / 'scripts/inspect_wasm.mjs'),
        str(work / 'quietproof-build/quietproof.wasm')], text=True))
    if inspection['capabilities']['signaturePossession'] != args.signature_mode:
        parser.error('actual reactor capability differs from selected build')
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    provenance = {
        'signatureMode': args.signature_mode,
        'capabilities': inspection['capabilities'],
        'pins': PINS, 'wasiVersionFile': (wasi / 'VERSION').read_text(),
        'compilerVersion': subprocess.check_output([str(wasi / 'bin/clang++'), '--version'], text=True).splitlines()[0],
        'toolchainFiles': {name: digest(wasi / name) for name in
                           ['bin/clang', 'bin/wasm-ld', 'share/cmake/wasi-sdk-p1.cmake']},
        'verifiedArchive': (json.loads((wasi / 'quietproof-install.json').read_text())
                            if (wasi / 'quietproof-install.json').is_file() else None),
        'reactorSha256': digest(work / 'quietproof-build/quietproof.wasm'),
        'sourceFiles': {str(p.relative_to(source)): digest(p) for p in sorted(
            [source / 'CMakeLists.txt', source / 'cmake/toolchains/wasi.cmake',
             source / 'scripts/build_wasm.py', source / 'scripts/build-pins.json', source / 'scripts/inspect_wasm.mjs',
             source / 'web/wasm/runtime.mjs', source / 'web/wasm/codec.mjs'] +
            list((source / 'include').rglob('*.h')) + list((source / 'src/wasm').glob('*.cc')))},
    }
    (work / 'build-provenance.json').write_text(json.dumps(provenance, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
