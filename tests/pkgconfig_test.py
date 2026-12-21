import os
import pathlib
import shlex
import subprocess
import sys
import tempfile


with tempfile.TemporaryDirectory() as root:
    subprocess.run([sys.argv[3], 'install', '-C', sys.argv[1], '--destdir', root, '--no-rebuild'], check=True)
    pc_files = list(pathlib.Path(root).rglob('igsc.pc'))
    assert len(pc_files) == 1, f'expected one installed igsc.pc, found {pc_files}'
    env = dict(os.environ, PKG_CONFIG_PATH='', PKG_CONFIG_LIBDIR=str(pc_files[0].parent),
               PKG_CONFIG_SYSROOT_DIR=root)
    flags = shlex.split(subprocess.check_output([sys.argv[2], '--cflags', '--libs', 'igsc'], env=env, text=True))
    assert any((pathlib.Path(flag[2:]) / 'igsc_lib.h').is_file() for flag in flags if flag.startswith('-I'))
    assert any(list(pathlib.Path(flag[2:]).glob('libigsc.so*')) for flag in flags if flag.startswith('-L'))
    assert '-ligsc' in flags
