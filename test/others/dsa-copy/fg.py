"""Build the fixed raw oracle with the same flags as CRIU."""
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[3]


def build(log, target):
    command = next(line for line in Path(log).read_text().splitlines()
                   if ' -c ' in line and line.endswith('criu/dsa-copy.c -o criu/dsa-copy.o'))
    flags = shlex.split(command)[:-3]
    flags.remove('-c')
    scheduler = target.parent / 'scheduler'
    subprocess.run([*flags, '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
                    'test/others/dsa-copy/fg-schedule.c', '-o', scheduler], cwd=ROOT, check=True)
    subprocess.run([scheduler], check=True)
    subprocess.run([*flags, '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
                    'test/others/dsa-copy/fg.c', 'criu/dsa-inmem.c', '-o', target], cwd=ROOT, check=True)


def populate_failure(target):
    """Test process only. Reject the parent read hint, leave other advice unchanged."""
    subprocess.run(['cc', '-shared', '-fPIC', '-x', 'c', '-', '-o', target], check=True, text=True, input="""
#include <errno.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
int madvise(void *p, size_t n, int op) {
    if (op == MADV_POPULATE_READ) { errno = ENOMEM; return -1; }
    return syscall(SYS_madvise, p, n, op);
}
""")


if __name__ == '__main__':
    assert __debug__
    expected = None
    with TemporaryDirectory() as tmp:
        host = Path(tmp) / 'fixture'
        build(sys.argv[1], host)
        for backend in (sys.argv[2:] or ['scalar64']):
            for strategy in ['mremap', 'rebuild']:
                faults = ['']
                if backend == 'scalar64' and strategy == 'mremap':
                    faults += ['epoch', 'version', 'capacity', 'parent', 'overlap', 'dead', 'duplicate',
                               'badfd', 'timeout', 'write', 'sync']
                for fault in faults:
                    with TemporaryDirectory(dir='/dev/shm') as store, TemporaryDirectory(dir=tmp) as disk:
                        env = dict(os.environ, CRIU_DSA_FG_COMPARE_BACKEND=backend, CRIU_DSA_RESIZE=strategy)
                        if backend == 'dsa':
                            env.update(CRIU_DSA_COPY_SCHED='batch_rr', CRIU_DSA_PARENT_PREFAULT='1')
                        out = subprocess.check_output([host, ROOT/'criu/criu', store, fault],
                                                      env=env, cwd=disk, timeout=30)
                        if not fault:
                            if expected is None:
                                expected = out
                            assert out == expected
                        print(backend, strategy, fault or hashlib.sha256(out).hexdigest(), 'PASS', flush=True)
                        if backend == 'dsa':
                            lib = Path(tmp) / 'fail-populate.so'
                            populate_failure(lib)
                            with TemporaryDirectory(dir='/dev/shm') as fresh, TemporaryDirectory(dir=tmp) as path:
                                failed = dict(env, LD_PRELOAD=str(lib), FG_TEST_FAIL_POPULATE='1')
                                assert subprocess.check_output([host, ROOT/'criu/criu', fresh], env=failed,
                                                               cwd=path, timeout=30) == expected
                            print('Compare after POPULATE_READ failure PASS')
