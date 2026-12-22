"""Run with the verbose build log from 'make -j6 criu V=1' in a fresh tree."""
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tempfile
from inmem import PAGE, ROOT, Identity, entries


def build(log, target):
    command = next(line for line in Path(log).read_text().splitlines()
                   if ' -c ' in line and line.endswith('criu/dsa-copy.c -o criu/dsa-copy.o'))
    flags = shlex.split(command)[:-3]
    flags.remove('-c')
    subprocess.run([*flags, '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
                    '-Wl,--wrap=fsync', 'test/others/dsa-copy/inmem-host.c', 'criu/dsa-inmem.c',
                    '-o', target], cwd=ROOT, check=True)


def verify(folder, layout, disk, expected):
    cur = Identity(*struct.unpack('=3Q', (disk / 'state').read_bytes()))
    assert cur.inode == (disk / 'inventory.img').stat().st_ino
    actual = {}
    for kind, ident, lo, hi, name, off in entries(folder, layout, cur):
        assert ident == 10
        with (folder / name).open('rb') as data:
            data.seek(off)
            actual[lo // PAGE] = data.read(hi - lo)
    assert actual == {k: v * PAGE for k, v in expected.items()}


def test(host, disk, folder, layout, io):
    def run(name, parent, flags, payload, error=0, fail=False):
        # Private and shmem share id 10. The first two private pages form
        # a single pagemap run crossing a real boundary in the VMA list.
        v = [2, 0, 10, 2, 2, PAGE, 2 * PAGE, 2 * PAGE, 5 * PAGE,
             PAGE, 2 * PAGE, flags, 4 * PAGE, PAGE, 4,
             1, 10, 1, 1, 0, PAGE, 0, PAGE, 4 if not parent else 1]
        pages = disk / (name + '.pages')
        pages.write_bytes(b''.join(bytes([b]) * PAGE for b in payload))
        result = subprocess.run([host, layout, folder, disk / name, disk / parent if parent else '-',
                                 pages, str(error), io], cwd=disk, input=struct.pack(f'={len(v)}Q', *v), capture_output=True)
        print(name, result.stdout.decode().strip(), result.stderr.decode().strip(), flush=True)
        assert result.returncode == int(bool(error or fail))
        if error != 6:
            assert (disk / name / 'pages-1.img').read_bytes() == pages.read_bytes()
        if error or fail:
            assert b'DSA_INMEM ' not in result.stdout
            assert not (disk / name / 'state').stat().st_size
            assert (disk / name / 'inventory.img').exists() == fail
        else:
            line = result.stdout.decode().splitlines()[0]
            info = dict(i.split('=') for i in line.split()[1:])
            assert info['layout'] == layout and int(info['bytes']) == 4 * PAGE
            assert 0 < int(info['disk_published_ns']) <= int(info['begin_ns']) <= int(info['end_ns'])
            assert int(info['update_ns']) == int(info['end_ns']) - int(info['begin_ns'])

    print(layout, io)
    run('full', None, 6, b'abcd')
    expected = {0: b'd', 1: b'a', 2: b'b', 4: b'c'}
    verify(folder, layout, disk / 'full', expected)
    for error in range(1, 8):
        run('reject' + str(error), 'full', 1, b'z', error)
        verify(folder, layout, disk / 'full', expected)
    run('incremental', 'full', 1, b'e')
    expected[4] = b'e'
    verify(folder, layout, disk / 'incremental', expected)
    run('stale', 'full', 1, b'f', fail=True)
    verify(folder, layout, disk / 'incremental', expected)
    next(p for p in folder.iterdir() if p.name != 'index').unlink()
    run('missing', 'incremental', 1, b'g', fail=True)
    assert not (folder / 'index').exists()
    print(layout, io, 'PASS: file and directory barriers, hook status, cross-VMA ranges, shmem and invalidation')


if __name__ == '__main__':
    assert __debug__
    with tempfile.TemporaryDirectory() as tmp:
        host = Path(tmp) / 'host'
        build(sys.argv[1], host)
        for mode in ('sparse', 'packed'):
            for io in ('direct', 'writeback'):
                with tempfile.TemporaryDirectory(dir='/dev/shm') as store:
                    root = Path(tmp) / (mode + '-' + io)
                    root.mkdir()
                    test(host, root, Path(store), mode, io)
