"""Unprivileged tests of the production tmpfs updater, across process exits."""
import ctypes as c
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
PAGE = 4096
REC = struct.Struct('=7Q')
U = c.c_uint64


class Identity(c.Structure):
    _fields_ = [(x, U) for x in ('proc', 'device', 'inode')]


class Extent(c.Structure):
    _fields_ = [(x, U) for x in ('kind', 'id', 'base', 'limit', 'start', 'end', 'offset')]


class Store(c.Structure):
    _fields_ = [('layout', c.c_int), ('dir', c.c_int), ('runs', c.c_void_p),
                ('results', c.c_void_p), ('raw', U), ('result_count', U),
                ('nr', c.c_size_t), ('cap', c.c_size_t)] + [
        (x, U) for x in ('total', 'present', 'inherited', 'moved', 'inserted', 'removed')]


def library(tmp):
    obj = Path(tmp) / 'inmem.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-g', '-Wall', '-Wextra', '-Werror',
                    '-D_GNU_SOURCE', '-iquote', ROOT / 'criu/include', ROOT / 'criu/dsa-inmem.c',
                    '-o', obj], check=True)
    lib = c.CDLL(str(obj), use_errno=True)
    lib.dc_memory_open.argtypes = [c.POINTER(Store), c.c_char_p, c.c_char_p]
    lib.dc_memory_close.argtypes = [c.POINTER(Store)]
    lib.dc_memory_close.restype = None
    lib.dc_memory_add.argtypes = [c.POINTER(Store), Extent, c.c_void_p]
    lib.dc_memory_update.argtypes = [c.POINTER(Store), c.POINTER(Identity), c.POINTER(Identity)]
    return lib


def entries(folder, layout, identity):
    buf = (folder / 'index').read_bytes()
    magic, mode, proc, dev, ino, count, size = REC.unpack_from(buf)
    assert (proc, dev, ino) == (identity.proc, identity.device, identity.inode)
    assert magic == 0x44434D454D000001 and mode == {'packed': 2, 'sparse': 1}[layout]
    assert len(buf) == (count + 1) * REC.size
    pos = 0
    for kind, i, base, limit, start, end, offset in REC.iter_unpack(buf[REC.size:]):
        assert base <= start < end <= limit
        assert offset == (pos if mode == 2 else start - base)
        name = 'pages' if mode == 2 else f'vma-{kind:x}-{i:x}-{base:x}-{limit:x}'
        assert (folder / name).stat().st_size == (size if mode == 2 else limit - base)
        yield (kind, i, start, end, name, offset)
        pos += end - start
    assert pos == size


def payload(key, generation):
    return struct.pack('=4Q', *key, generation) * (PAGE // 32)


def apply(lib, folder, layout, old, new, number, split=False, fail=False, limit=32):
    store = Store()
    assert lib.dc_memory_open(store, layout.encode(), os.fsencode(folder)) == 0
    other = Store()
    assert lib.dc_memory_open(other, layout.encode(), os.fsencode(folder)) == -1
    try:
        for k in sorted(new, reverse=True):
            kind, ident, addr = k
            base, end = (addr // 8 * 8, addr // 8 * 8 + 8) if split else (0, limit)
            e = Extent(kind, ident, base * PAGE, end * PAGE, addr * PAGE, (addr + 1) * PAGE, 0)
            data = None if new[k] == old.get(k) else new[k]
            assert lib.dc_memory_add(store, e, data) == 0
        prev = Identity(55, 3, number - 1) if number > 1 else None
        cur = Identity(55, 3, number)
        rc = lib.dc_memory_update(store, prev, cur)
        if fail:
            assert rc == -1
            return
        assert rc == 0, os.strerror(c.get_errno())
        assert store.total == len(new) * PAGE == store.present + store.inherited
        assert store.inserted == len(new.keys() - old.keys()) * PAGE
        assert store.removed == len(old.keys() - new.keys()) * PAGE
        assert store.inherited == sum(x == old.get(k) for k, x in new.items()) * PAGE
        if layout == 'packed':
            a = {k: i for i, k in enumerate(sorted(old))}
            moved = sum(a[k] != i for i, k in enumerate(sorted(new)) if k in a)
            assert store.moved == moved * PAGE, (number, store.moved, moved)
        actual = {}
        names = {'index', 'pages'} if layout == 'packed' else {'index'}
        for kind, ident, start, end, name, off in entries(folder, layout, cur):
            names.add(name)
            with (folder / name).open('rb') as f:
                f.seek(off)
                for address in range(start, end, PAGE):
                    actual[kind, ident, address // PAGE] = f.read(PAGE)
        assert actual == new, number
        assert {p.name for p in folder.iterdir()} == names
        return store.moved
    finally:
        lib.dc_memory_close(store)


def test(lib, folder, layout):
    keys = [(1, 11, n) for n in (1, 3, 4, 5)] + [(1, 22, 0), (2, 11, 0)]
    old = {k: payload(k, 1) for k in keys}
    inserted = {**old, (1, 11, 2): payload((1, 11, 2), 2)}
    # Each update runs in a separate short-lived process.
    for n, before, after in ((1, {}, old), (2, old, inserted), (3, inserted, old)):
        child = os.fork()
        if not child:
            moved = apply(lib, folder, layout, before, after, n)
            assert moved == (5 * PAGE if layout == 'packed' and n > 1 else 0)
            print(layout, 'generation', n, 'moved', moved, flush=True)
            os._exit(0)
        assert os.waitpid(child, 0)[1] == 0
    if layout == 'sparse':
        file = folder / 'vma-1-b-0-20000'
        with file.open('rb') as f:
            f.seek(PAGE * 2)
            assert f.read(PAGE) == bytes(PAGE)
        assert file.stat().st_blocks * 512 == 4 * PAGE
    # A manifest lookup must never silently synthesize a page from a hole.
    original = {p.name: p.read_bytes() for p in folder.iterdir()}
    apply(lib, folder, layout, inserted, inserted, 4, fail=True)
    apply(lib, folder, layout, old, old, 99, fail=True)
    assert original == {p.name: p.read_bytes() for p in folder.iterdir()}
    rng = random.Random(1222)
    for n in range(4, 105):
        new = {}
        for kind, ident in [(1, 11), (1, 22), (2, 11)]:
            for a in range(32):
                k = kind, ident, a
                if rng.random() < .71:
                    new[k] = old[k] if k in old and rng.random() < .83 else payload(k, n)
        apply(lib, folder, layout, old, new, n, split=n % 4 < 2)
        old = new
    apply(lib, folder, layout, old, {}, 105)
    apply(lib, folder, layout, {}, inserted, 106)
    # Growing and shrinking a tail must preserve unmodified pages in place.
    before = {p.stat().st_ino for p in folder.iterdir() if p.name != 'index'}
    for generation, limit in ((107, 33), (108, 17)):
        assert apply(lib, folder, layout, inserted, inserted, generation, limit=limit) == 0
        assert before == {p.stat().st_ino for p in folder.iterdir() if p.name != 'index'}
    # Missing physical backing after publication must not yield a valid index.
    next(p for p in folder.iterdir() if p.name != 'index').unlink()
    apply(lib, folder, layout, inserted, inserted, 109, limit=17, fail=True)
    assert not (folder / 'index').exists()
    assert (folder / 'index.next').exists()
    assert lib.dc_memory_open(Store(), layout.encode(), os.fsencode(folder)) == -1
    print(layout, 'PASS: 108 generations, including 101 mixed edits; invalid parent and missing file rejected')


def test_reader(lib, folder):
    lib.dc_reader_open.argtypes = [c.c_char_p, c.c_int, U, U, U]
    lib.dc_reader_open.restype = c.c_void_p
    lib.dc_reader_read.argtypes = [c.c_void_p, U, c.c_void_p, c.c_size_t]
    lib.dc_reader_sync.argtypes = [c.c_void_p]
    lib.dc_reader_close.argtypes = [c.c_void_p]
    lib.dc_reader_close.restype = None
    images = folder / 'images'
    images.mkdir()
    inventory = images / 'inventory.img'
    inventory.touch()
    store = folder / 'store'
    store.mkdir(mode=0o700)
    fd = os.open(images, os.O_DIRECTORY)
    m = Store()
    assert not lib.dc_memory_open(m, b'sparse', os.fsencode(store))

    def reader(size=2*PAGE):
        return lib.dc_reader_open(os.fsencode(store), fd, 9, 42, size)

    try:
        st = inventory.stat()
        current = Identity(55, st.st_dev, st.st_ino)
        data = [payload((9, 42, n), 1) for n in (3, 4)]
        for i, raw in enumerate(data):
            e = Extent(9, 42, 4*i*PAGE, 4*(i+1)*PAGE, (3+i)*PAGE, (4+i)*PAGE, 0)
            assert not lib.dc_memory_add(m, e, raw)
        assert not lib.dc_memory_update(m, None, current)
        assert not reader(PAGE)
        inventory.rename(images / 'previous')
        inventory.touch()
        assert not reader()
        (images / 'previous').replace(inventory)
        r = reader()
        buf = c.create_string_buffer(2*PAGE)
        assert r and not lib.dc_reader_read(r, 3*PAGE, buf, len(buf))
        assert buf.raw == b''.join(data) and not lib.dc_reader_sync(r)
        assert lib.dc_reader_read(r, 2*PAGE, buf, PAGE) < 0
        (store / 'index').unlink()
        assert lib.dc_reader_sync(r) < 0
        lib.dc_reader_close(r)
        assert not reader()
    finally:
        lib.dc_memory_close(m)
        os.close(fd)
    print('resident reader PASS: cross-VMA, missing range, wrong size, stale inventory and update race')


def main():
    assert __debug__
    with tempfile.TemporaryDirectory() as build:
        lib = library(build)
        with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
            test_reader(lib, Path(tmp))
        byte = Path(build) / 'byte'
        subprocess.run(['cc', '-D_GNU_SOURCE', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-iquote', ROOT, '-iquote', ROOT / 'criu/include',
                        ROOT / 'test/others/dsa-copy/inmem-byte.c', '-Wl,--wrap=mremap',
                        '-Wl,--wrap=pwrite', '-o', byte], check=True)
        assert lib.dc_memory_open(Store(), None, None) == 0
        assert lib.dc_memory_open(Store(), b'off', None) == 0
        assert lib.dc_memory_open(Store(), b'unknown', None) == -1
        assert lib.dc_memory_open(Store(), b'packed', None) == -1
        for layout in ('sparse', 'packed'):
            with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
                test(lib, Path(tmp), layout)
            for resize in ('rebuild', 'mremap'):
                for first in ('memcpy', 'pwrite'):
                    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
                        subprocess.run([byte, layout, tmp], check=True,
                                       env=dict(os.environ, CRIU_DSA_RESIZE=resize,
                                                CRIU_DSA_FIRST_WRITE=first))


if __name__ == '__main__':
    main()
