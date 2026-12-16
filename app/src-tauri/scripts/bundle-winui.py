#!/usr/bin/env python3
"""Offline, deterministic WinUI bundle builder. No signing, PE mutation or execution."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
import zlib

MAGIC = b'KAT-WINUI-X64\x00\x01\x00'
MAX_ROLE = 128 * 1024**2
MAX_FILE = 64 * 1024**2
MAX_TREE = 384 * 1024**2
MAX_INDEX = 1024**2
REQUIRED = {'Kat.Native.exe', 'Kat.Native.dll', 'Kat.Native.deps.json',
            'Kat.Native.runtimeconfig.json', 'resources.pri', 'Microsoft.ui.xaml.dll',
            'Microsoft.WinUI.dll', 'coreclr.dll', 'hostfxr.dll', 'hostpolicy.dll'}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def name_ok(part):
    return (re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,95}', part) and not part.endswith('.')
            and not re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])', part.split('.')[0], re.I))


def read_file(path, maximum):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        before = os.fstat(f.fileno())
        check(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
              f'expected bounded single-link file: {path}')
        data = f.read(before.st_size + 1)
        after = os.fstat(f.fileno())
        check(len(data) == before.st_size == after.st_size and before.st_ctime_ns == after.st_ctime_ns,
              f'input changed: {path}')
        return data


def inventory(root):
    check(root.is_absolute() and root.resolve(strict=True) == root, 'canonical absolute publish path required')
    files = {}

    def visit(folder, prefix):
        entries = sorted(folder.iterdir())
        check(entries and len(entries) <= 4096, 'empty or excessive directory')
        names = set()
        for p in entries:
            part = p.name
            check(name_ok(part) and part.lower() not in names, f'ambiguous Windows name: {p}')
            names.add(part.lower())
            rel = prefix + part
            check(len(rel) <= 128 and rel.count('/') < 8, 'path exceeds WinUI limit')
            mode = p.lstat().st_mode
            if stat.S_ISDIR(mode):
                visit(p, rel + '/')
            else:
                check(stat.S_ISREG(mode) and len(files) < 4096, f'unsupported input: {p}')
                files[rel] = p
    visit(root, '')
    check(REQUIRED <= files.keys(), 'missing self-contained WinUI files: ' + str(REQUIRED - files.keys()))
    return files


def apphost(data):
    check(data[:2] == b'MZ', 'missing Windows apphost')
    pe = struct.unpack_from('<I', data, 60)[0]
    check(data[pe:pe+6] == b'PE\x00\x00\x64\x86' and data[pe+24:pe+26] == b'\x0b\x02'
          and data[pe+92:pe+94] == b'\x02\x00' and b'Kat.Native.dll\x00' in data,
          'Kat.Native.exe must be an x64 GUI apphost for Kat.Native.dll')


def assemble(root, output, expected=None, index_output=None):
    files = inventory(root)
    index = []
    total = 0
    # Caller provides a fresh, private, quiescent dotnet publish directory.
    with tempfile.TemporaryFile(dir=output.parent) as tmp:
        for name in sorted(files):
            data = read_file(files[name], MAX_FILE)
            if name == 'Kat.Native.exe':
                apphost(data)
            total += len(data)
            check(total <= MAX_TREE, 'WinUI tree too large')
            packed = zlib.compress(data, 9)
            check(tmp.tell() + len(packed) <= MAX_ROLE, 'WinUI bundle exceeds desktop role cap')
            index.append(dict(path=name, size=len(data), sha256=hashlib.sha256(data).hexdigest(), packed=len(packed)))
            tmp.write(packed)
        raw = json.dumps(index, separators=(',', ':')).encode('ascii')
        key = hashlib.sha256(raw).hexdigest()
        header = MAGIC + struct.pack('<I', len(raw)) + raw
        length = len(header) + tmp.tell()
        check(len(raw) <= MAX_INDEX and length < MAX_ROLE, 'index or bundle too large')
        check(expected is None or expected == key, 'WinUI release index differs from approved inputs')
        if index_output is not None:
            with index_output.open('xb') as audit:
                audit.write(raw)
        tmp.seek(0)
        with output.open('xb') as out:
            out.write(header)
            while chunk := tmp.read(1024**2):
                out.write(chunk)
    print(json.dumps(dict(index_sha256=key, files=len(index), expanded=total, bundle=length), sort_keys=True))


def embedded(bundle, desktop):
    # The role is still checked against role-hashes.txt and BUILD-IDENTITY by staging;
    # this gate catches a missing feature, wrong binary or stale Cargo build early.
    payload = read_file(bundle, MAX_ROLE)
    check(payload.startswith(MAGIC) and len(payload) > len(MAGIC)+4, 'invalid WinUI input')
    n = struct.unpack_from('<I', payload, len(MAGIC))[0]
    pos = len(MAGIC) + 4
    check(0 < n <= MAX_INDEX and pos + n < len(payload), 'invalid WinUI index')
    raw = payload[pos:pos+n]
    expected = os.environ.get('KAT_WINUI_INDEX_SHA256')
    check(expected and hashlib.sha256(raw).hexdigest() == expected, 'wrong approved WinUI index')
    rows = json.loads(raw)
    check(0 < len(rows) <= 4096 and REQUIRED <= {r['path'] for r in rows}, 'incomplete WinUI index')
    pos += n
    total = 0
    for row in rows:
        size, packed = row['size'], row['packed']
        total += size
        check(0 < size <= MAX_FILE and total <= MAX_TREE and 0 < packed <= len(payload)-pos,
              'invalid WinUI entry length')
        decoder = zlib.decompressobj()
        data = decoder.decompress(payload[pos:pos+packed], size + 1)
        check(decoder.eof and not decoder.unused_data and len(data) == size and
              hashlib.sha256(data).hexdigest() == row['sha256'], 'WinUI compressed input changed')
        pos += packed
    check(pos == len(payload), 'trailing WinUI bytes')
    image = read_file(desktop, MAX_ROLE)
    check(payload in image, 'desktop does not embed the exact WinUI bundle')
    print('Embedded WinUI verified, desktop bytes:', len(image))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest='cmd', required=True)
    pack = cmd.add_parser('pack')
    pack.add_argument('--publish', type=Path, required=True)
    pack.add_argument('--output', type=Path, required=True)
    pack.add_argument('--expected-index')
    pack.add_argument('--index-output', type=Path)
    verify = cmd.add_parser('verify')
    verify.add_argument('--bundle', type=Path, required=True)
    verify.add_argument('--desktop', type=Path, required=True)
    args = parser.parse_args()
    if args.cmd == 'pack':
        assemble(args.publish, args.output, args.expected_index, args.index_output)
    else:
        embedded(args.bundle, args.desktop)
