#!/usr/bin/env python3
"""Verify XE-PM HWP route site table and OS gating; optional --kernel audits exact kernel bytes."""
from pathlib import Path
import argparse, re, struct, subprocess, tempfile

R = Path(__file__).resolve().parents[1]
s = (R / 'WhateverXe/kern_xepm.cpp').read_text()
a = argparse.ArgumentParser()
a.add_argument('--kernel', type=Path)
a = a.parse_args()

table_src = s[s.index('struct XpSetMultSite'):s.index('void xePmInstall')]

if a.kernel:
    d = a.kernel.read_bytes()
    segments, symtab, pos = [], None, 32
    for _ in range(struct.unpack_from('<I', d, 16)[0]):
        cmd, sz = struct.unpack_from('<II', d, pos)
        if cmd == 0x19:
            segments.append(struct.unpack_from('<4Q', d, pos + 24))
        elif cmd == 0x2:
            symtab = struct.unpack_from('<4I', d, pos + 8)
        pos += sz

    def read(va, n):
        for base, vs, off, fs in segments:
            if base <= va and va + n <= base + fs:
                return d[off + va - base:off + va - base + n]
        raise ValueError(hex(va))

    def sym(name):
        symoff, nsyms, stroff, _ = symtab
        target = name.encode() + b'\0'
        for i in range(nsyms):
            sx, _, _, _, val = struct.unpack_from('<IBBHQ', d, symoff + i * 16)
            if sx and val and d[stroff + sx:stroff + sx + len(target)] == target:
                return val
        raise KeyError(name)

    ver_va = sym('_version')
    ver_raw = read(ver_va, 256).split(b'\0', 1)[0].decode('latin1')
    base = sym('_xcpm_enable_pstate_ctrs')
    assert sym('_xcpm_cstate_table') != 0

    # Parse entries directly from production kXpSetMultSites
    pat = re.compile(
        r'\{\s*XELP::OS::(\w+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*,\s*(\d+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*,\s*(\d+)\s*,'
        r'\s*\{([^}]+)\}\s*,\s*\{([^}]+)\}\s*\}', re.S)
    entries = []
    for m in pat.finditer(table_src):
        os_name, fn_off, pro_len, wr_off, wr_len, pro_s, wr_s = m.groups()
        pro = bytes(int(x.strip(), 0) for x in pro_s.split(','))
        wr = bytes(int(x.strip(), 0) for x in wr_s.split(','))
        assert len(pro) == int(pro_len) and len(wr) == int(wr_len)
        entries.append((os_name, int(fn_off, 0), int(wr_off, 0), pro, wr))
    assert len(entries) >= 4

    if 'Darwin Kernel Version 22.6.' in ver_raw:
        want = 'Ventura'
    elif 'Darwin Kernel Version 23.6.' in ver_raw:
        want = 'Sonoma'
    elif 'Darwin Kernel Version 24.6.' in ver_raw:
        want = 'Sequoia'
    elif 'Darwin Kernel Version 25.6.' in ver_raw:
        want = 'Tahoe'
    else:
        raise AssertionError(f'unexpected kernel version: {ver_raw}')

    matched = [e for e in entries if e[0] == want]
    assert matched, want
    ok = False
    for os_name, fn_off, wr_off, pro, wr in matched:
        if read(base + fn_off, len(pro)) == pro and read(base + fn_off + wr_off, len(wr)) == wr:
            ok = True
            break
    assert ok, f'XE-PM site mismatch for {want} ({ver_raw})'
    print(f'PASS: exact {want} kernel XE-PM HWP prologue and wrmsr 0x774 site verified')

# Always run synthetic C++ verification of OS gating, exact match, and mismatch rejection.
cpp = r'''#include "kern_xelp_os.hpp"
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
''' + table_src + r'''
static uintptr_t matchSite(XELP::OS os, const uint8_t *base) {
    for (const auto &site : kXpSetMultSites) {
        if (site.os != os) continue;
        const uint8_t *p = base + site.fnOff;
        bool ok = true;
        for (size_t i = 0; i < site.proLen; i++) if (p[i] != site.pro[i]) ok = false;
        for (size_t i = 0; i < site.wrLen; i++) if (p[site.wrOff + i] != site.wr[i]) ok = false;
        if (ok) return site.fnOff;
    }
    return 0;
}
int main() {
    static uint8_t buf[0x2000];
    for (const auto &site : kXpSetMultSites) {
        memset(buf, 0xCC, sizeof(buf));
        memcpy(buf + site.fnOff, site.pro, site.proLen);
        memcpy(buf + site.fnOff + site.wrOff, site.wr, site.wrLen);
        assert(matchSite(site.os, buf) == site.fnOff);
        // Wrong OS must not match even if bytes exist.
        assert(matchSite(XELP::OS::Unknown, buf) == 0);
        assert(matchSite(XELP::OS::BigSur, buf) == 0);
        // Corrupted prologue or wrmsr must reject.
        buf[site.fnOff + site.proLen - 1] ^= 1;
        assert(matchSite(site.os, buf) == 0);
        buf[site.fnOff + site.proLen - 1] ^= 1;
        buf[site.fnOff + site.wrOff + site.wrLen - 1] ^= 1;
        assert(matchSite(site.os, buf) == 0);
    }
    puts("PASS: XE-PM HWP site selector across Ventura/Sonoma/Sequoia/Tahoe and mismatch rejection");
}
'''
with tempfile.TemporaryDirectory(prefix='xepm-sites-') as temp:
    p = Path(temp)
    (p / 'test.cpp').write_text(cpp)
    subprocess.run(['clang++', '-std=c++17', '-O2', '-fsanitize=address,undefined', '-I' + str(R / 'WhateverXe'), str(p / 'test.cpp'), '-o', str(p / 'test')], check=True)
    subprocess.run([str(p / 'test')], check=True)
