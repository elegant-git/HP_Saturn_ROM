#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generates data/languages/saturn_fields.sinc.

The Saturn repeats every ALU operation over nine register fields (A P WP XS X S M B W), in
HEX and in DEC mode.  Writing those ~700 constructors by hand invites typos, so they come
from the tables below.  Re-run after editing:   python3 gen_fields.py > ../data/languages/saturn_fields.sinc
"""
import re
OUT = []
def p(s): OUT.append(s)

CODE = {'P': 0, 'WP': 1, 'XS': 2, 'X': 3, 'S': 4, 'M': 5, 'B': 6, 'W': 7}
ALL = ['A', 'P', 'WP', 'XS', 'X', 'S', 'M', 'B', 'W']

class F:
    """One register field: how to read it right-aligned and write it back."""
    size = {'A': 4, 'B': 1, 'XS': 4, 'X': 4, 'S': 1, 'M': 8, 'W': 8, 'P': 8, 'WP': 8}
    mask = {'A': '0xfffff', 'B': '0xff', 'XS': '0xf', 'X': '0xfff', 'S': '0xf',
            'M': '0xffffffffffff', 'W': '0xffffffffffffffff', 'P': '0xf', 'WP': 'wpm'}
    nibs = {'A': '5', 'B': '2', 'XS': '1', 'X': '3', 'S': '1', 'M': '12', 'W': '16', 'P': '1', 'WP': '(P + 1)'}
    nines = {'A': '0x99999', 'B': '0x99', 'XS': '9', 'X': '0x999', 'S': '9', 'M': '0x999999999999',
             'W': '0x9999999999999999', 'P': '9', 'WP': '(0x9999999999999999 & wpm)'}

    def __init__(s, f):
        s.f = f
        s.z, s.m, s.n, s.nine = F.size[f], F.mask[f], F.nibs[f], F.nines[f]

    def setup(s):
        return 'local wpm:8 = 0xffffffffffffffff >> (60 - P * 4); ' if s.f == 'WP' else ''

    def parts(s):
        """register parts touched by this field (suffixes of the part variables)"""
        return {'A': 'a', 'B': 'b', 'XS': 'a', 'X': 'a', 'S': 's', 'M': 'ah', 'W': 'ahs', 'P': 'ahs', 'WP': 'ahs'}[s.f]

    def rd(s, v, r):
        f, z = s.f, s.z
        a, h, n, b = r + 'a', r + 'h', r + 's', r + 'b'
        if f == 'A':  return 'local %s:4 = %s; ' % (v, a)
        if f == 'B':  return 'local %s:1 = %s; ' % (v, b)
        if f == 'S':  return 'local %s:1 = %s; ' % (v, n)
        if f == 'XS': return 'local %s:4 = (%s >> 8) & 0xf; ' % (v, a)
        if f == 'X':  return 'local %s:4 = %s & 0xfff; ' % (v, a)
        if f == 'M':  return 'local %s:8 = zext(%s >> 12) | (%s << 8); ' % (v, a, h)
        if f == 'W':  return 'local %s:8 = zext(%s) | (%s << 20) | (zext(%s) << 60); ' % (v, a, h, n)
        if f == 'P':  return 'local %s:8 = zext(%s) | (%s << 20) | (zext(%s) << 60); %s = (%s >> (P * 4)) & 0xf; ' % (v, a, h, n, v, v)
        if f == 'WP': return 'local %s:8 = (zext(%s) | (%s << 20) | (zext(%s) << 60)) & wpm; ' % (v, a, h, n)

    def wr(s, r, v):
        """v must already be masked to the field"""
        f = s.f
        a, h, n, b = r + 'a', r + 'h', r + 's', r + 'b'
        if f == 'A':  return '%s = %s; ' % (a, v)
        if f == 'B':  return '%s = %s; ' % (b, v)
        if f == 'S':  return '%s = %s; ' % (n, v)
        if f == 'XS': return '%s = (%s & 0xff0ff) | (%s << 8); ' % (a, a, v)
        if f == 'X':  return '%s = (%s & 0xff000) | %s; ' % (a, a, v)
        if f == 'M':  return 'put_m(%s, %s, %s); ' % (a, h, v)
        if f == 'W':  return 'put_w(%s, %s, %s, %s); ' % (a, h, n, v)
        if f == 'P':  return 'put_p(%s, %s, %s, %s); ' % (a, h, n, v)
        if f == 'WP': return 'put_wp(%s, %s, %s, %s, wpm); ' % (a, h, n, v)

PART = {'a': '', 'h': '_hi', 's': '_s', 'b': '_b'}

def disp_of(d, k):
    """'{r}={r}+{s}' -> display text plus the name-only operand fields it uses.
    SLEIGH allows an operand once per display, so a second use of a register gets its own alias."""
    used, out = [], []
    for piece in re.split(r'(\{[rsef]\})', d):
        if not piece: continue
        if piece[0] == '{':
            nm = '%sn%d' % (piece[1], k)
            if nm in used: nm = '%sm%d' % (piece[1], k)
            if nm in used: nm = '%sq%d' % (piece[1], k)
            used.append(nm); out.append(nm)
        else: out.append('"%s"' % piece)
    t = '^'.join(out)
    return ('' if t[0] == '"' else '^') + t, ' & '.join(used)

def ops_decl(k, roles, fld):
    """pattern fragments naming the register parts used, e.g. r1a & s1a"""
    out = []
    for role in roles:
        ps = fld.parts()
        if 'a' not in ps: ps = ps + 'a'       # always needed for the display text
        out += ['%s%d%s' % (role, k, q) for q in ps]
    return ' & '.join(out)

def emit(disp, pat, body):
    p(':%s is rmode=0 & %s {\n\t%s\n}' % (disp, pat, body.strip()))

def patA(group, f, opk):
    """(prefix, k) opcode pattern for the A/B..F arithmetic groups.  group 0..3"""
    if f == 'A':
        return 'n0=%d; ' % (0xC + group), 1
    return 'n0=%d; n1=%d; ' % (0xA + group // 2, CODE[f] + 8 * (group % 2)), 2

def alu(group, g, disp, roles, fn, dec=None, extra=''):
    """fn(F, reg-name function) -> body"""
    for f in ALL:
        fl = F(f)
        pre, k = patA(group, f, g)
        reg = lambda role, k=k: '%s%d' % (role, k)
        d = disp
        d, used = disp_of(disp, k)
        pat = pre + 'g%d=%d & %s & %s' % (k, g, used, ops_decl(k, roles, fl))
        if dec:
            emit(d + ' "%s"' % f, 'decm=0 & ' + pat, fl.setup() + fn(fl, reg))
            emit(d + ' "%s"' % f, 'decm=1 & ' + pat, fl.setup() + dec(fl, reg))
        else:
            emit(d + ' "%s"' % f, pat, fl.setup() + fn(fl, reg))

# ------------------------------------------------------------------ arithmetic bodies
def b_add(x, y):
    def fn(F, reg):
        s = F.rd('x', reg(x)) + F.rd('y', reg(y)) + 'local r:%d = x + y; ' % F.z
        if F.f in ('B', 'W'): s += 'CARRY = carry(x, y); '
        elif F.f == 'WP': s += 'CARRY = carry(x, y) || (r > wpm); r = r & wpm; '
        else: s += 'CARRY = r > %s; r = r & %s; ' % (F.m, F.m)
        return s + F.wr(reg(x), 'r')
    return fn
def b_add_dec(x, y):
    def fn(F, reg):
        return (F.rd('x', reg(x)) + F.rd('y', reg(y)) +
                'local r:%d = bcd_add(x, y, %s); CARRY = r < x; ' % (F.z, nn(F)) + F.wr(reg(x), 'r'))
    return fn
def nn(F): return F.n if F.f == 'WP' else F.n + ':1'
def b_sub(dst, x, y):
    def fn(F, reg):
        s = F.rd('x', reg(x)) + F.rd('y', reg(y)) + 'local r:%d = x - y; CARRY = x < y; ' % F.z
        if F.f not in ('B', 'W'): s += 'r = r & %s; ' % F.m
        return s + F.wr(reg(dst), 'r')
    return fn
def b_sub_dec(dst, x, y):
    def fn(F, reg):
        return (F.rd('x', reg(x)) + F.rd('y', reg(y)) +
                'local r:%d = bcd_sub(x, y, %s); CARRY = x < y; ' % (F.z, nn(F)) + F.wr(reg(dst), 'r'))
    return fn
def b_inc(F, reg):
    return F.rd('x', reg('r')) + 'CARRY = x == %s; local r:%d = (x + 1) & %s; ' % (F.m, F.z, F.m) + F.wr(reg('r'), 'r')
def b_inc_dec(F, reg):
    return F.rd('x', reg('r')) + 'CARRY = x == %s; local r:%d = bcd_add(x, 1:%d, %s); ' % (F.nine, F.z, F.z, nn(F)) + F.wr(reg('r'), 'r')
def b_dec(F, reg):
    return F.rd('x', reg('r')) + 'CARRY = x == 0; local r:%d = (x - 1) & %s; ' % (F.z, F.m) + F.wr(reg('r'), 'r')
def b_dec_dec(F, reg):
    return F.rd('x', reg('r')) + 'CARRY = x == 0; local r:%d = bcd_sub(x, 1:%d, %s); ' % (F.z, F.z, nn(F)) + F.wr(reg('r'), 'r')
def b_neg(F, reg):
    return F.rd('x', reg('r')) + 'CARRY = x != 0; local r:%d = (-x) & %s; ' % (F.z, F.m) + F.wr(reg('r'), 'r')
def b_neg_dec(F, reg):
    return F.rd('x', reg('r')) + 'CARRY = x != 0; local r:%d = bcd_sub(0:%d, x, %s); ' % (F.z, F.z, nn(F)) + F.wr(reg('r'), 'r')
def b_not(F, reg):
    return F.rd('x', reg('r')) + 'CARRY = 0; local r:%d = (~x) & %s; ' % (F.z, F.m) + F.wr(reg('r'), 'r')
def b_not_dec(F, reg):
    return F.rd('x', reg('r')) + 'CARRY = 0; local r:%d = %s - x; ' % (F.z, F.nine) + F.wr(reg('r'), 'r')
def b_zero(F, reg):
    r = reg('r')
    if F.f == 'A': return r + 'a = 0;'
    if F.f == 'B': return r + 'b = 0;'
    if F.f == 'S': return r + 's = 0;'
    if F.f == 'X': return '%sa = %sa & 0xff000;' % (r, r)
    if F.f == 'XS': return '%sa = %sa & 0xff0ff;' % (r, r)
    if F.f == 'M': return '%sa = %sa & 0xfff; %sh = 0;' % (r, r, r)
    if F.f == 'W': return '%sa = 0; %sh = 0; %ss = 0;' % (r, r, r)
    return 'local x:8 = 0; ' + F.wr(r, 'x')
def b_copy(d, s):
    def fn(F, reg):
        a, b = reg(d), reg(s)
        if F.f == 'W': return '%sa = %sa; %sh = %sh; %ss = %ss;' % (a, b, a, b, a, b)
        if F.f == 'M': return '%sa = (%sa & 0xfff) | (%sa & 0xff000); %sh = %sh;' % (a, a, b, a, b)
        return F.rd('x', b) + F.wr(a, 'x')
    return fn
def b_exch(d, s):
    def fn(F, reg):
        a, b = reg(d), reg(s)
        if F.f == 'W':
            return ('local t:4 = %sa; %sa = %sa; %sa = t; local u:8 = %sh; %sh = %sh; %sh = u; '
                    'local v:1 = %ss; %ss = %ss; %ss = v;') % (a, a, b, b, a, a, b, b, a, a, b, b)
        return F.rd('x', a) + F.rd('y', b) + F.wr(a, 'y') + F.wr(b, 'x')
    return fn
def b_sl(F, reg):
    if F.f == 'W':
        return ('local t:8 = (%sh >> 36) & 0xf; %ss = t:1; %sh = ((%sh << 4) & 0xffffffffff) | zext(%sa >> 16); '
                '%sa = (%sa << 4) & 0xfffff;').replace('%s', reg('r'))
    return F.rd('x', reg('r')) + 'local r:%d = (x << 4) & %s; ' % (F.z, F.m) + F.wr(reg('r'), 'r')
def b_sr(F, reg):
    if F.f == 'W':
        return ('SB = SB | ((%sa & 0xf) != 0); local t:4 = %sh:4 & 0xf; %sa = (%sa >> 4) | (t << 16); '
                '%sh = (%sh >> 4) | (zext(%ss) << 36); %ss = 0;').replace('%s', reg('r'))
    return F.rd('x', reg('r')) + 'SB = SB | ((x & 0xf) != 0); local r:%d = x >> 4; ' % F.z + F.wr(reg('r'), 'r')
def b_logic(op, d, s):
    def fn(F, reg):
        a, b = reg(d), reg(s)
        if F.f == 'W':
            return ' '.join('%s%s = %s%s %s %s%s;' % (a, q, a, q, op, b, q) for q in 'ahs')
        return F.rd('x', a) + F.rd('y', b) + 'local r:%d = x %s y; ' % (F.z, op) + F.wr(a, 'r')
    return fn

p('# SPDX-License-Identifier: MIT')
p('# GENERATED by dev/gen_fields.py - edit the generator, not this file.\n')
p('#---------------------------------------------------------------- C/A0: add, decrement')
alu(0, 0, '{r}={r}+{s}', 'rs', b_add('r', 's'), b_add_dec('r', 's'))
alu(0, 1, '{r}={r}+{r}', 'r', b_add('r', 'r'), b_add_dec('r', 'r'))
alu(0, 2, '{s}={s}+{r}', 'rs', b_add('s', 'r'), b_add_dec('s', 'r'))
alu(0, 3, '{r}={r}-1', 'r', b_dec, b_dec_dec)
p('#---------------------------------------------------------------- D/A8: clear, copy, exchange')
alu(1, 0, '{r}=0', 'r', b_zero)
alu(1, 1, '{r}={s}', 'rs', b_copy('r', 's'))
alu(1, 2, '{s}={r}', 'rs', b_copy('s', 'r'))
alu(1, 3, '{e}{f}EX', 'ef', b_exch('e', 'f'))
p('#---------------------------------------------------------------- E/B0: subtract, increment')
alu(2, 0, '{r}={r}-{s}', 'rs', b_sub('r', 'r', 's'), b_sub_dec('r', 'r', 's'))
alu(2, 1, '{r}={r}+1', 'r', b_inc, b_inc_dec)
alu(2, 2, '{s}={s}-{r}', 'rs', b_sub('s', 's', 'r'), b_sub_dec('s', 's', 'r'))
alu(2, 3, '{r}={s}-{r}', 'rs', b_sub('r', 's', 'r'), b_sub_dec('r', 's', 'r'))
p('#---------------------------------------------------------------- F/B8: nibble shifts, negate, complement')
alu(3, 0, '{r}SL', 'r', b_sl)
alu(3, 1, '{r}SR', 'r', b_sr)
alu(3, 2, '{r}=-{r}', 'r', b_neg, b_neg_dec)
alu(3, 3, '{r}=-{r}-1', 'r', b_not, b_not_dec)


p('#---------------------------------------------------------------- 0E: logic')
for f in ALL:
    fl = F(f)
    reg = lambda role: role + '3'
    fc = 15 if f == 'A' else CODE[f]
    for g, (op, ch, d, s) in enumerate([('&', '&', 'r', 's'), ('&', '&', 's', 'r'), ('|', '!', 'r', 's'), ('|', '!', 's', 'r')]):
        t, used = disp_of('{%s}={%s}%s{%s}' % (d, d, ch, s), 3)
        emit(t + ' "%s"' % f, 'n0=0; n1=14; n2=%d; g3=%d & %s & %s' % (fc, g, used, ops_decl(3, 'rs', fl)), fl.setup() + b_logic(op, d, s)(fl, reg))

p('#---------------------------------------------------------------- 8A 8B 9x: register tests')
def cmp2(x, y, op):
    def fn(F, reg):
        a, b = reg(x), reg(y)
        if F.f == 'W' and op in ('==', '!='):
            j = ' && ' if op == '==' else ' || '
            return 'CARRY = ' + j.join('(%s%s %s %s%s)' % (a, q, op, b, q) for q in 'ahs') + '; '
        return F.rd('x', a) + F.rd('y', b) + 'CARRY = x %s y; ' % op
    return fn
def cmp0(x, op):
    def fn(F, reg):
        a = reg(x)
        if F.f == 'W':
            j = ' && ' if op == '==' else ' || '
            return 'CARRY = ' + j.join('(%s%s %s 0)' % (a, q, op) for q in 'ahs') + '; '
        return F.rd('x', a) + 'CARRY = x %s 0; ' % op
    return fn
TESTS = [(0, 0, '{e}={f}', 'ef', cmp2('e', 'f', '==')), (0, 1, '{e}#{f}', 'ef', cmp2('e', 'f', '!=')),
         (0, 2, '{r}=0', 'r', cmp0('r', '==')), (0, 3, '{r}#0', 'r', cmp0('r', '!=')),
         (1, 0, '{r}>{s}', 'rs', cmp2('r', 's', '>')), (1, 1, '{r}<{s}', 'rs', cmp2('r', 's', '<')),
         (1, 2, '{r}>={s}', 'rs', cmp2('r', 's', '>=')), (1, 3, '{r}<={s}', 'rs', cmp2('r', 's', '<='))]
for grp, g, d, roles, fn in TESTS:
    for f in ALL:
        fl = F(f)
        pre = 'n0=8; n1=%d; ' % (10 + grp) if f == 'A' else 'n0=9; n1=%d; ' % (CODE[f] + 8 * grp)
        dd, used = disp_of('?' + d, 2)
        p(':%s "%s", GOYES is rmode=0 & %sg2=%d & %s; GOYES {\n\t%sbuild GOYES;\n}' %
          (dd, f, pre, g, used + ' & ' + ops_decl(2, roles, fl), fl.setup() + fn(fl, lambda r: r + '2')))

p('#---------------------------------------------------------------- 818 819 81A: constants, bit shifts, scratch fields')
for f in ALL:
    fl = F(f)
    fc = 15 if f == 'A' else CODE[f]
    R = fl.parts(); R = R if 'a' in R else R + 'a'
    decl = ' & '.join('r4' + q for q in R)
    z, m = fl.z, fl.m
    cast = {1: 'con5:1', 4: 'con5:4', 8: 'con5:8'}[z]
    ov = {'B': 'carry(x, c)', 'W': 'carry(x, c)', 'WP': 'carry(x, c) || ((x + c) > wpm)'}.get(f, '(x + c) > ' + m)
    emit('^rn4^"="^rm4^"+CON" "%s",con5' % f, 'n0=8; n1=1; n2=8; n3=%d; sgn4=0 & rn4 & rm4 & %s; con5' % (fc, decl),
         fl.setup() + fl.rd('x', 'r4') + 'local c:%d = %s; CARRY = %s; local r:%d = (x + c) & %s; ' % (z, cast, ov, z, m) + fl.wr('r4', 'r'))
    emit('^rn4^"="^rm4^"-CON" "%s",con5' % f, 'n0=8; n1=1; n2=8; n3=%d; sgn4=1 & rn4 & rm4 & %s; con5' % (fc, decl),
         fl.setup() + fl.rd('x', 'r4') + 'local c:%d = %s; CARRY = x < c; local r:%d = (x - c) & %s; ' % (z, cast, z, m) + fl.wr('r4', 'r'))
    emit('^rn4^"SRB.F" "%s"' % f, 'n0=8; n1=1; n2=9; n3=%d; rn4 & %s' % (fc, decl),
         fl.setup() + fl.rd('x', 'r4') + 'SB = SB | ((x & 1) != 0); local r:%d = x >> 1; ' % z + fl.wr('r4', 'r'))
    decl2 = ' & '.join(['w5' + q for q in R] + ['k5' + q for q in R])
    base = 'n0=8; n1=1; n2=10; n3=%d; n4=%%d; %s' % (fc, decl2)
    reg = lambda r: r + '5'
    emit('^k5a^"="^w5a^".F" "%s"' % f, base % 0, fl.setup() + b_copy('k', 'w')(fl, reg))
    emit('^w5a^"="^k5a^".F" "%s"' % f, base % 1, fl.setup() + b_copy('w', 'k')(fl, reg))
    emit('^w5a^k5a^"EX.F" "%s"' % f, base % 2, fl.setup() + b_exch('w', 'k')(fl, reg))

p('#---------------------------------------------------------------- 14x 15x: memory by field')
FN = {'A': 5, 'B': 2, 'XS': 1, 'X': 3, 'S': 1, 'M': 12, 'W': 16, 'P': 1}
def load(f):
    fl = F(f); n = FN[f]
    if n == 1:
        return 'local v:1 = *:1 ptr%d; local x:%d = %s; ' % (0, fl.z, 'v & 0xf' if fl.z == 1 else 'zext(v & 0xf)')
    return 'local v:%d = *:%d ptr0; local x:%d = nib_pack(v); ' % (n, n, fl.z)
def mem(f, pre, k):
    fl = F(f)
    R = fl.parts(); R = R if 'a' in R else R + 'a'
    decl = ' & '.join(['w%d%s' % (k, q) for q in R]) + ' & ptr%d' % k
    w = 'w%d' % k
    if f == 'WP':
        ld = fl.setup() + 'local x:8 = nib_load_wp(ptr%d, P); ' % k + fl.wr(w, 'x')
        st = fl.setup() + fl.rd('x', w) + 'nib_store_wp(ptr%d, x, P); ' % k
    else:
        n = FN[f]
        ld = load(f).replace('ptr0', 'ptr%d' % k) + fl.wr(w, 'x')
        if n == 1:
            st = fl.rd('x', w) + '*:1 ptr%d = %s; ' % (k, 'x' if fl.z == 1 else 'x:1')
        else:
            st = fl.rd('x', w) + 'local v:%d = nib_unpack(x); *:%d ptr%d = v; ' % (n, n, k)
    emit('^w%da^"="^dat%d "%s"' % (k, k, f), pre[0] + ' & ' + decl + ' & dat%d' % k + pre[2], ld)
    emit('^dat%d^"="^w%da "%s"' % (k, k, f), pre[1] + ' & ' + decl + ' & dat%d' % k + pre[2], st)
mem('A', ('n0=1; n1=4; hi2=0 & ld2=1', 'n0=1; n1=4; hi2=0 & ld2=0', ''), 2)
mem('B', ('n0=1; n1=4; hi2=1 & ld2=1', 'n0=1; n1=4; hi2=1 & ld2=0', ''), 2)
for f in CODE:
    mem(f, ('n0=1; n1=5; hi2=0 & ld2=1', 'n0=1; n1=5; hi2=0 & ld2=0', '; n3=%d' % CODE[f]), 2)

def put_low(r, n, v, z):
    """write the n low nibbles of register r from v (size z)"""
    if n < 5:
        m = (1 << (4 * n)) - 1
        vv = {4: v, 8: v + ':4'}.get(z) or 'zext(%s)' % v
        return '%sa = (%sa & 0x%x) | %s; ' % (r, r, 0xfffff ^ m, vv)
    if n == 5: return '%sa = %s; ' % (r, v if z == 4 else v + ':4')
    if n < 15:
        m = (1 << (4 * (n - 5))) - 1
        return '%sa = %s:4 & 0xfffff; %sh = (%sh & 0x%x) | (%s >> 20); ' % (r, v, r, r, 0xffffffffff ^ m, v)
    if n == 15: return '%sa = %s:4 & 0xfffff; %sh = %s >> 20; ' % (r, v, r, v)
    return 'put_w(%sa, %sh, %ss, %s); ' % (r, r, r, v)
def sz(n): return 1 if n <= 2 else 4 if n <= 5 else 8
for n in range(1, 17):
    z = sz(n)
    if n == 1:
        ld = 'local v:1 = *:1 ptr2; local x:1 = v & 0xf; '
    else:
        ld = 'local v:%d = *:%d ptr2; local x:%d = nib_pack(v); ' % (n, n, z)
    parts = 'w2a' + (' & w2h' if n > 5 else '') + (' & w2s' if n == 16 else '')
    emit('^w2a^"="^dat2 "%d"' % n, 'n0=1; n1=5; hi2=1 & ld2=1 & %s & ptr2 & dat2; n3=%d' % (parts, n - 1), ld + put_low('w2', n, 'x', z))
    if n <= 5:
        rd = 'local x:4 = w2a%s; ' % ('' if n == 5 else ' & 0x%x' % ((1 << 4 * n) - 1))
    elif n <= 15:
        rd = 'local x:8 = zext(w2a) | (w2h << 20); ' + ('x = x & 0x%x; ' % ((1 << 4 * n) - 1) if n < 15 else '')
    else:
        rd = 'local x:8 = zext(w2a) | (w2h << 20) | (zext(w2s) << 60); '
    st = '*:1 ptr2 = x:1; ' if n == 1 else 'local v:%d = nib_unpack(x); *:%d ptr2 = v; ' % (n, n)
    emit('^dat2^"="^w2a "%d"' % n, 'n0=1; n1=5; hi2=1 & ld2=0 & %s & ptr2 & dat2; n3=%d' % (parts, n - 1), rd + st)

p('#---------------------------------------------------------------- 3n, 8082n: load constant at P')
# immediates: im<n> uses tokens i0..i15
for n in range(1, 17):
    toks = '; '.join('i%d' % i for i in range(n))
    expr = ' | '.join(('(i%d << %d)' % (i, 4 * i) if i else 'i0 + 0') for i in range(n))
    z = 4 if n <= 5 else 8
    p('im%d: "#"^val is %s [ val = %s; ] { export *[const]:%d val; }' % (n, toks, expr, z))
for n in range(1, 17):
    z = 4 if n <= 5 else 8
    mask = (1 << (4 * n)) - 1
    for R, pre in (('C', 'n0=3; n1=%d' % (n - 1)), ('A', 'n0=8; n1=0; n2=8; n3=2; n4=%d' % (n - 1))):
        nm = '"L%s(%d)"' % (R, n) if n < 9 else '"L%sHEX"' % R
        regs = {'a': R, 'h': R + '_hi', 's': R + '_s'}
        body = 'local v:%d = im%d; ' % (z, n)
        body += 'lc_at_p(%(a)s, %(h)s, %(s)s, ' % regs + ('v' if z == 8 else 'zext(v)') + ', 0x%x:8);' % mask
        emit('%s im%d' % (nm, n), '%s; im%d' % (pre, n), body)

p('#---------------------------------------------------------------- 80C 80D 80F: P <-> nibble n of C')
for n in range(16):
    if n < 5:
        rd = 'local t:4 = (C >> %d) & 0xf; local x:1 = t:1; ' % (4 * n)
        wr = 'C = (C & 0x%x) | (zext(P) << %d); ' % (0xfffff ^ (15 << 4 * n), 4 * n)
    elif n < 15:
        s = 4 * (n - 5)
        rd = 'local t:8 = (C_hi >> %d) & 0xf; local x:1 = t:1; ' % s
        wr = 'C_hi = (C_hi & 0x%x) | (zext(P) << %d); ' % (0xffffffffff ^ (15 << s), s)
    else:
        rd, wr = 'local x:1 = C_s; ', 'C_s = P; '
    emit('"C=P" "%d"' % n, 'n0=8; n1=0; n2=12; n3=%d' % n, wr)
    emit('"P=C" "%d"' % n, 'n0=8; n1=0; n2=13; n3=%d' % n, rd + 'P = x; ')
    emit('"CPEX" "%d"' % n, 'n0=8; n1=0; n2=15; n3=%d' % n, rd + wr + 'P = x; ')
print('\n'.join(OUT))
