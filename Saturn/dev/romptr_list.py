#!/usr/bin/env python3
"""Builds the HP48GX ROM pointer tables in Saturn/data/romptr from ExportRomptrs.java's output.

    python3 romptr_list.py romptrs.tsv [outdir]

romptrs.tsv.c (the decompiled code, written by the same script) must sit next to romptrs.tsv.
Writes hp48gx_r_romptrs.csv (names and entry points) and hp48gx_r_romptrs_described.csv
(the same, with a description and a summary of each entry).
"""
import csv, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, '..', 'data', 'romptr')

# HP48 characters 128-159 that occur in names
HPCH = {0x80: '∡', 0x81: 'x̄', 0x82: '∇', 0x83: '√', 0x84: '∫', 0x85: 'Σ', 0x86: '▶', 0x87: 'π', 0x88: '∂',
        0x89: '≤', 0x8A: '≥', 0x8B: '≠', 0x8C: 'α', 0x8D: '→', 0x8E: '←', 0x8F: '↓', 0x90: '↑', 0x91: 'γ',
        0x92: 'δ', 0x93: 'ε', 0x94: 'η', 0x95: 'θ', 0x96: 'λ', 0x97: 'ρ', 0x98: 'σ', 0x99: 'τ', 0x9A: 'ω',
        0x9B: 'Δ', 0x9C: 'Π', 0x9D: 'Ω', 0x9E: '■', 0x9F: '∞'}
def hp(s):
    return re.sub(r'\\x?([89][0-9A-F])', lambda m: HPCH.get(int(m.group(1), 16), m.group(0)), s)

KIND = {'DOCOL': 'secondary', 'DOCODE': 'code object', 'primitive': 'primitive', 'DOLIST': 'list',
        'DOARRY': 'array', 'DOLNKARRY': 'linked array', 'DOLAM': 'local name', 'DOIDNT': 'global name',
        'DOGROB': 'graphic', 'DOCHAR': 'character', 'DOCSTR': 'string', 'DOHSTR': 'hex string',
        'DOREAL': 'real', 'DOBINT': 'binary integer', 'DOEXT': 'unit', 'DOROMP': 'ROM pointer', 'DOSYMB': 'algebraic'}

# argument type codes of CKn&Dispatch tables
TYPES = {'0': 'any', '1': 'real', '2': 'complex', '3': 'string', '4': 'array', '5': 'list', '6': 'global name',
         '7': 'local name', '8': 'program', '9': 'algebraic', 'A': 'symbolic', 'B': 'binary integer',
         'C': 'graphic', 'D': 'tagged', 'E': 'unit', 'F': 'ROM pointer'}
def types(v, n):
    h = '%X' % v
    if 'F' in h[:-1] or len(h) > max(n, 1):      # extended (two-digit) codes: show them as they are
        return '#' + h
    h = h.rjust(max(n, 1), '0')
    return ', '.join(TYPES[c] for c in h)

# words that say little about what a routine does
STACK = set('''DUP DROP SWAP OVER ROT UNROT ROLL ROLLDOWN PICK 2DUP 2DROP 3DROP 4DROP 5DROP DROPDUP DUPDUP SWAPDROP
DROPSWAP DUPROT DUPUNROT SWAPOVER ROTSWAP ROTDROP ROTOVER UNROTDROP 3UNROLL 4UNROLL 4ROLL 5ROLL 3PICK 4PICK
5PICK 6PICK 2OVER OVERSWAP OVERDUP SWAPROT DUP4UNROLL NDROP NDUPN UNROTSWAP UNROTOVER SWAPDUP ROTDUP DROPROT
DROPOVER 3PICK3PICK 2SWAP DUP3PICK 4UNROLL3DROP ONEDUP ZEROZERO TRUE FALSE TrueTrue FalseFalse ZEROFALSE
ONEFALSE ONESWAP SWAPONE TRUESWAP FALSESWAP DUP#0= #0= #1+ #1- #+ #- #* #/ #2+ #2- #2* #2/ #= #<> #< #> #1=
#1<> #0<> ITE IT case casedrop NOTcase NOTcasedrop #=case #=casedrop casedrpfls #=casedrpfls ?SEMI COLA
LOOP DO ONE_DO #1+_ONE_DO INDEX@ JINDEX@ ISTOP@ WHILE NOT AND OR EQ EQUAL ?CaseRomptr@ ' DOBINT DOCSTR DOREAL
DOLIST DOCOL SEMI DOLAM DOIDNT DOROMP DOHSTR DOEXT DOSYMB DOGROB DOCHAR DOARRY DOCMP args_are BINT1 BINT2
1GETLAM 2GETLAM 3GETLAM 4GETLAM 5GETLAM 1PUTLAM 2PUTLAM 3PUTLAM 4PUTLAM BIND ABND 1LAMBIND DUP1LAMBIND
NULLLAM'''.split())
CONST = re.compile(r'^(ZERO|ONE|TWO|THREE|FOUR|FIVE|SIX|SEVEN|EIGHT|NINE|TEN|ELEVEN|TWELVE|[A-Z]+TEEN|[A-Z]+TY'
                   r'(ONE|TWO|THREE|FOUR|FIVE|SIX|SEVEN|EIGHT|NINE)?|FOURTY\w*|BINT_\w+|MINUSONE|%0|%1|%2|%-1)$')
CK = re.compile(r'^(CK\d|CKN|CK\d&Dispatch|CK\d&DISPATCH\d?|CK&DISPATCH\d|CKREAL|CK\dNOLASTWD|CK\dNoBlame|'
                r'CK0ATTNABORT|CK\dATTNABORT)$')
RAISE = re.compile(r'ERR$|^ERRJMP$|^ERROR@?$|^ERROROUT$|^DOERR$|^ERRORSTO$')

def summary_of_code(c):
    """A summary of one decompiled routine: arguments, type dispatch, messages, errors, strings, calls."""
    if not c:
        return ''
    body = c[c.find('{'):] if '{' in c else c
    calls, seen = [], set()
    for m in re.finditer(r'(?<![\w#%$&*!?<>=+\-/^~.])([~A-Za-z0-9#%$&*!?<>=+\-/^@_.\'{}\[\]|:]+?)\((?=[^;]*\);?)', body):
        n = m.group(1).lstrip("'")
        if not n or n.startswith(('func_0x', 'FUN_', 'LAB_')):
            continue
        if n in ('if', 'while', 'for', 'return', 'switch', 'sizeof', 'void') or n.startswith('(') or n.isdigit():
            continue
        calls.append(n)
    out = []
    ck = next((n for n in calls if CK.match(n)), None)
    if ck:
        k = re.search(r'\d', ck)
        if ck == 'CKN':
            out.append('Takes a counted number of arguments.')
        elif ck == 'CKREAL':
            out.append('Checks for a real argument.')
        elif k:
            n = int(k.group(0))
            out.append('Takes no arguments.' if n == 0 else 'Takes %d argument%s.' % (n, '' if n == 1 else 's'))
    disp = []
    for m in re.finditer(r'args_are\((0x[0-9a-f]+|\d+)\);\s*\n\s*if \(\w+ (?:!=|==) \'\\0\'\) \{\s*\n(?:\s*/\*.*?\*/\s*\n)?\s*([^\s(]+)\(', body):
        v = int(m.group(1), 0)
        nargs = int(re.search(r'\d', ck).group(0)) if ck and re.search(r'\d', ck) else 1
        disp.append('%s → %s' % (types(v, nargs), m.group(2)))
    if not disp:   # the last case of a table is written the other way round
        pass
    for m in re.finditer(r'args_are\((0x[0-9a-f]+|\d+)\);\s*\n\s*if \(\w+ == \'\\0\'\) \{\s*\n\s*return;\s*\n\s*\}\s*\n\s*([^\s(]+)\(', body):
        v = int(m.group(1), 0)
        nargs = int(re.search(r'\d', ck).group(0)) if ck and re.search(r'\d', ck) else 1
        disp.append('%s → %s' % (types(v, nargs), m.group(2)))
    if disp:
        out.append('Dispatches on the argument types: ' + '; '.join(disp[:12]) + ('; ...' if len(disp) > 12 else '') + '.')
    msgs = re.findall(r'DOBINT\((0x[0-9a-f]+)\);\s*\n\s*(?:JstGETTHEMSG|JstGetTHEMESG|GETTHEMESG|ERROR_)', body)
    if msgs:
        out.append('Messages: ' + ', '.join('#%X' % int(x, 16) for x in dict.fromkeys(msgs)) + '.')
    errs = [n for n in dict.fromkeys(calls) if RAISE.search(n)]
    if errs:
        out.append('Can raise: ' + ', '.join(errs[:4]) + '.')
    lams = list(dict.fromkeys(re.findall(r"'\(&LAM_(.+?)_[0-9A-F]{5}\);\s*\n\s*(STO|[^\s(]+)\(", body)))
    ids = list(dict.fromkeys(re.findall(r"'\(&ID_(.+?)_[0-9A-F]{5}\)", body)))
    stored = [l for l, w in lams if w in ('STO', 'STOLAM')]
    used = [l for l, w in lams if l not in stored]
    if stored:
        out.append('Stores local ' + ', '.join("'" + hp(l) for l in dict.fromkeys(stored)) + '.')
    if used:
        out.append('Uses local ' + ', '.join("'" + hp(l) for l in dict.fromkeys(used)) + '.')
    if ids:
        out.append('Uses variable ' + ', '.join(hp(i) for i in ids[:4]) + '.')
    strs = re.findall(r'/\* \$ "((?:[^"\\]|\\.){0,40})"', body)
    strs = [s for s in dict.fromkeys(strs) if s.strip()]
    if strs:
        out.append('Strings: ' + ', '.join('"%s"' % hp(s) for s in strs[:4]) + '.')
    keep = [n for n in dict.fromkeys(calls)
            if n not in STACK and not CONST.match(n) and not CK.match(n) and n not in errs and n != 'args_are']
    if stored:
        keep = [n for n in keep if n not in ('STO', 'STOLAM')]
    if disp:
        targets = {d.split(' → ')[1] for d in disp}
        keep = [n for n in keep if n not in targets]
    if len(keep) == 1 and len(calls) <= 3 and not disp and not lams:
        out.append('Runs %s.' % keep[0])
    elif keep:
        more = len(keep) - 8
        out.append(('Calls ' if not disp else 'Also calls ') + ', '.join(keep[:8]) + (' and %d more' % more if more > 0 else '') + '.')
    elif not disp and calls and not lams and not ids:
        out.append('Stack and control words only.')
    if not out and re.fullmatch(r'\{\s*return;\s*\}\s*', body):
        out.append('Empty: does nothing.')
    if re.search(r'\bdo \{|while\s*\(', body):
        out.append('Has a loop.')
    return ' '.join(out)

def object_summary(r):
    kind, eol, cont = r['prolog'], hp(r['eol']), hp(r['contents'])
    if kind in ('DOLIST', 'DOARRY', 'DOLNKARRY', 'DOCOL') and cont:
        what = {'DOLIST': 'List', 'DOARRY': 'Array', 'DOLNKARRY': 'Linked array', 'DOCOL': 'Secondary inside another routine'}[kind]
        m = re.match(r'2 elements: (?::: \S+ )?\$ "([^"]*)"', cont)
        if kind == 'DOLIST' and m:
            return 'Menu key "%s": %s' % (m.group(1), cont.split(', ', 1)[1] if ', ' in cont else cont)
        if kind == 'DOARRY':
            return ('Array of ' + cont) if 'ROM pointers' in cont else cont[0].upper() + cont[1:]
        return '%s: %s' % (what, cont)
    if kind == 'DOLAM':
        return 'Local variable %s: running it recalls the variable' % eol.replace('LAM ', '')
    if kind == 'DOIDNT':
        return 'Global name %s: running it recalls the variable' % eol.replace('ID ', '')
    if kind == 'DOGROB':
        return 'Graphic, %s' % eol.replace('GROB ', '')
    if kind == 'DOCHAR':
        return 'Character %s' % eol.replace('CHR ', '')
    if kind == 'DOCSTR':
        return 'String %s' % eol.replace('$ ', '')
    if kind == 'DOREAL':
        return 'Real number %s' % eol.replace('% ', '')
    if kind == 'DOBINT':
        return 'Binary integer %s' % eol.replace('BINT ', '')
    if kind == 'DOEXT':
        return 'Unit object %s' % eol.replace('UNIT ', '')
    if kind == 'DOROMP':
        return 'Same as %s' % eol
    if kind == 'DOHSTR':
        return 'Hex string (packed data)'
    return eol

SPELL = [('CLsigma', 'CLΣ'), ('NSigma', 'NΣ'), ('Sigma', 'Σ'), ('->', '→'), ('<=', '≤'), ('>=', '≥'), ('<>', '≠'), ('<<', '«'), ('>>', '»'),
         ('^MATCH', '↑MATCH'), ('vMATCH', '↓MATCH')]
def command_name(plate, fallback):
    """The command as the calculator spells it, from decomp48's comment such as 'R->B (XLIB 2 9)'."""
    i = plate.find('(XLIB ')
    t = plate[:i].strip() if i >= 0 else ''
    if ' | ' in t:
        t = t.rsplit(' | ', 1)[1]
    elif t.startswith('| ') or t == '|':
        t = '|'
    t = re.sub(r'\s*\([^()]*\)\s*$', '', t).strip()
    if not t:
        t = re.sub(r'^>', '→', re.sub(r'(?<=\w)>$', '→', fallback))
    if fallback.startswith('>') and t == fallback[1:]:
        t = '→' + t
    if t == 'pi':
        return 'π'
    if t == 'delta':
        return '∂'
    if t == 'integral':
        return '∫'
    t = hp(t)
    if t in ('<<', '>>', '->', '<=', '>=', '<>') or re.match(r'^[A-Z0-9%*+\-/^?!<>=|Σ.\'_#a-z]*$', t.replace('->', '').replace('Sigma', '')):
        for a, b in SPELL:
            t = t.replace(a, b)
    return t

def main():
    src = sys.argv[1]
    outdir = sys.argv[2] if len(sys.argv) > 2 else DATA
    rows = list(csv.DictReader(open(src, encoding='utf-8'), delimiter='\t', quoting=csv.QUOTE_NONE))
    code = {}
    if os.path.exists(src + '.c'):
        cur = None
        for line in open(src + '.c', encoding='utf-8'):
            if line.startswith('//---- '):
                cur = line[7:].strip(); code[cur] = []
            elif cur:
                code[cur].append(line)
        code = {k: ''.join(v) for k, v in code.items()}
    cmds = {r['name']: r['description'] for r in csv.DictReader(open(os.path.join(DATA, 'hp48_commands.tsv'), encoding='utf-8'),
                                                               delimiter='\t', quoting=csv.QUOTE_NONE)}
    libs = {r['lib']: r['description'] for r in csv.DictReader(open(os.path.join(DATA, 'hp48_libraries.tsv'), encoding='utf-8'),
                                                              delimiter='\t', quoting=csv.QUOTE_NONE)}
    plain, full = [], []
    for r in rows:
        lib, cmd = int(r['lib'], 16), int(r['cmd'], 16)
        rn = r['romptr_name']
        labels = r['labels'].split()
        fn = r['function']
        if r['prolog'] in ('DOCODE', 'primitive') or not fn:
            name = labels[0] if labels else rn.lstrip('~')
            if fn and re.fullmatch(r'L_[0-9A-F]{5}', name):     # placeholder on the object, inferred name on its code
                name = fn
        else:
            name = fn
        tags = r['tags']
        conf = re.search(r'inferred: (\w+)', tags)
        source = 'inferred (%s)' % conf.group(1) if conf and name != rn.lstrip('~') and name == fn and not name.endswith('.code') else 'decomp48'
        plate = r['plate']
        ucmd = ''
        if rn.startswith('~x'):
            ucmd = command_name(plate, rn[2:])
        other = [l for l in labels if l != name]
        code_at = r['function_at'] if r['function_at'] and r['function_at'] != r['address'] else ''
        base = {
            'romptr': 'ROMPTR %03X %03X' % (lib, cmd), 'library': r.get('library', ''), 'xlib': 'XLIB %d %d' % (lib, cmd),
            'address': r['address'], 'object': KIND.get(r['prolog'], r['prolog']), 'name': name,
            'romptr_name': rn, 'user_command': ucmd, 'name_source': source,
            'supported': 'yes' if 'supported' in tags.split() else '', 'code_at': code_at, 'other_labels': ' '.join(other)}
        plain.append(base)
        # description: the command reference, decomp48's comment, or the inference evidence
        desc, dsrc = '', ''
        if rn.startswith('~x') and rn[1:] in cmds:
            desc, dsrc = cmds[rn[1:]], 'command'
        if not desc:
            notes = [p.strip() for p in plate.split(' | ') if p.strip()]
            inf = [p for p in notes if p.startswith('inferred name')]
            d48 = [p for p in notes if not p.startswith('inferred name') and not re.search(r'\(XLIB \d+ \d+\)', p)]
            if d48:
                desc, dsrc = hp('; '.join(d48)), 'decomp48'
            elif inf:
                desc, dsrc = re.sub(r'^inferred name \(\w+\): ', '', inf[0]), 'inferred'
        if r['prolog'] in ('DOCOL', 'DOCODE', 'primitive') and r['function_at'] in code:
            summ = summary_of_code(code[r['function_at']])
        else:
            summ = object_summary(r)
        full.append(dict(base, library_about=libs.get(r['lib'], ''), description=desc, description_source=dsrc, summary=summ))
    os.makedirs(outdir, exist_ok=True)
    for fname, data in (('hp48gx_r_romptrs.csv', plain), ('hp48gx_r_romptrs_described.csv', full)):
        with open(os.path.join(outdir, fname), 'w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=list(data[0].keys()), lineterminator='\n')
            w.writeheader(); w.writerows(data)
        print(fname, len(data), 'rows')

if __name__ == '__main__':
    main()
