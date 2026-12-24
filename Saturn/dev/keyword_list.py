#!/usr/bin/env python3
"""Builds the HP-71B keyword table Saturn/data/hp71b/hp71b_cdcc_keywords.csv from Export71Keywords.java's output.

    python3 keyword_list.py keywords.tsv [out.csv]

keywords.tsv.c (the decompiled code, written by the same script) must sit next to keywords.tsv.
"""
import csv, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, '..', 'data', 'hp71b')

# how a routine hands its result back, from HP's Volume II
EXITS = {'FNRTN1': 'returns a number to the expression evaluator', 'FNRTN2': 'returns a number to the expression evaluator',
         'FNRTN3': 'returns a number to the expression evaluator', 'FNRTN4': 'returns a number to the expression evaluator',
         'EXPR': 'goes back to the expression evaluator', 'NXTSTM': 'goes on with the next statement'}
SKIP = {'if', 'while', 'for', 'return', 'switch', 'sizeof', 'void', 'nib_pack', 'nib_unpack', 'nib_load_wp', 'nib_store_wp',
        'bcd_add', 'bcd_sub', 'CONCAT11', 'CONCAT22', 'CONCAT31', 'CONCAT13', 'CONCAT44', 'SUB41', 'SUB42', 'ZEXT14', 'SEXT14'}

def summary(c):
    if not c:
        return ''
    body = c[c.find('{'):] if '{' in c else c
    calls = []
    for m in re.finditer(r'(?<![\w.$#])([A-Za-z_$#][\w$#?.!<>=+\-*/&\'"]*?)\(', body):
        n = m.group(1)
        if n in SKIP or n.startswith(('FUN_', 'LAB_', 'func_0x', 'thunk_', 'CONCAT', 'SUB4', 'ZEXT', 'SEXT', 'CARRY')):
            continue
        calls.append(n)
    calls = list(dict.fromkeys(calls))
    out = []
    ex = [EXITS[n] for n in calls if n in EXITS]
    errs = [n for n in calls if re.search(r'ERR|^MFER', n)]
    keep = [n for n in calls if n not in EXITS and n not in errs]
    if keep:
        out.append('Calls ' + ', '.join(keep[:8]) + (' and %d more' % (len(keep) - 8) if len(keep) > 8 else '') + '.')
    if errs:
        out.append('Errors: ' + ', '.join(errs[:4]) + '.')
    if ex:
        out.append('Then ' + ex[0] + '.')
    if re.search(r'\bdo \{|while\s*\(', body):
        out.append('Has a loop.')
    if not out and re.fullmatch(r'\{\s*return;\s*\}\s*', body):
        out.append('Empty: does nothing.')
    return ' '.join(out)

def main():
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else os.path.join(DATA, 'hp71b_cdcc_keywords.csv')
    rows = list(csv.DictReader(open(src, encoding='utf-8'), delimiter='\t', quoting=csv.QUOTE_NONE))
    code, cur = {}, None
    for line in open(src + '.c', encoding='utf-8'):
        if line.startswith('//---- '):
            cur = line[7:].strip(); code[cur] = []
        elif cur:
            code[cur].append(line)
    code = {k: ''.join(v) for k, v in code.items()}
    desc = {r['keyword']: r['description'] for r in csv.DictReader(open(os.path.join(DATA, 'hp71b_keywords.tsv'), encoding='utf-8'),
                                                                     delimiter='\t', quoting=csv.QUOTE_NONE)}
    out = []
    for r in rows:
        cls = r['class']
        kind = 'function' if cls == 'F' else 'internal or secondary token' if cls == '0' else 'statement'
        out.append({
            'table': r['table'], 'token': r['token'], 'keyword': r['keyword'], 'kind': kind, 'class': cls,
            'entry': r['entry'], 'execute': r['execute'], 'execute_name': r['execute_name'],
            'parse': r['parse'], 'parse_name': r['parse_name'], 'decompile': r['decompile'], 'decompile_name': r['decompile_name'],
            'supported': 'yes' if 'supported' in r['tags'].split() else '',
            'description': desc.get(r['keyword'], ''),
            'summary': summary(code.get(r['execute'], '')),
        })
    with open(dst, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()), lineterminator='\n')
        w.writeheader(); w.writerows(out)
    print(os.path.basename(dst), len(out), 'rows,', sum(1 for x in out if x['description']), 'described,',
          sum(1 for x in out if x['summary']), 'summarised')

if __name__ == '__main__':
    main()
