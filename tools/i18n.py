#!/usr/bin/env python3
"""Translation helper for Rattib.

  python3 tools/i18n.py pot              # write lang/rattib.pot (all source strings)
  python3 tools/i18n.py check [lang]     # list strings missing from lang/<lang>/LC_MESSAGES/rattib.po

Source strings are Arabic. They come from @tr("...") in ui/*.slint and from
tx("...") / tr!("...") in src/*.rs.
"""
import glob, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STR = r'"((?:[^"\\]|\\.)*)"'

def unescape(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == '\\' and i + 1 < len(s):
            n = s[i + 1]
            if n == 'u' and s[i + 2:i + 3] == '{':
                j = s.index('}', i)
                out.append(chr(int(s[i + 3:j], 16))); i = j + 1; continue
            out.append({'n': '\n', 't': '\t'}.get(n, n)); i += 2; continue
        out.append(c); i += 1
    return ''.join(out)

def extract():
    seen, order = {}, []
    for f in sorted(glob.glob(os.path.join(ROOT, 'ui', '*.slint'))):
        for m in re.finditer(r'@tr\(\s*' + STR, open(f, encoding='utf-8').read()):
            k = unescape(m.group(1))
            if k not in seen:
                seen[k] = os.path.relpath(f, ROOT); order.append(k)
    for f in sorted(glob.glob(os.path.join(ROOT, 'src', '**', '*.rs'), recursive=True)):
        if f.endswith('i18n.rs'):
            continue
        for m in re.finditer(r'(?<![A-Za-z0-9_])(?:tx\(|tr!\(\s*)' + STR, open(f, encoding='utf-8').read()):
            k = unescape(m.group(1))
            if k not in seen:
                seen[k] = os.path.relpath(f, ROOT); order.append(k)
        # strings in const tables, translated where they are used: marked with `// tr`
        for line in open(f, encoding='utf-8'):
            if line.rstrip().endswith('// tr'):
                for m in re.finditer(STR, line):
                    k = unescape(m.group(1))
                    if re.search('[\u0600-\u06FF]', k) and k not in seen:
                        seen[k] = os.path.relpath(f, ROOT); order.append(k)
    return order, seen

def esc(s):
    return s.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')

def read_po(path):
    d, cur_id, cur, mode = {}, None, '', None
    def q(x): return unescape(x.strip()[1:-1])
    for line in open(path, encoding='utf-8'):
        l = line.strip()
        if l.startswith('msgid '):
            if cur_id is not None: d[cur_id] = cur
            cur_id, cur, mode = q(l[6:]), '', 'id'
        elif l.startswith('msgstr '):
            cur, mode = q(l[7:]), 'str'
        elif l.startswith('"'):
            if mode == 'id': cur_id += q(l)
            elif mode == 'str': cur += q(l)
    if cur_id is not None: d[cur_id] = cur
    d.pop('', None)
    return d

def write_po(path, lang, entries):
    with open(path, 'w', encoding='utf-8') as f:
        f.write('msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n"Language: %s\\n"\n\n' % lang)
        for k, v, ref in entries:
            if ref: f.write('#: %s\n' % ref)
            f.write('msgid "%s"\nmsgstr "%s"\n\n' % (esc(k), esc(v)))

if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'check'
    order, seen = extract()
    if cmd == 'pot':
        write_po(os.path.join(ROOT, 'lang', 'rattib.pot'), '', [(k, '', seen[k]) for k in order])
        print(len(order), 'strings')
    elif cmd == 'list':
        for k in order: print(repr(k))
    else:
        lang = sys.argv[2] if len(sys.argv) > 2 else 'en'
        po = read_po(os.path.join(ROOT, 'lang', lang, 'LC_MESSAGES', 'rattib.po'))
        missing = [k for k in order if not po.get(k)]
        unused = [k for k in po if k not in seen]
        for k in missing: print('missing:', repr(k), '(' + seen[k] + ')')
        for k in unused: print('unused: ', repr(k))
        print(len(order), 'strings,', len(missing), 'missing,', len(unused), 'unused')
        sys.exit(1 if missing else 0)
