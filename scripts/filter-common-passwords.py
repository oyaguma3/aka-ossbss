#!/usr/bin/env python3
# よくあるパスワードの一覧（internal/login/commonpasswords/common12.txt）を、元の一覧から作る。
# NFKC にそろえて小文字にし、12 文字以上 128 文字以下のものだけを残し、重なりを除いて並べ替える。
#
#   python3 -I scripts/filter-common-passwords.py <元の一覧> <出力>
import sys, unicodedata
src, out = sys.argv[1], sys.argv[2]
seen, kept = set(), []
total = bad = 0
for raw in open(src, 'rb'):
    total += 1
    try:
        s = raw.decode('utf-8').rstrip('\r\n')
    except UnicodeDecodeError:
        bad += 1
        continue
    s = unicodedata.normalize('NFKC', s).lower()
    if len(s) < 12 or len(s) > 128 or any(ord(c) < 0x20 or ord(c) == 0x7f for c in s):
        continue
    if s not in seen:
        seen.add(s)
        kept.append(s)
kept.sort()
open(out, 'w', encoding='utf-8', newline='\n').write('\n'.join(kept) + '\n')
print('total', total, 'undecodable', bad, 'kept', len(kept))
