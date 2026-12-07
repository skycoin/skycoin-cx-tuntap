#!/usr/bin/env python3
"""Makes a script of iperf3 tests for one machine out of scripts/ltests.tpl.

Usage: mktests.py <out.ps1> <target address> <what the pass is> <name>=<args> ...
In the args, @TARGET@ is the target address. The names and the args hold no
double quote, no dollar sign and no other @.
"""
import sys

if len(sys.argv) < 4:
    sys.exit(__doc__)
out, target, what = sys.argv[1:4]
lines = []
for spec in sys.argv[4:]:
    name, args = spec.split('=', 1)
    assert '"' not in spec and '$' not in spec and '@' not in spec.replace('@TARGET@', ''), spec
    # No comma after the last test: PowerShell 5.1 refuses one ("Missing
    # expression after ','").
    lines.append('    @{ name = "%s"; args = "%s" }' % (name, args))
tpl = open(sys.argv[0].rsplit('/', 1)[0] + '/../scripts/ltests.tpl', encoding='utf-8', newline='').read()
assert tpl.count('@TESTS@') == 1 and tpl.count('@TARGET@') > 1 and tpl.count('@WHAT@') == 2
text = tpl.replace('@TESTS@', ',\n'.join(lines)).replace('@TARGET@', target).replace('@WHAT@', what)
open(out, 'w', encoding='utf-8', newline='').write(text)
print('%s: %d tests' % (out, len(lines)))
