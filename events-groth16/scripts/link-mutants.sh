#!/usr/bin/env bash
# Removes one link rule at a time in a scratch copy and runs the link tests; a surviving mutant means no test covers it.
# Each row: name | tests to run | expected (killed|survives) | anchor | replacement [| anchor | replacement ...]
# "survives" rows are the control half of a pair: the rule under test is idle while another rule still stands, and
# the next row removes both to show the rule is what stops the attack once that other rule is gone.
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

ENTRY='u32(api, api.Sub(api.Sub(c.LeafIndex, oldSize), 1)) // the claimed entry came after x|_ = 0'
LARGER='api.AssertIsEqual(api.Mul(first[h], api.Sub(1, w[h])), 0) // the new width is the larger|_ = 0'
DIFFER='api.AssertIsEqual(same, 0) // the widths differ|_ = 0'
mutants=(
  "x not empty|TestLink|killed|api.AssertIsDifferent(c.PrevWidth, 0) // an x has at least one entry|_ = 0"
  "entry came after x|TestLink|killed|$ENTRY"
  "old peaks bag to x|TestLink|killed|api.AssertIsEqual(oldRoot, c.PrevRoot)|_ = oldRoot"
  "new peaks bag to z|TestLink|killed|api.AssertIsEqual(bag(api, w, c.NewPk, size), c.TargetRoot)|_ = size"
  "shared peaks are the same|TestLink|killed|api.AssertIsEqual(api.Mul(api.Mul(same, w[h]), api.Sub(c.NewPk[h], c.OldPk[h])), 0)|_ = 0"
  "first new entry climbs to the new peak|TestLink|killed|api.AssertIsEqual(api.Mul(first[h], api.Sub(node, c.NewPk[h])), 0)|_ = 0"
  "new width larger, alone (idle: the entry rule covers it)|TestLink|survives|$LARGER"
  "widths differ, alone (idle: the entry rule covers it)|TestLink|survives|$DIFFER"
  "control: entry rule gone, shorter tree still refused|TestLinkAttackShorterTree|survives|$ENTRY"
  "new width larger, with the entry rule gone|TestLinkAttackShorterTree|killed|$ENTRY|$LARGER"
  "control: entry rule gone, x = z still refused|TestLinkSameRoot|survives|$ENTRY"
  "widths differ, with the entry rule gone|TestLinkSameRoot|killed|$ENTRY|$DIFFER"
)

asexpected=0; unexpected=0
for m in "${mutants[@]}"; do
  IFS='|' read -r -a parts <<<"$m"
  name="${parts[0]}"; tests="${parts[1]}"; want="${parts[2]}"
  rm -rf "$scratch/m" && cp -r "$here" "$scratch/m"
  python3 - "$scratch/m/circuit.go" "${parts[@]:3}" <<'PY'
import sys
p, pairs = sys.argv[1], sys.argv[2:]
s = open(p).read()
for a, b in zip(pairs[0::2], pairs[1::2]):
    assert s.count(a) == 1, f"mutant anchor not found once: {a}"
    s = s.replace(a, b)
open(p, "w").write(s)
PY
  if (cd "$scratch/m" && go test -count=1 -run "$tests" . >"$scratch/log" 2>&1); then got=survives; else got=killed; fi
  why="$(grep -m1 -E 'accepted|wrong answer|honest|expected|x=|declared and not used|FAIL' "$scratch/log" | sed 's/^ *//' | cut -c1-80)"
  if [ "$got" = "$want" ]; then asexpected=$((asexpected + 1)); echo "ok   $got: $name ${why:+($why)}"
  else unexpected=$((unexpected + 1)); echo "BAD  $got (wanted $want): $name ${why:+($why)}"; fi
done
echo "as_expected=$asexpected unexpected=$unexpected"
[ "$unexpected" = 0 ]
