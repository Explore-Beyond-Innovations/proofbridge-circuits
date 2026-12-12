#!/usr/bin/env bash
# Removes one circuit check at a time in a scratch copy and runs the tests; a surviving mutant means no test covers it.
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

mutants=(
  "root|api.AssertIsEqual(root, c.TargetRoot)|_ = root"
  "climbed peak|api.AssertIsEqual(node, picked)|_ = picked"
  "nullifier|api.AssertIsEqual(c.NullifierHash, api.Select(is1, h1, api.Select(is0, h0, 0)))|_, _, _, _ = is1, is0, h1, h0"
  "peak count|api.AssertIsEqual(c.PeaksLen, count)|_ = count"
  "leaf domain in the leaf|value := HashVar(api, c.OrderHash, c.LeafDomain)|value := HashVar(api, c.OrderHash, 0)"
  "peak count + path height|api.AssertIsEqual(c.PeaksLen, count)|_ = count|api.AssertIsEqual(api.Add(c.PathLen, 1), chosenHt)|_ = chosenHt"
  "path height|api.AssertIsEqual(api.Add(c.PathLen, 1), chosenHt)|_ = chosenHt"
  "leaf in chosen mountain|u32(api, api.Sub(chosenIdx, c.LeafIndex)) // leaf within the chosen mountain|_ = chosenIdx"
  "leaf <= size|u32(api, api.Sub(size, c.LeafIndex))                    // leaf_index <= size|_ = size"
  "chosen < peaks_len|u32(api, api.Sub(api.Sub(c.PeaksLen, c.ChosenPeak), 1)) // chosen_peak < peaks_len|_ = 0"
  "direction boolean + arithmetic select|api.AssertIsBoolean(c.SibIsLeft[i])|_ = 0|l := api.Select(c.SibIsLeft[i], c.Siblings[i], node)|l := api.Add(node, api.Mul(c.SibIsLeft[i], api.Sub(c.Siblings[i], node)))|r := api.Select(c.SibIsLeft[i], node, c.Siblings[i])|r := api.Add(c.Siblings[i], api.Mul(c.SibIsLeft[i], api.Sub(node, c.Siblings[i])))"
  "direction boolean|api.AssertIsBoolean(c.SibIsLeft[i])|_ = 0"
  "secret canonical|api.ToBinary(c.Secret)|bits.ToBinary(api, c.Secret, bits.OmitModulusCheck())"
)

killed=0; survived=0
for m in "${mutants[@]}"; do
  IFS='|' read -r -a parts <<<"$m"
  name="${parts[0]}"
  rm -rf "$scratch/m" && cp -r "$here" "$scratch/m"
  python3 - "$scratch/m/circuit.go" "${parts[@]:1}" <<'EOF'
import sys
p, pairs = sys.argv[1], sys.argv[2:]
s = open(p).read()
for a, b in zip(pairs[0::2], pairs[1::2]):
    assert s.count(a) == 1, f"mutant anchor not found once: {a}"
    s = s.replace(a, b)
if "bits.OmitModulusCheck" in s:
    s = s.replace('import (\n', 'import (\n\t"github.com/consensys/gnark/std/math/bits"\n', 1)
open(p, "w").write(s)
EOF
  if (cd "$scratch/m" && go test -count=1 -run 'TestValid|TestFalse|TestParity|TestForged|TestNonCanonical' . >"$scratch/log" 2>&1); then
    echo "SURVIVED: $name"; survived=$((survived + 1))
  else
    echo "killed:   $name ($(grep -m1 -E 'false statement|refused|differs|FAIL|error' "$scratch/log" | sed 's/^ *//' | cut -c1-90))"
    killed=$((killed + 1))
  fi
done
echo "killed=$killed survived=$survived"
