// Command mmr-vectors writes the MMR parity fixture on Poseidon2 / BLS12-381, in the schema of the contracts'
// t2-mmr.json (leaf vectors, forged extension, proof parity) plus roots after N appends.
//
//	go run ./cmd/mmr-vectors -orders <contracts>/test-vectors/order-hash-v2.json -out <contracts>/test-vectors/groth16/t2-mmr.json
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"golang.org/x/crypto/sha3"

	events "github.com/Explore-Beyond-Innovations/proofbridge-circuits/events-groth16"
)

var domainNames = []string{"ORDER", "AD", "CANCEL", "SETTLED", "REGISTERED", "FORFEIT"}

func hx(e fr.Element) string { b := e.Bytes(); return "0x" + hex.EncodeToString(b[:]) }

func hxs(es []fr.Element) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = hx(e)
	}
	return out
}

// orderHashMod is field_mod(orderHash): the 32-byte digest reduced mod r.
func orderHashMod(h string) fr.Element {
	b, err := hex.DecodeString(h[2:])
	if err != nil || len(b) != 32 {
		panic("bad order hash " + h)
	}
	var e fr.Element
	e.SetBytes(b)
	return e
}

func leaf(orderHash string, domain int) fr.Element {
	return events.Hash(orderHashMod(orderHash), fr.NewElement(uint64(domain)))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ordersPath := flag.String("orders", "", "contracts/test-vectors/order-hash-v2.json")
	outPath := flag.String("out", "", "output JSON")
	flag.Parse()
	raw, err := os.ReadFile(*ordersPath)
	must(err)
	var orders struct {
		Vectors []struct {
			Name     string `json:"name"`
			Expected struct {
				OrderHash string `json:"orderHash"`
			} `json:"expected"`
		} `json:"vectors"`
	}
	must(json.Unmarshal(raw, &orders))
	oh := func(i int) string { return orders.Vectors[i].Expected.OrderHash }

	// Leaf vectors: every order-hash-v2 digest at every leaf domain.
	var leafVectors []map[string]any
	for i, v := range orders.Vectors {
		leaves := map[string]string{}
		for d, name := range domainNames {
			leaves[name] = hx(leaf(oh(i), d))
		}
		leafVectors = append(leafVectors, map[string]any{"name": v.Name, "orderHash": oh(i), "leaves": leaves})
	}

	// Forged extension: four honest appends, then a CANCEL leaf for an order that never touched the chain.
	honest := []struct {
		i      int
		domain int
	}{{0, 0}, {1, 1}, {2, 3}, {3, 2}}
	t := events.NewMMR(events.DomainTag())
	var history []map[string]any
	var honestRoots []string
	for _, h := range honest {
		l := leaf(oh(h.i), h.domain)
		t.Append(l)
		root := hx(t.Root())
		honestRoots = append(honestRoots, root)
		history = append(history, map[string]any{
			"orderHash": oh(h.i), "domain": domainNames[h.domain], "leaf": hx(l), "rootAfter": root, "width": t.Width,
		})
	}
	fake := oh(len(orders.Vectors) - 1)
	forgedLeaf := leaf(fake, 2)
	fi := t.Append(forgedLeaf)
	fp := t.Prove(fi)
	forged := map[string]any{
		"orderHash": fake, "domain": "CANCEL", "leaf": hx(forgedLeaf), "elementIndex": fi, "width": t.Width,
		"root": hx(t.Root()), "peaks": hxs(fp.Peaks), "siblings": hxs(fp.Siblings),
	}

	// Proof parity: seven leaves cycling the domains; width 7 = peaks of 4, 2 and 1 leaves.
	p := events.NewMMR(events.DomainTag())
	var appended []map[string]any
	var idx []uint64
	var leaves []fr.Element
	for i := 0; i < 7; i++ {
		d := i % len(domainNames)
		l := leaf(oh(i), d)
		e := p.Append(l)
		idx = append(idx, e)
		leaves = append(leaves, l)
		appended = append(appended, map[string]any{
			"orderHash": oh(i), "domain": domainNames[d], "side": d, "leaf": hx(l), "elementIndex": e,
		})
	}
	var proofs []map[string]any
	for i, e := range idx {
		pr := p.Prove(e)
		proofs = append(proofs, map[string]any{
			"elementIndex": e, "leaf": hx(leaves[i]), "peaks": hxs(pr.Peaks), "siblings": hxs(pr.Siblings),
		})
	}

	// Roots after N appends of (keccak256("order-k"), side k % 6): the values in events-groth16.json's mmr_roots.
	a := events.NewMMR(events.DomainTag())
	var appendRoots, checkpoints []map[string]any
	marks := map[uint64]bool{}
	for _, m := range []uint64{127, 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 1100} {
		marks[m] = true
	}
	for k := uint64(0); k < 1100; k++ {
		h := sha3.NewLegacyKeccak256()
		h.Write([]byte(fmt.Sprintf("order-%d", k)))
		raw := "0x" + hex.EncodeToString(h.Sum(nil))
		l := leaf(raw, int(k%6))
		a.Append(l)
		row := map[string]any{"orderHash": raw, "side": k % 6, "width": k + 1, "leaf": hx(l), "root": hx(a.Root())}
		if k < 64 {
			appendRoots = append(appendRoots, row)
		} else if marks[k+1] {
			checkpoints = append(checkpoints, map[string]any{"width": k + 1, "root": row["root"]})
		}
	}

	// a public input is canonical iff it is below r; the escrows refuse the rest by name
	word := func(x *big.Int) string { var w [32]byte; x.FillBytes(w[:]); return "0x" + hex.EncodeToString(w[:]) }
	r := fr.Modulus()
	one := big.NewInt(1)
	small := big.NewInt(0x3039)
	maxWord := new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)
	canon := []map[string]any{
		{"name": "canonical/below-the-prime", "value": word(new(big.Int).Sub(r, one)), "canonical": true},
		{"name": "non-canonical/at-the-prime", "value": word(r), "canonical": false},
		{"name": "non-canonical/alias-of-a-small-value", "value": word(new(big.Int).Add(r, small)), "canonical": false,
			"aliasOf": word(small), "note": "reduces to the same field element as aliasOf, which is exactly the collision"},
		{"name": "non-canonical/max-word", "value": word(maxWord), "canonical": false},
		{"name": "canonical/zero", "value": word(new(big.Int)), "canonical": true},
	}
	domains := map[string]int{}
	for d, n := range domainNames {
		domains[n] = d
	}
	out := map[string]any{
		"_meta": map[string]any{
			"spec":         "MMR parity on Poseidon2 t=4 over BLS12-381 (CAP-75 constants); the schema of t2-mmr.json plus appendRoots",
			"generator":    "proof_circuits/events-groth16/cmd/mmr-vectors (gnark-crypto, the circuit's native MMR)",
			"leafEncoding": "leaf = poseidon2(orderHash mod r, domain); the tree node is poseidon2(leafIndex, leaf); root = hash_3(DOMAIN_TAG, size, fold(peaks))",
			"domains":      domains,
			"domainTag":    hx(events.DomainTag()),
			"source":       "leaf digests derive from order-hash-v2.json",
		},
		"leafVectors": leafVectors,
		"forgedExtension": map[string]any{
			"history": history, "honestRoots": honestRoots, "forged": forged,
			"assertion": "verify(forged.root, forged.width, forged.elementIndex, forged.leaf, forged.peaks, forged.siblings) MUST return true: the proof math cannot reject a forged extension; isAnchored is the defence",
		},
		"proofParity": map[string]any{
			"leaves": appended, "width": p.Width, "root": hx(p.Root()), "proofs": proofs,
			"assertion": "append every leaves[i] (orderHash, side) in order; the chain's root and width equal root/width, its proof view for proofs[j].elementIndex returns (root, width, peaks, siblings) exactly, and its verifier accepts it",
		},
		"canonicalityFields": map[string]any{
			"checked": []string{"nullifierHash"}, "validatedUpstream": []string{"targetRoot"}, "reduced": []string{"orderHash"},
		},
		"canonicalityCount": len(canon),
		"canonicality":      canon,
		"appendRoots":       appendRoots,
		// the same sequence continued to width 1,100: roots at the 2^k - 1 / 2^k / 2^k + 1 boundaries
		"appendCheckpoints": checkpoints,
	}
	j, _ := json.MarshalIndent(out, "", "  ")
	must(os.WriteFile(*outPath, append(j, '\n'), 0o644))
	fmt.Println("wrote", *outPath)
}
