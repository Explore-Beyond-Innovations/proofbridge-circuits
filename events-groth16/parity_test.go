package events

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	gbls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/witness"
)

// The shared parity file, in the monorepo layout (contracts beside proof_circuits); PB_PARITY overrides.
func parityPath() string {
	if p := os.Getenv("PB_PARITY"); p != "" {
		return p
	}
	return "../../contracts/test-vectors/groth16/parity.json"
}

func unhex(t *testing.T, h string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil {
		t.Fatalf("bad hex %q: %v", h, err)
	}
	return b
}

func el(t *testing.T, h string) fr.Element {
	t.Helper()
	var e fr.Element
	if err := e.SetBytesCanonical(unhex(t, h)); err != nil {
		t.Fatalf("%s is not canonical: %v", h, err)
	}
	return e
}

func hexOf(e fr.Element) string { b := e.Bytes(); return "0x" + hex.EncodeToString(b[:]) }

// TestParityFile checks the shared parity file against this package: the development VK, every proof, the
// Poseidon2 vectors, the leaves, the append roots and checkpoints, the nullifiers and the canonicality rows.
func TestParityFile(t *testing.T) {
	raw, err := os.ReadFile(parityPath())
	if os.IsNotExist(err) && os.Getenv("PB_PARITY_REQUIRED") != "" {
		t.Fatalf("no parity file at %s and PB_PARITY_REQUIRED is set", parityPath())
	}
	if os.IsNotExist(err) {
		t.Skipf("no parity file at %s (set PB_PARITY to run outside the monorepo)", parityPath())
	}
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		VkSoroban struct {
			Alpha string   `json:"alpha"`
			Beta  string   `json:"beta"`
			Gamma string   `json:"gamma"`
			Delta string   `json:"delta"`
			IC    []string `json:"ic"`
		} `json:"vk_soroban"`
		Proofs []struct {
			Name   string   `json:"name"`
			Proof  string   `json:"proof"`
			Public []string `json:"public_inputs"`
		} `json:"proofs"`
		Poseidon2 []struct {
			Inputs []string `json:"inputs"`
			Out    string   `json:"out"`
		} `json:"poseidon2_vectors"`
		LeafVectors []struct {
			OrderHash string            `json:"orderHash"`
			Leaves    map[string]string `json:"leaves"`
		} `json:"leafVectors"`
		AppendRoots []struct {
			OrderHash string `json:"orderHash"`
			Side      uint64 `json:"side"`
			Leaf      string `json:"leaf"`
			Root      string `json:"root"`
		} `json:"appendRoots"`
		Checkpoints []struct {
			Width uint64 `json:"width"`
			Root  string `json:"root"`
		} `json:"appendCheckpoints"`
		Nullifiers []struct {
			OrderHash string `json:"orderHash"`
			Secret    string `json:"secret"`
			D0        string `json:"domain0"`
			D1        string `json:"domain1"`
		} `json:"nullifiers"`
		Canonicality []struct {
			Name      string `json:"name"`
			Value     string `json:"value"`
			Canonical bool   `json:"canonical"`
		} `json:"canonicality"`
		Meta struct {
			Domains map[string]uint64 `json:"domains"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}

	// The VK is this package's development key.
	_, _, vk, err := DevKeys()
	if err != nil {
		t.Fatal(err)
	}
	gvk := vk.(*gbls.VerifyingKey)
	alpha, beta, gamma, delta := gvk.G1.Alpha.RawBytes(), gvk.G2.Beta.RawBytes(), gvk.G2.Gamma.RawBytes(), gvk.G2.Delta.RawBytes()
	want := map[string][2]string{
		"alpha": {hex.EncodeToString(alpha[:]), f.VkSoroban.Alpha},
		"beta":  {hex.EncodeToString(beta[:]), f.VkSoroban.Beta},
		"gamma": {hex.EncodeToString(gamma[:]), f.VkSoroban.Gamma},
		"delta": {hex.EncodeToString(delta[:]), f.VkSoroban.Delta},
	}
	if len(f.VkSoroban.IC) != len(gvk.G1.K) {
		t.Fatalf("the file's VK has %d IC points, the development key %d: regenerate it with cmd/fixtures", len(f.VkSoroban.IC), len(gvk.G1.K))
	}
	for i, k := range gvk.G1.K {
		b := k.RawBytes()
		want["ic["+strconv.Itoa(i)+"]"] = [2]string{hex.EncodeToString(b[:]), f.VkSoroban.IC[i]}
	}
	for name, v := range want {
		if v[0] != v[1] {
			t.Fatalf("the file's VK %s is not the development key's: regenerate it with cmd/fixtures", name)
		}
	}

	// Every proof verifies under it.
	if len(f.Proofs) < 3 {
		t.Fatalf("only %d proofs", len(f.Proofs))
	}
	for _, p := range f.Proofs {
		// Ar || Bs || Krs, uncompressed (the bytes both chains take)
		b := unhex(t, p.Proof)
		var proof gbls.Proof
		_, e1 := proof.Ar.SetBytes(b[0:96])
		_, e2 := proof.Bs.SetBytes(b[96:288])
		_, e3 := proof.Krs.SetBytes(b[288:384])
		if len(b) != 384 || e1 != nil || e2 != nil || e3 != nil {
			t.Fatalf("%s: proof bytes do not decode", p.Name)
		}
		w, err := witness.New(ecc.BLS12_381.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		vals := make(chan any, len(p.Public))
		for _, h := range p.Public {
			vals <- el(t, h)
		}
		close(vals)
		if err := w.Fill(len(p.Public), 0, vals); err != nil {
			t.Fatal(err)
		}
		if err := groth16.Verify(&proof, vk, w); err != nil {
			t.Fatalf("%s: does not verify: %v", p.Name, err)
		}
	}

	for _, v := range f.Poseidon2 {
		var xs []fr.Element
		for _, h := range v.Inputs {
			xs = append(xs, el(t, h))
		}
		if got := Hash(xs...); hexOf(got) != "0x"+strings.TrimPrefix(v.Out, "0x") {
			t.Fatalf("poseidon2(%v) = %s, file has %s", v.Inputs, hexOf(got), v.Out)
		}
	}

	for _, lv := range f.LeafVectors {
		var oh fr.Element
		oh.SetBytes(unhex(t, lv.OrderHash))
		for name, want := range lv.Leaves {
			if got := hexOf(Hash(oh, fr.NewElement(f.Meta.Domains[name]))); got != want {
				t.Fatalf("leaf %s/%s = %s, file has %s", lv.OrderHash, name, got, want)
			}
		}
	}

	// The append roots and the checkpoints, replayed on this package's MMR.
	tree := NewMMR(DomainTag())
	for i, r := range f.AppendRoots {
		var oh fr.Element
		oh.SetBytes(unhex(t, r.OrderHash))
		leaf := Hash(oh, fr.NewElement(r.Side))
		if hexOf(leaf) != r.Leaf {
			t.Fatalf("append %d: leaf differs", i)
		}
		tree.Append(leaf)
		if hexOf(tree.Root()) != r.Root {
			t.Fatalf("append %d: root differs", i)
		}
	}
	marks := map[uint64]string{}
	for _, c := range f.Checkpoints {
		marks[c.Width] = c.Root
	}
	for k := uint64(len(f.AppendRoots)); k < 1100; k++ {
		tree.Append(Hash(KeccakModR([]byte("order-"+big.NewInt(int64(k)).String())), fr.NewElement(k%6)))
		if want, ok := marks[k+1]; ok && hexOf(tree.Root()) != want {
			t.Fatalf("checkpoint %d: root differs", k+1)
		}
	}

	if len(f.Nullifiers) == 0 {
		t.Fatal("no nullifier rows")
	}
	for _, n := range f.Nullifiers {
		var oh fr.Element
		oh.SetBytes(unhex(t, n.OrderHash))
		s := el(t, n.Secret)
		if hexOf(Nullifier(s, oh, 0)) != n.D0 || hexOf(Nullifier(s, oh, 1)) != n.D1 {
			t.Fatalf("nullifiers for %s differ", n.OrderHash)
		}
	}

	r := fr.Modulus()
	for _, c := range f.Canonicality {
		if below := new(big.Int).SetBytes(unhex(t, c.Value)).Cmp(r) < 0; below != c.Canonical {
			t.Fatalf("canonicality row %s disagrees with r", c.Name)
		}
	}
}
