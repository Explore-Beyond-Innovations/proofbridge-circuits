package events

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	gbls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
)

// The production prover's side of the package: a JSON witness in, the 384-byte proof (D7) and the five public
// inputs out, on a proving key whose sha256 the caller pins.

// ErrKeyPin is returned when a key file does not hash to the caller's pin.
var ErrKeyPin = errors.New("key pin mismatch")

// WitnessJSON is the witness the relayer sends: the circuit's public inputs plus proofbridge-mmr's leanInputs.
// Field values are 0x-hex or decimal strings below r; arrays hold at most 32 entries (zero-padded here).
type WitnessJSON struct {
	NullifierHash string   `json:"nullifier_hash"`
	OrderHash     string   `json:"order_hash"`
	TargetRoot    string   `json:"target_root"`
	LeafDomain    string   `json:"leaf_domain"`
	Secret        string   `json:"secret"`
	LeafIndex     string   `json:"leaf_index"`
	Width         string   `json:"width"`
	PathLen       string   `json:"path_len"`
	Siblings      []string `json:"siblings"`
	SibIsLeft     []bool   `json:"sib_is_left"`
	ParentIndex   []string `json:"parent_index"`
	Peaks         []string `json:"peaks"`
	PeaksLen      string   `json:"peaks_len"`
	ChosenPeak    string   `json:"chosen_peak"`

	// The link (all by height, 0 = one leaf, at most 31 entries, zero where the width has no peak or the climb no node).
	PrevRoot     string   `json:"prev_root"`
	PrevWidth    string   `json:"prev_width"`
	LinkOldPeaks []string `json:"link_old_peaks"`
	LinkNewPeaks []string `json:"link_new_peaks"`
	LinkFirstNew string   `json:"link_first_new"`
	LinkNewRight []string `json:"link_new_right"`
}

// ProofJSON is the prover's answer.
type ProofJSON struct {
	Proof        string   `json:"proof"`
	PublicInputs []string `json:"publicInputs"`
}

// VkJSON is vk.json: the VK as raw uncompressed points in hex (test-vectors/groth16/parity.json's vk_soroban).
type VkJSON struct {
	Alpha string   `json:"alpha"`
	Beta  string   `json:"beta"`
	Gamma string   `json:"gamma"`
	Delta string   `json:"delta"`
	IC    []string `json:"ic"`
}

// Keys is a loaded proving key, the VK it must verify under, and the compiled circuit.
type Keys struct {
	ccs constraint.ConstraintSystem
	pk  groth16.ProvingKey
	vk  *gbls.VerifyingKey
}

func parseField(name, s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("%s is missing", name)
	}
	v, ok := new(big.Int), false
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, ok = v.SetString(s[2:], 16)
	} else {
		v, ok = v.SetString(s, 10)
	}
	if !ok || v.Sign() < 0 {
		return nil, fmt.Errorf("%s is not a number", name)
	}
	if v.Cmp(fr.Modulus()) >= 0 {
		return nil, fmt.Errorf("%s is not below r", name)
	}
	return v, nil
}

func parseU32(name, s string) (uint64, error) {
	v, err := parseField(name, s)
	if err != nil {
		return 0, err
	}
	if !v.IsUint64() || v.Uint64() >= 1<<32 {
		return 0, fmt.Errorf("%s does not fit 32 bits", name)
	}
	return v.Uint64(), nil
}

// Assignment turns a witness into the circuit assignment and its five public inputs.
func (w *WitnessJSON) Assignment() (*Circuit, [NPublic]fr.Element, error) {
	var pub [NPublic]fr.Element
	c := &Circuit{}
	fields := []struct {
		name string
		s    string
		dst  *frontend.Variable
		pub  int
	}{
		{"nullifier_hash", w.NullifierHash, &c.NullifierHash, 0},
		{"order_hash", w.OrderHash, &c.OrderHash, 1},
		{"target_root", w.TargetRoot, &c.TargetRoot, 2},
		{"leaf_domain", w.LeafDomain, &c.LeafDomain, 3},
		{"prev_root", w.PrevRoot, &c.PrevRoot, 4},
		{"secret", w.Secret, &c.Secret, -1},
		{"link_first_new", w.LinkFirstNew, &c.FirstNew, -1},
	}
	for _, f := range fields {
		v, err := parseField(f.name, f.s)
		if err != nil {
			return nil, pub, err
		}
		*f.dst = v
		if f.pub >= 0 {
			pub[f.pub].SetBigInt(v)
		}
	}
	u32s := []struct {
		name string
		s    string
		dst  *frontend.Variable
	}{
		{"leaf_index", w.LeafIndex, &c.LeafIndex}, {"width", w.Width, &c.Width}, {"path_len", w.PathLen, &c.PathLen},
		{"peaks_len", w.PeaksLen, &c.PeaksLen}, {"chosen_peak", w.ChosenPeak, &c.ChosenPeak},
		{"prev_width", w.PrevWidth, &c.PrevWidth},
	}
	for _, f := range u32s {
		v, err := parseU32(f.name, f.s)
		if err != nil {
			return nil, pub, err
		}
		*f.dst = v
	}
	if len(w.Siblings) > D || len(w.SibIsLeft) > D || len(w.ParentIndex) > D || len(w.Peaks) > P {
		return nil, pub, fmt.Errorf("an array is longer than 32")
	}
	for i := 0; i < D; i++ {
		c.Siblings[i], c.SibIsLeft[i], c.ParentIdx[i] = 0, 0, 0
		if i < len(w.Siblings) {
			v, err := parseField(fmt.Sprintf("siblings[%d]", i), w.Siblings[i])
			if err != nil {
				return nil, pub, err
			}
			c.Siblings[i] = v
		}
		if i < len(w.SibIsLeft) && w.SibIsLeft[i] {
			c.SibIsLeft[i] = 1
		}
		if i < len(w.ParentIndex) {
			v, err := parseU32(fmt.Sprintf("parent_index[%d]", i), w.ParentIndex[i])
			if err != nil {
				return nil, pub, err
			}
			c.ParentIdx[i] = v
		}
	}
	for j := 0; j < P; j++ {
		c.Peaks[j] = 0
		if j < len(w.Peaks) {
			v, err := parseField(fmt.Sprintf("peaks[%d]", j), w.Peaks[j])
			if err != nil {
				return nil, pub, err
			}
			c.Peaks[j] = v
		}
	}
	if len(w.LinkOldPeaks) > H || len(w.LinkNewPeaks) > H || len(w.LinkNewRight) > H {
		return nil, pub, fmt.Errorf("a link array is longer than 31")
	}
	for _, l := range []struct {
		name string
		src  []string
		dst  *[H]frontend.Variable
	}{{"link_old_peaks", w.LinkOldPeaks, &c.OldPk}, {"link_new_peaks", w.LinkNewPeaks, &c.NewPk}, {"link_new_right", w.LinkNewRight, &c.NewRight}} {
		for h := 0; h < H; h++ {
			l.dst[h] = 0
			if h < len(l.src) {
				v, err := parseField(fmt.Sprintf("%s[%d]", l.name, h), l.src[h])
				if err != nil {
					return nil, pub, err
				}
				l.dst[h] = v
			}
		}
	}
	return c, pub, nil
}

func readPinned(path, pin string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	want := strings.ToLower(strings.TrimPrefix(pin, "0x"))
	if hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("%w: %s hashes to 0x%x, pinned 0x%s", ErrKeyPin, path, sum, want)
	}
	return b, nil
}

func rawPoint(name, h string, n int) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil || len(b) != n {
		return nil, fmt.Errorf("vk %s is not a %d-byte hex point", name, n)
	}
	return b, nil
}

// ParseVkJSON reads vk.json into a gnark VK (points are checked on the curve and in the subgroup).
func ParseVkJSON(raw []byte) (*gbls.VerifyingKey, error) {
	var j VkJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("vk.json: %v", err)
	}
	if len(j.IC) != NPublic+1 {
		return nil, fmt.Errorf("vk.json: want %d IC points (%d public inputs), got %d", NPublic+1, NPublic, len(j.IC))
	}
	vk := &gbls.VerifyingKey{}
	g1 := func(name, h string, dst *bls.G1Affine) error {
		b, err := rawPoint(name, h, bls.SizeOfG1AffineUncompressed)
		if err != nil {
			return err
		}
		if _, err := dst.SetBytes(b); err != nil {
			return fmt.Errorf("vk %s: %v", name, err)
		}
		return nil
	}
	g2 := func(name, h string, dst *bls.G2Affine) error {
		b, err := rawPoint(name, h, bls.SizeOfG2AffineUncompressed)
		if err != nil {
			return err
		}
		if _, err := dst.SetBytes(b); err != nil {
			return fmt.Errorf("vk %s: %v", name, err)
		}
		return nil
	}
	if err := g1("alpha", j.Alpha, &vk.G1.Alpha); err != nil {
		return nil, err
	}
	for name, p := range map[string]struct {
		h   string
		dst *bls.G2Affine
	}{"beta": {j.Beta, &vk.G2.Beta}, "gamma": {j.Gamma, &vk.G2.Gamma}, "delta": {j.Delta, &vk.G2.Delta}} {
		if err := g2(name, p.h, p.dst); err != nil {
			return nil, err
		}
	}
	vk.G1.K = make([]bls.G1Affine, len(j.IC))
	for i, h := range j.IC {
		if err := g1(fmt.Sprintf("ic[%d]", i), h, &vk.G1.K[i]); err != nil {
			return nil, err
		}
	}
	if err := vk.Precompute(); err != nil {
		return nil, err
	}
	return vk, nil
}

// VkJSONOf writes a gnark VK as vk.json.
func VkJSONOf(vk *gbls.VerifyingKey) VkJSON {
	g1 := func(p bls.G1Affine) string { b := p.RawBytes(); return hex.EncodeToString(b[:]) }
	g2 := func(p bls.G2Affine) string { b := p.RawBytes(); return hex.EncodeToString(b[:]) }
	j := VkJSON{Alpha: g1(vk.G1.Alpha), Beta: g2(vk.G2.Beta), Gamma: g2(vk.G2.Gamma), Delta: g2(vk.G2.Delta)}
	for _, k := range vk.G1.K {
		j.IC = append(j.IC, g1(k))
	}
	return j
}

// LoadKeys reads the proving key (refused unless it hashes to pkPin) and vk.json, and compiles the circuit.
func LoadKeys(pkPath, pkPin, vkPath string) (*Keys, error) {
	if pkPin == "" {
		return nil, fmt.Errorf("%w: no proving-key pin given", ErrKeyPin)
	}
	pkBytes, err := readPinned(pkPath, pkPin)
	if err != nil {
		return nil, err
	}
	vkRaw, err := os.ReadFile(vkPath)
	if err != nil {
		return nil, err
	}
	vk, err := ParseVkJSON(vkRaw)
	if err != nil {
		return nil, err
	}
	pk := groth16.NewProvingKey(ecc.BLS12_381)
	// the bytes are pinned by hash, so the unchecked (fast) read is safe
	if _, err := pk.UnsafeReadFrom(bytes.NewReader(pkBytes)); err != nil {
		return nil, fmt.Errorf("proving key: %v", err)
	}
	ccs, err := Compile()
	if err != nil {
		return nil, err
	}
	return &Keys{ccs: ccs, pk: pk, vk: vk}, nil
}

// ProveJSON proves a witness and checks the proof under the VK before returning it.
func (k *Keys) ProveJSON(w *WitnessJSON) (*ProofJSON, error) {
	setupMu.RLock()
	defer setupMu.RUnlock()
	if rand.Reader != systemRand {
		return nil, errors.New("crypto/rand.Reader is not the system source; refusing to prove")
	}
	a, pub, err := w.Assignment()
	if err != nil {
		return nil, err
	}
	wit, err := frontend.NewWitness(a, ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, err
	}
	proof, err := groth16.Prove(k.ccs, k.pk, wit)
	if err != nil {
		return nil, fmt.Errorf("the witness does not satisfy the circuit: %v", err)
	}
	pw, err := wit.Public()
	if err != nil {
		return nil, err
	}
	if err := groth16.Verify(proof, k.vk, pw); err != nil {
		return nil, fmt.Errorf("the proof does not verify under the VK file (proving key and VK differ): %v", err)
	}
	out := &ProofJSON{Proof: "0x" + hex.EncodeToString(proof.(*gbls.Proof).MarshalSolidity())}
	for _, e := range pub {
		b := e.Bytes()
		out.PublicInputs = append(out.PublicInputs, "0x"+hex.EncodeToString(b[:]))
	}
	return out, nil
}

// WitnessOf renders a statement as the JSON witness: numbers as decimal strings, field values as 0x-hex.
func WitnessOf(s Statement) *WitnessJSON {
	h := func(e fr.Element) string { b := e.Bytes(); return "0x" + hex.EncodeToString(b[:]) }
	p := s.Proof
	w := &WitnessJSON{
		NullifierHash: h(s.NullifierHash), OrderHash: h(s.OrderHash), TargetRoot: h(s.TargetRoot),
		LeafDomain: fmt.Sprint(s.LeafDomain), Secret: h(s.Secret), LeafIndex: fmt.Sprint(p.LeafIndex),
		Width: fmt.Sprint(p.Width), PathLen: fmt.Sprint(len(p.Siblings)), PeaksLen: fmt.Sprint(len(p.Peaks)),
		ChosenPeak: fmt.Sprint(p.ChosenPeak),
		PrevRoot:   h(s.PrevRoot), PrevWidth: fmt.Sprint(s.Link.PrevWidth), LinkFirstNew: h(s.Link.FirstNew),
	}
	for i := range p.Siblings {
		w.Siblings, w.ParentIndex, w.SibIsLeft = append(w.Siblings, h(p.Siblings[i])), append(w.ParentIndex, fmt.Sprint(p.ParentIdx[i])), append(w.SibIsLeft, p.SibIsLeft[i])
	}
	for _, pk := range p.Peaks {
		w.Peaks = append(w.Peaks, h(pk))
	}
	for i := 0; i < H; i++ {
		w.LinkOldPeaks = append(w.LinkOldPeaks, h(s.Link.OldPk[i]))
		w.LinkNewPeaks = append(w.LinkNewPeaks, h(s.Link.NewPk[i]))
		w.LinkNewRight = append(w.LinkNewRight, h(s.Link.R[i]))
	}
	return w
}

// CheckWitness is a SETTLED event claim on a two-leaf tree, linked from the one-leaf root (the smallest claim the
// link admits: x holds an entry, the claimed entry came after it): what `prover check` proves at boot.
func CheckWitness() *WitnessJSON {
	oh := KeccakModR([]byte("proofbridge prover check"))
	m := NewMMR(DomainTag())
	m.Append(Hash(oh, frU64(0)))
	li := m.Append(Hash(oh, frU64(3)))
	return WitnessOf(Statement{
		OrderHash: oh, TargetRoot: m.Root(), LeafDomain: 3, Proof: m.Prove(li), PrevRoot: m.RootAt(1), Link: m.Link(1),
	})
}

// WriteDevKeys writes the development proving key (raw) and vk.json; insecure until the ceremony.
func WriteDevKeys(pkOut, vkOut io.Writer) error {
	ccs, err := Compile()
	if err != nil {
		return err
	}
	pk, vk, err := DevSetup(ccs, DevSeed)
	if err != nil {
		return err
	}
	if _, err := pk.WriteRawTo(pkOut); err != nil {
		return err
	}
	j, err := json.Marshal(VkJSONOf(vk.(*gbls.VerifyingKey)))
	if err != nil {
		return err
	}
	_, err = vkOut.Write(j)
	return err
}
