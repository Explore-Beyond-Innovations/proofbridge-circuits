package events

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/math/bits"
)

var (
	ccsOnce sync.Once
	ccs     constraint.ConstraintSystem
	stmts   []Statement
)

func compiled(t *testing.T) constraint.ConstraintSystem {
	ccsOnce.Do(func() {
		var err error
		ccs, err = frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &Circuit{})
		if err != nil {
			t.Fatal(err)
		}
		stmts = SampleStatements()
	})
	return ccs
}

// solves reports whether the compiled R1CS accepts the assignment.
func solves(t *testing.T, c *Circuit) bool {
	t.Helper()
	w, err := frontend.NewWitness(c, ecc.BLS12_381.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	return compiled(t).IsSolved(w) == nil
}

func hexFr(t *testing.T, h string) fr.Element {
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	var e fr.Element
	if err := e.SetBytesCanonical(b); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNoCommitments(t *testing.T) {
	c := compiled(t)
	if n := c.GetCommitments(); n != nil && len(n.CommitmentIndexes()) != 0 {
		t.Fatalf("circuit has %d commitments; the verifiers are plain Groth16", len(n.CommitmentIndexes()))
	}
	if c.GetNbPublicVariables() != NPublic+1 { // the constant one + 5 public inputs
		t.Fatalf("public variables = %d", c.GetNbPublicVariables())
	}
	t.Logf("constraints=%d", c.GetNbConstraints())
}

// The Poseidon2 vectors, domain tag and public inputs must equal the arkworks prototype's bit for bit.
func TestParityWithArkworks(t *testing.T) {
	compiled(t)
	raw, err := os.ReadFile("testdata/arkworks-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		DomainTag string `json:"domain_tag"`
		Vectors   []struct {
			Inputs []string `json:"inputs"`
			Out    string   `json:"out"`
		} `json:"poseidon2_vectors"`
		Proofs []struct {
			Name   string   `json:"name"`
			Public []string `json:"public_inputs"`
		} `json:"proofs"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	tag := DomainTag()
	if want := hexFr(t, v.DomainTag); !tag.Equal(&want) {
		t.Fatal("domain tag differs")
	}
	for i, vec := range v.Vectors {
		var in []fr.Element
		for _, x := range vec.Inputs {
			in = append(in, hexFr(t, x))
		}
		got, want := Hash(in...), hexFr(t, vec.Out)
		if !got.Equal(&want) {
			t.Fatalf("poseidon2 vector %d differs", i)
		}
	}
	// The arkworks prototype predates the link and the genesis entry: its four inputs are the first four, and its
	// root is of the same 1,000 entries with no genesis entry first. Nullifier, order hash and domain still match the
	// samples; the root is rebuilt here on that genesis-free tree.
	bare := NewMMR(DomainTag())
	for k := uint64(0); k < 1000; k++ {
		oh, dom := sampleLeaf(k)
		bare.Append(Hash(oh, frU64(dom)))
	}
	bareRoot := bare.Root()
	for i, p := range v.Proofs {
		pub := stmts[i].Public()
		pub[2] = bareRoot
		for j := range p.Public {
			if want := hexFr(t, p.Public[j]); !pub[j].Equal(&want) {
				t.Fatalf("%s public input %d differs from the arkworks prototype", p.Name, j)
			}
		}
	}
}

func TestValidStatementsSolve(t *testing.T) {
	compiled(t)
	if len(stmts) != 5 {
		t.Fatalf("statements = %d", len(stmts))
	}
	for _, s := range stmts {
		c, err := s.Assignment()
		if err != nil {
			t.Fatal(err)
		}
		if !solves(t, c) {
			t.Fatalf("%s: valid statement refused", s.Name)
		}
	}
}

func one() fr.Element { return fr.One() }

// Each false statement must leave the R1CS unsatisfied.
func TestFalseStatements(t *testing.T) {
	compiled(t)
	o := one()
	cases := []struct {
		name string
		mut  func(s *Statement, c *Circuit)
	}{
		{"wrong root", func(s *Statement, c *Circuit) { r := s.TargetRoot; r.Add(&r, &o); c.TargetRoot = big_(r) }},
		{"wrong domain", func(s *Statement, c *Circuit) { c.LeafDomain = (s.LeafDomain + 1) % 6 }},
		{"wrong order hash", func(s *Statement, c *Circuit) { r := s.OrderHash; r.Add(&r, &o); c.OrderHash = big_(r) }},
		{"wrong nullifier", func(s *Statement, c *Circuit) { r := s.NullifierHash; r.Add(&r, &o); c.NullifierHash = big_(r) }},
		{"peak count +1", func(s *Statement, c *Circuit) { c.PeaksLen = len(s.Proof.Peaks) + 1 }},
		{"peak count -1", func(s *Statement, c *Circuit) { c.PeaksLen = len(s.Proof.Peaks) - 1 }},
		{"bad sibling", func(s *Statement, c *Circuit) { r := s.Proof.Siblings[0]; r.Add(&r, &o); c.Siblings[0] = big_(r) }},
		{"flipped direction", func(s *Statement, c *Circuit) { c.SibIsLeft[0] = 1 - btoi(s.Proof.SibIsLeft[0]) }},
		{"non-boolean direction", func(s *Statement, c *Circuit) { c.SibIsLeft[0] = 2 }},
		{"bad parent index", func(s *Statement, c *Circuit) { c.ParentIdx[0] = s.Proof.ParentIdx[0] + 1 }},
		{"short path", func(s *Statement, c *Circuit) { c.PathLen = len(s.Proof.Siblings) - 1 }},
		{"wrong chosen peak", func(s *Statement, c *Circuit) { c.ChosenPeak = (s.Proof.ChosenPeak + 1) % uint64(len(s.Proof.Peaks)) }},
		{"wrong width", func(s *Statement, c *Circuit) { c.Width = s.Proof.Width + 1 }},
		{"wrong leaf index", func(s *Statement, c *Circuit) { c.LeafIndex = s.Proof.LeafIndex + 1 }},
		{"bad peak", func(s *Statement, c *Circuit) {
			r := s.Proof.Peaks[len(s.Proof.Peaks)-1]
			r.Add(&r, &o)
			c.Peaks[len(s.Proof.Peaks)-1] = big_(r)
		}},
		{"extra peak beyond peaks_len", func(s *Statement, c *Circuit) { c.Peaks[len(s.Proof.Peaks)] = 1; c.PeaksLen = len(s.Proof.Peaks) + 1 }},
	}
	for _, s := range stmts {
		for _, tc := range cases {
			c, _ := s.Assignment()
			tc.mut(&s, c)
			if solves(t, c) {
				t.Errorf("%s / %s: false statement accepted", s.Name, tc.name)
			}
		}
	}
	// A deposit binds only its own half of the secret (domain 1: high, domain 0: low), as in utils.nr.
	var hi fr.Element
	hi.SetBigInt(new(big.Int).Lsh(big.NewInt(1), 128))
	for _, s := range stmts[1:] {
		c, _ := s.Assignment()
		r := s.Secret
		if s.LeafDomain == 1 {
			r.Add(&r, &hi)
		} else {
			r.Add(&r, &o)
		}
		c.Secret = big_(r)
		if solves(t, c) {
			t.Errorf("%s: wrong secret half accepted", s.Name)
		}
	}
	folded := 0
	// Malleated peaks: the first two folded into one gives the same bag and root; the count and height checks refuse it.
	for _, s := range stmts {
		if s.Proof.ChosenPeak < 2 {
			continue
		}
		c, _ := s.Assignment()
		pk := s.Proof.Peaks
		c.Peaks[0] = big_(Hash(pk[0], pk[1]))
		for j := 1; j < P; j++ {
			c.Peaks[j] = 0
			if j+1 < len(pk) {
				c.Peaks[j] = big_(pk[j+1])
			}
		}
		c.PeaksLen = len(pk) - 1
		c.ChosenPeak = s.Proof.ChosenPeak - 1
		if solves(t, c) {
			t.Errorf("%s: folded peaks accepted", s.Name)
		}
		folded++
	}
	if folded == 0 {
		t.Fatal("no statement exercised the folded-peaks case")
	}
	// Events carry no nullifier: a non-zero one on domain 3 is refused.
	ev := stmts[0]
	c, _ := ev.Assignment()
	c.NullifierHash = big_(Nullifier(ev.Secret, ev.OrderHash, 1))
	if solves(t, c) {
		t.Error("event claim with a nullifier accepted")
	}
	// A deposit proof cannot be replayed as the other side's deposit.
	dep := stmts[1]
	c, _ = dep.Assignment()
	c.LeafDomain = 0
	c.NullifierHash = big_(Nullifier(dep.Secret, dep.OrderHash, 0))
	if solves(t, c) {
		t.Error("ad deposit replayed as an order-side deposit")
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestProveAndVerify(t *testing.T) {
	c := compiled(t)
	pk, vk, err := groth16.Setup(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stmts {
		a, _ := s.Assignment()
		w, _ := frontend.NewWitness(a, ecc.BLS12_381.ScalarField())
		proof, err := groth16.Prove(c, pk, w)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := w.Public()
		if err := groth16.Verify(proof, vk, pub); err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
		a.TargetRoot = 1
		bad, _ := frontend.NewWitness(a, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
		if groth16.Verify(proof, vk, bad) == nil {
			t.Fatalf("%s: verified against a wrong root", s.Name)
		}
	}
}

// A non-boolean direction lets any value climb to a real parent: s = L+R-node', b = (L-node')/(L+R-2node').
// The boolean check is what refuses a leaf that is not in the tree.
func TestForgedLeafNeedsBooleanDirections(t *testing.T) {
	compiled(t)
	for _, s := range stmts {
		p := s.Proof
		trueLeaf := Hash(frU64(p.LeafIndex), Hash(s.OrderHash, frU64(s.LeafDomain)))
		L, R := trueLeaf, p.Siblings[0]
		if p.SibIsLeft[0] {
			L, R = p.Siblings[0], trueLeaf
		}
		fake := KeccakModR([]byte("not in the tree"))
		node := Hash(frU64(p.LeafIndex), Hash(fake, frU64(s.LeafDomain)))
		var sib, num, den, b fr.Element
		sib.Add(&L, &R)
		sib.Sub(&sib, &node)
		num.Sub(&L, &node)
		den.Sub(&sib, &node)
		b.Div(&num, &den)
		c, _ := s.Assignment()
		c.OrderHash = big_(fake)
		c.NullifierHash = big_(Nullifier(s.Secret, fake, s.LeafDomain))
		c.Siblings[0] = big_(sib)
		c.SibIsLeft[0] = big_(b)
		if solves(t, c) {
			t.Errorf("%s: a leaf outside the tree was proven with a non-boolean direction", s.Name)
		}
	}
}

// A non-canonical decomposition of the secret (secret + r) would give a second nullifier for the same deposit.
func TestNonCanonicalSecretRefused(t *testing.T) {
	c0 := compiled(t)
	r := fr.Modulus()
	nbits := bits.GetHints()[1]
	aliased := 0
	alias := func(m *big.Int, in []*big.Int, out []*big.Int) error {
		v := new(big.Int).Set(in[0])
		if len(out) == 255 {
			v.Add(v, r)
			aliased++
		}
		for i := range out {
			out[i].SetUint64(uint64(v.Bit(i)))
		}
		return nil
	}
	// An alias secret + r fits in 255 bits only when secret < 2^255 - r (about 10% of secrets): use one.
	var small fr.Element
	small.SetBigInt(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 240), big.NewInt(7)))
	for _, s := range stmts[1:] {
		s.Secret = small
		s.NullifierHash = Nullifier(small, s.OrderHash, s.LeafDomain)
		if c, _ := s.Assignment(); !solves(t, c) {
			t.Fatalf("%s: the honest small-secret statement is refused", s.Name)
		}
		sec := big_(s.Secret)
		alt := new(big.Int).Add(sec, r)
		var bAlt, aAlt fr.Element
		bAlt.SetBigInt(new(big.Int).And(alt, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))))
		aAlt.Sub(&s.Secret, &bAlt)
		n := Hash(aAlt, s.OrderHash)
		if s.LeafDomain == 0 {
			n = Hash(s.OrderHash, bAlt)
		}
		if want := s.NullifierHash; n.Equal(&want) {
			t.Fatalf("%s: the aliased secret gives the same nullifier; the test proves nothing", s.Name)
		}
		c, _ := s.Assignment()
		c.NullifierHash = big_(n)
		w, _ := frontend.NewWitness(c, ecc.BLS12_381.ScalarField())
		aliased = 0
		if c0.IsSolved(w, solver.OverrideHint(solver.GetHintID(nbits), alias)) == nil {
			t.Errorf("%s: second nullifier from a non-canonical secret accepted", s.Name)
		}
		if aliased == 0 {
			t.Fatalf("%s: the overridden hint never decomposed the secret; the test proves nothing", s.Name)
		}
	}
}

// The development setup is reproducible from its seed, and the seed is what it depends on.
func TestDevSetupIsReproducible(t *testing.T) {
	ccs, err := Compile()
	if err != nil {
		t.Fatal(err)
	}
	vkBytes := func(seed string) []byte {
		_, vk, err := DevSetup(ccs, seed)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if _, err := vk.WriteTo(&b); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	a, b := vkBytes(DevSeed), vkBytes(DevSeed)
	if !bytes.Equal(a, b) {
		t.Fatal("two development setups from one seed differ")
	}
	if bytes.Equal(a, vkBytes(DevSeed+"x")) {
		t.Fatal("a different seed gave the same keys")
	}
}
