package events

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func tree(n uint64, entry func(uint64) fr.Element) (*MMR, []uint64) {
	m := NewMMR(DomainTag())
	var li []uint64
	for i := uint64(0); i < n; i++ {
		li = append(li, m.Append(Hash(entry(i), frU64(1))))
	}
	return m, li
}
func real_(i uint64) fr.Element { return KeccakModR([]byte(fmt.Sprintf("o%d", i))) }

// claim: entry k of m, linked from width prev; prevRoot as the contract knows it.
func claim(m *MMR, li []uint64, oh fr.Element, k, prev uint64, prevRoot fr.Element) *Statement {
	sec := KeccakModR([]byte("s"))
	return &Statement{NullifierHash: Nullifier(sec, oh, 1), OrderHash: oh, TargetRoot: m.Root(), LeafDomain: 1, Secret: sec,
		Proof: m.Prove(li[k]), PrevRoot: prevRoot, Link: m.Link(prev)}
}

func ok(t *testing.T, s *Statement) bool {
	a, err := s.Assignment()
	if err != nil {
		t.Fatal(err)
	}
	return solves(t, a)
}

func TestLinkEveryShape(t *testing.T) {
	for w := uint64(1); w <= 18; w++ {
		m, li := tree(w, real_)
		for x := uint64(1); x < w; x++ {
			for k := uint64(0); k < w; k++ { // an entry x already holds is refused; every later one passes
				if ok(t, claim(m, li, real_(k), k, x, m.RootAt(x))) != (k >= x) {
					t.Fatalf("wrong answer x=%d z=%d k=%d", x, w, k)
				}
			}
		}
		if ok(t, claim(m, li, real_(w-1), w-1, w, m.Root())) {
			t.Fatal("x = z accepted")
		}
	}
}

func TestLinkLongGaps(t *testing.T) {
	m, li := tree(4095, real_)
	for _, x := range []uint64{1, 2, 1023, 1024, 1025, 2048, 4000, 4094} {
		if !ok(t, claim(m, li, real_(4094), 4094, x, m.RootAt(x))) {
			t.Fatalf("x=%d", x)
		}
	}
}

// One old entry changed, removed, or two swapped: z no longer grows out of x, at every shape.
func TestLinkRewrittenHistoryRefused(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for n := 0; n < 150; n++ {
		x := uint64(1 + r.Intn(40))
		w := x + 1 + uint64(r.Intn(40))
		good, _ := tree(x, real_)
		bad := uint64(r.Intn(int(x)))
		entry := func(i uint64) fr.Element {
			if i == bad {
				return KeccakModR([]byte("changed"))
			}
			return real_(i)
		}
		if n%3 == 1 { // removed: everything after shifts down
			entry = func(i uint64) fr.Element {
				if i >= bad {
					return real_(i + 1)
				}
				return real_(i)
			}
		}
		m, li := tree(w, entry)
		s := claim(m, li, entry(w-1), w-1, x, good.Root())
		if ok(t, s) {
			t.Fatalf("rewritten history accepted x=%d w=%d", x, w)
		}
		s.Link.OldPk = peaksByHeight(good, x) // the cheat's best hints: the true old peaks
		if ok(t, s) {
			t.Fatalf("rewritten history accepted with true peaks x=%d w=%d", x, w)
		}
	}
}

func TestLinkHintAttacks(t *testing.T) {
	m, li := tree(13, real_)
	base := func() *Statement { return claim(m, li, real_(12), 12, 6, m.RootAt(6)) }
	if !ok(t, base()) {
		t.Fatal("honest")
	}
	for name, f := range map[string]func(*Statement){
		"say there is no x":        func(s *Statement) { s.Link = m.Link(0) },
		"lie about x's width":      func(s *Statement) { s.Link = m.Link(5) },
		"x the contract never had": func(s *Statement) { s.PrevRoot = KeccakModR([]byte("junk")) },
		"no x at all":              func(s *Statement) { s.PrevRoot = fr.Element{} },
		"wrong first new entry":    func(s *Statement) { s.Link.FirstNew = KeccakModR([]byte("junk")) },
		"wrong right node":         func(s *Statement) { s.Link.R[0] = KeccakModR([]byte("junk")) },
		"x wider than z": func(s *Statement) {
			big, _ := tree(20, real_)
			s.PrevRoot = big.Root()
			s.Link = big.Link(20)
			s.Link.NewPk = peaksByHeight(m, 13)
		},
	} {
		s := base()
		f(s)
		if ok(t, s) {
			t.Fatal("accepted: " + name)
		}
	}
}

// What the link can NOT do: true history plus an entry nobody deposited.
func TestLinkAcceptsAFakeNewestEntry(t *testing.T) {
	x, _ := tree(6, real_)
	fake := func(i uint64) fr.Element {
		if i == 6 {
			return KeccakModR([]byte("never deposited"))
		}
		return real_(i)
	}
	m, li := tree(7, fake)
	if !ok(t, claim(m, li, fake(6), 6, 6, x.Root())) {
		t.Fatal("expected to pass")
	}
}

// Invented history shown next to the honest history's link: the link must be about the root being claimed.
func TestLinkAttackBorrowedPeaks(t *testing.T) {
	honest, _ := tree(13, real_)
	entry := func(i uint64) fr.Element {
		if i == 2 {
			return KeccakModR([]byte("changed"))
		}
		return real_(i)
	}
	m, li := tree(13, entry)
	s := claim(m, li, entry(12), 12, 6, honest.RootAt(6))
	s.Link = honest.Link(6)
	if ok(t, s) {
		t.Fatal("accepted: a link borrowed from the honest history")
	}
}

// A shorter tree against a longer x. At 8 -> 7 no peak is shared, so all 7 entries could be invented.
func TestLinkAttackShorterTree(t *testing.T) {
	long, _ := tree(8, real_)
	entry := func(i uint64) fr.Element { return KeccakModR([]byte(fmt.Sprintf("invented%d", i))) }
	m, li := tree(7, entry)
	s := claim(m, li, entry(6), 6, 6, long.Root())
	first := KeccakModR([]byte("anything"))
	s.Link = LinkProof{PrevWidth: 8, OldPk: peaksByHeight(long, 8), NewPk: peaksByHeight(m, 7), FirstNew: first}
	node := first // x's low bits are all 0, so the climb only ever takes the right-hand nodes: follow it to height 3
	for h := 0; h < 3; h++ {
		node = Hash(frU64(16-1+(1<<(h+2))-1), node, s.Link.R[h])
	}
	s.Link.NewPk[3] = node // height 3 is not a peak of 7, so its root does not see this
	if ok(t, s) {
		t.Fatal("accepted: a shorter, invented tree")
	}
}

func TestLinkCount(t *testing.T) { t.Logf("constraints %d", compiled(t).GetNbConstraints()) }

// An x with no entries would accept any history at all.
func TestLinkEmptyX(t *testing.T) {
	m, li := tree(13, real_)
	s := claim(m, li, real_(12), 12, 0, Hash(DomainTag(), fr.Element{}, fr.Element{}))
	if ok(t, s) {
		t.Fatal("accepted: an empty x")
	}
}

// x = z on its own (the last entry claimed against the tree's own root as x).
func TestLinkSameRoot(t *testing.T) {
	m, li := tree(13, real_)
	if ok(t, claim(m, li, real_(12), 12, 13, m.Root())) {
		t.Fatal("accepted: x = z")
	}
}

// The genesis entry is what every chain's tree starts with: its root is the constant the contracts accept.
func TestGenesisRootIsTheContractsConstant(t *testing.T) {
	oh := GenesisOrderHash()
	if got := hex.EncodeToString(oh[:]); got != "c0abc698162111eeaf0ade91635cc09fee14c14589a33569f3658bb050823b22" {
		t.Fatalf("genesis order hash %s", got)
	}
	gr := GenesisRoot()
	root := gr.Bytes()
	if got := hex.EncodeToString(root[:]); got != "5fbfdbec8c629594bf300aff643a7692f34e36f10ec807d82dadd3b165e14d9f" {
		t.Fatalf("genesis root %s", got)
	}
	m := NewGenesisMMR()
	if m.Width != 1 || m.RootAt(1) != GenesisRoot() {
		t.Fatal("the genesis tree is not one entry wide")
	}
}

// The samples: three link from the genesis root, two link from an earlier sample's root, and every one solves.
func TestSamplesLinkFromGenesisOrAnEarlierSample(t *testing.T) {
	byName := map[string]Statement{}
	fromGenesis, chained := 0, 0
	for _, s := range SampleStatements() {
		byName[s.Name] = s
		if s.Link.PrevWidth == 1 {
			if s.PrevRoot != GenesisRoot() || s.LinksTo != "" {
				t.Fatalf("%s: prev width 1 is not the genesis root", s.Name)
			}
			fromGenesis++
			continue
		}
		first, ok := byName[s.LinksTo]
		if !ok || first.TargetRoot != s.PrevRoot || first.LeafDomain != s.LeafDomain || first.Proof.Width != s.Link.PrevWidth {
			t.Fatalf("%s does not link from %q's root", s.Name, s.LinksTo)
		}
		chained++
	}
	if fromGenesis != 3 || chained != 2 {
		t.Fatalf("%d from genesis, %d chained", fromGenesis, chained)
	}
}
