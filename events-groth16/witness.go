package events

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Statement is one events-circuit claim with its private hints.
type Statement struct {
	Name          string
	NullifierHash fr.Element
	OrderHash     fr.Element
	TargetRoot    fr.Element
	LeafDomain    uint64
	Secret        fr.Element
	Proof         InclusionProof
	PrevRoot      fr.Element
	Link          LinkProof
	// LinksTo names the sample whose TargetRoot is this one's PrevRoot ("" = the genesis root).
	LinksTo string
}

// LinkProof is the hint set tying a root at PrevWidth to the same tree at its current width.
type LinkProof struct {
	PrevWidth       uint64
	OldPk, NewPk, R [H]fr.Element
	FirstNew        fr.Element
}

func peaksByHeight(m *MMR, w uint64) (out [H]fr.Element) {
	var start uint64
	for h := H - 1; h >= 0; h-- {
		if w>>h&1 == 1 {
			out[h] = m.node(SizeOf(start) + (1 << (h + 1)) - 1)
			start += 1 << h
		}
	}
	return out
}

// RootAt is the tree's root when it had w entries.
func (m *MMR) RootAt(w uint64) fr.Element {
	old := &MMR{Width: w, nodes: m.nodes, domainTag: m.domainTag}
	return old.Root()
}

// Link builds the hints from the root at width prev (0 = none) to the current one.
func (m *MMR) Link(prev uint64) LinkProof {
	l := LinkProof{PrevWidth: prev, OldPk: peaksByHeight(m, prev), NewPk: peaksByHeight(m, m.Width)}
	if prev >= m.Width {
		return l
	}
	l.FirstNew = m.node(leafIndexOf(prev + 1))
	for h := 0; h < H; h++ {
		if (prev^m.Width)>>(h+1) == 0 {
			break // h is the top differing bit: the climb ends here
		}
		if prev>>h&1 == 0 {
			right := prev>>(h+1)<<(h+1) + 1<<h
			l.R[h] = m.node(SizeOf(right) + (1 << (h + 1)) - 1)
		}
	}
	return l
}

// SplitSecret mirrors utils.nr: a = high 16 bytes in place, b = low 16 bytes.
func SplitSecret(secret fr.Element) (a, b fr.Element) {
	be := secret.Bytes()
	var lo [32]byte
	copy(lo[16:], be[16:])
	b.SetBytes(lo[:])
	a.Sub(&secret, &b)
	return a, b
}

// Nullifier is the public nullifier for a leaf domain: H(a, oh) for 1, H(oh, b) for 0, else 0.
func Nullifier(secret, orderHash fr.Element, domain uint64) fr.Element {
	a, b := SplitSecret(secret)
	switch domain {
	case 1:
		return Hash(a, orderHash)
	case 0:
		return Hash(orderHash, b)
	default:
		return fr.Element{}
	}
}

// Public returns [nullifier_hash, order_hash, target_root, leaf_domain, prev_root].
func (s *Statement) Public() [NPublic]fr.Element {
	return [NPublic]fr.Element{s.NullifierHash, s.OrderHash, s.TargetRoot, frU64(s.LeafDomain), s.PrevRoot}
}

func big_(e fr.Element) *big.Int { return e.BigInt(new(big.Int)) }

// Assignment builds the full circuit assignment for the statement.
func (s *Statement) Assignment() (*Circuit, error) {
	p := s.Proof
	if len(p.Siblings) > D || len(p.Peaks) > P {
		return nil, fmt.Errorf("proof exceeds circuit bounds")
	}
	c := &Circuit{
		NullifierHash: big_(s.NullifierHash),
		OrderHash:     big_(s.OrderHash),
		TargetRoot:    big_(s.TargetRoot),
		LeafDomain:    s.LeafDomain,
		Secret:        big_(s.Secret),
		LeafIndex:     p.LeafIndex,
		Width:         p.Width,
		PathLen:       len(p.Siblings),
		PeaksLen:      len(p.Peaks),
		ChosenPeak:    p.ChosenPeak,
		PrevRoot:      big_(s.PrevRoot),
		PrevWidth:     s.Link.PrevWidth,
		FirstNew:      big_(s.Link.FirstNew),
	}
	for h := 0; h < H; h++ {
		c.OldPk[h], c.NewPk[h], c.NewRight[h] = big_(s.Link.OldPk[h]), big_(s.Link.NewPk[h]), big_(s.Link.R[h])
	}
	for i := 0; i < D; i++ {
		c.Siblings[i], c.SibIsLeft[i], c.ParentIdx[i] = 0, 0, 0
		if i < len(p.Siblings) {
			c.Siblings[i] = big_(p.Siblings[i])
			if p.SibIsLeft[i] {
				c.SibIsLeft[i] = 1
			}
			c.ParentIdx[i] = p.ParentIdx[i]
		}
	}
	for j := 0; j < P; j++ {
		c.Peaks[j] = 0
		if j < len(p.Peaks) {
			c.Peaks[j] = big_(p.Peaks[j])
		}
	}
	return c, nil
}

// sampleLeaf is the sample tree's entry k (after the genesis entry): order hash keccak256("order-k"), domain k % 6.
func sampleLeaf(k uint64) (oh fr.Element, dom uint64) {
	return KeccakModR([]byte(fmt.Sprintf("order-%d", k))), k % 6
}

// sampleTree is the genesis entry followed by sample entries 0..n-1, so its width is n + 1; idx[k] is entry k's node.
func sampleTree(n uint64) (tree *MMR, idx []uint64) {
	tree = NewGenesisMMR()
	for k := uint64(0); k < n; k++ {
		oh, dom := sampleLeaf(k)
		idx = append(idx, tree.Append(Hash(oh, frU64(dom))))
	}
	return tree, idx
}

// SampleStatements claims entries of the sample tree (the genesis entry, then 1,000 entries with domains k % 6).
// The first three are the leaves the arkworks prototype claimed, each linked from the genesis root: k=3 (domain 3,
// settled event) under the full tree's root, k=775 (domain 1, ad deposit) and k=774 (domain 0, order deposit) each
// under a root the tree had shortly after that entry (widths 778 and 776). The last two are later deposits of the same domains under the
// full tree's root, each linked from the earlier same-domain row's root: a contract pays the first, then the second.
func SampleStatements() []Statement {
	secret := KeccakModR([]byte("sandbox trade secret"))
	full, fullIdx := sampleTree(1000)
	claim := func(name string, k, width, prev uint64, linksTo string) Statement {
		tree, idx := full, fullIdx
		if width != full.Width {
			tree, idx = sampleTree(width - 1)
		}
		oh, dom := sampleLeaf(k)
		return Statement{
			Name: name, OrderHash: oh, TargetRoot: tree.Root(), LeafDomain: dom, Proof: tree.Prove(idx[k]),
			NullifierHash: Nullifier(secret, oh, dom), Secret: secret,
			PrevRoot: tree.RootAt(prev), Link: tree.Link(prev), LinksTo: linksTo,
		}
	}
	return []Statement{
		claim("event", 3, 1001, 1, ""),
		claim("deposit", 775, 778, 1, ""),
		claim("deposit-order-side", 774, 776, 1, ""),
		claim("deposit-linked", 781, 1001, 778, "deposit"),
		claim("deposit-order-side-linked", 780, 1001, 776, "deposit-order-side"),
	}
}

// SamplePrevRootAt is the sample tree's root when it held w entries, the genesis entry included (w = 1 is the
// genesis root).
func SamplePrevRootAt(w uint64) fr.Element {
	tree, _ := sampleTree(w - 1)
	return tree.Root()
}
