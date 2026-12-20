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

// SampleStatements builds a 1,000-leaf tree (domains k % 6) and claims the leaves the
// arkworks prototype claimed: k=3 (domain 3, settled event), k=775 (domain 1, ad deposit);
// plus k=774 (domain 0, order deposit).
func SampleStatements() []Statement {
	tree := NewMMR(DomainTag())
	secret := KeccakModR([]byte("sandbox trade secret"))
	type pick struct {
		li  uint64
		oh  fr.Element
		dom uint64
	}
	var picks []pick
	for k := uint64(0); k < 1000; k++ {
		oh := KeccakModR([]byte(fmt.Sprintf("order-%d", k)))
		dom := k % 6
		li := tree.Append(Hash(oh, frU64(dom)))
		if k == 3 || k == 775 || k == 774 {
			picks = append(picks, pick{li, oh, dom})
		}
	}
	root := tree.Root()
	names := map[uint64]string{3: "event", 1: "deposit", 0: "deposit-order-side"}
	var out []Statement
	// Keep the prototype's order first: event, ad deposit; then the order-side deposit.
	for _, want := range []uint64{3, 1, 0} {
		for _, p := range picks {
			if p.dom == want {
				out = append(out, Statement{
					Name: names[want], NullifierHash: Nullifier(secret, p.oh, p.dom), OrderHash: p.oh,
					TargetRoot: root, LeafDomain: p.dom, Secret: secret, Proof: tree.Prove(p.li),
					PrevRoot: tree.RootAt(1), Link: tree.Link(1),
				})
			}
		}
	}
	return out
}

// SamplePrevRootAt is the sample tree's root when it held w entries (the samples link from w = 1).
func SamplePrevRootAt(w uint64) fr.Element {
	tree := NewMMR(DomainTag())
	for k := uint64(0); k < w; k++ {
		tree.Append(Hash(KeccakModR([]byte(fmt.Sprintf("order-%d", k))), frU64(k%6)))
	}
	return tree.Root()
}
