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

// Public returns [nullifier_hash, order_hash, target_root, leaf_domain].
func (s *Statement) Public() [4]fr.Element {
	return [4]fr.Element{s.NullifierHash, s.OrderHash, s.TargetRoot, frU64(s.LeafDomain)}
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
				})
			}
		}
	}
	return out
}
