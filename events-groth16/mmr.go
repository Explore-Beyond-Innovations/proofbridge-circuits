package events

import (
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"golang.org/x/crypto/sha3"
)

// Native MMR mirroring packages/proofbridge_mmr (same indexes, bagging and DOMAIN_TAG rule), on Poseidon2 BLS12-381.

// KeccakModR is keccak256(data) reduced mod r.
func KeccakModR(data []byte) fr.Element {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	var e fr.Element
	e.SetBytes(h.Sum(nil))
	return e
}

// Every chain's tree starts with one fixed entry, appended by the tree contract when it is created, so every real
// entry has an older root to link to. Its root is the same constant on every chain and every escrow accepts it.
const (
	// GenesisLabel hashes (keccak256) to the genesis entry's order hash.
	GenesisLabel = "ProofBridge.genesis"
	// GenesisSide is the genesis entry's leaf domain: never a claimable one.
	GenesisSide = 255
)

// GenesisOrderHash is keccak256("ProofBridge.genesis"), unreduced, as the contracts hold it.
func GenesisOrderHash() [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(GenesisLabel))
	var w [32]byte
	copy(w[:], h.Sum(nil))
	return w
}

// GenesisLeaf is the genesis entry's leaf: poseidon2(order hash mod r, 255).
func GenesisLeaf() fr.Element {
	return Hash(KeccakModR([]byte(GenesisLabel)), fr.NewElement(GenesisSide))
}

// NewGenesisMMR is a tree as the contracts create it: the genesis entry is entry 1.
func NewGenesisMMR() *MMR {
	m := NewMMR(DomainTag())
	m.Append(GenesisLeaf())
	return m
}

// GenesisRoot is the root of the tree holding only the genesis entry.
func GenesisRoot() fr.Element { return NewGenesisMMR().Root() }

// DomainTag is keccak256("ProofBridge.MMR.v1") mod r.
func DomainTag() fr.Element { return KeccakModR([]byte("ProofBridge.MMR.v1")) }

func frU64(v uint64) fr.Element { return fr.NewElement(v) }

func numPeaks(w uint64) uint64 { return uint64(bits.OnesCount64(w)) }

// SizeOf is the node count of an MMR with w leaves.
func SizeOf(w uint64) uint64 { return 2*w - numPeaks(w) }

func leafIndexOf(w uint64) uint64 {
	if w%2 == 1 {
		return SizeOf(w)
	}
	return SizeOf(w-1) + 1
}

// PeakIndexes lists the peak node indexes, highest mountain first.
func PeakIndexes(w uint64) []uint64 {
	var out []uint64
	var size uint64
	maxH := uint64(1)
	for (uint64(1) << maxH) <= w {
		maxH++
	}
	for h := maxH; h >= 1; h-- {
		if w&(1<<(h-1)) != 0 {
			size += (1 << h) - 1
			out = append(out, size)
		}
	}
	return out
}

func mountainHeight(size uint64) uint64 {
	h := uint64(1)
	for (uint64(1) << h) <= size+h {
		h++
	}
	return h - 1
}

func heightAt(index uint64) uint64 {
	reduced, peak, h := index, uint64(0), uint64(0)
	for reduced > peak {
		reduced -= (1 << h) - 1
		h = mountainHeight(reduced)
		peak = (1 << h) - 1
	}
	return h - (peak - reduced)
}

func children(index uint64) (uint64, uint64) {
	return index - (1 << (heightAt(index) - 1)), index - 1
}

// MMR is an in-memory tree, for fixtures and tests.
type MMR struct {
	Width     uint64
	nodes     map[uint64]fr.Element
	domainTag fr.Element
}

// InclusionProof is the hint set the circuit takes for one leaf.
type InclusionProof struct {
	LeafIndex  uint64
	Width      uint64
	Siblings   []fr.Element
	SibIsLeft  []bool
	ParentIdx  []uint64
	Peaks      []fr.Element
	ChosenPeak uint64
}

func NewMMR(domainTag fr.Element) *MMR {
	return &MMR{nodes: map[uint64]fr.Element{}, domainTag: domainTag}
}

func (m *MMR) node(idx uint64) fr.Element {
	if v, ok := m.nodes[idx]; ok {
		return v
	}
	l, r := children(idx)
	v := Hash(frU64(idx), m.node(l), m.node(r))
	m.nodes[idx] = v
	return v
}

// Append adds a leaf value and returns its node index.
func (m *MMR) Append(value fr.Element) uint64 {
	m.Width++
	li := leafIndexOf(m.Width)
	m.nodes[li] = Hash(frU64(li), value)
	for _, p := range PeakIndexes(m.Width) {
		m.node(p)
	}
	return li
}

func (m *MMR) Peaks() []fr.Element {
	var out []fr.Element
	for _, p := range PeakIndexes(m.Width) {
		out = append(out, m.node(p))
	}
	return out
}

// Root bags the peaks onto the first, then binds size and the domain tag.
func (m *MMR) Root() fr.Element {
	peaks := m.Peaks()
	acc := peaks[0]
	for _, p := range peaks[1:] {
		acc = Hash(acc, p)
	}
	return Hash(m.domainTag, frU64(SizeOf(m.Width)), acc)
}

// Prove returns the inclusion hints for the leaf at node index.
func (m *MMR) Prove(index uint64) InclusionProof {
	pidx := PeakIndexes(m.Width)
	peaks := m.Peaks()
	chosen := 0
	for chosen < len(pidx) && pidx[chosen] < index {
		chosen++
	}
	cursor := pidx[chosen]
	h := heightAt(cursor)
	sib := make([]fr.Element, h-1)
	left := make([]bool, h-1)
	par := make([]uint64, h-1)
	for cursor != index {
		h--
		parent := cursor
		l, r := children(cursor)
		goLeft := index <= l
		s := l
		if goLeft {
			cursor, s = l, r
		} else {
			cursor = r
		}
		sib[h-1] = m.node(s)
		left[h-1] = !goLeft
		par[h-1] = parent
	}
	return InclusionProof{LeafIndex: index, Width: m.Width, Siblings: sib, SibIsLeft: left, ParentIdx: par, Peaks: peaks, ChosenPeak: uint64(chosen)}
}
