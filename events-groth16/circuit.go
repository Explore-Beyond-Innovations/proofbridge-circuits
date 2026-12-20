package events

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
)

// D is the max climb (mountain height); P the max peak count.
const (
	D = 32
	P = 32
	H = 31 // width < 2^31

	// NPublic is the public-input count: [nullifier_hash, order_hash, target_root, leaf_domain, prev_root].
	NPublic = 5
)

// Circuit is proof_circuits/events (main.nr + mmr.nr + utils.nr) plus the link: the same four public inputs in the
// same order, then prev_root.
type Circuit struct {
	NullifierHash frontend.Variable `gnark:",public"`
	OrderHash     frontend.Variable `gnark:",public"`
	TargetRoot    frontend.Variable `gnark:",public"`
	LeafDomain    frontend.Variable `gnark:",public"`
	PrevRoot      frontend.Variable `gnark:",public"` // x: a root of the same chain the contract already accepted

	Secret     frontend.Variable
	LeafIndex  frontend.Variable
	Width      frontend.Variable
	PathLen    frontend.Variable
	Siblings   [D]frontend.Variable
	SibIsLeft  [D]frontend.Variable
	ParentIdx  [D]frontend.Variable
	Peaks      [P]frontend.Variable
	PeaksLen   frontend.Variable
	ChosenPeak frontend.Variable

	// The link: peaks by height (0 = one leaf), the first entry after x, and the new right-hand nodes of its climb.
	PrevWidth frontend.Variable
	OldPk     [H]frontend.Variable
	NewPk     [H]frontend.Variable
	FirstNew  frontend.Variable
	NewRight  [H]frontend.Variable
}

// u32 range-checks x to 32 bits (plain bit decomposition, no commitment).
func u32(api frontend.API, x frontend.Variable) []frontend.Variable {
	return api.ToBinary(x, 32)
}

// below returns f_i = (i < n) for i in [0, l), given 0 <= n <= l is enforced elsewhere.
func below(api frontend.API, n frontend.Variable, l int) []frontend.Variable {
	f := make([]frontend.Variable, l)
	var seen frontend.Variable = 0
	for i := 0; i < l; i++ {
		seen = api.Add(seen, api.IsZero(api.Sub(n, i)))
		f[i] = api.Sub(1, seen)
	}
	return f
}

func (c *Circuit) Define(api frontend.API) error {
	// --- nullifier: a = high 16 bytes in place, b = low 16 bytes (canonical decomposition) ---
	sbits := api.ToBinary(c.Secret) // full width: gnark enforces the canonical (< r) decomposition
	b := api.FromBinary(sbits[:128]...)
	a := api.Sub(c.Secret, b)
	is1 := api.IsZero(api.Sub(c.LeafDomain, 1))
	is0 := api.IsZero(c.LeafDomain)
	h1 := HashVar(api, a, c.OrderHash)
	h0 := HashVar(api, c.OrderHash, b)
	api.AssertIsEqual(c.NullifierHash, api.Select(is1, h1, api.Select(is0, h0, 0)))

	// --- leaf-domain binding ---
	value := HashVar(api, c.OrderHash, c.LeafDomain)

	// --- inclusion (mmr.nr) ---
	u32(api, c.LeafIndex)
	wbits := u32(api, c.Width)
	u32(api, c.PathLen)
	u32(api, c.PeaksLen)
	u32(api, c.ChosenPeak)
	u32(api, api.Sub(c.Width, 1))   // width > 0
	api.AssertIsEqual(wbits[31], 0) // width < 2^31

	// Peaks high -> low: popcount, chosen peak's node index and height, all from width's bits.
	var count, accum, chosenIdx, chosenHt frontend.Variable = 0, 0, 0, 0
	for j := 30; j >= 0; j-- {
		hgt := j + 1
		accum = api.Add(accum, api.Mul(wbits[j], new(big.Int).SetUint64((1<<hgt)-1)))
		sel := api.Mul(wbits[j], api.IsZero(api.Sub(count, c.ChosenPeak)))
		chosenIdx = api.Add(chosenIdx, api.Mul(sel, accum))
		chosenHt = api.Add(chosenHt, api.Mul(sel, hgt))
		count = api.Add(count, wbits[j])
	}
	api.AssertIsEqual(c.PeaksLen, count) // anti-malleability
	size := api.Sub(api.Add(c.Width, c.Width), count)

	u32(api, api.Sub(D, c.PathLen))                         // path_len <= D
	u32(api, api.Sub(api.Sub(c.PeaksLen, c.ChosenPeak), 1)) // chosen_peak < peaks_len
	u32(api, api.Sub(c.LeafIndex, 1))                       // leaf_index >= 1
	u32(api, api.Sub(size, c.LeafIndex))                    // leaf_index <= size
	api.AssertIsEqual(api.Add(c.PathLen, 1), chosenHt)
	u32(api, api.Sub(chosenIdx, c.LeafIndex)) // leaf within the chosen mountain

	// Climb leaf -> peak: leaf = H(leaf_index, value), branch = H(parent_index, l, r).
	active := below(api, c.PathLen, D)
	node := HashVar(api, c.LeafIndex, value)
	for i := 0; i < D; i++ {
		api.AssertIsBoolean(c.SibIsLeft[i])
		l := api.Select(c.SibIsLeft[i], c.Siblings[i], node)
		r := api.Select(c.SibIsLeft[i], node, c.Siblings[i])
		up := HashVar(api, c.ParentIdx[i], l, r)
		node = api.Select(active[i], up, node)
	}
	var picked frontend.Variable = 0
	for j := 0; j < P; j++ {
		picked = api.Add(picked, api.Mul(api.IsZero(api.Sub(c.ChosenPeak, j)), c.Peaks[j]))
	}
	api.AssertIsEqual(node, picked)

	// Bagging: fold peaks[1..peaks_len] onto peaks[0], then bind size + domain tag once.
	more := below(api, api.Sub(c.PeaksLen, 1), P-1)
	acc := c.Peaks[0]
	for i := 1; i < P; i++ {
		next := HashVar(api, acc, c.Peaks[i])
		acc = api.Select(more[i-1], next, acc)
	}
	tag := DomainTag()
	root := HashVar(api, tag.BigInt(new(big.Int)), size, acc)
	api.AssertIsEqual(root, c.TargetRoot)
	c.link(api, wbits, size)
	return nil
}

// link proves TargetRoot grows out of PrevRoot. Widths are bound by the roots themselves (a root hashes its size),
// so no position is an input.
func (c *Circuit) link(api frontend.API, w []frontend.Variable, size frontend.Variable) {
	v := u32(api, c.PrevWidth)
	api.AssertIsEqual(v[H], 0)
	api.AssertIsDifferent(c.PrevWidth, 0) // an x has at least one entry

	oldSize := api.Sub(api.Add(c.PrevWidth, c.PrevWidth), popcount(api, v[:H]))
	u32(api, api.Sub(api.Sub(c.LeafIndex, oldSize), 1)) // the claimed entry came after x
	oldRoot := bag(api, v, c.OldPk, oldSize)
	api.AssertIsEqual(oldRoot, c.PrevRoot)
	api.AssertIsEqual(bag(api, w, c.NewPk, size), c.TargetRoot)

	// first[h]: the highest bit where the widths differ. Above it the peaks are the same; at it, the new mountain
	// holds every lower old peak on the path of the first new entry.
	var same frontend.Variable = 1
	first := make([]frontend.Variable, H)
	for h := H - 1; h >= 0; h-- {
		diff := api.Xor(w[h], v[h])
		first[h] = api.Mul(same, diff)
		same = api.Sub(same, first[h])
		api.AssertIsEqual(api.Mul(first[h], api.Sub(1, w[h])), 0) // the new width is the larger
		api.AssertIsEqual(api.Mul(api.Mul(same, w[h]), api.Sub(c.NewPk[h], c.OldPk[h])), 0)
	}
	api.AssertIsEqual(same, 0) // the widths differ

	node := c.FirstNew
	start := c.PrevWidth // PrevWidth with its low bits cleared
	count := popcount(api, v[:H])
	for h := 0; h < H; h++ {
		api.AssertIsEqual(api.Mul(first[h], api.Sub(node, c.NewPk[h])), 0)
		if h == H-1 {
			break
		}
		start = api.Sub(start, api.Mul(v[h], uint64(1)<<h))
		count = api.Sub(count, v[h])
		idx := api.Add(api.Sub(api.Add(start, start), count), (uint64(1)<<(h+2))-1)
		l := api.Select(v[h], c.OldPk[h], node)
		r := api.Select(v[h], node, c.NewRight[h])
		node = HashVar(api, idx, l, r)
	}
}

func popcount(api frontend.API, b []frontend.Variable) frontend.Variable {
	var n frontend.Variable = 0
	for _, x := range b {
		n = api.Add(n, x)
	}
	return n
}

// bag folds peaks (by height) high to low, then binds size and the domain tag.
func bag(api frontend.API, w []frontend.Variable, pk [H]frontend.Variable, size frontend.Variable) frontend.Variable {
	var acc, some frontend.Variable = 0, 0
	for h := H - 1; h >= 0; h-- {
		folded := api.Select(some, HashVar(api, acc, pk[h]), pk[h])
		acc = api.Select(w[h], folded, acc)
		some = api.Select(w[h], 1, some)
	}
	tag := DomainTag()
	return HashVar(api, tag.BigInt(new(big.Int)), size, acc)
}
