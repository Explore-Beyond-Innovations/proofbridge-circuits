// Package events is the ProofBridge `events` circuit in gnark, Groth16 over BLS12-381.
package events

import (
	"math/big"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
)

// Poseidon2 t=4 (d=5, R_F=8, R_P=56) over the BLS12-381 scalar field, the CAP-75 parameters.
const (
	p2RF = 8
	p2RP = 56
)

type p2Params struct {
	diag [4]fr.Element
	rc   [64][4]fr.Element
}

var (
	p2Once sync.Once
	p2P    p2Params
)

// FrFromHex reads a big-endian hex string, reduced mod r.
func FrFromHex(h string) fr.Element {
	b, ok := new(big.Int).SetString(h, 16)
	if !ok {
		panic("bad hex: " + h)
	}
	var e fr.Element
	e.SetBigInt(b)
	return e
}

func params() *p2Params {
	p2Once.Do(func() {
		for i, h := range p2MatDiagHex {
			p2P.diag[i] = FrFromHex(h)
		}
		for r := range p2RCHex {
			for i, h := range p2RCHex[r] {
				p2P.rc[r][i] = FrFromHex(h)
			}
		}
	})
	return &p2P
}

// field abstracts native fr.Element and in-circuit variables so both run the same permutation code.
type field[T any] interface {
	add(a, b T) T
	addC(a T, c *fr.Element) T
	mulC(a T, c *fr.Element) T
	pow5(a T) T
}

type nativeField struct{}

func (nativeField) add(a, b fr.Element) fr.Element { var z fr.Element; z.Add(&a, &b); return z }
func (nativeField) addC(a fr.Element, c *fr.Element) fr.Element {
	var z fr.Element
	z.Add(&a, c)
	return z
}
func (nativeField) mulC(a fr.Element, c *fr.Element) fr.Element {
	var z fr.Element
	z.Mul(&a, c)
	return z
}
func (nativeField) pow5(a fr.Element) fr.Element {
	var x2, x4, z fr.Element
	x2.Square(&a)
	x4.Square(&x2)
	z.Mul(&x4, &a)
	return z
}

type circuitField struct{ api frontend.API }

func (f circuitField) add(a, b frontend.Variable) frontend.Variable { return f.api.Add(a, b) }
func (f circuitField) addC(a frontend.Variable, c *fr.Element) frontend.Variable {
	return f.api.Add(a, c.BigInt(new(big.Int)))
}
func (f circuitField) mulC(a frontend.Variable, c *fr.Element) frontend.Variable {
	return f.api.Mul(a, c.BigInt(new(big.Int)))
}
func (f circuitField) pow5(a frontend.Variable) frontend.Variable {
	x2 := f.api.Mul(a, a)
	x4 := f.api.Mul(x2, x2)
	return f.api.Mul(x4, a)
}

var (
	four = fr.NewElement(4)
)

// HorizenLabs M4 external matrix.
func mExt[T any, F field[T]](f F, s *[4]T) {
	t0 := f.add(s[0], s[1])
	t1 := f.add(s[2], s[3])
	t2 := f.add(f.add(s[1], s[1]), t1)
	t3 := f.add(f.add(s[3], s[3]), t0)
	t4 := f.add(f.mulC(t1, &four), t3)
	t5 := f.add(f.mulC(t0, &four), t2)
	t6 := f.add(t3, t5)
	t7 := f.add(t2, t4)
	*s = [4]T{t6, t5, t7, t4}
}

func mInt[T any, F field[T]](f F, s *[4]T, diag *[4]fr.Element) {
	sum := f.add(f.add(s[0], s[1]), f.add(s[2], s[3]))
	for i := 0; i < 4; i++ {
		s[i] = f.add(f.mulC(s[i], &diag[i]), sum)
	}
}

func permute[T any, F field[T]](f F, s *[4]T) {
	p := params()
	mExt(f, s)
	for r := 0; r < p2RF/2; r++ {
		for i := 0; i < 4; i++ {
			s[i] = f.pow5(f.addC(s[i], &p.rc[r][i]))
		}
		mExt(f, s)
	}
	for r := p2RF / 2; r < p2RF/2+p2RP; r++ {
		s[0] = f.pow5(f.addC(s[0], &p.rc[r][0]))
		mInt(f, s, &p.diag)
	}
	for r := p2RF/2 + p2RP; r < p2RF+p2RP; r++ {
		for i := 0; i < 4; i++ {
			s[i] = f.pow5(f.addC(s[i], &p.rc[r][i]))
		}
		mExt(f, s)
	}
}

// iv is Noir's sponge domain: the message length shifted left 64 bits.
func iv(n int) fr.Element {
	var e fr.Element
	e.SetBigInt(new(big.Int).Lsh(big.NewInt(int64(n)), 64))
	return e
}

// Hash is Noir's `Poseidon2::hash(inputs, len)` for 1..3 inputs (one absorb block).
func Hash(in ...fr.Element) fr.Element {
	if len(in) == 0 || len(in) > 3 {
		panic("poseidon2: 1..3 inputs")
	}
	var s [4]fr.Element
	s[3] = iv(len(in))
	for i := range in {
		s[i].Add(&s[i], &in[i])
	}
	permute[fr.Element](nativeField{}, &s)
	return s[0]
}

// HashVar is Hash inside the circuit.
func HashVar(api frontend.API, in ...frontend.Variable) frontend.Variable {
	if len(in) == 0 || len(in) > 3 {
		panic("poseidon2: 1..3 inputs")
	}
	ivv := iv(len(in))
	s := [4]frontend.Variable{0, 0, 0, ivv.BigInt(new(big.Int))}
	for i := range in {
		s[i] = api.Add(s[i], in[i])
	}
	permute[frontend.Variable](circuitField{api}, &s)
	return s[0]
}
