// Command pbprove is the test prover the contracts' tests call (forge `vm.ffi`, the Soroban fixture writer), on the
// development keys (insecure until the ceremony). Output is ABI-encoded hex on stdout, like the Noir scripts it replaces.
//
//	pbprove nullifiers <orderHash> [secret]  -> (bytes32 domain-0 nullifier (the maker's, unlocking on the order chain), bytes32 domain-1 nullifier (the bridger's), bytes32 secret)
//	pbprove genesis                                                           -> (bytes32 genesis root, bytes32 genesis order hash, uint256 genesis side)
//	pbprove deposit [--prev N] <nullifier> <orderHash> <isAd> <secret> <orderHash...>  -> (bytes proof, bytes32[] publicInputs)
//	pbprove event [--prev N] <domain> <subject>                                -> (bytes proof, bytes32[] publicInputs)
//
// Every tree starts with the genesis entry, as the tree contracts create it: entry 1 is keccak256("ProofBridge.genesis")
// with side 255, and the listed order hashes follow as entries 2, 3, ... (all on the claimed side).
//
// The five public inputs are [nullifier, orderHash, targetRoot, leafDomain, prevRoot]. prevRoot is the tree's root when
// it held N entries, the genesis entry included (--prev; default: every entry before the claimed one, so a call with
// one order hash links from the genesis root, as does any call with --prev 1). The claimed entry must come after it.
package main

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	gbls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/logger"

	events "github.com/Explore-Beyond-Innovations/proofbridge-circuits/events-groth16"
)

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "pbprove: "+f+"\n", a...)
	os.Exit(1)
}

func word(h string) [32]byte {
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil || len(b) > 32 {
		fail("bad word %q", h)
	}
	var w [32]byte
	copy(w[32-len(b):], b)
	return w
}

// modR reduces a 32-byte word mod r (the escrows' field_mod).
func modR(h string) fr.Element {
	w := word(h)
	var e fr.Element
	e.SetBytes(w[:])
	return e
}

// canonical parses a word that must already be below r (nullifier, secret).
func canonical(h string) fr.Element {
	w := word(h)
	x := new(big.Int).SetBytes(w[:])
	if x.Cmp(fr.Modulus()) >= 0 {
		fail("%s is not below r", h)
	}
	var e fr.Element
	e.SetBigInt(x)
	return e
}

func w32(e fr.Element) []byte { b := e.Bytes(); return b[:] }

func pad32(n int) []byte {
	var w [32]byte
	big.NewInt(int64(n)).FillBytes(w[:])
	return w[:]
}

// abiProof is abi.encode(bytes proof, bytes32[] inputs).
func abiProof(proof []byte, inputs [events.NPublic]fr.Element) string {
	plen := (len(proof) + 31) / 32 * 32
	out := append(pad32(64), pad32(64+32+plen)...)
	out = append(out, pad32(len(proof))...)
	out = append(out, proof...)
	out = append(out, make([]byte, plen-len(proof))...)
	out = append(out, pad32(len(inputs))...)
	for _, e := range inputs {
		out = append(out, w32(e)...)
	}
	return "0x" + hex.EncodeToString(out)
}

func prove(s events.Statement) string {
	ccs, pk, vk, err := events.DevKeys()
	if err != nil {
		fail("keys: %v", err)
	}
	a, err := s.Assignment()
	if err != nil {
		fail("assignment: %v", err)
	}
	w, err := frontend.NewWitness(a, ecc.BLS12_381.ScalarField())
	if err != nil {
		fail("witness: %v", err)
	}
	p, err := groth16.Prove(ccs, pk, w)
	if err != nil {
		fail("prove: %v", err)
	}
	pub, _ := w.Public()
	if err := groth16.Verify(p, vk, pub); err != nil {
		fail("self-verify: %v", err)
	}
	return abiProof(p.(*gbls.Proof).MarshalSolidity(), s.Public())
}

// prevFlag strips a leading `--prev N` (0 = not given).
func prevFlag(args []string) (uint64, []string) {
	if len(args) >= 2 && args[0] == "--prev" {
		n, err := strconv.ParseUint(args[1], 10, 31)
		if err != nil || n == 0 {
			fail("--prev must be a width of at least 1")
		}
		return n, args[2:]
	}
	return 0, args
}

// linked fills the statement's link from width prev (0 = the width just before the claimed entry, number k from 1,
// the genesis entry being number 1).
func linked(s events.Statement, tree *events.MMR, prev, k uint64) events.Statement {
	if prev == 0 {
		prev = k - 1
	}
	if prev == 0 || prev >= k {
		fail("the link needs 1 <= prev < the claimed entry's number (prev=%d, entry=%d)", prev, k)
	}
	s.PrevRoot, s.Link = tree.RootAt(prev), tree.Link(prev)
	return s
}

func main() {
	logger.Disable() // stdout carries only the ABI-encoded result
	if len(os.Args) < 2 {
		fail("usage: pbprove nullifiers|genesis|deposit|event ...")
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "nullifiers":
		if len(args) != 1 && len(args) != 2 {
			fail("nullifiers <orderHash> [secret]")
		}
		oh := modR(args[0])
		var secret fr.Element
		if len(args) == 2 {
			secret = canonical(args[1]) // a fixed secret, for reproducible fixtures
		} else if _, err := secret.SetRandom(); err != nil {
			fail("rand: %v", err)
		}
		d0, d1 := events.Nullifier(secret, oh, 0), events.Nullifier(secret, oh, 1)
		fmt.Print("0x" + hex.EncodeToString(append(append(w32(d0), w32(d1)...), w32(secret)...)))
	case "genesis":
		if len(args) != 0 {
			fail("genesis takes no arguments")
		}
		oh := events.GenesisOrderHash()
		fmt.Print("0x" + hex.EncodeToString(append(append(w32(events.GenesisRoot()), oh[:]...), pad32(events.GenesisSide)...)))
	case "deposit":
		prev, args := prevFlag(args)
		if len(args) < 5 {
			fail("deposit [--prev N] <nullifier> <orderHash> <isAd> <secret> <orderHash...>")
		}
		isAd, err := strconv.ParseBool(args[2])
		if err != nil {
			fail("isAd: %v", err)
		}
		var dom uint64
		if isAd {
			dom = 1
		}
		oh := modR(args[1])
		tree := events.NewGenesisMMR()
		var li, k uint64
		found := false
		for n, l := range args[4:] {
			x := modR(l)
			i := tree.Append(events.Hash(x, fr.NewElement(dom)))
			if x.Equal(&oh) && !found {
				li, k, found = i, uint64(n)+2, true // the genesis entry is number 1
			}
		}
		if !found {
			fail("order hash not among the leaves")
		}
		fmt.Print(prove(linked(events.Statement{
			NullifierHash: canonical(args[0]), OrderHash: oh, TargetRoot: tree.Root(), LeafDomain: dom,
			Secret: canonical(args[3]), Proof: tree.Prove(li),
		}, tree, prev, k)))
	case "event":
		prev, args := prevFlag(args)
		if len(args) != 2 {
			fail("event [--prev N] <domain> <subject>")
		}
		dom, err := strconv.ParseUint(args[0], 10, 32)
		if err != nil || dom < 2 {
			fail("event domain must be 2 or more")
		}
		s := modR(args[1])
		tree := events.NewGenesisMMR()
		tree.Append(events.Hash(s, fr.NewElement(0)))
		tree.Append(events.Hash(s, fr.NewElement(1)))
		li := tree.Append(events.Hash(s, fr.NewElement(dom)))
		fmt.Print(prove(linked(events.Statement{OrderHash: s, TargetRoot: tree.Root(), LeafDomain: dom, Proof: tree.Prove(li)}, tree, prev, 4)))
	default:
		fail("unknown subcommand %q", os.Args[1])
	}
}
