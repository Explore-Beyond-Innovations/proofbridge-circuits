package events

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// DevSeed seeds the development setup. Public on purpose: the keys it gives are insecure until the ceremony.
const DevSeed = "ProofBridge events-groth16 development setup v1 (insecure)"

// seeded is SHA-256 in counter mode over the seed: a reproducible stream, not a secure one.
type seeded struct {
	seed [32]byte
	ctr  uint64
	buf  []byte
}

func (s *seeded) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(s.buf) == 0 {
			var c [8]byte
			binary.BigEndian.PutUint64(c[:], s.ctr)
			s.ctr++
			h := sha256.Sum256(append(s.seed[:], c[:]...))
			s.buf = h[:]
		}
		k := copy(p[n:], s.buf)
		s.buf = s.buf[k:]
		n += k
	}
	return n, nil
}

// setupMu: DevSetup holds it for writing while crypto/rand.Reader is seeded; ProveJSON holds it for reading.
var setupMu sync.RWMutex

var systemRand = rand.Reader

// DevSetup runs the Groth16 setup with its toxic waste drawn from seed (gnark samples it from crypto/rand.Reader).
// It swaps the process-wide crypto/rand.Reader: ProveJSON waits it out, but other crypto/rand users in the
// process are not covered, so run it only in a process that does nothing else (setup, fixtures, tests).
func DevSetup(ccs constraint.ConstraintSystem, seed string) (groth16.ProvingKey, groth16.VerifyingKey, error) {
	setupMu.Lock()
	defer setupMu.Unlock()
	old := rand.Reader
	rand.Reader = &seeded{seed: sha256.Sum256([]byte(seed))}
	defer func() { rand.Reader = old }()
	return groth16.Setup(ccs)
}

// Compile compiles the events circuit over BLS12-381.
func Compile() (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &Circuit{})
}

// DevKeys compiles the circuit and returns the development keys, cached under the user cache dir by circuit hash.
func DevKeys() (constraint.ConstraintSystem, groth16.ProvingKey, groth16.VerifyingKey, error) {
	ccs, err := Compile()
	if err != nil {
		return nil, nil, nil, err
	}
	var cb bytes.Buffer
	if _, err := ccs.WriteTo(&cb); err != nil {
		return nil, nil, nil, err
	}
	id := sha256.Sum256(append(append(cb.Bytes(), DevSeed...), gnarkVersions()...))
	dir, _ := os.UserCacheDir()
	path := filepath.Join(dir, "proofbridge-events-groth16", hex.EncodeToString(id[:8]))
	pk, vk := groth16.NewProvingKey(ecc.BLS12_381), groth16.NewVerifyingKey(ecc.BLS12_381)
	if readKey(path+".pk", pk) && readKey(path+".vk", vk) {
		return ccs, pk, vk, nil
	}
	pk, vk, err = DevSetup(ccs, DevSeed)
	if err != nil {
		return nil, nil, nil, err
	}
	if os.MkdirAll(filepath.Dir(path), 0o755) == nil {
		writeKey(path+".pk", pk)
		writeKey(path+".vk", vk)
	}
	return ccs, pk, vk, nil
}

// gnarkVersions lists the github.com/consensys module versions: from the build info in a binary, from go.mod in a test.
func gnarkVersions() string {
	var mods []string
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if strings.HasPrefix(d.Path, "github.com/consensys/") {
				mods = append(mods, d.Path+"@"+d.Version)
			}
		}
	}
	if len(mods) == 0 {
		gomod, _ := os.ReadFile("go.mod")
		for _, line := range strings.Split(string(gomod), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && strings.HasPrefix(f[0], "github.com/consensys/") {
				mods = append(mods, f[0]+"@"+f[1])
			}
		}
	}
	sort.Strings(mods)
	return strings.Join(mods, ";")
}

func readKey(path string, k interface {
	UnsafeReadFrom(io.Reader) (int64, error)
}) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = k.UnsafeReadFrom(f)
	return err == nil
}

// writeKey writes through a temp file and a rename, so a reader never sees half a key.
func writeKey(path string, k interface {
	WriteRawTo(io.Writer) (int64, error)
}) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return
	}
	_, err = k.WriteRawTo(f)
	f.Close()
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
}
