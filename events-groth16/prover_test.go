package events

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	gbls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/witness"
)

var (
	devOnce            sync.Once
	devDir, devPkSha   string
	devPkBytes, devVkJ []byte
	devErr             error
)

// devKeyFiles runs the development setup once into a temp dir: pk.bin, vk.json and the pk's sha256.
func devKeyFiles(t *testing.T) (pk, vk, pin string) {
	t.Helper()
	devOnce.Do(func() {
		devDir, devErr = os.MkdirTemp("", "pb-prover-keys-")
		if devErr != nil {
			return
		}
		var pkb, vkb bytes.Buffer
		if devErr = WriteDevKeys(&pkb, &vkb); devErr != nil {
			return
		}
		devPkBytes, devVkJ = pkb.Bytes(), vkb.Bytes()
		sum := sha256.Sum256(devPkBytes)
		devPkSha = hex.EncodeToString(sum[:])
		if devErr = os.WriteFile(filepath.Join(devDir, "pk.bin"), devPkBytes, 0o644); devErr != nil {
			return
		}
		devErr = os.WriteFile(filepath.Join(devDir, "vk.json"), devVkJ, 0o644)
	})
	if devErr != nil {
		t.Fatal(devErr)
	}
	return filepath.Join(devDir, "pk.bin"), filepath.Join(devDir, "vk.json"), devPkSha
}

func hexEl(e fr.Element) string { b := e.Bytes(); return "0x" + hex.EncodeToString(b[:]) }

// witnessOf renders a statement the way the relayer does: leanInputs padded to 32, numbers as decimal strings.
func witnessOf(s Statement) *WitnessJSON {
	p := s.Proof
	w := &WitnessJSON{
		NullifierHash: hexEl(s.NullifierHash), OrderHash: hexEl(s.OrderHash), TargetRoot: hexEl(s.TargetRoot),
		LeafDomain: fmt.Sprint(s.LeafDomain), Secret: hexEl(s.Secret), LeafIndex: fmt.Sprint(p.LeafIndex),
		Width: fmt.Sprint(p.Width), PathLen: fmt.Sprint(len(p.Siblings)), PeaksLen: fmt.Sprint(len(p.Peaks)),
		ChosenPeak: fmt.Sprint(p.ChosenPeak),
		PrevRoot:   hexEl(s.PrevRoot), PrevWidth: fmt.Sprint(s.Link.PrevWidth), LinkFirstNew: hexEl(s.Link.FirstNew),
	}
	for h := 0; h < H; h++ {
		w.LinkOldPeaks = append(w.LinkOldPeaks, hexEl(s.Link.OldPk[h]))
		w.LinkNewPeaks = append(w.LinkNewPeaks, hexEl(s.Link.NewPk[h]))
		w.LinkNewRight = append(w.LinkNewRight, hexEl(s.Link.R[h]))
	}
	for i := 0; i < D; i++ {
		sib, par, left := "0x"+strings.Repeat("0", 64), "0x"+strings.Repeat("0", 64), false
		if i < len(p.Siblings) {
			sib, par, left = hexEl(p.Siblings[i]), fmt.Sprint(p.ParentIdx[i]), p.SibIsLeft[i]
		}
		w.Siblings, w.ParentIndex, w.SibIsLeft = append(w.Siblings, sib), append(w.ParentIndex, par), append(w.SibIsLeft, left)
	}
	for j := 0; j < P; j++ {
		pk := "0x" + strings.Repeat("0", 64)
		if j < len(p.Peaks) {
			pk = hexEl(p.Peaks[j])
		}
		w.Peaks = append(w.Peaks, pk)
	}
	return w
}

func loadDev(t *testing.T) *Keys {
	t.Helper()
	pk, vk, pin := devKeyFiles(t)
	k, err := LoadKeys(pk, pin, vk)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// verifyOut checks a prover answer independently: the proof bytes parse and verify under vk.json for the inputs given.
func verifyOut(t *testing.T, out *ProofJSON, want [NPublic]fr.Element) {
	t.Helper()
	raw, err := hex.DecodeString(strings.TrimPrefix(out.Proof, "0x"))
	if err != nil || len(raw) != 384 {
		t.Fatalf("proof is not 384 bytes of hex (%d)", len(raw))
	}
	if len(out.PublicInputs) != NPublic {
		t.Fatalf("want 5 public inputs, got %d", len(out.PublicInputs))
	}
	for i, e := range want {
		if out.PublicInputs[i] != hexEl(e) {
			t.Fatalf("public input %d: %s != %s", i, out.PublicInputs[i], hexEl(e))
		}
	}
	vk, err := ParseVkJSON(devVkJ)
	if err != nil {
		t.Fatal(err)
	}
	var p gbls.Proof
	off := 0
	for _, dst := range []interface{ SetBytes([]byte) (int, error) }{&p.Ar, &p.Bs, &p.Krs} {
		n, err := dst.SetBytes(raw[off:])
		if err != nil {
			t.Fatal(err)
		}
		off += n
	}
	pw, _ := witness.New(ecc.BLS12_381.ScalarField())
	vals := make(chan any, NPublic)
	for _, e := range want {
		vals <- e
	}
	close(vals)
	if err := pw.Fill(NPublic, 0, vals); err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(&p, vk, pw); err != nil {
		t.Fatalf("the proof does not verify: %v", err)
	}
}

// The prover proves the three sample statements (domains 3, 1, 0 from a 1,000-leaf tree) and each verifies.
func TestProverProvesTheSampleStatements(t *testing.T) {
	k := loadDev(t)
	for _, s := range SampleStatements() {
		out, err := k.ProveJSON(witnessOf(s))
		if err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
		verifyOut(t, out, s.Public())
	}
}

// The development setup's vk.json is the VK the deployed verifiers carry (parity.json's vk_soroban).
func TestDevVkIsTheParityVk(t *testing.T) {
	devKeyFiles(t)
	raw, err := os.ReadFile(parityPath())
	if os.IsNotExist(err) && os.Getenv("PB_PARITY_REQUIRED") == "" {
		t.Skipf("no parity file at %s", parityPath())
	}
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vk VkJSON `json:"vk_soroban"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var got VkJSON
	if err := json.Unmarshal(devVkJ, &got); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(f.Vk)
	if !bytes.Equal(a, b) {
		t.Fatal("the development vk.json differs from parity.json's vk_soroban")
	}
}

// Two setups give byte-identical proving keys, so the key's sha256 can be pinned and rebuilt in an image build.
func TestDevProvingKeyIsReproducible(t *testing.T) {
	devKeyFiles(t)
	var pkb, vkb bytes.Buffer
	if err := WriteDevKeys(&pkb, &vkb); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pkb.Bytes(), devPkBytes) || !bytes.Equal(vkb.Bytes(), devVkJ) {
		t.Fatal("two development setups wrote different key files")
	}
}

func TestProverRefusesAChangedOrderHash(t *testing.T) {
	k := loadDev(t)
	s := SampleStatements()[1]
	w := witnessOf(s)
	other := s.OrderHash
	one := fr.One()
	other.Add(&other, &one)
	w.OrderHash = hexEl(other)
	if _, err := k.ProveJSON(w); err == nil || !strings.Contains(err.Error(), "does not satisfy") {
		t.Fatalf("a changed order hash was proven: %v", err)
	}
}

func TestProverRefusesAKeyOffItsPin(t *testing.T) {
	pk, vk, pin := devKeyFiles(t)
	bad := strings.Repeat("0", 64)
	for name, p := range map[string]string{"wrong pin": bad, "no pin": ""} {
		if _, err := LoadKeys(pk, p, vk); !errors.Is(err, ErrKeyPin) {
			t.Fatalf("%s: want ErrKeyPin, got %v", name, err)
		}
	}
	// a flipped byte in the key file with the old pin
	b := append([]byte(nil), devPkBytes...)
	b[len(b)/2] ^= 1
	tampered := filepath.Join(t.TempDir(), "pk.bin")
	if err := os.WriteFile(tampered, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeys(tampered, pin, vk); !errors.Is(err, ErrKeyPin) {
		t.Fatalf("a tampered key passed its pin: %v", err)
	}
}

// A proving key that does not belong to vk.json (pinned correctly) gives proofs the self-check refuses.
func TestProverRefusesAProvingKeyOfAnotherSetup(t *testing.T) {
	_, vk, _ := devKeyFiles(t)
	ccs, err := Compile()
	if err != nil {
		t.Fatal(err)
	}
	pk2, _, err := DevSetup(ccs, DevSeed+" other")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if _, err := pk2.WriteRawTo(&b); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pk.bin")
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b.Bytes())
	k, err := LoadKeys(path, hex.EncodeToString(sum[:]), vk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.ProveJSON(CheckWitness()); err == nil || !strings.Contains(err.Error(), "does not verify under the VK") {
		t.Fatalf("a proof from another setup passed the self-check: %v", err)
	}
}

func TestProverRefusesMalformedWitnesses(t *testing.T) {
	k := loadDev(t)
	plusR := func(h string) string {
		v, _ := new(big.Int).SetString(h, 0)
		return "0x" + v.Add(v, fr.Modulus()).Text(16)
	}
	plus32 := func(d string) string {
		v, _ := new(big.Int).SetString(d, 0)
		return v.Add(v, big.NewInt(1<<32)).String()
	}
	// each value reduces to the valid one mod r (or is in range for the circuit), so only the parser can refuse it
	cases := map[string]struct {
		mutate func(w *WitnessJSON)
		want   string
	}{
		"order hash plus r":      {func(w *WitnessJSON) { w.OrderHash = plusR(w.OrderHash) }, "order_hash is not below r"},
		"sibling plus r":         {func(w *WitnessJSON) { w.Siblings[0] = plusR(w.Siblings[0]) }, "siblings[0] is not below r"},
		"leaf index plus 2^32":   {func(w *WitnessJSON) { w.LeafIndex = plus32(w.LeafIndex) }, "leaf_index does not fit 32 bits"},
		"parent index plus 2^32": {func(w *WitnessJSON) { w.ParentIndex[0] = plus32(w.ParentIndex[0]) }, "parent_index[0] does not fit 32 bits"},
		"missing target root":    {func(w *WitnessJSON) { w.TargetRoot = "" }, "target_root is missing"},
		"not a number":           {func(w *WitnessJSON) { w.Width = "one" }, "width is not a number"},
		"33 peaks":               {func(w *WitnessJSON) { w.Peaks = append(make([]string, P), "0") }, "longer than 32"},
	}
	for name, c := range cases {
		w := witnessOf(SampleStatements()[0])
		c.mutate(w)
		if _, err := k.ProveJSON(w); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: want %q, got %v", name, c.want, err)
		}
	}
}

// A malformed secret is refused without the error repeating it (the relayer logs stderr).
func TestProverErrorsDoNotEchoTheSecret(t *testing.T) {
	k := loadDev(t)
	w := witnessOf(SampleStatements()[0])
	near := w.Secret[:len(w.Secret)-4] + " " + w.Secret[len(w.Secret)-4:]
	w.Secret = near
	_, err := k.ProveJSON(w)
	if err == nil || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("a malformed secret: %v", err)
	}
	if strings.Contains(err.Error(), near) || strings.Contains(err.Error(), near[2:12]) {
		t.Fatalf("the error repeats the secret: %v", err)
	}
}

// A proof never runs on the seeded source: ProveJSON waits out a dev setup, and refuses a swapped reader.
func TestProverNeverProvesOnTheSeededSource(t *testing.T) {
	k := loadDev(t)
	ccs, err := Compile()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, _, err := DevSetup(ccs, DevSeed+" concurrent"); err != nil {
			t.Error(err)
		}
	}()
	for setupMu.TryRLock() {
		setupMu.RUnlock()
		select {
		case <-done:
			t.Fatal("setup finished before the test saw it start")
		default:
			runtime.Gosched()
		}
	}
	if _, err := k.ProveJSON(CheckWitness()); err != nil {
		t.Fatalf("prove after setup: %v", err)
	}
	select {
	case <-done:
	default:
		t.Fatal("ProveJSON ran while the dev setup held the seeded source")
	}

	old := rand.Reader
	rand.Reader = &seeded{}
	_, err = k.ProveJSON(CheckWitness())
	rand.Reader = old
	if err == nil || !strings.Contains(err.Error(), "system source") {
		t.Fatalf("a swapped crypto/rand.Reader: %v", err)
	}
}

// The binary: setup, check, prove on stdin, and its exit codes.
func TestProverCommand(t *testing.T) {
	pk, vk, pin := devKeyFiles(t)
	bin := filepath.Join(t.TempDir(), "prover")
	if out, err := exec.Command("go", "build", "-o", bin, "./cmd/prover").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(stdin []byte, args ...string) (string, string, int) {
		c := exec.Command(bin, args...)
		c.Stdin = bytes.NewReader(stdin)
		var o, e bytes.Buffer
		c.Stdout, c.Stderr = &o, &e
		err := c.Run()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return o.String(), e.String(), code
	}
	keys := []string{"--pk", pk, "--pk-sha256", pin, "--vk", vk}

	if out, errs, code := run(nil, append([]string{"check"}, keys...)...); code != 0 || strings.TrimSpace(out) != "ok" {
		t.Fatalf("check: %d %q %s", code, out, errs)
	}
	s := SampleStatements()[2]
	wj, _ := json.Marshal(witnessOf(s))
	out, errs, code := run(wj, append([]string{"prove"}, keys...)...)
	if code != 0 {
		t.Fatalf("prove: %d %s", code, errs)
	}
	var got ProofJSON
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stdout is not one JSON answer: %q", out)
	}
	verifyOut(t, &got, s.Public())

	wrong := []string{"--pk", pk, "--pk-sha256", strings.Repeat("ab", 32), "--vk", vk}
	if _, errs, code := run(wj, append([]string{"prove"}, wrong...)...); code != 3 || !strings.Contains(errs, "pin") {
		t.Fatalf("a wrong key pin: exit %d %s", code, errs)
	}
	if _, _, code := run(wj, "prove", "--pk", pk, "--vk", vk); code != 2 {
		t.Fatalf("no --pk-sha256: exit %d, want 2", code)
	}
	if _, _, code := run([]byte(`{"nullifier_hash":"0","extra":1}`), append([]string{"prove"}, keys...)...); code != 1 {
		t.Fatalf("an unknown witness field: exit %d", code)
	}
	if _, _, code := run(nil, "setup", "--out", t.TempDir()); code != 2 {
		t.Fatalf("setup without --insecure-dev: exit %d", code)
	}
	dir := t.TempDir()
	if _, errs, code := run(nil, "setup", "--insecure-dev", "--out", dir); code != 0 {
		t.Fatalf("setup: %d %s", code, errs)
	}
	b, err := os.ReadFile(filepath.Join(dir, "pk.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != pin {
		t.Fatal("the command's setup wrote another proving key than the package's")
	}
}
