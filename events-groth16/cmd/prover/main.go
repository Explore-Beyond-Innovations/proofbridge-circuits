// Command prover is the production events-circuit prover the relayer runs (plan D14). The development keys it can
// write are insecure until the phase 2 ceremony: testnet and local only.
//
//	prover prove --pk pk.bin --pk-sha256 <hex> --vk vk.json   < witness.json  -> {"proof":"0x…","publicInputs":[…]}
//	prover check --pk pk.bin --pk-sha256 <hex> --vk vk.json   proves and verifies a one-leaf claim; prints "ok"
//	prover setup --insecure-dev --out <dir>                    writes pk.bin and vk.json from events.DevSeed
//
// Exit codes: 0 done, 1 failed (reason on stderr), 2 usage, 3 a key file does not match its pin.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark/logger"

	events "github.com/Explore-Beyond-Innovations/proofbridge-circuits/events-groth16"
)

func fail(code int, f string, a ...any) {
	fmt.Fprintf(os.Stderr, "prover: "+f+"\n", a...)
	os.Exit(code)
}

func keyFlags(fs *flag.FlagSet) (*string, *string, *string) {
	return fs.String("pk", "", "proving key (raw gnark encoding)"),
		fs.String("pk-sha256", "", "sha256 the proving key must hash to"),
		fs.String("vk", "", "vk.json the proof must verify under")
}

func load(pk, pin, vk string) *events.Keys {
	if pk == "" || pin == "" || vk == "" {
		fail(2, "--pk, --pk-sha256 and --vk are required")
	}
	k, err := events.LoadKeys(pk, pin, vk)
	if errors.Is(err, events.ErrKeyPin) {
		fail(3, "%v", err)
	}
	if err != nil {
		fail(1, "keys: %v", err)
	}
	return k
}

func main() {
	logger.Disable() // stdout carries only the result
	if len(os.Args) < 2 {
		fail(2, "usage: prover prove|check|setup ...")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
	switch os.Args[1] {
	case "prove":
		pk, pin, vk := keyFlags(fs)
		if fs.Parse(os.Args[2:]) != nil {
			os.Exit(2)
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			fail(1, "stdin: %v", err)
		}
		var w events.WitnessJSON
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&w); err != nil {
			fail(1, "witness: %v", err)
		}
		k := load(*pk, *pin, *vk)
		out, err := k.ProveJSON(&w)
		if err != nil {
			fail(1, "%v", err)
		}
		j, _ := json.Marshal(out)
		fmt.Println(string(j))
	case "check":
		pk, pin, vk := keyFlags(fs)
		if fs.Parse(os.Args[2:]) != nil {
			os.Exit(2)
		}
		if _, err := load(*pk, *pin, *vk).ProveJSON(events.CheckWitness()); err != nil {
			fail(1, "check: %v", err)
		}
		fmt.Println("ok")
	case "setup":
		dev := fs.Bool("insecure-dev", false, "acknowledge the development setup is insecure (DevSeed is public)")
		out := fs.String("out", "", "directory for pk.bin and vk.json")
		if fs.Parse(os.Args[2:]) != nil {
			os.Exit(2)
		}
		if !*dev || *out == "" {
			fail(2, "setup writes only the insecure development keys: pass --insecure-dev and --out")
		}
		if err := os.MkdirAll(*out, 0o755); err != nil {
			fail(1, "%v", err)
		}
		pkf, err := os.Create(filepath.Join(*out, "pk.bin"))
		if err != nil {
			fail(1, "%v", err)
		}
		vkf, err := os.Create(filepath.Join(*out, "vk.json"))
		if err != nil {
			fail(1, "%v", err)
		}
		if err := events.WriteDevKeys(pkf, vkf); err != nil {
			fail(1, "setup: %v", err)
		}
		if pkf.Close() != nil || vkf.Close() != nil {
			fail(1, "setup: could not write the keys")
		}
	default:
		fail(2, "unknown subcommand %q", os.Args[1])
	}
}
