// Command generate writes the passkey vectors with gopass's own code.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/elpasaporte/formato/internal/vectors"
)

func main() {
	dir := flag.String("dir", "vectors", "the folder to write gopass-<version>.json to")
	flag.Parse()

	if err := run(*dir); err != nil {
		fmt.Fprintln(os.Stderr, "generate:", err)
		os.Exit(1)
	}
}

func run(dir string) (err error) {
	name, err := vectors.FileName()
	if err != nil {
		return fmt.Errorf("name the file: %w", err)
	}

	out := filepath.Join(dir, name)

	home, err := os.MkdirTemp("", "formato-")
	if err != nil {
		return fmt.Errorf("make a gopass home: %w", err)
	}

	defer func() {
		err = errors.Join(err, os.RemoveAll(home))
	}()

	for key, value := range vectors.ConfigEnv(home) {
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf("set %s: %w", key, err)
		}
	}

	v, err := vectors.Generate(context.Background())
	if err != nil {
		return fmt.Errorf("generate: %w", err)
	}

	data, err := vectors.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	if err := os.WriteFile(out, data, 0o644); err != nil { //nolint:gosec,mnd // the vectors are public test data
		return fmt.Errorf("write %s: %w", out, err)
	}

	return nil
}
