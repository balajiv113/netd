//go:build unix

// Package embedded makes files of what is embedded in a program.
package embedded

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// File returns the path of a file with what was compressed, in the user's cache
// directory. It is made if it is not there yet, or is not what it should be.
func File(name string, compressed []byte) (string, error) {
	z, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(z)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	cache, err := os.UserCacheDir()
	if err != nil {
		// Without a home directory, as some services are.
		cache = filepath.Join(os.TempDir(), fmt.Sprintf("netd-%d", os.Getuid()))
	}
	dir := filepath.Join(cache, "netd", fmt.Sprintf("%x", sum[:8]))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// Others may have made it first if the cache is in a shared directory.
	if err := ours(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return path, os.Chmod(path, 0o700)
	}
	// Another program may do the same now, or run the old file.
	f, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if e := f.Chmod(0o700); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	return path, err
}
