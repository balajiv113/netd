//go:build unix

package embedded

import (
	"fmt"
	"os"
	"syscall"
)

func ours(dir string) error {
	i, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if s, ok := i.Sys().(*syscall.Stat_t); !i.IsDir() || !ok || int(s.Uid) != os.Getuid() || i.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s belongs to someone else, or others can change it", dir)
	}
	return nil
}
