//go:build !windows

package collect

import (
	"os"
	"syscall"
)

func lockFileNonBlocking(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
