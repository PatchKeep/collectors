//go:build !windows

package collect

import "syscall"

// openNonBlockFlag prevents opening a FIFO/named pipe from blocking
// indefinitely before f.Stat() verifies IsRegular().
const openNonBlockFlag = syscall.O_NONBLOCK
