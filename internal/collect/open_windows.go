//go:build windows

package collect

// openNonBlockFlag is 0 on Windows where POSIX O_NONBLOCK does not apply.
const openNonBlockFlag = 0
