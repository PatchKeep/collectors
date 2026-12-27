//go:build !windows

package collect

import (
	"os"
	"syscall"
)

func mkdirPrivate(path string) error {
	return os.Mkdir(path, 0o700)
}

// verifyPrivateDir reports whether path/info (from os.Lstat) is a real
// directory inaccessible to group and others (0o077 bits clear).
func verifyPrivateDir(_ string, info os.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm()&0o077 == 0
}

func isOwnedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}

// isSafeHelperDir reports whether info is a real directory owned by the
// current user and not writable by group or others.
func isSafeHelperDir(info os.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm()&0o022 == 0 && isOwnedByCurrentUser(info)
}

// ensureSafeHelperDir opens dir without following symlinks, verifies it is a
// directory owned by the current user, and if group/other write bits are set
// (e.g. 0775 from Ubuntu's default umask 0002 + `mkdir -p ~/.patchkeep/bin`),
// tightens the open fd to 0700 via fchmod and re-verifies with fstat. Symlinks
// and directories owned by another user are always rejected.
func ensureSafeHelperDir(dir string) bool {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false
	}
	if st.Uid != uint32(os.Geteuid()) {
		return false
	}
	if st.Mode&0o022 != 0 {
		if err := syscall.Fchmod(fd, 0o700); err != nil {
			return false
		}
		if err := syscall.Fstat(fd, &st); err != nil {
			return false
		}
	}
	return st.Uid == uint32(os.Geteuid()) && st.Mode&0o022 == 0
}

// isSafeHelperFile reports whether info is a regular executable file owned by
// the current user and not writable by group or others.
func isSafeHelperFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o100 != 0 && info.Mode().Perm()&0o022 == 0 && isOwnedByCurrentUser(info)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return errWrite
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return errWrite
	}
	return nil
}
