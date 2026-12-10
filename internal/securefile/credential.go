package securefile

import (
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// ReadCredential opens a protected credential without following symlinks,
// validates the opened inode, and reads a bounded single-line value. The
// caller receives categories only; path and contents never enter errors.
func ReadCredential(path string, maximum int64) (string, error) {
	data, err := ReadProtected(path, maximum)
	if err != nil {
		return "", errors.New("credential file rejected")
	}
	value := strings.TrimSuffix(string(data), "\n")
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return "", errors.New("credential file rejected")
	}
	return value, nil
}

// ReadProtected reads one bounded, regular, single-link, owner-only file.
func ReadProtected(path string, maximum int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" || maximum < 1 {
		return nil, errors.New("protected file rejected")
	}
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("protected file rejected")
	}
	file := os.NewFile(uintptr(descriptor), "protected-credential")
	if file == nil {
		_ = unix.Close(descriptor)
		return nil, errors.New("protected file rejected")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() < 1 || info.Size() > maximum {
		return nil, errors.New("protected file rejected")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(descriptor, &stat); err != nil || stat.Nlink != 1 {
		return nil, errors.New("protected file rejected")
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(data)) < 1 || int64(len(data)) > maximum {
		return nil, errors.New("protected file rejected")
	}
	return data, nil
}
