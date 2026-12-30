//go:build linux

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// shrinkPipeIfSupported sets a Linux pipe buffer to 4096 bytes (one page) so
// mid-batch watch broken-pipe tests block deterministically on line 2 even when
// the kernel pipe would otherwise buffer all small lines in memory.
func shrinkPipeIfSupported(f *os.File) int {
	sz, err := unix.FcntlInt(f.Fd(), unix.F_SETPIPE_SZ, 4096)
	if err == nil && sz > 0 {
		return sz
	}
	if cur, err := unix.FcntlInt(f.Fd(), unix.F_GETPIPE_SZ, 0); err == nil && cur > 0 {
		return cur
	}
	return 65536
}
