//go:build !linux

package main

import "os"

func shrinkPipeIfSupported(_ *os.File) int {
	return 16384
}
