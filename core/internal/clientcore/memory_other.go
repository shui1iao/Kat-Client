//go:build !windows

package clientcore

import (
	"github.com/shui1iao/Kat/internal/userio"

	"strconv"
	"strings"
)

func processMemorySnapshot() (privateBytes *uint64, workingSetBytes uint64, ok bool) {
	b, err := userio.ReadFile("/proc/self/status")
	if err != nil {
		return nil, 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "VmRSS:" {
			kb, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				return nil, 0, false
			}
			// VmRSS measures residency, not private committed memory.
			return nil, kb * 1024, true
		}
	}
	return nil, 0, false
}

// processMemoryBytes reports resident set size from /proc when available.
func processMemoryBytes() (uint64, bool) {
	_, ws, ok := processMemorySnapshot()
	return ws, ok
}

func processHandleCount() (uint64, bool) { return 0, false }

func processStaticDataBytes() uint64 { return 0 }
