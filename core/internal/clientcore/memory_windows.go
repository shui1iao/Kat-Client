//go:build windows

package clientcore

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// processMemoryCountersEx mirrors PROCESS_MEMORY_COUNTERS_EX (psapi.h).
type processMemoryCountersEx struct {
	cb                         uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
	privateUsage               uintptr
}

var procGetProcessMemoryInfo = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

// processMemorySnapshot reports this core process private bytes and working set.
func processMemorySnapshot() (privateBytes *uint64, workingSetBytes uint64, ok bool) {
	if procGetProcessMemoryInfo.Find() != nil {
		return nil, 0, false
	}
	var c processMemoryCountersEx
	c.cb = uint32(unsafe.Sizeof(c))
	r, _, _ := procGetProcessMemoryInfo.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&c)), uintptr(c.cb))
	if r == 0 {
		return nil, 0, false
	}
	priv := uint64(c.privateUsage)
	return &priv, uint64(c.workingSetSize), true
}

// processMemoryBytes reports this core process working set, matching Windows
// Task Manager memory and Linux VmRSS. ok=false when the API is unavailable.
func processMemoryBytes() (uint64, bool) {
	_, ws, ok := processMemorySnapshot()
	return ws, ok
}
