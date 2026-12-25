//go:build windows

package clientcore

import (
	"sync"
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

var procGetProcessHandleCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")

func processHandleCount() (uint64, bool) {
	if procGetProcessHandleCount.Find() != nil {
		return 0, false
	}
	var n uint32
	r, _, _ := procGetProcessHandleCount.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n)))
	return uint64(n), r != 0
}

// processStaticDataBytes is the writable section size of this executable. It
// is charged to private bytes from process start whether or not it is touched
// (Go 1.26 reserves 32 MiB there for its FIPS entropy source) and never grows.
var processStaticDataBytes = sync.OnceValue(func() uint64 {
	const (
		unchangedRefcount = 2          // GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT
		sectionWritable   = 0x80000000 // IMAGE_SCN_MEM_WRITE
	)
	var h windows.Handle
	if windows.GetModuleHandleEx(unchangedRefcount, nil, &h) != nil || h == 0 {
		return 0
	}
	base := uintptr(h)
	at := func(off uintptr) unsafe.Pointer {
		p := base + off
		return *(*unsafe.Pointer)(unsafe.Pointer(&p))
	}
	// The loader already validated these headers; they are mapped read-only.
	if *(*uint16)(at(0)) != 0x5a4d { // MZ
		return 0
	}
	pe := uintptr(*(*uint32)(at(0x3c)))
	if pe == 0 || pe > 0x1000-24 || *(*uint32)(at(pe)) != 0x4550 { // PE\0\0
		return 0
	}
	count, optional := uintptr(*(*uint16)(at(pe + 6))), uintptr(*(*uint16)(at(pe + 20)))
	first := pe + 24 + optional
	if count > 96 || first+count*40 > 0x1000 {
		return 0
	}
	var total uint64
	for i := range count {
		section := first + i*40
		if *(*uint32)(at(section + 36))&sectionWritable != 0 {
			total += uint64(*(*uint32)(at(section + 8)))
		}
	}
	return total
})
