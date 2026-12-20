package clientcore

import (
	"runtime"
	"testing"
)

func TestProcessMemoryBytesReportsOwnProcess(t *testing.T) {
	mem, ok := processMemoryBytes()
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		if !ok || mem == 0 {
			t.Fatalf("expected own process memory, got %d ok=%v", mem, ok)
		}
	}
}

func TestProcessMemoryPrivateIsMeasuredNotRSS(t *testing.T) {
	priv, ws, ok := processMemorySnapshot()
	if runtime.GOOS == "windows" && (!ok || priv == nil) {
		t.Fatal("missing Windows PrivateUsage")
	}
	if runtime.GOOS != "windows" && priv != nil {
		t.Fatal("private bytes unavailable on this backend")
	}
	if runtime.GOOS == "linux" && (!ok || ws == 0) {
		t.Fatal("missing Linux RSS")
	}
}
