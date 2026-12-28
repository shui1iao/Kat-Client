package clientcore

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestControlHandoverSwapDuringCheckpoint(t *testing.T) {
	for _, target := range []string{"source", "history"} {
		t.Run(target, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, FormatJSON.filename())
			hist := filepath.Join(dir, "traffic-history.json")
			// Leave enough time for a concurrent writer while hashing the source.
			text := initialDocument + strings.Repeat(" ", 5<<20)
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(hist, []byte(`{"total_up":17}`), 0600); err != nil {
				t.Fatal(err)
			}
			want, err := persistedCheckpoint(dir, path)
			if err != nil {
				t.Fatal(err)
			}
			dst, replacement := hist, `{"total_up":91}`
			if target == "source" {
				dst, replacement = path, strings.Replace(initialDocument, "7890", "8888", 1)
			}
			tmp := filepath.Join(dir, "replacement")
			if err := os.WriteFile(tmp, []byte(replacement), 0600); err != nil {
				t.Fatal(err)
			}
			// Replace after the history descriptor opens: both checkpoint
			// descriptors now refer to the original files, not their replacements.
			fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			watch := os.NewFile(uintptr(fd), "inotify")
			defer watch.Close()
			if err := watch.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err = syscall.InotifyAddWatch(fd, hist, syscall.IN_OPEN); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if _, err := watch.Read(make([]byte, 4096)); err != nil {
					done <- err
					return
				}
				done <- os.Rename(tmp, dst)
			}()
			h, err := OpenHandover(dir, want)
			if h != nil {
				defer h.Close()
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err != nil {
				if de, ok := err.(*Error); !ok || target != "source" || de.Code != "document_changed" {
					t.Fatal(err)
				}
				t.Log("refused:", err)
				return
			}
			t.Logf("accepted: http_port=%d total_up=%d", h.doc.client.HTTPPort, h.history.TotalUp)
			if h.doc.text != text || h.history.TotalUp != 17 {
				t.Fatal("admitted uncheckpointed bytes")
			}
		})
	}
}
