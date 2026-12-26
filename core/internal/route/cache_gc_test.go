package route

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func cachePinSeq(path string) uint64 {
	parsedCache.Lock()
	defer parsedCache.Unlock()
	return parsedCache.m[path].pinSeq
}

func TestParsedCacheCollectsUnusedPaths(t *testing.T) {
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "set"), filepath.Join(dir, "geo"), filepath.Join(dir, "asn"), filepath.Join(dir, "site")}
	cachePut(paths[0], "set", new(setData))
	cachePut(paths[1], "geo", new(geoDB))
	cachePut(paths[2], "asn", new(asnDB))
	cachePut(paths[3], "site", new(siteDB))
	runtime.GC()
	for _, path := range paths {
		if cacheGet(path, filepath.Base(path)) == nil {
			t.Fatal("startup pin lost", path)
		}
		cacheUnpin(path, cachePinSeq(path)) // fire the TTL callback without a 5s sleep
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		runtime.GC()
		// Do not look up expired entries through cacheGet: that itself evicts.
		parsedCache.Lock()
		left := 0
		for _, path := range paths {
			if _, ok := parsedCache.m[path]; ok {
				left++
			}
		}
		parsedCache.Unlock()
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d expired paths retained", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestParsedCacheLateCleanupPreservesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules")
	cachePut(path, "old", new(setData))
	old := cachePinSeq(path)
	live := new(setData)
	cachePut(path, "new", live)
	cacheUnpin(path, old)
	parsedCache.Lock()
	pinned := parsedCache.m[path].pin == live
	parsedCache.Unlock()
	if !pinned {
		t.Fatal("stale timer removed replacement's startup pin")
	}
	cacheUnpin(path, cachePinSeq(path))
	runtime.GC()
	cacheEvictDead(path) // simulate a delayed cleanup of the old value
	if cacheGet(path, "new") != live {
		t.Fatal("lost shared value after startup pin expired")
	}
	runtime.KeepAlive(live)
}
