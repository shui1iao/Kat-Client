package clientcore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/shui1iao/Kat/internal/clientegress"
	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/route"
	"github.com/shui1iao/Kat/internal/userio"
)

func sharedDBSpec(kind string) (file, url string, ok bool) {
	switch kind {
	case "geoip":
		return "country.mmdb", subscriptionGeoURL, true
	case "asn":
		return "asn.mmdb", subscriptionASNURL, true
	default:
		return "", "", false
	}
}

func (h *Host) sharedDBDir() string {
	return filepath.Join(h.workspace, "databases")
}

func (h *Host) sharedDBPath(kind string) string {
	file, _, ok := sharedDBSpec(kind)
	if !ok {
		return ""
	}
	return filepath.Join(h.sharedDBDir(), file)
}

func (h *Host) statSharedDB(kind string) (path string, size int64, mod time.Time, ok bool) {
	path = h.sharedDBPath(kind)
	if path == "" {
		return "", 0, time.Time{}, false
	}
	if safeCacheDir(h.sharedDBDir()) != nil {
		return path, 0, time.Time{}, false
	}
	st, err := statSubscriptionResource(path, 64<<20)
	if err != nil {
		return path, 0, time.Time{}, false
	}
	return path, st.Size(), st.ModTime().UTC(), true
}

func (h *Host) saveSharedDB(kind string, content []byte) (string, error) {
	file, _, ok := sharedDBSpec(kind)
	if !ok {
		return "", errors.New("unknown database kind")
	}
	if err := validateSubscriptionDB(kind, content); err != nil {
		return "", err
	}
	h.sharedDBMu.Lock()
	defer h.sharedDBMu.Unlock()
	if err := h.ensureSharedDBDir(); err != nil {
		return "", err
	}
	path := filepath.Join(h.sharedDBDir(), file)
	// Preview and migration only seed or repair. A manual refresh may have
	// committed since the preview first checked the path, even without a
	// change to the source document. Recheck under the same writer lock.
	if current, err := readSubscriptionResource(path, 64<<20); err == nil {
		if validateSubscriptionDB(kind, current) == nil {
			return path, nil
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := atomicWrite(path, content); err != nil {
		return "", err
	}
	return path, nil
}

// Caller holds sharedDBMu while initializing the private directory.
func (h *Host) ensureSharedDBDir() error {
	dir := h.sharedDBDir()
	if _, err := userio.Lstat(dir); os.IsNotExist(err) {
		if err := userio.Mkdir(dir, 0700); err != nil {
			return err
		}
		return secureWorkspace(dir)
	}
	return safeCacheDir(dir)
}

// ensureKernelSharedDBs guarantees that shared GeoIP/ASN databases remain available
// across subscription switches and automatically migrates legacy per-subscription
// DB files into the workspace-level shared databases/ directory.
func (h *Host) ensureKernelSharedDBs(kernel map[string]json.RawMessage, subs []fullSubscription) {
	for _, kind := range []string{"geoip", "asn"} {
		_, defURL, ok := sharedDBSpec(kind)
		if !ok {
			continue
		}
		// Check if kernel already points to a readable DB file.
		if raw := kernel[kind]; len(raw) > 0 {
			var opt route.GeoIPOptions
			if json.Unmarshal(raw, &opt) == nil && opt.Path != "" {
				if _, err := statSubscriptionResource(opt.Path, 64<<20); err == nil {
					// If it's still inside an old subscription-* dir, copy into shared databases/ so
					// future subscription cleanup can never break it.
					if h.resourceDir(opt.Path) != "" {
						if b, rerr := readSubscriptionResource(opt.Path, 64<<20); rerr == nil {
							if sharedPath, serr := h.saveSharedDB(kind, b); serr == nil {
								opt.Path = sharedPath
								kernel[kind] = rawJSON(opt)
							}
						}
					}
					continue
				}
			}
		}
		// Otherwise check if shared databases/<file> already exists on disk.
		if sharedPath, _, _, exists := h.statSharedDB(kind); exists {
			kernel[kind] = rawJSON(route.GeoIPOptions{Path: sharedPath})
			continue
		}
		// Otherwise try migrating from any existing subscription's snapshot or cached resources.
		for _, s := range subs {
			var candPath string
			var prior json.RawMessage
			if kind == "geoip" {
				prior = s.Snapshot.GeoIP
			} else {
				prior = s.Snapshot.ASN
			}
			if len(prior) > 0 {
				var opt route.GeoIPOptions
				if json.Unmarshal(prior, &opt) == nil && opt.Path != "" {
					candPath = opt.Path
				}
			}
			if candPath == "" && s.Resources != nil {
				if loc, ok := s.Resources[defURL]; ok && loc.Path != "" {
					candPath = loc.Path
				}
			}
			if candPath == "" {
				continue
			}
			if b, err := readSubscriptionResource(candPath, 64<<20); err == nil {
				if sharedPath, serr := h.saveSharedDB(kind, b); serr == nil {
					kernel[kind] = rawJSON(route.GeoIPOptions{Path: sharedPath})
					break
				}
			}
		}
	}
}

// Keep the previous inode until the kernel accepts the new generation. Both
// publication and restoration use atomic replacement, never an in-place write.
func installSharedDB(ctx context.Context, staged, path string) (finish func(bool) error, err error) {
	incoming, err := statSubscriptionResource(staged, 64<<20)
	if err != nil {
		return nil, err
	}
	backup := staged + ".previous"
	old, err := userio.Lstat(path)
	if err == nil {
		if !old.Mode().IsRegular() || rejectReparse(path) != nil {
			return nil, errResourceShape
		}
		if err := userio.Link(path, backup); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	unchanged := func() bool {
		st, err := userio.Lstat(path)
		return old == nil && os.IsNotExist(err) || old != nil && err == nil && os.SameFile(old, st)
	}
	if err := replaceAtomicFile(ctx, staged, path, []func() bool{unchanged}); err != nil {
		if old != nil {
			_ = userio.Remove(backup)
		}
		return nil, err
	}
	return func(accepted bool) error {
		if accepted {
			if old != nil {
				_ = userio.Remove(backup)
			}
			return nil
		}
		ours := func() bool {
			st, err := userio.Lstat(path)
			return err == nil && os.SameFile(incoming, st)
		}
		if old != nil {
			return replaceAtomicFile(context.Background(), backup, path, []func() bool{ours})
		}
		if !ours() {
			return errSourceChanged
		}
		return userio.Remove(path)
	}, nil
}

func (h *Host) refreshSharedDatabase(ctx context.Context, base document, s *kernel.Server, generation uint64, policy *clientegress.Policy, epoch context.Context, target manualResource) (any, *Error) {
	kind := target.kind
	ctx = context.WithValue(ctx, resourceKernelKey{}, true)
	ctx = context.WithValue(ctx, subscriptionHeadersKey{}, &subscriptionHeaders{})
	b, err := h.fetchSubscriptionResource(ctx, target.url, policy, target.limit)
	if ctx.Err() != nil {
		return nil, requestCanceled()
	}
	if err != nil {
		return nil, resourceError(ctx, kind, 0, "download", "connect", "unknown", err)
	}
	if err := validateManualResource(base, target, b); err != nil {
		return nil, resourceError(ctx, kind, 0, "download", "format_check", "db_incompatible", nil)
	}
	sharedPath := h.sharedDBPath(kind)
	text := base.text
	if target.path != sharedPath {
		root, err := sourceJSON(base)
		if err != nil {
			return nil, fail("resource_source_changed", "source", "Cannot read accepted source")
		}
		k := rawObject(root["kernel"])
		var opt route.GeoIPOptions
		if len(target.declaration) != 0 && json.Unmarshal(target.declaration, &opt) != nil {
			return nil, fail("resource_source_changed", "source", "Cannot read database options")
		}
		opt.Path = sharedPath
		k[kind] = rawJSON(opt)
		root["kernel"] = rawJSON(k)
		text, err = renderSubscriptionSource(base, root)
		if err != nil {
			return nil, fail("resource_source_changed", "source", "Cannot preserve source format")
		}
	}
	h.sharedDBMu.Lock()
	err = h.ensureSharedDBDir()
	h.sharedDBMu.Unlock()
	staged := filepath.Join(h.sharedDBDir(), ".kat-db-"+subscriptionID())
	if err == nil {
		err = exclusiveDocumentWriteContext(ctx, staged, b)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, requestCanceled()
		}
		return nil, resourceError(ctx, kind, 0, "cache", "stage_write", "file_io", err)
	}
	defer userio.Remove(staged)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sharedDBMu.Lock()
	defer h.sharedDBMu.Unlock()
	h.syncTUNEgressLocked()
	if h.closing.Load() || h.manualCtx != epoch || epoch.Err() != nil || checkHostEgress(ctx) != nil {
		return nil, requestCanceled()
	}
	if h.server != s || h.doc.text != base.text || h.doc.format != base.format || s.GenerationID() != generation {
		return nil, fail("resource_source_changed", "params", "Configuration changed; resource result discarded")
	}
	return h.commitSharedDatabaseLocked(ctx, kind, staged, text, generation)
}

// parseDocument may validate subscription DBs at their final paths. Keep both
// the DB and source reversible until the generation and loaded resource pass.
func (h *Host) commitSharedDatabaseLocked(ctx context.Context, kind, staged, text string, generation uint64) (any, *Error) {
	if e := h.checkSourceLocked(); e != nil {
		return nil, e
	}
	if err := safeCacheDir(h.sharedDBDir()); err != nil {
		return nil, resourceError(ctx, kind, 0, "cache", "stage_write", "file_io", err)
	}
	next := h.doc
	sourceChanged := text != next.text
	var finishDB func(bool) error
	var tx *documentSave
	// Lock order: h.mu -> sharedDBMu -> kernel reloadMu. Keep manual
	// cancellation/drain outside reloadMu, after the kernel transaction.
	publish := func() (kernel.Config, error) {
		var err error
		finishDB, err = installSharedDB(ctx, staged, h.sharedDBPath(kind))
		if err != nil {
			if ctx.Err() != nil {
				return kernel.Config{}, requestCanceled()
			}
			return kernel.Config{}, resourceError(ctx, kind, 0, "cache", "stage_write", "file_io", err)
		}
		var de *Error
		if sourceChanged {
			next, de = parseDocument(text, h.workspace, next.format)
			if de != nil {
				return kernel.Config{}, de
			}
		}
		tx, de = h.saveDocumentContextLocked(ctx, next)
		if de != nil {
			return kernel.Config{}, de
		}
		if de = tx.checkPublished(); de != nil {
			return kernel.Config{}, de
		}
		if h.closing.Load() || checkHostEgress(ctx) != nil {
			return kernel.Config{}, requestCanceled()
		}
		return h.runtimeConfig(next.config), nil
	}
	finish := func(accepted bool) error {
		var failure error
		if !accepted && tx != nil && tx.rollback() != nil {
			failure = fail("rollback_failed", "source", "Cannot restore database configuration; backup retained")
		}
		if finishDB != nil && finishDB(accepted) != nil {
			failure = fail("rollback_failed", "source", "Cannot restore shared database")
		}
		return failure
	}
	if err := h.server.ApplySharedDatabaseContext(ctx, kind, generation, publish, finish); err != nil {
		if de, ok := err.(*Error); ok {
			return nil, de
		}
		if ctx.Err() != nil {
			return nil, requestCanceled()
		}
		return nil, fail("resource_refresh_failed", "params", "Database reload failed; previous data retained")
	}
	tx.accept()
	previous := h.doc
	h.doc = next
	h.resetManualLocked()
	if sourceChanged {
		h.publishFastSnapshotLocked()
		h.collectResourceVersionsLocked(previous, "")
	}
	_, size, mod, _ := h.statSharedDB(kind)
	return map[string]any{
		"kind": kind, "name": kind, "state": "ok", "action": "downloaded",
		"size_bytes": size, "updated_at": mod.Format(time.RFC3339), "source_changed": sourceChanged,
	}, nil
}
