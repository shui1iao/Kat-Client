package clientcore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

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
	dir := h.sharedDBDir()
	if _, err := userio.Lstat(dir); os.IsNotExist(err) {
		if err := userio.Mkdir(dir, 0700); err != nil {
			return "", err
		}
		if err := secureWorkspace(dir); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	} else if err := safeCacheDir(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, file)
	if err := atomicWrite(path, content); err != nil {
		return "", err
	}
	return path, nil
}

// ensureKernelSharedDBs guarantees that shared GeoIP/ASN databases remain available
// across subscription switches and automatically migrates legacy per-subscription
// DB files into the workspace-level shared databases/ directory.
func (h *Host) ensureKernelSharedDBs(kernel map[string]json.RawMessage, subs []fullSubscription) {
	for _, kind := range []string{"geoip", "asn"} {
		file, defURL, ok := sharedDBSpec(kind)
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
		_ = file
	}
}

func (h *Host) refreshSharedDatabase(ctx context.Context, kind string) (any, *Error) {
	_, defURL, ok := sharedDBSpec(kind)
	if !ok {
		return nil, fail("invalid_params", "params", "Unsupported database kind")
	}
	h.mu.Lock()
	h.syncTUNEgressLocked()
	base := h.doc
	s := h.server
	policy := h.egress
	var generation uint64
	if s != nil {
		generation = s.GenerationID()
	}
	if !h.hostEgressReadyLocked() {
		h.mu.Unlock()
		return nil, fail("resource_refresh_failed", "params", "Physical egress is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 300*time.Second)
	stopEpoch := context.AfterFunc(h.manualCtx, cancel)
	if h.manualCtx.Err() != nil {
		cancel()
	}
	ctx, stopBootstrap := h.bootstrapContextLocked(ctx)
	ctx = context.WithValue(ctx, resourceKernelKey{}, s != nil)
	ctx = context.WithValue(ctx, subscriptionHeadersKey{}, &subscriptionHeaders{})
	h.mu.Unlock()
	defer func() {
		stopBootstrap()
		stopEpoch()
		cancel()
	}()

	b, err := h.fetchSubscriptionResource(ctx, defURL, policy, 64<<20)
	if err != nil {
		return nil, resourceError(ctx, kind, 0, "download", "connect", "unknown", err)
	}
	if ctx.Err() != nil {
		return nil, requestCanceled()
	}
	if err := validateSubscriptionDB(kind, b); err != nil {
		return nil, resourceError(ctx, kind, 0, "download", "format_check", "db_incompatible", nil)
	}
	sharedPath, err := h.saveSharedDB(kind, b)
	if err != nil {
		return nil, resourceError(ctx, kind, 0, "cache", "stage_write", "file_io", err)
	}

	// Ensure kernel[kind] points to the shared database path and reload runtime if running.
	root, rerr := sourceJSON(base)
	if rerr != nil {
		return nil, fail("resource_source_changed", "source", "Cannot read accepted source")
	}
	kernelObj := rawObject(root["kernel"])
	desired := rawJSON(route.GeoIPOptions{Path: sharedPath})
	sourceChanged := !sameJSON(kernelObj[kind], desired)
	var nextDoc document
	if sourceChanged {
		kernelObj[kind] = desired
		root["kernel"] = rawJSON(kernelObj)
		text, err := renderSubscriptionSource(base, root)
		if err != nil {
			return nil, fail("resource_source_changed", "source", "Cannot preserve source format")
		}
		var de *Error
		nextDoc, de = parseDocument(text, h.workspace, base.format)
		if de != nil {
			return nil, de
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncTUNEgressLocked()
	if ctx.Err() != nil || checkHostEgress(ctx) != nil {
		return nil, requestCanceled()
	}
	if h.doc.text != base.text || h.doc.format != base.format {
		return nil, fail("resource_source_changed", "params", "Configuration changed; resource result discarded")
	}
	if sourceChanged {
		tx, de := h.saveDocumentContextLocked(ctx, nextDoc)
		if de != nil {
			return nil, de
		}
		if de = tx.checkPublished(); de != nil {
			_ = tx.rollback()
			return nil, de
		}
		if h.server != nil {
			if _, err := h.server.ApplyConfigContext(ctx, h.runtimeConfig(nextDoc.config)); err != nil {
				_ = tx.rollback()
				return nil, fail("resource_refresh_failed", "params", "Database reload failed; previous configuration retained")
			}
		}
		tx.accept()
		previous := h.doc
		h.doc = nextDoc
		h.resetManualLocked()
		h.collectResourceVersionsLocked(previous, "")
	} else if h.server != nil && h.server == s && s.GenerationID() == generation {
		if _, err := s.ApplyResourceConfigContext(ctx, h.runtimeConfig(h.doc.config), kind, kind, generation); err != nil {
			return nil, fail("resource_refresh_failed", "params", "Database reload failed; previous data retained")
		}
	}
	_, size, mod, _ := h.statSharedDB(kind)
	return map[string]any{
		"kind":           kind,
		"name":           kind,
		"state":          "ok",
		"action":         "downloaded",
		"size_bytes":     size,
		"updated_at":     mod.Format(time.RFC3339),
		"source_changed": sourceChanged,
	}, nil
}
