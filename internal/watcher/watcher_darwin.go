//go:build darwin

package watcher

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fsnotify/fsevents"

	"github.com/notcodev/skillgate/internal/artifact"
	"github.com/notcodev/skillgate/internal/config"
	"github.com/notcodev/skillgate/internal/engine"
	"github.com/notcodev/skillgate/internal/ipc"
)

const (
	fseventsLatency    = 100 * time.Millisecond
	ipcSuppressTTL     = 2 * time.Second
	defaultWaitTimeout = 10 * time.Second
)

type rootMapping struct {
	resolved   string
	configured string
}

type pathMapper struct {
	mappings []rootMapping
}

func newPathMapper(cfg config.Config) pathMapper {
	seen := make(map[string]bool)
	var mappings []rootMapping
	add := func(raw string) {
		clean, ok := cleanAbsNoSyscall(raw)
		if !ok {
			return
		}
		resolved := resolvePathWithExistingPrefix(clean)
		if resolved == "" || resolved == clean {
			return
		}
		key := resolved + "\x00" + clean
		if seen[key] {
			return
		}
		seen[key] = true
		mappings = append(mappings, rootMapping{
			resolved:   resolved,
			configured: clean,
		})
	}

	for _, f := range cfg.SharedHookFiles {
		add(f)
	}
	for _, d := range cfg.AutoSyncDirs {
		add(d)
	}
	for _, d := range cfg.GlobalSkillDirs {
		add(d)
	}
	for _, d := range cfg.ProjectRoots {
		add(d)
	}

	sort.Slice(mappings, func(i, j int) bool {
		return len(mappings[i].resolved) > len(mappings[j].resolved)
	})
	return pathMapper{mappings: mappings}
}

func (m pathMapper) toConfigured(evPath string) string {
	clean, ok := cleanAbsNoSyscall(evPath)
	if !ok {
		return evPath
	}
	for _, rm := range m.mappings {
		if clean == rm.resolved {
			return rm.configured
		}
		if rel, within := relIfStrictlyWithin(clean, rm.resolved); within {
			return filepath.Join(rm.configured, rel)
		}
	}
	return clean
}

// RunDaemon starts the IPC server and Apple FSEventStream watcher, forwarding
// filtered and debounced artifact events into eng.ProcessPath until ctx is canceled.
func RunDaemon(ctx context.Context, cfg config.Config, eng *engine.Engine, suppress *SuppressSet) error {
	if err := ctx.Err(); err != nil {
		return nil
	}
	if suppress == nil {
		suppress = NewSuppressSet()
	}

	mapper := newPathMapper(cfg)
	debouncer := NewDebouncer(defaultDebounceDelay)
	sockPath := filepath.Join(cfg.StateDir, "skillgate.sock")
	srv, err := ipc.StartServer(sockPath, makeIPCHandler(ctx, eng, suppress, mapper))
	if err != nil {
		debouncer.Stop()
		return fmt.Errorf("start daemon ipc server: %w", err)
	}

	watchRoots := collectWatchRoots(cfg)
	if len(watchRoots) == 0 {
		<-ctx.Done()
		debouncer.Stop()
		_ = srv.Close()
		return nil
	}

	events := make(chan []fsevents.Event, 64)
	es := &fsevents.EventStream{
		Paths:   watchRoots,
		Flags:   fsevents.FileEvents | fsevents.NoDefer,
		Latency: fseventsLatency,
		Events:  events,
	}
	if err := es.Start(); err != nil {
		debouncer.Stop()
		_ = srv.Close()
		return fmt.Errorf("start fsevents stream: %w", err)
	}

	for {
		select {
		case <-ctx.Done():
			stopDone := make(chan struct{})
			// Keep draining es.Events while es.Stop runs so fsevtCallback cannot
			// deadlock trying to send a final batch to a full channel.
			go func() {
				es.Stop()
				close(stopDone)
			}()
			for {
				select {
				case <-stopDone:
					debouncer.Stop()
					_ = srv.Close()
					return nil
				case _, ok := <-events:
					if !ok {
						events = nil
					}
				}
			}
		case batch, ok := <-events:
			if !ok {
				debouncer.Stop()
				_ = srv.Close()
				return nil
			}
			handleEventBatch(ctx, batch, cfg, mapper, suppress, debouncer, eng)
		}
	}
}

func makeIPCHandler(daemonCtx context.Context, eng *engine.Engine, suppress *SuppressSet, mapper pathMapper) func(ipc.Request) ipc.Response {
	return func(req ipc.Request) ipc.Response {
		switch req.Op {
		case ipc.OpSuppress:
			if strings.TrimSpace(req.Path) == "" {
				return ipc.Response{OK: false, Error: "path is required"}
			}
			suppress.Add(req.Path, ipcSuppressTTL)
			return ipc.Response{OK: true}

		case ipc.OpWaitAudit:
			if strings.TrimSpace(req.Path) == "" {
				return ipc.Response{OK: false, Error: "path is required"}
			}
			if eng == nil {
				return ipc.Response{OK: false, Error: "engine not configured"}
			}
			timeout := defaultWaitTimeout
			if req.TimeoutMS > 0 {
				timeout = time.Duration(req.TimeoutMS) * time.Millisecond
			}
			waitCtx, cancel := context.WithTimeout(daemonCtx, timeout)
			defer cancel()

			verdict, qID, err := eng.WaitForAudit(waitCtx, mapper.toConfigured(req.Path))
			if err != nil {
				return ipc.Response{OK: false, Error: err.Error()}
			}
			return ipc.Response{
				OK:           true,
				Verdict:      string(verdict),
				QuarantineID: qID,
			}

		case ipc.OpStatus:
			if eng == nil {
				return ipc.Response{OK: true}
			}
			trusted, _, pending, err := eng.Stats()
			if err != nil {
				return ipc.Response{OK: false, Error: err.Error()}
			}
			return ipc.Response{
				OK:      true,
				Pending: pending,
				Trusted: trusted,
			}

		default:
			return ipc.Response{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)}
		}
	}
}

func handleEventBatch(
	ctx context.Context,
	batch []fsevents.Event,
	cfg config.Config,
	mapper pathMapper,
	suppress *SuppressSet,
	debouncer *Debouncer,
	eng *engine.Engine,
) {
	if eng == nil {
		return
	}
	for _, ev := range batch {
		if ev.Flags&fsevents.HistoryDone != 0 || ev.Flags&fsevents.RootChanged != 0 {
			continue
		}
		mapped := mapper.toConfigured(ev.Path)
		if !IsInterestingPath(mapped, cfg) {
			continue
		}
		if suppress.IsSuppressed(ev.Path) || suppress.IsSuppressed(mapped) {
			continue
		}
		art, ok := artifact.Detect(mapped, cfg)
		if !ok {
			continue
		}
		if suppress.IsSuppressed(art.Root) {
			continue
		}

		artRoot := art.Root
		debouncer.Trigger(artRoot, func() {
			if ctx.Err() != nil {
				return
			}
			if suppress.IsSuppressed(artRoot) {
				return
			}
			if _, _, err := eng.ProcessPath(ctx, artRoot); err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, os.ErrNotExist) || errors.Is(err, engine.ErrNotArtifact) {
					return
				}
				log.Printf("skillgate watcher: process %s: %v", artRoot, err)
			}
		})
	}
}

// collectWatchRoots returns deduplicated, existing top-level directories to watch.
// Nested roots (e.g., ~/.claude/skills/synced under ~/.claude/skills) are collapsed
// because FSEvents watches hierarchies recursively.
func collectWatchRoots(cfg config.Config) []string {
	var candidates []string
	addDir := func(raw string) {
		clean, ok := cleanAbsNoSyscall(raw)
		if !ok {
			return
		}
		info, err := os.Stat(clean)
		if err != nil || !info.IsDir() {
			return
		}
		resolved, err := filepath.EvalSymlinks(clean)
		if err != nil {
			resolved = clean
		}
		candidates = append(candidates, filepath.Clean(resolved))
	}

	for _, d := range cfg.GlobalSkillDirs {
		addDir(d)
	}
	for _, d := range cfg.AutoSyncDirs {
		addDir(d)
	}
	for _, d := range cfg.ProjectRoots {
		addDir(d)
	}
	for _, f := range cfg.SharedHookFiles {
		parent := filepath.Dir(filepath.Clean(f))
		if parent == "/" || parent == "." {
			continue
		}
		addDir(parent)
	}

	sort.Slice(candidates, func(i, j int) bool {
		if len(candidates[i]) != len(candidates[j]) {
			return len(candidates[i]) < len(candidates[j])
		}
		return candidates[i] < candidates[j]
	})

	roots := make([]string, 0, len(candidates))
	for _, cand := range candidates {
		covered := false
		for _, existing := range roots {
			if isEqualOrWithin(cand, existing) {
				covered = true
				break
			}
		}
		if !covered {
			roots = append(roots, cand)
		}
	}
	return roots
}
