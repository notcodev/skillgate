package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "state", "trust.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close(): %v", err)
		}
	})
	return st, dbPath
}

func TestOpenCreatesDirPermissionsAndWAL(t *testing.T) {
	st, dbPath := openTestStore(t)

	dirInfo, err := os.Stat(filepath.Dir(dbPath))
	if err != nil {
		t.Fatalf("stat parent dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("parent dir perm = %04o, want 0700", perm)
	}

	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("db file perm = %04o, want 0600", perm)
	}

	var journalMode string
	if err := st.db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal_mode = %q, want %q", journalMode, "wal")
	}

	var busyTimeout int
	if err := st.db.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busyTimeout)
	}

	// Re-open same DB to verify idempotent schema initialization.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open Open(%q): %v", dbPath, err)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("close re-opened store: %v", err)
	}
}

func TestTrustedAndBlockedHashes(t *testing.T) {
	st, _ := openTestStore(t)

	if entry, found, err := st.IsTrusted("missing"); err != nil || found || entry != nil {
		t.Fatalf("IsTrusted(missing) = (%v, %v, %v), want (nil, false, nil)", entry, found, err)
	}

	want := TrustEntry{
		SHA256:     "abc123",
		Verdict:    "CLEAN",
		Source:     "github.com/example/skill",
		ApprovedBy: "auto",
		Notes:      "pure markdown",
		ApprovedAt: 1700000000,
	}
	if err := st.UpsertTrusted(want); err != nil {
		t.Fatalf("UpsertTrusted: %v", err)
	}

	got, found, err := st.IsTrusted("abc123")
	if err != nil || !found || got == nil {
		t.Fatalf("IsTrusted(abc123) = (%v, %v, %v), want found", got, found, err)
	}
	if *got != want {
		t.Fatalf("IsTrusted = %+v, want %+v", *got, want)
	}

	// Update existing trusted hash.
	want.ApprovedBy = "user"
	want.Notes = "re-approved"
	want.ApprovedAt = 1700000100
	if err := st.UpsertTrusted(want); err != nil {
		t.Fatalf("UpsertTrusted update: %v", err)
	}
	got, found, err = st.IsTrusted("abc123")
	if err != nil || !found || got == nil || *got != want {
		t.Fatalf("IsTrusted after update = (%+v, %v, %v), want %+v", got, found, err, want)
	}

	// Blocked hashes.
	if blocked, err := st.IsBlocked("evil1"); err != nil || blocked {
		t.Fatalf("IsBlocked(evil1) = (%v, %v), want (false, nil)", blocked, err)
	}
	if err := st.AddBlocked("evil1", "matched surge.sh IOC"); err != nil {
		t.Fatalf("AddBlocked: %v", err)
	}
	if blocked, err := st.IsBlocked("evil1"); err != nil || !blocked {
		t.Fatalf("IsBlocked(evil1) = (%v, %v), want (true, nil)", blocked, err)
	}
	if err := st.AddBlocked("evil1", "updated reason"); err != nil {
		t.Fatalf("AddBlocked update: %v", err)
	}

	// DeleteTrusted removes existing trusted hash and is idempotent on missing hashes.
	if err := st.DeleteTrusted("abc123"); err != nil {
		t.Fatalf("DeleteTrusted(abc123): %v", err)
	}
	if entry, found, err := st.IsTrusted("abc123"); err != nil || found || entry != nil {
		t.Fatalf("IsTrusted(abc123) after delete = (%v, %v, %v), want (nil, false, nil)", entry, found, err)
	}
	if err := st.DeleteTrusted("nonexistent"); err != nil {
		t.Fatalf("DeleteTrusted(nonexistent): %v", err)
	}
	if err := st.DeleteTrusted(""); err != nil {
		t.Fatalf("DeleteTrusted empty: %v", err)
	}
}

func TestQuarantineCRUDAndList(t *testing.T) {
	st, _ := openTestStore(t)

	if _, err := st.GetQuarantine("nonexistent"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetQuarantine(nonexistent) err = %v, want sql.ErrNoRows", err)
	}

	items := []QuarantineItem{
		{
			ID:                 "q-audit",
			Name:               "auditing-skill",
			Channel:            "global",
			OriginalPath:       "/Users/test/.agents/skills/auditing-skill",
			QuarantinePath:     "/Users/test/.skillgate/quarantine/q-audit/payload",
			Mode:               ModeMove,
			OrigPermsJSON:      `{"SKILL.md":420}`,
			SHA256:             "sha-audit",
			Status:             StatusAuditing,
			StaticFindingsJSON: `[]`,
			LLMVerdictJSON:     `{}`,
			CreatedAt:          100,
			UpdatedAt:          100,
		},
		{
			ID:                 "q-review",
			Name:               "review-skill",
			Channel:            "auto_sync",
			OriginalPath:       "/Users/test/.claude/skills/synced/review-skill",
			Mode:               ModeInPlace,
			OrigPermsJSON:      `{".":493,"run.sh":493}`,
			SHA256:             "sha-review",
			Status:             StatusReview,
			StaticFindingsJSON: `[{"rule":"exec"}]`,
			LLMVerdictJSON:     `{"verdict":"REVIEW"}`,
			CreatedAt:          200,
			UpdatedAt:          200,
		},
		{
			ID:           "q-blocked",
			Name:         "blocked-hook",
			Channel:      "shared_config",
			OriginalPath: "/Users/test/.claude/settings.json",
			Mode:         ModeAlertOnly,
			SHA256:       "sha-blocked",
			Status:       StatusBlocked,
			DiffText:     "+ evil",
			CreatedAt:    300,
			UpdatedAt:    300,
		},
		{
			ID:           "q-approved",
			Name:         "approved-skill",
			Channel:      "global",
			OriginalPath: "/Users/test/.agents/skills/approved-skill",
			Mode:         ModeMove,
			SHA256:       "sha-approved",
			Status:       StatusApproved,
			CreatedAt:    400,
			UpdatedAt:    450,
		},
		{
			ID:           "q-rejected",
			Name:         "rejected-skill",
			Channel:      "project",
			OriginalPath: "/Users/test/Programming/repo/.claude/skills/bad",
			Mode:         ModeInPlace,
			SHA256:       "sha-rejected",
			Status:       StatusRejected,
			CreatedAt:    500,
			UpdatedAt:    550,
		},
	}

	for _, it := range items {
		if err := st.UpsertQuarantine(it); err != nil {
			t.Fatalf("UpsertQuarantine(%s): %v", it.ID, err)
		}
	}

	got, err := st.GetQuarantine("q-review")
	if err != nil {
		t.Fatalf("GetQuarantine(q-review): %v", err)
	}
	if *got != items[1] {
		t.Fatalf("GetQuarantine(q-review) = %+v, want %+v", *got, items[1])
	}

	// Upsert update preserves CreatedAt if omitted and updates status.
	updated := items[0]
	updated.Status = StatusReview
	updated.CreatedAt = 0
	updated.UpdatedAt = 999
	updated.LLMVerdictJSON = `{"verdict":"REVIEW","summary":"needs review"}`
	if err := st.UpsertQuarantine(updated); err != nil {
		t.Fatalf("UpsertQuarantine update: %v", err)
	}
	gotUpdated, err := st.GetQuarantine("q-audit")
	if err != nil {
		t.Fatalf("GetQuarantine after update: %v", err)
	}
	if gotUpdated.CreatedAt != 100 || gotUpdated.UpdatedAt != 999 || gotUpdated.Status != StatusReview {
		t.Fatalf("updated item = %+v, want CreatedAt=100 UpdatedAt=999 Status=review", *gotUpdated)
	}

	active, err := st.ListQuarantine(false)
	if err != nil {
		t.Fatalf("ListQuarantine(false): %v", err)
	}
	if len(active) != 3 {
		t.Fatalf("len(ListQuarantine(false)) = %d, want 3", len(active))
	}
	for _, it := range active {
		if it.Status == StatusApproved || it.Status == StatusRejected {
			t.Fatalf("ListQuarantine(false) unexpectedly returned resolved item %+v", it)
		}
	}

	all, err := st.ListQuarantine(true)
	if err != nil {
		t.Fatalf("ListQuarantine(true): %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("len(ListQuarantine(true)) = %d, want 5", len(all))
	}
}

func TestFindQuarantineByPath(t *testing.T) {
	st, _ := openTestStore(t)

	seed := []QuarantineItem{
		{
			ID:           "q-skill",
			Name:         "skill",
			Channel:      "global",
			OriginalPath: "/a/skill",
			Mode:         ModeInPlace,
			Status:       StatusReview,
			CreatedAt:    10,
			UpdatedAt:    10,
		},
		{
			ID:           "q-sub",
			Name:         "sub",
			Channel:      "global",
			OriginalPath: "/a/skill/sub",
			Mode:         ModeInPlace,
			Status:       StatusBlocked,
			CreatedAt:    20,
			UpdatedAt:    20,
		},
		{
			ID:           "q-underscore",
			Name:         "my_skill",
			Channel:      "global",
			OriginalPath: "/a/my_skill",
			Mode:         ModeInPlace,
			Status:       StatusAuditing,
			CreatedAt:    30,
			UpdatedAt:    30,
		},
		{
			ID:           "q-approved",
			Name:         "approved",
			Channel:      "global",
			OriginalPath: "/a/approved",
			Mode:         ModeMove,
			Status:       StatusApproved,
			CreatedAt:    40,
			UpdatedAt:    40,
		},
		{
			ID:           "q-rejected",
			Name:         "rejected",
			Channel:      "global",
			OriginalPath: "/a/rejected",
			Mode:         ModeInPlace,
			Status:       StatusRejected,
			CreatedAt:    50,
			UpdatedAt:    50,
		},
	}
	for _, it := range seed {
		if err := st.UpsertQuarantine(it); err != nil {
			t.Fatalf("seed %s: %v", it.ID, err)
		}
	}

	cases := []struct {
		name   string
		path   string
		wantID string
	}{
		{name: "exact match", path: "/a/skill", wantID: "q-skill"},
		{name: "trailing slash normalized", path: "/a/skill/", wantID: "q-skill"},
		{name: "direct child file", path: "/a/skill/SKILL.md", wantID: "q-skill"},
		{name: "nested child file", path: "/a/skill/scripts/run.sh", wantID: "q-skill"},
		{name: "uncleaned child path", path: "/a/skill/scripts/../SKILL.md", wantID: "q-skill"},
		{name: "more specific nested quarantine", path: "/a/skill/sub/payload.sh", wantID: "q-sub"},
		{name: "sibling prefix must not match", path: "/a/skill-other", wantID: ""},
		{name: "sibling child must not match", path: "/a/skill-other/SKILL.md", wantID: ""},
		{name: "parent dir must not match", path: "/a", wantID: ""},
		{name: "underscore literal matches child", path: "/a/my_skill/SKILL.md", wantID: "q-underscore"},
		{name: "underscore must not act as SQL LIKE wildcard", path: "/a/myXskill/SKILL.md", wantID: ""},
		{name: "approved exact ignored", path: "/a/approved", wantID: ""},
		{name: "approved child ignored", path: "/a/approved/SKILL.md", wantID: ""},
		{name: "rejected child ignored", path: "/a/rejected/SKILL.md", wantID: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := st.FindQuarantineByPath(tc.path)
			if err != nil {
				t.Fatalf("FindQuarantineByPath(%q): %v", tc.path, err)
			}
			if tc.wantID == "" {
				if got != nil {
					t.Fatalf("FindQuarantineByPath(%q) = %q, want nil", tc.path, got.ID)
				}
				return
			}
			if got == nil || got.ID != tc.wantID {
				gotID := "<nil>"
				if got != nil {
					gotID = got.ID
				}
				t.Fatalf("FindQuarantineByPath(%q) = %s, want %s", tc.path, gotID, tc.wantID)
			}
		})
	}
}

func TestPathCache(t *testing.T) {
	st, _ := openTestStore(t)

	if got, found, err := st.GetPathCache("/a/skill"); err != nil || found || got != nil {
		t.Fatalf("GetPathCache miss = (%v, %v, %v), want (nil, false, nil)", got, found, err)
	}

	entry := PathCacheEntry{
		Path:    "/a/skill",
		MtimeNS: 123456789,
		Size:    4096,
		SHA256:  "hash1",
	}
	if err := st.PutPathCache(entry); err != nil {
		t.Fatalf("PutPathCache: %v", err)
	}

	got, found, err := st.GetPathCache("/a/skill")
	if err != nil || !found || got == nil {
		t.Fatalf("GetPathCache hit = (%v, %v, %v), want found", got, found, err)
	}
	if *got != entry {
		t.Fatalf("GetPathCache = %+v, want %+v", *got, entry)
	}

	entry.MtimeNS = 999999999
	entry.Size = 8192
	entry.SHA256 = "hash2"
	if err := st.PutPathCache(entry); err != nil {
		t.Fatalf("PutPathCache update: %v", err)
	}
	got, found, err = st.GetPathCache("/a/skill")
	if err != nil || !found || got == nil || *got != entry {
		t.Fatalf("GetPathCache after update = (%+v, %v, %v), want %+v", got, found, err, entry)
	}
}

func TestConfigSnapshots(t *testing.T) {
	st, _ := openTestStore(t)

	if sha, content, found, err := st.GetConfigSnapshot("/Users/test/.claude/settings.json"); err != nil || found || sha != "" || content != "" {
		t.Fatalf("GetConfigSnapshot miss = (%q, %q, %v, %v), want empty/false/nil", sha, content, found, err)
	}

	p := "/Users/test/.claude/settings.json"
	if err := st.PutConfigSnapshot(p, "sha-1", `{"hooks":{}}`); err != nil {
		t.Fatalf("PutConfigSnapshot: %v", err)
	}
	sha, content, found, err := st.GetConfigSnapshot(p)
	if err != nil || !found || sha != "sha-1" || content != `{"hooks":{}}` {
		t.Fatalf("GetConfigSnapshot hit = (%q, %q, %v, %v)", sha, content, found, err)
	}

	if err := st.PutConfigSnapshot(p, "sha-2", `{"hooks":{"PreToolUse":[]}}`); err != nil {
		t.Fatalf("PutConfigSnapshot update: %v", err)
	}
	sha, content, found, err = st.GetConfigSnapshot(p)
	if err != nil || !found || sha != "sha-2" || content != `{"hooks":{"PreToolUse":[]}}` {
		t.Fatalf("GetConfigSnapshot after update = (%q, %q, %v, %v)", sha, content, found, err)
	}
}

func TestAppendEventAndStats(t *testing.T) {
	st, _ := openTestStore(t)

	tr, bl, pe, err := st.Stats()
	if err != nil || tr != 0 || bl != 0 || pe != 0 {
		t.Fatalf("initial Stats() = (%d, %d, %d, %v), want (0, 0, 0, nil)", tr, bl, pe, err)
	}

	if err := st.UpsertTrusted(TrustEntry{SHA256: "t1", Verdict: "CLEAN", ApprovedBy: "auto", ApprovedAt: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTrusted(TrustEntry{SHA256: "t2", Verdict: "CLEAN", ApprovedBy: "user", ApprovedAt: 2}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddBlocked("b1", "ioc"); err != nil {
		t.Fatal(err)
	}
	for _, item := range []QuarantineItem{
		{ID: "p1", Name: "p1", Channel: "global", OriginalPath: "/p1", Mode: ModeMove, Status: StatusAuditing},
		{ID: "p2", Name: "p2", Channel: "global", OriginalPath: "/p2", Mode: ModeMove, Status: StatusReview},
		{ID: "r1", Name: "r1", Channel: "global", OriginalPath: "/r1", Mode: ModeMove, Status: StatusApproved},
	} {
		if err := st.UpsertQuarantine(item); err != nil {
			t.Fatal(err)
		}
	}

	tr, bl, pe, err = st.Stats()
	if err != nil || tr != 2 || bl != 1 || pe != 2 {
		t.Fatalf("Stats() = (%d, %d, %d, %v), want (2, 1, 2, nil)", tr, bl, pe, err)
	}

	if err := st.AppendEvent("quarantine", "/p1", "sha-p1", "held for review"); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	if err := st.AppendEvent("approve", "/r1", "sha-r1", "touch id verified"); err != nil {
		t.Fatalf("AppendEvent 2: %v", err)
	}

	var count int
	var kind, artPath, sha, detail string
	if err := st.db.QueryRow("SELECT COUNT(*) FROM audit_events").Scan(&count); err != nil {
		t.Fatalf("count audit_events: %v", err)
	}
	if count != 2 {
		t.Fatalf("audit_events count = %d, want 2", count)
	}
	if err := st.db.QueryRow("SELECT kind, artifact_path, sha256, detail FROM audit_events ORDER BY id ASC LIMIT 1").
		Scan(&kind, &artPath, &sha, &detail); err != nil {
		t.Fatalf("select first audit_event: %v", err)
	}
	if kind != "quarantine" || artPath != "/p1" || sha != "sha-p1" || detail != "held for review" {
		t.Fatalf("first event = (%q, %q, %q, %q)", kind, artPath, sha, detail)
	}
}

func TestConcurrentReaderWriter(t *testing.T) {
	daemonStore, dbPath := openTestStore(t)

	// Separate Store handle simulating a concurrent hook process.
	hookStore, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open hookStore: %v", err)
	}
	defer func() {
		if err := hookStore.Close(); err != nil {
			t.Errorf("hookStore.Close(): %v", err)
		}
	}()

	const writers = 4
	const readers = 6
	const iters = 40

	var wg sync.WaitGroup
	errCh := make(chan error, (writers+readers)*iters)

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			st := daemonStore
			if workerID%2 == 1 {
				st = hookStore
			}
			for i := 0; i < iters; i++ {
				id := fmt.Sprintf("item-%d-%d", workerID, i)
				p := fmt.Sprintf("/tmp/skills/worker-%d/skill-%d", workerID, i)
				if err := st.UpsertQuarantine(QuarantineItem{
					ID:           id,
					Name:         id,
					Channel:      "global",
					OriginalPath: p,
					Mode:         ModeInPlace,
					SHA256:       id,
					Status:       StatusReview,
					CreatedAt:    time.Now().Unix(),
					UpdatedAt:    time.Now().Unix(),
				}); err != nil {
					errCh <- fmt.Errorf("writer %d UpsertQuarantine: %w", workerID, err)
					return
				}
				if err := st.PutPathCache(PathCacheEntry{
					Path:    p,
					MtimeNS: int64(i),
					Size:    int64(i * 10),
					SHA256:  id,
				}); err != nil {
					errCh <- fmt.Errorf("writer %d PutPathCache: %w", workerID, err)
					return
				}
				if err := st.AppendEvent("audit", p, id, "ok"); err != nil {
					errCh <- fmt.Errorf("writer %d AppendEvent: %w", workerID, err)
					return
				}
			}
		}(w)
	}

	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func(readerID int) {
			defer wg.Done()
			st := hookStore
			if readerID%2 == 1 {
				st = daemonStore
			}
			for i := 0; i < iters; i++ {
				p := fmt.Sprintf("/tmp/skills/worker-%d/skill-%d/SKILL.md", readerID%writers, i)
				if _, err := st.FindQuarantineByPath(p); err != nil {
					errCh <- fmt.Errorf("reader %d FindQuarantineByPath: %w", readerID, err)
					return
				}
				if _, _, err := st.GetPathCache(fmt.Sprintf("/tmp/skills/worker-%d/skill-%d", readerID%writers, i)); err != nil {
					errCh <- fmt.Errorf("reader %d GetPathCache: %w", readerID, err)
					return
				}
				if _, _, _, err := st.Stats(); err != nil {
					errCh <- fmt.Errorf("reader %d Stats: %w", readerID, err)
					return
				}
			}
		}(r)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestStoreGCPruneAndCheckpoint(t *testing.T) {
	st, _ := openTestStore(t)

	// Insert old and recent audit events directly to control timestamps.
	now := time.Now().Unix()
	oldTS := now - 100*86400
	if _, err := st.db.Exec(
		`INSERT INTO audit_events (kind, artifact_path, sha256, detail, created_at) VALUES (?, ?, ?, ?, ?), (?, ?, ?, ?, ?)`,
		"old_evt", "/a", "s1", "old", oldTS,
		"new_evt", "/b", "s2", "new", now,
	); err != nil {
		t.Fatalf("seed audit_events: %v", err)
	}

	cutoff := now - 90*86400
	cnt, err := st.CountOldEvents(cutoff)
	if err != nil || cnt != 1 {
		t.Fatalf("CountOldEvents = (%d, %v), want (1, nil)", cnt, err)
	}
	pruned, err := st.PruneOldEvents(cutoff)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneOldEvents = (%d, %v), want (1, nil)", pruned, err)
	}

	// Quarantine items: old approved (prunable), old review (active, must NOT be listed/deleted), recent approved (keep).
	for _, it := range []QuarantineItem{
		{ID: "q-old-app", Name: "old-app", Channel: "global", OriginalPath: "/x/1", Mode: ModeMove, Status: StatusApproved, CreatedAt: oldTS, UpdatedAt: oldTS},
		{ID: "q-old-rev", Name: "old-rev", Channel: "global", OriginalPath: "/x/2", Mode: ModeMove, Status: StatusReview, CreatedAt: oldTS, UpdatedAt: oldTS},
		{ID: "q-new-app", Name: "new-app", Channel: "global", OriginalPath: "/x/3", Mode: ModeMove, Status: StatusApproved, CreatedAt: now, UpdatedAt: now},
	} {
		if err := st.UpsertQuarantine(it); err != nil {
			t.Fatalf("UpsertQuarantine %s: %v", it.ID, err)
		}
	}

	oldResolved, err := st.ListResolvedQuarantineOlderThan(cutoff)
	if err != nil || len(oldResolved) != 1 || oldResolved[0].ID != "q-old-app" {
		t.Fatalf("ListResolvedQuarantineOlderThan = (%+v, %v), want [q-old-app]", oldResolved, err)
	}
	if err := st.DeleteResolvedQuarantine("q-old-app"); err != nil {
		t.Fatalf("DeleteResolvedQuarantine: %v", err)
	}
	// Attempting to delete active review item must be a no-op.
	if err := st.DeleteResolvedQuarantine("q-old-rev"); err != nil {
		t.Fatalf("DeleteResolvedQuarantine active: %v", err)
	}
	ids, err := st.AllQuarantineIDs()
	if err != nil {
		t.Fatalf("AllQuarantineIDs: %v", err)
	}
	if ids["q-old-app"] || !ids["q-old-rev"] || !ids["q-new-app"] {
		t.Fatalf("unexpected remaining IDs: %#v", ids)
	}
	if err := st.CheckpointWAL(); err != nil {
		t.Fatalf("CheckpointWAL: %v", err)
	}
}
