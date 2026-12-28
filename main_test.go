package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/files"
	"github.com/prometheus/client_golang/prometheus"
)

func TestStoreDiscoveredFilesSkipsDuplicateContentHash(t *testing.T) {
	setupTestDB(t)

	entries := []files.IsMetadata{
		&files.FileMetadata{Metadata: files.Metadata{Name: "one.jpg", PathLower: "/one.jpg", PathDisplay: "/one.jpg"}, ContentHash: "same", Size: 1},
		&files.FileMetadata{Metadata: files.Metadata{Name: "two.jpg", PathLower: "/two.jpg", PathDisplay: "/two.jpg"}, ContentHash: "same", Size: 1},
	}
	storeDiscoveredFiles(context.Background(), entries)

	var count int64
	if err := db.Model(&ImageFile{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("stored files = %d, want 1", count)
	}
}

func TestStoreDiscoveredFilesOnlyRewritesChangedFiles(t *testing.T) {
	setupTestDB(t)

	scan := func(hash string) ImageFile {
		t.Helper()
		storeDiscoveredFiles(context.Background(), []files.IsMetadata{
			&files.FileMetadata{Metadata: files.Metadata{Name: "one.jpg", PathLower: "/one.jpg", PathDisplay: "/one.jpg"}, ContentHash: hash, Size: 1},
		})
		var file ImageFile
		if err := db.First(&file, "path = ?", "/one.jpg").Error; err != nil {
			t.Fatal(err)
		}
		return file
	}

	first := scan("original")
	if again := scan("original"); !again.ProcessedAt.Equal(first.ProcessedAt) {
		t.Errorf("unchanged file was rewritten: processed_at %v, want %v", again.ProcessedAt, first.ProcessedAt)
	}
	if changed := scan("edited"); changed.ContentHash == nil || *changed.ContentHash != "edited" {
		t.Errorf("content hash = %v, want edited", changed.ContentHash)
	}
}

func TestRandomUndeliveredImagesSkipsOversizedFiles(t *testing.T) {
	setupTestDB(t)

	for _, f := range []ImageFile{
		{Path: "/alice.jpg", Size: discordMaxFileSize},
		{Path: "/bob.png", Size: discordMaxFileSize + 1},
	} {
		if err := db.Create(&f).Error; err != nil {
			t.Fatal(err)
		}
	}

	got, err := randomUndeliveredImages(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/alice.jpg" {
		t.Fatalf("randomUndeliveredImages = %+v, want only /alice.jpg", got)
	}
}

// TestContentSecurityPolicy asserts every route sends the CSP and no HSTS.
func TestContentSecurityPolicy(t *testing.T) {
	const want = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	setupTestDB(t)
	h := router(nil, prometheus.NewRegistry())
	for _, path := range []string{"/", "/health", "/ready", "/metrics"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://artgrabber.example.com"+path, nil))
		if got := rec.Header().Get("Content-Security-Policy"); got != want {
			t.Errorf("%s: Content-Security-Policy = %q, want %q", path, got, want)
		}
		if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
			t.Errorf("%s: Strict-Transport-Security = %q, want empty", path, got)
		}
	}
}
