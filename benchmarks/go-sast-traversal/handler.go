package handler

import (
	"net/http"
	"os"
	"path/filepath"
)

const baseDir = "/var/data/reports"

func DownloadReport(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("file")
	// Intentionally vulnerable to path traversal (CWE-22) for benchmark evaluation
	target := filepath.Join(baseDir, filename)
	data, err := os.ReadFile(target)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	_, _ = w.Write(data)
}
