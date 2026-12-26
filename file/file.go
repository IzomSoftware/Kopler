package file

import (
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/gabriel-vasile/mimetype"
)

func GetFileExtension(fsName string) string {
	str := strings.LastIndex(fsName, ".")
	if str < 0 {
		return ""
	}
	return strings.ToLower(fsName[str:])
}

func DetectMime(rdrSeeker io.ReadSeeker) (string, error) {
	begin, err := rdrSeeker.Seek(0, io.SeekCurrent)
	if err != nil {
		return "", err
	}

	defer rdrSeeker.Seek(begin, io.SeekStart)

	if _, err := rdrSeeker.Seek(0, io.SeekStart); err != nil {
		return "", err
	}

	mimeType, err := mimetype.DetectReader(rdrSeeker)
	if err != nil {
		return "", err
	}

	return mimeType.String(), nil
}

func MergeSets(a map[string]struct{}, b map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(a)+len(b))
	maps.Copy(out, a)
	maps.Copy(out, b)
	return out
}

func ValidateURL(raw string, pfx string) string {
	if raw == "" || pfx == "" || !strings.HasPrefix(raw, "/") || !strings.HasPrefix(pfx, "/") || strings.Contains(raw, "\\") {
		return ""
	}
	uri, err := url.Parse(raw)
	if err != nil || uri.IsAbs() || uri.Host != "" || uri.Opaque != "" || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" || !strings.HasPrefix(uri.Path, "/") {
		return ""
	}
	clean := path.Clean(uri.Path)
	if !strings.HasPrefix(clean, pfx) {
		return ""
	}
	return clean
}

func isPathChar(char byte) bool {
	return (char >= 'a' && char <= 'z') ||
		(char >= 'A' && char <= 'Z') ||
		(char >= '0' && char <= '9') ||
		char == '.' || char == '_' || char == '-'
}

func ExtractPaths(txt string, pfx string) []string {
	if !strings.HasPrefix(pfx, "/") {
		return nil
	}
	var seen map[string]struct{}
	var out []string
	for i := 0; i < len(txt); {
		index := strings.Index(txt[i:], pfx)
		if index < 0 {
			break
		}
		begin := i + index
		end := begin + len(pfx)
		for end < len(txt) && isPathChar(txt[end]) {
			end++
		}
		if end == begin+len(pfx) {
			i = begin + 1
			continue
		}
		if cleaned := ValidateURL(txt[begin:end], pfx); cleaned != "" {
			if _, exists := seen[cleaned]; !exists {
				if seen == nil {
					seen = make(map[string]struct{})
				}
				seen[cleaned] = struct{}{}
				out = append(out, cleaned)
			}
		}
		i = end
	}
	return out
}

func DeleteUnder(baseDir string, pfx string, rawURI string) {
	clean := ValidateURL(rawURI, pfx)
	if clean == "" {
		return
	}
	rel := strings.TrimPrefix(clean, pfx)
	if rel == "" {
		return
	}
	base := filepath.Clean(baseDir)
	fsPath := filepath.Join(base, filepath.FromSlash(rel))
	if relPath, err := filepath.Rel(base, fsPath); err != nil || !filepath.IsLocal(relPath) {
		return
	}
	info, err := os.Lstat(fsPath)
	if err != nil {
		slog.Error("file.go:", "err", err)
		return
	}
	if info.IsDir() {
		slog.Error("file.go: FIle is a directory:", "path", fsPath)
		return
	}
	if err := os.Remove(fsPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("file.go:", "err", err)
	}
}

func SweepDir(dir string, urlPrefix string, referenced map[string]struct{}, cutoff time.Time, remove func(string)) int {
	deleted := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			slog.Error("file.go:", "err", err)
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return nil
		}
		urlPath := urlPrefix + filepath.ToSlash(rel)
		if _, inUse := referenced[urlPath]; inUse {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			slog.Error("file.go:", "err", err)
			return nil
		}
		if info.ModTime().After(cutoff) {
			return nil
		}
		remove(urlPath)
		deleted++
		return nil
	})
	if err != nil {
		slog.Error("file.go:", "err", err)
	}
	return deleted
}
