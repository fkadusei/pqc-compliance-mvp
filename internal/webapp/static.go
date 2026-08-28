// Package webapp composes the browser BFF with a bounded in-memory static UI.
package webapp

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	defaultMaximumFiles     = 512
	defaultMaximumFileBytes = 4 << 20
	defaultMaximumTotal     = 16 << 20
)

var (
	assetFilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(css|ico|js|png|svg|woff2)$`)
	assetIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

type StaticConfig struct {
	Root              string
	MaximumFiles      int
	MaximumFileBytes  int64
	MaximumTotalBytes int64
}

type staticAsset struct {
	body        []byte
	contentType string
	immutable   bool
}

type StaticHandler struct {
	index  staticAsset
	assets map[string]staticAsset
}

func LoadStatic(config StaticConfig) (*StaticHandler, error) {
	config = normalizeStaticConfig(config)
	root := strings.TrimSpace(config.Root)
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("web static: root must be one clean absolute directory")
	}
	entry, err := os.Lstat(root)
	if err != nil || !entry.IsDir() || entry.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && entry.Mode().Perm()&0o022 != 0) {
		return nil, errors.New("web static: root is unavailable or unsafe")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || filepath.Clean(resolved) != root {
		return nil, errors.New("web static: root must be canonical and symlink-free")
	}
	handler := &StaticHandler{assets: make(map[string]staticAsset)}
	count := 0
	var total int64
	err = filepath.WalkDir(root, func(path string, item os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return errors.New("web static: walk failed")
		}
		relative, relErr := filepath.Rel(root, path)
		if relErr != nil || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return errors.New("web static: path escaped root")
		}
		if relative == "." {
			return nil
		}
		relative = filepath.ToSlash(relative)
		if item.Type()&os.ModeSymlink != 0 {
			return errors.New("web static: symbolic links are forbidden")
		}
		if item.IsDir() {
			if relative != "assets" {
				return errors.New("web static: unexpected directory")
			}
			return nil
		}
		if relative != "index.html" && !(strings.HasPrefix(relative, "assets/") && !strings.Contains(strings.TrimPrefix(relative, "assets/"), "/") && assetFilePattern.MatchString(filepath.Base(relative))) {
			return errors.New("web static: unexpected file")
		}
		count++
		if count > config.MaximumFiles {
			return errors.New("web static: file count exceeds bound")
		}
		body, size, readErr := readStableStatic(path, config.MaximumFileBytes)
		if readErr != nil {
			return readErr
		}
		total += size
		if total > config.MaximumTotalBytes {
			return errors.New("web static: total bytes exceed bound")
		}
		asset := staticAsset{body: body, contentType: mediaType(relative), immutable: relative != "index.html"}
		if relative == "index.html" {
			handler.index = asset
		} else {
			handler.assets["/"+relative] = asset
		}
		return nil
	})
	if err != nil || len(handler.index.body) == 0 {
		return nil, errors.New("web static: bundle is unavailable or invalid")
	}
	return handler, nil
}

func (handler *StaticHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	setBrowserHeaders(writer.Header())
	if handler == nil || len(request.URL.Path) > 512 || request.URL.RawPath != "" || request.URL.RawQuery != "" || request.ContentLength > 0 || (request.Method != http.MethodGet && request.Method != http.MethodHead) {
		writeStaticError(writer, http.StatusBadRequest)
		return
	}
	if asset, exists := handler.assets[request.URL.Path]; exists {
		serveAsset(writer, request, asset)
		return
	}
	if !spaRoute(request.URL.Path) {
		writeStaticError(writer, http.StatusNotFound)
		return
	}
	serveAsset(writer, request, handler.index)
}

func normalizeStaticConfig(config StaticConfig) StaticConfig {
	if config.MaximumFiles == 0 {
		config.MaximumFiles = defaultMaximumFiles
	}
	if config.MaximumFileBytes == 0 {
		config.MaximumFileBytes = defaultMaximumFileBytes
	}
	if config.MaximumTotalBytes == 0 {
		config.MaximumTotalBytes = defaultMaximumTotal
	}
	return config
}

func readStableStatic(path string, maximum int64) ([]byte, int64, error) {
	if maximum < 1024 || maximum > 16<<20 {
		return nil, 0, errors.New("web static: file bound is invalid")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() < 1 || before.Size() > maximum || (runtime.GOOS != "windows" && before.Mode().Perm()&0o022 != 0) {
		return nil, 0, errors.New("web static: file is unavailable or unsafe")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, errors.New("web static: open failed")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maximum+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) != before.Size() || int64(len(body)) > maximum || !os.SameFile(before, after) {
		return nil, 0, errors.New("web static: file changed during read")
	}
	return body, int64(len(body)), nil
}

func mediaType(name string) string {
	switch filepath.Ext(name) {
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	case ".html":
		return "text/html; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

func spaRoute(value string) bool {
	if value == "/" || value == "/assets" {
		return true
	}
	return strings.HasPrefix(value, "/assets/") && assetIDPattern.MatchString(strings.TrimPrefix(value, "/assets/"))
}

func serveAsset(writer http.ResponseWriter, request *http.Request, asset staticAsset) {
	writer.Header().Set("Content-Type", asset.contentType)
	writer.Header().Set("Content-Length", fmt.Sprintf("%d", len(asset.body)))
	if asset.immutable {
		writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Pragma", "no-cache")
	}
	writer.WriteHeader(http.StatusOK)
	if request.Method == http.MethodGet {
		_, _ = writer.Write(asset.body)
	}
}

func setBrowserHeaders(header http.Header) {
	header.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func writeStaticError(writer http.ResponseWriter, status int) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte("request unavailable\n"))
}
