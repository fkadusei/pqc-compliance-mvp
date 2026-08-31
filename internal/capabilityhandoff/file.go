// Package capabilityhandoff owns the deployment-local one-time recovery
// capability handoff boundary. It never logs or returns bearer material.
package capabilityhandoff

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"

	"github.com/example/pqcscan/internal/webaccess"
)

const (
	AdapterName   = "private-one-time-file-v1"
	maximumBearer = 128
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type Store struct{ root string }

func New(root string) (*Store, error) {
	if runtime.GOOS == "windows" || root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("capability handoff: unsupported root")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
		return nil, errors.New("capability handoff: root is not a private directory")
	}
	return &Store{root: root}, nil
}

func (store *Store) Publish(ctx context.Context, id string, value webaccess.OpaqueValue) error {
	if store == nil || ctx == nil || ctx.Err() != nil || !idPattern.MatchString(id) {
		return errors.New("capability handoff: invalid publish request")
	}
	body := []byte(value.Reveal())
	defer zero(body)
	if len(body) == 0 || len(body) > maximumBearer {
		return errors.New("capability handoff: invalid bearer")
	}
	path := filepath.Join(store.root, "recovery-"+id+".cap")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("capability handoff: exclusive create failed")
	}
	ok := false
	defer func() {
		file.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(body); err != nil {
		return errors.New("capability handoff: write failed")
	}
	if err := file.Sync(); err != nil {
		return errors.New("capability handoff: sync failed")
	}
	if err := file.Close(); err != nil {
		return errors.New("capability handoff: close failed")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() != int64(len(body)) {
		return errors.New("capability handoff: published file failed validation")
	}
	ok = true
	return nil
}

func (store *Store) Delete(ctx context.Context, id string) error {
	if store == nil || ctx == nil || ctx.Err() != nil || !idPattern.MatchString(id) {
		return errors.New("capability handoff: invalid delete request")
	}
	path := filepath.Join(store.root, "recovery-"+id+".cap")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() <= 0 || info.Size() > maximumBearer {
		return errors.New("capability handoff: unsafe file")
	}
	if err := os.Remove(path); err != nil {
		return errors.New("capability handoff: delete failed")
	}
	return nil
}

func (store *Store) Exists(ctx context.Context, id string) (bool, error) {
	if store == nil || ctx == nil || ctx.Err() != nil || !idPattern.MatchString(id) {
		return false, errors.New("capability handoff: invalid exists request")
	}
	info, err := os.Lstat(filepath.Join(store.root, "recovery-"+id+".cap"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() <= 0 || info.Size() > maximumBearer {
		return false, errors.New("capability handoff: unsafe file")
	}
	return true, nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
