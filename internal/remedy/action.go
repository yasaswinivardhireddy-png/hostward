package remedy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// Action is one of a fixed set of operations. There is no "run a command"
// action on purpose: a runbook file must not be a way to get a root shell.
type Action struct {
	Type string `yaml:"type"` // delete_files or restart_unit

	Dir       string        `yaml:"dir"`
	Match     string        `yaml:"match"`
	OlderThan time.Duration `yaml:"older_than"`
	Keep      int           `yaml:"keep"` // newest matching files to keep

	Unit string `yaml:"unit"`
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]*\.service$`)

func (a Action) validate() error {
	switch a.Type {
	case "delete_files":
		if !path.IsAbs(a.Dir) || path.Clean(a.Dir) == "/" {
			return errors.New("delete_files needs an absolute dir other than /")
		}
		if a.Match == "" || a.Match == "*" {
			return errors.New("delete_files needs a match pattern narrower than *")
		}
		_, err := path.Match(a.Match, "x")
		return err
	case "restart_unit":
		if !unitName.MatchString(a.Unit) {
			return fmt.Errorf("restart_unit: bad unit name %q", a.Unit)
		}
		return nil
	}
	return fmt.Errorf("unknown action type %q", a.Type)
}

func (a Action) String() string {
	if a.Type == "restart_unit" {
		return "restart " + a.Unit
	}
	return fmt.Sprintf("delete %s older than %s, keeping %d", path.Join(a.Dir, a.Match), a.OlderThan, a.Keep)
}

// Do performs an action and returns what it did.
func Do(ctx context.Context, a Action) (string, error) {
	switch a.Type {
	case "delete_files":
		n, bytes, err := deleteFiles(a, time.Now())
		return fmt.Sprintf("deleted %d files, %d MB", n, bytes>>20), err
	case "restart_unit":
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemctl", "restart", "--", a.Unit).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("systemctl restart %s: %w: %s", a.Unit, err, out)
		}
		return "restarted " + a.Unit, nil
	}
	return "", fmt.Errorf("unknown action type %q", a.Type)
}

// deleteFiles only touches regular files directly in the directory. os.Root
// keeps it inside even if someone swaps a file for a symlink while it runs.
func deleteFiles(a Action, now time.Time) (n int, bytes int64, err error) {
	root, err := os.OpenRoot(filepath.FromSlash(a.Dir))
	if err != nil {
		return 0, 0, err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return 0, 0, err
	}
	var files []fs.FileInfo
	for _, e := range entries {
		if ok, _ := path.Match(a.Match, e.Name()); !ok {
			continue
		}
		if fi, err := root.Lstat(e.Name()); err == nil && fi.Mode().IsRegular() {
			files = append(files, fi)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ModTime().After(files[j].ModTime()) })
	for i, f := range files {
		if i < a.Keep || now.Sub(f.ModTime()) < a.OlderThan {
			continue
		}
		if rmErr := root.Remove(f.Name()); rmErr != nil {
			err = errors.Join(err, rmErr)
			continue
		}
		n++
		bytes += f.Size()
	}
	if n == 0 && err == nil {
		err = errors.New("nothing to delete")
	}
	return n, bytes, err
}
