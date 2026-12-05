package vuln

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

// cache stores full vulnerability records on disk, keyed by ID and
// invalidated by their "modified" timestamp, so that repeated scans only
// download records that changed. A nil cache, or any I/O error, simply
// disables caching.
type cache struct {
	dir string
}

// DefaultCacheDir returns $JARSIGHT_CACHE_DIR, or jarsight/osv under the
// user cache directory, or "" if neither is available.
func DefaultCacheDir() string {
	if d := os.Getenv("JARSIGHT_CACHE_DIR"); d != "" {
		return filepath.Join(d, "osv")
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "jarsight", "osv")
}

func (c *cache) path(id string) string {
	// Hash the ID: it comes from the network and must not choose the path.
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(c.dir, hex.EncodeToString(sum[:16])+".json")
}

// load returns the cached record for ref if it is up to date.
func (c *cache) load(ref osvRef) *osvVuln {
	if c == nil || c.dir == "" {
		return nil
	}
	data, err := os.ReadFile(c.path(ref.ID))
	if err != nil {
		return nil
	}
	var v osvVuln
	if json.Unmarshal(data, &v) != nil || v.ID != ref.ID || v.Modified != ref.Modified {
		return nil
	}
	return &v
}

func (c *cache) store(v *osvVuln) {
	if c == nil || c.dir == "" {
		return
	}
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	if os.MkdirAll(c.dir, 0o700) != nil {
		return
	}
	// Write then rename, so that concurrent scans never read a partial file.
	tmp, err := os.CreateTemp(c.dir, "tmp-*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), c.path(v.ID)) != nil {
		_ = os.Remove(tmp.Name())
	}
}
