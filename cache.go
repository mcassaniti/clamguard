package main

import (
	"bufio"
	"container/list"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const DefaultCacheCapacity = 200000

type cacheEntry struct {
	dev uint64
	ino uint64
}

// FileCache is a thread-safe, strictly bounded LRU cache keyed by (stat.Dev, stat.Ino).
type FileCache struct {
	mu       sync.Mutex
	capacity int
	items    map[uint64]map[uint64]*list.Element // dev -> ino -> list element
	lruList  *list.List
	hits     uint64
	misses   uint64
}

// NewFileCache creates a bounded FileCache with DefaultCacheCapacity.
func NewFileCache() *FileCache {
	return NewBoundedFileCache(DefaultCacheCapacity)
}

// NewBoundedFileCache creates a bounded FileCache with a specified capacity.
func NewBoundedFileCache(capacity int) *FileCache {
	if capacity <= 0 {
		capacity = DefaultCacheCapacity
	}
	return &FileCache{
		capacity: capacity,
		items:    make(map[uint64]map[uint64]*list.Element),
		lruList:  list.New(),
	}
}

// Get checks if the file (dev, ino) is in the clean cache, updating its LRU position.
func (c *FileCache) Get(dev, ino uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	innerMap, ok := c.items[dev]
	if ok {
		if elem, exists := innerMap[ino]; exists {
			c.lruList.MoveToFront(elem)
			c.hits++
			return true
		}
	}
	c.misses++
	return false
}

// Stats returns the total cache hits and misses.
func (c *FileCache) Stats() (uint64, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

// Len returns the current number of cached entries.
func (c *FileCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lruList.Len()
}

// Add adds or updates a file (dev, ino) as clean in the cache, evicting LRU entries if full.
func (c *FileCache) Add(dev, ino uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	innerMap, ok := c.items[dev]
	if !ok {
		innerMap = make(map[uint64]*list.Element)
		c.items[dev] = innerMap
	}

	if elem, exists := innerMap[ino]; exists {
		c.lruList.MoveToFront(elem)
		return
	}

	// Evict oldest entry if at capacity
	if c.lruList.Len() >= c.capacity {
		c.evictOldest()
	}

	elem := c.lruList.PushFront(cacheEntry{dev: dev, ino: ino})
	// Re-fetch innerMap in case it was deleted during evictOldest
	innerMap, ok = c.items[dev]
	if !ok {
		innerMap = make(map[uint64]*list.Element)
		c.items[dev] = innerMap
	}
	innerMap[ino] = elem
}

// evictOldest removes the least recently used element from the cache. Caller must hold c.mu.
func (c *FileCache) evictOldest() {
	backElem := c.lruList.Back()
	if backElem == nil {
		return
	}
	c.lruList.Remove(backElem)
	oldEntry := backElem.Value.(cacheEntry)

	if innerMap, ok := c.items[oldEntry.dev]; ok {
		delete(innerMap, oldEntry.ino)
		if len(innerMap) == 0 {
			delete(c.items, oldEntry.dev)
		}
	}
}

// Invalidate removes a specific file (dev, ino) from the cache.
func (c *FileCache) Invalidate(dev, ino uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	innerMap, ok := c.items[dev]
	if ok {
		if elem, exists := innerMap[ino]; exists {
			c.lruList.Remove(elem)
			delete(innerMap, ino)
			if len(innerMap) == 0 {
				delete(c.items, dev)
			}
		}
	}
}

// PurgeMount purges all cache entries belonging to a detached device ID.
func (c *FileCache) PurgeMount(dev uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	innerMap, ok := c.items[dev]
	if !ok {
		return
	}

	for _, elem := range innerMap {
		c.lruList.Remove(elem)
	}
	delete(c.items, dev)
}

const STATX_MNT_ID_UNIQUE = 0x00004000

// excludedFSTypes lists virtual, kernel pseudo, automounter, and FUSE filesystems
// that must never receive blocking FAN_OPEN_PERM marks (to prevent FUSE/kernel
// deadlocks and scanning kernel pseudo-files like /proc and /sys).
var excludedFSTypes = map[string]bool{
	"autofs":      true,
	"binfmt_misc": true,
	"bpf":         true,
	"cgroup":      true,
	"cgroup2":     true,
	"configfs":    true,
	"debugfs":     true,
	"devpts":      true,
	"devtmpfs":    true,
	"efivarfs":    true,
	"fuse":        true,
	"fuseblk":     true,
	"fusectl":     true,
	"hugetlbfs":   true,
	"mqueue":      true,
	"nfsd":        true,
	"nsfs":        true,
	"overlay":     true,
	"overlayfs":   true,
	"proc":        true,
	"pstore":      true,
	"rpc_pipefs":  true,
	"securityfs":  true,
	"selinuxfs":   true,
	"smackfs":     true,
	"sysfs":       true,
	"tracefs":     true,
}

// isScannableFSType returns true if the filesystem type is safe to mark with blocking fanotify.
func isScannableFSType(fsType string) bool {
	if fsType == "" {
		return false
	}
	if excludedFSTypes[fsType] {
		return false
	}
	if strings.HasPrefix(fsType, "fuse.") {
		return false
	}
	return true
}

type mountInfoEntry struct {
	MountID    uint64
	Dev        uint64
	MountPoint string
	FSType     string
}

func unescapeMountPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if val, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(val))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseMountinfoLine parses a single line from /proc/self/mountinfo.
func parseMountinfoLine(line string) (mountInfoEntry, bool) {
	parts := strings.Fields(line)
	if len(parts) < 7 {
		return mountInfoEntry{}, false
	}
	// 1st field: mount ID
	mountID, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return mountInfoEntry{}, false
	}
	// 3rd field: major:minor
	devParts := strings.Split(parts[2], ":")
	if len(devParts) != 2 {
		return mountInfoEntry{}, false
	}
	major, err1 := strconv.ParseUint(devParts[0], 10, 32)
	minor, err2 := strconv.ParseUint(devParts[1], 10, 32)
	if err1 != nil || err2 != nil {
		return mountInfoEntry{}, false
	}
	dev := unix.Mkdev(uint32(major), uint32(minor))
	mountPoint := unescapeMountPath(parts[4])

	// Locate the "-" separator to extract the filesystem type
	sepIdx := -1
	for i := 6; i < len(parts); i++ {
		if parts[i] == "-" {
			sepIdx = i
			break
		}
	}
	if sepIdx == -1 || sepIdx+1 >= len(parts) {
		return mountInfoEntry{}, false
	}

	return mountInfoEntry{
		MountID:    mountID,
		Dev:        dev,
		MountPoint: mountPoint,
		FSType:     parts[sepIdx+1],
	}, true
}

// MountTracker tracks mount_id to dev_t mappings parsed from /proc/self/mountinfo.
type MountTracker struct {
	mu          sync.RWMutex
	mounts      map[uint64]uint64 // mount_id -> dev_t
	mountPoints map[uint64]string // mount_id -> mount_point
	fsTypes     map[uint64]string // mount_id -> fs_type
}

func NewMountTracker() *MountTracker {
	return &MountTracker{
		mounts:      make(map[uint64]uint64),
		mountPoints: make(map[uint64]string),
		fsTypes:     make(map[uint64]string),
	}
}

func (mt *MountTracker) UpdateFromMountinfo() error {
	mt.mu.Lock()
	defer mt.mu.Unlock()

	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	defer file.Close()

	activeMountPoints := make(map[uint64]string)
	activeFSTypes := make(map[uint64]string)

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		entry, ok := parseMountinfoLine(scanner.Text())
		if !ok {
			continue
		}

		mt.mounts[entry.MountID] = entry.Dev
		activeMountPoints[entry.MountID] = entry.MountPoint
		activeFSTypes[entry.MountID] = entry.FSType

		// Only query statx on scannable filesystems (avoid triggering autofs or blocking on FUSE)
		if isScannableFSType(entry.FSType) {
			var statx unix.Statx_t
			if err := unix.Statx(
				unix.AT_FDCWD,
				entry.MountPoint,
				unix.AT_NO_AUTOMOUNT|unix.AT_SYMLINK_NOFOLLOW,
				STATX_MNT_ID_UNIQUE,
				&statx,
			); err == nil && statx.Mnt_id != 0 {
				mt.mounts[statx.Mnt_id] = entry.Dev
			}
		}
	}
	mt.mountPoints = activeMountPoints
	mt.fsTypes = activeFSTypes
	return scanner.Err()
}

func (mt *MountTracker) ResolveAndRemove(mountID uint64) (uint64, bool) {
	mt.mu.Lock()
	defer mt.mu.Unlock()

	dev, ok := mt.mounts[mountID]
	if ok {
		delete(mt.mounts, mountID)
		delete(mt.mountPoints, mountID)
		delete(mt.fsTypes, mountID)
	}
	return dev, ok
}

func (mt *MountTracker) GetMountPoints() []string {
	mt.mu.RLock()
	defer mt.mu.RUnlock()

	pts := make([]string, 0, len(mt.mountPoints))
	for _, p := range mt.mountPoints {
		pts = append(pts, p)
	}
	return pts
}

// GetScannableMountPoints returns unique mount points whose filesystem type is safe for blocking fanotify.
func (mt *MountTracker) GetScannableMountPoints() []string {
	mt.mu.RLock()
	defer mt.mu.RUnlock()

	seen := make(map[string]struct{}, len(mt.mountPoints))
	pts := make([]string, 0, len(mt.mountPoints))
	for id, p := range mt.mountPoints {
		if !isScannableFSType(mt.fsTypes[id]) {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		pts = append(pts, p)
	}
	return pts
}
