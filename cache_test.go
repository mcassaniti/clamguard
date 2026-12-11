package main

import (
	"runtime"
	"sync"
	"testing"
)

func TestFileCacheBasic(t *testing.T) {
	c := NewBoundedFileCache(10)

	// Initially empty
	if c.Get(1, 100) {
		t.Fatalf("expected miss on empty cache")
	}

	// Add entry
	c.Add(1, 100)
	if !c.Get(1, 100) {
		t.Fatalf("expected hit for added entry")
	}

	// Invalidate entry
	c.Invalidate(1, 100)
	if c.Get(1, 100) {
		t.Fatalf("expected miss after invalidation")
	}

	hits, misses := c.Stats()
	if hits != 1 || misses != 2 {
		t.Fatalf("unexpected stats: hits=%d, misses=%d", hits, misses)
	}
}

func TestFileCacheLRUEviction(t *testing.T) {
	// Capacity = 3
	c := NewBoundedFileCache(3)

	c.Add(1, 10) // LRU oldest
	c.Add(1, 20)
	c.Add(1, 30)

	if c.Len() != 3 {
		t.Fatalf("expected len 3, got %d", c.Len())
	}

	// Access key (1, 10) to move it to MRU
	if !c.Get(1, 10) {
		t.Fatalf("expected hit for (1, 10)")
	}

	// Add 4th item (1, 40) -> should evict (1, 20)
	c.Add(1, 40)

	if c.Len() != 3 {
		t.Fatalf("expected len 3, got %d", c.Len())
	}

	if c.Get(1, 20) {
		t.Fatalf("expected (1, 20) to have been evicted")
	}

	if !c.Get(1, 10) || !c.Get(1, 30) || !c.Get(1, 40) {
		t.Fatalf("expected (1, 10), (1, 30), and (1, 40) to be present")
	}
}

func TestFileCachePurgeMount(t *testing.T) {
	c := NewBoundedFileCache(10)

	// Add items on device 1 and device 2
	c.Add(1, 10)
	c.Add(1, 20)
	c.Add(2, 30)
	c.Add(2, 40)

	if c.Len() != 4 {
		t.Fatalf("expected len 4, got %d", c.Len())
	}

	// Purge device 1
	c.PurgeMount(1)

	if c.Len() != 2 {
		t.Fatalf("expected len 2 after purge, got %d", c.Len())
	}

	if c.Get(1, 10) || c.Get(1, 20) {
		t.Fatalf("expected dev 1 items to be purged")
	}

	if !c.Get(2, 30) || !c.Get(2, 40) {
		t.Fatalf("expected dev 2 items to remain")
	}
}

func TestFileCacheConcurrency(t *testing.T) {
	c := NewBoundedFileCache(100)
	var wg sync.WaitGroup

	// Concurrently add and get items
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				dev := uint64(workerID % 3)
				ino := uint64(j)
				c.Add(dev, ino)
				_ = c.Get(dev, ino)
				if j%10 == 0 {
					c.Invalidate(dev, ino)
				}
				if j == 50 && workerID == 0 {
					c.PurgeMount(dev)
				}
			}
		}(i)
	}

	wg.Wait()
}

func TestMountTracker(t *testing.T) {
	mt := NewMountTracker()
	err := mt.UpdateFromMountinfo()
	if err != nil {
		t.Fatalf("UpdateFromMountinfo failed: %v", err)
	}

	mt.mu.RLock()
	count := len(mt.mounts)
	mt.mu.RUnlock()

	if count == 0 {
		t.Fatalf("expected mountinfo to have mounts, got 0")
	}

	// Test ResolveAndRemove
	var sampleMountID uint64
	mt.mu.RLock()
	for mntID := range mt.mounts {
		sampleMountID = mntID
		break
	}
	mt.mu.RUnlock()

	dev, ok := mt.ResolveAndRemove(sampleMountID)
	if !ok {
		t.Fatalf("expected ResolveAndRemove to succeed for mount %d", sampleMountID)
	}
	if dev == 0 {
		t.Logf("Note: mount %d resolved to dev %d", sampleMountID, dev)
	}

	// Second resolve should fail
	_, ok = mt.ResolveAndRemove(sampleMountID)
	if ok {
		t.Fatalf("expected second ResolveAndRemove to return false")
	}
}

func TestIsScannableFSType(t *testing.T) {
	tests := []struct {
		fsType   string
		expected bool
	}{
		{"xfs", true},
		{"ext4", true},
		{"btrfs", true},
		{"tmpfs", true},
		{"vfat", true},
		{"squashfs", true},
		{"overlay", false},
		{"overlayfs", false},
		{"proc", false},
		{"sysfs", false},
		{"devtmpfs", false},
		{"devpts", false},
		{"autofs", false},
		{"cgroup2", false},
		{"nsfs", false},
		{"bpf", false},
		{"debugfs", false},
		{"tracefs", false},
		{"fuse", false},
		{"fuseblk", false},
		{"fusectl", false},
		{"fuse.portal", false},
		{"fuse.gvfsd-fuse", false},
		{"", false},
	}

	for _, tt := range tests {
		got := isScannableFSType(tt.fsType)
		if got != tt.expected {
			t.Errorf("isScannableFSType(%q) = %v; expected %v", tt.fsType, got, tt.expected)
		}
	}
}

func TestParseMountinfoLine(t *testing.T) {
	tests := []struct {
		line       string
		ok         bool
		mountPoint string
		fsType     string
		mountID    uint64
	}{
		{
			line:       "61 1 252:1 / / rw,nodev,relatime shared:1 - xfs /dev/mapper/root rw,inode64",
			ok:         true,
			mountPoint: "/",
			fsType:     "xfs",
			mountID:    61,
		},
		{
			line:       "120 36 0:66 / /run/user/60102/doc rw,nosuid,nodev shared:45 - fuse.portal portal rw,user_id=60102",
			ok:         true,
			mountPoint: "/run/user/60102/doc",
			fsType:     "fuse.portal",
			mountID:    120,
		},
		{
			line:       "99 61 8:1 / /mnt/my\\040drive rw shared:9 - vfat /dev/sda1 rw",
			ok:         true,
			mountPoint: "/mnt/my drive",
			fsType:     "vfat",
			mountID:    99,
		},
		{
			line:       "74 61 0:27 / /proc rw,nosuid,nodev,noexec,relatime shared:21 - proc proc rw",
			ok:         true,
			mountPoint: "/proc",
			fsType:     "proc",
			mountID:    74,
		},
		{
			line: "malformed line without separator",
			ok:   false,
		},
	}

	for _, tt := range tests {
		entry, ok := parseMountinfoLine(tt.line)
		if ok != tt.ok {
			t.Fatalf("parseMountinfoLine(%q) ok = %v; expected %v", tt.line, ok, tt.ok)
		}
		if !ok {
			continue
		}
		if entry.MountPoint != tt.mountPoint || entry.FSType != tt.fsType || entry.MountID != tt.mountID {
			t.Errorf("parseMountinfoLine(%q) = %+v; expected mountPoint=%q fsType=%q mountID=%d",
				tt.line, entry, tt.mountPoint, tt.fsType, tt.mountID)
		}
	}
}

func TestMountTrackerScannableExcludesVirtualFS(t *testing.T) {
	mt := NewMountTracker()
	if err := mt.UpdateFromMountinfo(); err != nil {
		t.Fatalf("UpdateFromMountinfo failed: %v", err)
	}

	scannable := mt.GetScannableMountPoints()
	hasRoot := false
	for _, mp := range scannable {
		if mp == "/" {
			hasRoot = true
		}
		if mp == "/proc" || mp == "/sys" || mp == "/dev" {
			t.Errorf("virtual filesystem mount %q should be excluded from GetScannableMountPoints()", mp)
		}
	}
	if !hasRoot {
		t.Errorf("expected '/' to be present in GetScannableMountPoints()")
	}
}

func TestCacheMemoryFootprint(t *testing.T) {
	runtime.GC()
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)

	const capacity = 200000
	c := NewBoundedFileCache(capacity)
	for i := uint64(0); i < capacity; i++ {
		c.Add(1, i)
	}

	runtime.ReadMemStats(&m2)
	allocBytes := m2.Alloc - m1.Alloc
	mb := float64(allocBytes) / (1024 * 1024)
	bytesPerEntry := float64(allocBytes) / capacity
	t.Logf("200,000 entries occupied: %.2f MB (%.1f bytes per entry)", mb, bytesPerEntry)
}
