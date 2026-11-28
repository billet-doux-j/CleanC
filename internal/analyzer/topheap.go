package analyzer

import (
	"container/heap"
	"sort"
)

// DefaultMaxCachedTopFiles 为内存快照中保留的最大大文件候选数，
// 足以支撑前端在 Top 100、>100MB、>500MB、>1GB 各筛选档位之间毫秒级无损切换。
const (
	DefaultMaxCachedTopFiles = 500
	DefaultTopLimit          = 100
)

type candidateFile struct {
	dirPath   string
	name      string
	sizeBytes int64
	modUnix   int64
}

type minFileHeap []candidateFile

func (h minFileHeap) Len() int           { return len(h) }
func (h minFileHeap) Less(i, j int) bool { return h[i].sizeBytes < h[j].sizeBytes }
func (h minFileHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }

func (h *minFileHeap) Push(x interface{}) {
	*h = append(*h, x.(candidateFile))
}

func (h *minFileHeap) Pop() interface{} {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// topTracker 供单个扫描 Worker 协程私有持有，全程无锁维护局部前 K 大文件。
type topTracker struct {
	capacity int
	h        minFileHeap
}

func newTopTracker(capacity int) *topTracker {
	if capacity <= 0 {
		capacity = DefaultMaxCachedTopFiles
	}
	return &topTracker{
		capacity: capacity,
		h:        make(minFileHeap, 0, capacity),
	}
}

func (t *topTracker) consider(item candidateFile) {
	if item.sizeBytes <= 0 {
		return
	}
	if len(t.h) < t.capacity {
		heap.Push(&t.h, item)
		return
	}
	// O(1) 快速淘汰：绝大部分小文件在此一行直接返回，零堆调整、零内存分配
	if item.sizeBytes <= t.h[0].sizeBytes {
		return
	}
	t.h[0] = item
	heap.Fix(&t.h, 0)
}

// mergeTopTrackers 将所有 Worker 的局部最小堆归并为全局按体积降序排列的 Top K 列表。
func mergeTopTrackers(trackers []*topTracker, capacity int) []candidateFile {
	if capacity <= 0 {
		capacity = DefaultMaxCachedTopFiles
	}
	global := newTopTracker(capacity)
	for _, tr := range trackers {
		if tr == nil {
			continue
		}
		for _, item := range tr.h {
			global.consider(item)
		}
	}

	out := make([]candidateFile, len(global.h))
	copy(out, global.h)
	sort.Slice(out, func(i, j int) bool {
		if out[i].sizeBytes != out[j].sizeBytes {
			return out[i].sizeBytes > out[j].sizeBytes
		}
		return out[i].name < out[j].name
	})
	return out
}
