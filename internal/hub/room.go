package hub

import (
	"container/list"
	"time"
)

type dedupEntry struct {
	key string
	msg Message
}

// dedupLRU is a bounded per-room LRU cache for idempotent Post retries (FR-08).
type dedupLRU struct {
	cap   int
	ll    *list.List
	items map[string]*list.Element
}

func newDedupLRU(capacity int) *dedupLRU {
	return &dedupLRU{
		cap:   capacity,
		ll:    list.New(),
		items: make(map[string]*list.Element),
	}
}

func (d *dedupLRU) get(key string) (Message, bool) {
	el, ok := d.items[key]
	if !ok {
		return Message{}, false
	}
	d.ll.MoveToFront(el)
	return el.Value.(*dedupEntry).msg.Clone(), true
}

func (d *dedupLRU) put(key string, msg Message) {
	if el, ok := d.items[key]; ok {
		el.Value.(*dedupEntry).msg = msg.Clone()
		d.ll.MoveToFront(el)
		return
	}
	el := d.ll.PushFront(&dedupEntry{key: key, msg: msg.Clone()})
	d.items[key] = el
	for d.ll.Len() > d.cap {
		back := d.ll.Back()
		if back == nil {
			break
		}
		d.ll.Remove(back)
		delete(d.items, back.Value.(*dedupEntry).key)
	}
}

// msgRoom holds bounded in-memory messages and idempotency state for one room.
type msgRoom struct {
	name          string
	msgs          []Message
	msgSizes      []int
	latestSeq     uint64
	bufferedBytes int
	lastPostAt    time.Time
	dedup         *dedupLRU
}

func newMsgRoom(name string, opIDCap int, now time.Time) *msgRoom {
	return &msgRoom{
		name:       name,
		lastPostAt: now,
		dedup:      newDedupLRU(opIDCap),
	}
}

func (r *msgRoom) oldestSeq() uint64 {
	if len(r.msgs) == 0 {
		return 0
	}
	return r.msgs[0].Seq
}

func (r *msgRoom) nextEvictedBytes(maxMsgs int) int {
	if len(r.msgs) >= maxMsgs && len(r.msgSizes) > 0 {
		return r.msgSizes[0]
	}
	return 0
}

// append adds a message to the ring buffer, evicting the oldest if at capacity.
// Returns (evictedCount, netBytesDelta).
func (r *msgRoom) append(msg Message, size int, maxMsgs int, now time.Time) (uint64, int) {
	var evicted uint64
	delta := size
	if len(r.msgs) >= maxMsgs {
		oldSize := r.msgSizes[0]
		r.msgs = r.msgs[1:]
		r.msgSizes = r.msgSizes[1:]
		r.bufferedBytes -= oldSize
		delta -= oldSize
		evicted = 1
	}
	r.msgs = append(r.msgs, msg.Clone())
	r.msgSizes = append(r.msgSizes, size)
	r.bufferedBytes += size
	r.latestSeq = msg.Seq
	r.lastPostAt = now
	return evicted, delta
}

// readAfter returns messages with seq > since (strictly oldest-to-newest),
// honoring limit and responseMaxBytes, and reports whether more unread messages
// remain.
func (r *msgRoom) readAfter(since uint64, limit int, responseMaxBytes int) (msgs []Message, nextSeq uint64, hasMore bool) {
	if r == nil || len(r.msgs) == 0 {
		return nil, since, false
	}
	nextSeq = since
	usedBytes := 0
	for i := range r.msgs {
		m := r.msgs[i]
		if m.Seq <= since {
			continue
		}
		if limit > 0 && len(msgs) >= limit {
			hasMore = true
			break
		}
		sz := r.msgSizes[i]
		if len(msgs) > 0 && usedBytes+sz > responseMaxBytes {
			hasMore = true
			break
		}
		msgs = append(msgs, m.Clone())
		usedBytes += sz
		nextSeq = m.Seq
	}
	if !hasMore && r.latestSeq > nextSeq {
		nextSeq = r.latestSeq
	}
	return msgs, nextSeq, hasMore
}

// tail returns up to limit most recent messages in oldest-to-newest order,
// constrained by responseMaxBytes.
func (r *msgRoom) tail(limit int, responseMaxBytes int) (msgs []Message, hasMore bool) {
	if r == nil || len(r.msgs) == 0 {
		return nil, false
	}
	count := len(r.msgs)
	start := 0
	if limit > 0 && limit < count {
		start = count - limit
	}
	// Walk backwards from newest to oldest to guarantee we keep the most recent
	// messages within responseMaxBytes.
	usedBytes := 0
	keptStart := count
	for i := count - 1; i >= start; i-- {
		sz := r.msgSizes[i]
		if keptStart < count && usedBytes+sz > responseMaxBytes {
			hasMore = true
			break
		}
		usedBytes += sz
		keptStart = i
	}
	msgs = make([]Message, 0, count-keptStart)
	for i := keptStart; i < count; i++ {
		msgs = append(msgs, r.msgs[i].Clone())
	}
	return msgs, hasMore
}

type waiter struct {
	notify chan struct{}
}

func newWaiter() *waiter {
	return &waiter{notify: make(chan struct{}, 1)}
}

func (w *waiter) wake() {
	select {
	case w.notify <- struct{}{}:
	default:
	}
}
