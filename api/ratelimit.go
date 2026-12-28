package api

import (
	"math"
	"sync"
	"time"
)

// limiter is an in-memory token bucket per key that holds up to one minute's worth of
// requests, so turning on sync and joining a second device right after it fit. Keys are "<group>|ip|<address>" or
// "<group>|vault|<id>"; they live only in this map, are never logged and are dropped when
// idle. A restart resets every bucket (accepted: the limits only slow down guessing and
// floods, the 256-bit login key makes guessing hopeless).
type limiter struct {
	mu      sync.Mutex
	perMin  float64
	burst   float64
	buckets map[string]*bucket
	maxKeys int
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perMinute int, now func() time.Time) *limiter {
	return &limiter{
		perMin:  float64(perMinute),
		burst:   math.Max(1, float64(perMinute)),
		buckets: map[string]*bucket{},
		maxKeys: 100_000,
		now:     now,
	}
}

// allow takes one token for key. When none is left it returns false and how long until one
// is back (for Retry-After).
func (l *limiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.evict(now)
			if len(l.buckets) >= l.maxKeys {
				// Still full (a flood from very many addresses): refuse new keys rather
				// than grow without bound.
				return false, time.Minute
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	rate := l.perMin / 60 // tokens per second
	if elapsed := now.Sub(b.last); elapsed > 0 {
		// A clock that goes back (NTP step) neither refills nor drains a bucket.
		b.tokens = math.Min(l.burst, b.tokens+elapsed.Seconds()*rate)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
	return false, wait
}

// evict drops buckets that are full again (idle long enough to have refilled).
func (l *limiter) evict(now time.Time) {
	refill := time.Duration(l.burst / (l.perMin / 60) * float64(time.Second))
	for k, b := range l.buckets {
		if now.Sub(b.last) >= refill {
			delete(l.buckets, k)
		}
	}
}
