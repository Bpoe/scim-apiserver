package authn

import (
	"errors"
	"sync"
	"time"
)

type LimitConfig struct {
	Account, Source, Keys int
	Window                time.Duration
}

type bucket struct {
	until time.Time
	count int
}

// Limiter tracks failed attempts by canonical account and transport peer.
type Limiter struct {
	mu        sync.Mutex
	buckets   map[string]bucket
	c         LimitConfig
	nextSweep time.Time
}

func NewLimiter(c LimitConfig) (*Limiter, error) {
	if c.Account < 1 || c.Source < 1 || c.Keys < 2 || c.Window < time.Second || c.Window > time.Hour {
		return nil, errors.New("invalid authentication rate limit")
	}
	return &Limiter{buckets: make(map[string]bucket), c: c}, nil
}

func (l *Limiter) Retry(account, source string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	var retry time.Duration
	for key, limit := range map[string]int{"a:" + account: l.c.Account, "s:" + source: l.c.Source} {
		if b := l.buckets[key]; b.count >= limit {
			retry = max(retry, b.until.Sub(now))
		}
	}
	// The overflow bucket bounds storage even under a stream of novel keys.
	if _, a := l.buckets["a:"+account]; !a && len(l.buckets) >= l.c.Keys {
		retry = max(retry, l.buckets["overflow"].until.Sub(now))
	}
	return retry
}

func (l *Limiter) Failed(account, source string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.nextSweep) {
		for key, b := range l.buckets {
			if !now.Before(b.until) {
				delete(l.buckets, key)
			}
		}
		l.nextSweep = now.Add(l.c.Window / 4)
	}
	keys := []string{"s:" + source}
	if account != "" {
		keys = append(keys, "a:"+account)
	}
	for _, key := range keys {
		b, exists := l.buckets[key]
		if !exists && len(l.buckets) >= l.c.Keys-1 {
			if b := l.buckets["overflow"]; !now.Before(b.until) {
				l.buckets["overflow"] = bucket{until: now.Add(l.c.Window), count: 1}
			}
			continue
		}
		if !now.Before(b.until) {
			b = bucket{until: now.Add(l.c.Window)}
		}
		b.count++
		l.buckets[key] = b
	}
}
