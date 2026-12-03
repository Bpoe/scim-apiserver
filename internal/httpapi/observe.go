package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/audit"
)

type Observer struct {
	Log      *slog.Logger
	mu       sync.Mutex
	outcomes [6]uint64
	// Mutually exclusive latency buckets, in milliseconds.
	latency [6]uint64
}

func (o *Observer) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		record := &observedResponse{ResponseWriter: w}
		defer func() {
			if recover() != nil {
				o.Log.Error("request handler failed", "request_id", audit.RequestID(r.Context()).String())
				if record.status == 0 {
					Error(record, r, http.StatusInternalServerError, "Operation failed.")
				}
			}
			status := record.status
			if status == 0 {
				status = http.StatusOK
			}
			latency := time.Since(start)
			o.count(status, latency)
			o.Log.Info("request", "request_id", audit.RequestID(r.Context()).String(), "status", status, "latency_ms", latency.Milliseconds())
		}()
		next.ServeHTTP(record, r)
	})
}

type observedResponse struct {
	http.ResponseWriter
	status int
}

func (w *observedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *observedResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *observedResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (o *Observer) count(status int, latency time.Duration) {
	bucket := 5
	for i, bound := range []time.Duration{10, 50, 100, 250, 1000} {
		if latency <= bound*time.Millisecond {
			bucket = i
			break
		}
	}
	o.mu.Lock()
	o.outcomes[status/100]++
	o.latency[bucket]++
	o.mu.Unlock()
}

func (o *Observer) Metrics(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			o.mu.Lock()
			outcomes, latency := o.outcomes, o.latency
			o.mu.Unlock()
			o.Log.Info("http_metrics", "status_by_hundred", outcomes, "latency_buckets_ms", latency)
		}
	}
}
