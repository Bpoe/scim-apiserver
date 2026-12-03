package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestServeDrainsActiveRequest(t *testing.T) {
	deadline, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctx, stop := context.WithCancel(deadline)
	defer stop()
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	entered, finish, shuttingDown := make(chan struct{}), make(chan struct{}), make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-finish:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	})}
	defer server.Close()
	server.RegisterOnShutdown(func() { close(shuttingDown) })
	stopped := make(chan error, 1)
	go func() { stopped <- serve(ctx, server, listener) }()

	request, err := http.NewRequestWithContext(deadline, http.MethodGet, "http://"+listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	response := make(chan error, 1)
	go func() {
		res, err := http.DefaultClient.Do(request)
		if err == nil {
			defer res.Body.Close()
			if res.StatusCode != http.StatusNoContent {
				err = fmt.Errorf("status %d, want %d", res.StatusCode, http.StatusNoContent)
			}
		}
		response <- err
	}()

	select {
	case <-entered:
	case err := <-response:
		t.Fatalf("request ended before reaching the handler: %v", err)
	case <-deadline.Done():
		t.Fatal(deadline.Err())
	}
	stop()
	select {
	case <-shuttingDown:
	case <-deadline.Done():
		t.Fatal(deadline.Err())
	}
	select {
	case err := <-stopped:
		t.Fatalf("server stopped with an active request: %v", err)
	default:
	}
	close(finish)
	select {
	case err := <-response:
		if err != nil {
			t.Fatal(err)
		}
	case <-deadline.Done():
		t.Fatal(deadline.Err())
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-deadline.Done():
		t.Fatal(deadline.Err())
	}
}
