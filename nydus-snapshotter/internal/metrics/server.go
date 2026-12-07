/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package metrics

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/containerd/log"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	// maxRequestsInFlight bounds concurrent /metrics scrapes so multiple
	// scrapers cannot amplify daemon socket fan-out.
	maxRequestsInFlight = 4

	// shutdownTimeout bounds draining requests on stop.
	shutdownTimeout = 10 * time.Second
)

// Server serves /metrics.
type Server struct {
	// server is the HTTP server.
	server *http.Server

	// listener is the bound listener.
	listener net.Listener
}

// NewServer returns a server listening on addr. /metrics serves the
// snapshotter's own metrics and those the daemons gatherer returns.
func NewServer(addr string, daemons prometheus.Gatherer) (*Server, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen metrics %s: %w", addr, err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(prometheus.Gatherers{prometheus.DefaultGatherer, daemons}, promhttp.HandlerOpts{
		ErrorLog:            log.L,
		ErrorHandling:       promhttp.ContinueOnError,
		MaxRequestsInFlight: maxRequestsInFlight,
	}))

	return &Server{
		server: &http.Server{
			Handler: mux,
		},
		listener: listener,
	}, nil
}

// Run serves /metrics until ctx is done or the server fails, then gracefully
// shuts down the HTTP server.
func (s *Server) Run(ctx context.Context) error {
	defer s.Close()

	errCh := make(chan error, 1)
	go func() {
		err := s.server.Serve(s.listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}

		errCh <- err
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := s.server.Shutdown(shutdownCtx); err != nil {
			log.G(ctx).WithError(err).Warn("shut down metrics server")
		}

		return <-errCh
	}
}

// Close closes the metrics listener if Run never ran.
func (s *Server) Close() {
	if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.L.WithError(err).Warn("close metrics listener")
	}
}
