/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package server runs the snapshotter: the gRPC services containerd calls,
// the metrics server and the background loops behind them.
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	snapshotsapi "github.com/containerd/containerd/api/services/snapshots/v1"
	"github.com/containerd/containerd/v2/contrib/snapshotservice"
	"github.com/containerd/containerd/v2/defaults"
	"github.com/containerd/log"
	sddaemon "github.com/coreos/go-systemd/v22/daemon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"

	nydussnapshotterv1 "d7y.io/api/v2/pkg/apis/nydussnapshotter/v1"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/gc"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/preheat"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/snapshot"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
)

const (
	// storeFileName is the bbolt database of daemons and blobs under rootDir.
	storeFileName = "nydusd.db"

	// gracefulStopTimeout is how long in-flight gRPC calls may finish on
	// stop before they are cancelled. Stop still waits for their handlers to
	// return, so no handler runs once the stores close.
	gracefulStopTimeout = 10 * time.Second

	// socketDialTimeout bounds probing an existing socket for a live server.
	socketDialTimeout = time.Second

	// credentialSyncPollInterval is how often the registry credentials are
	// checked for their first sync.
	credentialSyncPollInterval = 100 * time.Millisecond
)

// Server wires the snapshotter together and serves it to containerd over gRPC
// as a proxy plugin.
//
// # Services
//
// Serve runs the following long-running servers and background loops until ctx
// is done:
//
//	grpcServer.Serve        unix socket <grpc.addr> (default /run/nydus-snapshotter/nydus-snapshotter.sock)
//	                        ├─ Snapshots         containerd snapshotter proxy plugin API
//	                        ├─ NydusSnapshotter  image preheat API (PreheatImage, StatImage)
//	                        └─ Health            gRPC health check (NOT_SERVING ─▶ SERVING once credentials sync)
//	metricsServer.Serve     HTTP <metrics.addr> (optional); serves Prometheus /metrics (snapshotter + live daemons)
//	snapshotter.Run         reconciles nydusd daemons (stop unused, clean exited, probe running, retry cgroup limits)
//	                        triggered at start, on every Cleanup, and every 1m
//	gc.Run                  evicts orphan, TTL-expired, and LRU blobs from cache/ on gc.interval
//	fileSystem.Run          watches K8s Secrets (keychain.Run) and pushes updated credentials to running daemons
//	                        (active only when keychain.kube_secret.enable is true)
//	cfg.Watch               polls config.yaml every 10s (survives ConfigMap symlink swaps) and hot-reloads
//	                        cgroup and nydusd.config via fileSystem.ReloadConfig
//	waitForCredentialSync   polls keychain.Synced() every 100ms, then flips gRPC health status to SERVING
//
// # On-Disk Layout
//
// Refer to the Paths section of docs/snapshotter.md:
//
//	/etc/nydus-snapshotter/
//	├── config.yaml                                    snapshotter config
//	└── certs.d/<host>/hosts.toml                      registry TLS and scheme (default registry.config_path)
//
//	/opt/nydus-snapshotter/
//	└── versions/<version>/nydus                       daemon binaries, linked from nydusd.binary
//
//	/run/nydus-snapshotter/                            runtime_dir (tmpfs)
//	├── nydus-snapshotter.sock                         gRPC socket (Snapshots, NydusSnapshotter, Health)
//	├── restart-required                               restart marker written by installer
//	├── kubernetes/{kubeconfig,token,ca.crt}           API access for kube_secret
//	├── nydusd/
//	│   ├── <chainID>.sock                             daemon API socket
//	│   └── <chainID>/config.yaml                      rendered daemon config (holds credential)
//	└── preheat/
//	    └── <chainID>/{config.yaml,state.json}         rendered preheat config and progress, removed on exit
//
//	/var/lib/nydus-snapshotter/                        root_dir (persistent)
//	├── metadata.db                                    snapshot metastore (bbolt)
//	├── nydusd.db                                      daemons and blobs store (bbolt)
//	├── snapshots/<id>/
//	│   ├── work/                                      overlayfs work dir
//	│   └── fs/                                        overlayfs upper dir; for a Nydus Bootstrap Layer:
//	│       └── image/                                 BootstrapLayer.snapshotImageDir
//	│           ├── image.boot                         EROFS bootstrap ─▶ linked to nydusd/<chainID>/image.boot
//	│           └── <blob>.blob.meta                   blob meta       ─▶ linked to cache/<blob>.blob.meta
//	├── nydusd/<chainID>/
//	│   ├── image.boot                                 linked bootstrap
//	│   └── mnt/                                       FUSE mountpoint
//	└── cache/                                         shared blob cache (default nydusd.config.storage.dir)
//	    ├── <blob>.blob.meta                           seeded from Nydus Bootstrap Layer or fetched on demand
//	    ├── <blob>.blob.data                           blob data fetched on demand or by preheat
//	    ├── <blob>.group.map                           chunk group map
//	    └── <blob>.prefetch.lock                       prefetch lock
type Server struct {
	// cfg is the config the server started with. A reloaded config reaches
	// the file system only.
	cfg *config.Config

	// store persists daemons and blobs.
	store store.Store

	// systemd manages daemon units.
	systemd systemd.Systemd

	// keychain resolves registry credentials.
	keychain keychain.Keychain

	// fileSystem is the Nydus v3 file system.
	fileSystem fs.FileSystem

	// snapshotter is the containerd snapshotter.
	snapshotter snapshot.Snapshotter

	// gc evicts unused blobs from the cache.
	gc gc.GC

	// resolver resolves preheat image references via containerd.
	resolver preheat.Resolver

	// grpcServer serves the snapshotter to containerd.
	grpcServer *grpc.Server

	// healthServer answers the gRPC health checking protocol on the same
	// socket.
	//
	//	Check answers ─▶ the snapshotter is alive
	//	NOT_SERVING   ─▶ credentials are not synced yet, or the snapshotter stops
	//	SERVING       ─▶ ready
	healthServer *health.Server

	// metricsServer serves /metrics; nil when disabled.
	metricsServer *metrics.Server
}

// New creates a new snapshotter server. Nothing runs until Serve.
//
//	[1] create persistent & runtime root dirs (0700)
//	    mkdir -p  <root_dir>, <runtime_dir>
//
//	[2] open stores & wire components
//	    <root_dir>/nydusd.db   ─▶ store.New
//	    keychain & gc & fs.New ─▶ mkdir cache/nydusd/preheat, apply slice/daemon limits
//	    <root_dir>/metadata.db ─▶ snapshot.New
//
//	[3] prepare HTTP metrics & gRPC servers (health starts NOT_SERVING)
//	    RegisterSnapshotsServer, RegisterNydusSnapshotterServer, RegisterHealthServer
func New(ctx context.Context, cfg *config.Config) (*Server, error) {
	// Initialize the root and runtime directories.
	for _, dir := range []string{cfg.RootDir, cfg.RuntimeDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
	}

	s := &Server{
		cfg:     cfg,
		systemd: systemd.New(),
	}

	// Initialize the store.
	daemonStore, err := store.New(filepath.Join(cfg.RootDir, storeFileName))
	if err != nil {
		s.Close()
		return nil, err
	}
	s.store = daemonStore

	// Initialize the keychain.
	s.keychain = keychain.New(cfg)

	// Initialize the GC and the file system, which need each other: the GC
	// asks for the blobs of running daemons, a starting daemon holds the
	// GC's start lock.
	s.gc = gc.New(
		cfg,
		s.store,
		func(ctx context.Context) (map[string]struct{}, error) {
			return s.fileSystem.ListRunningBlobs(ctx)
		},
		func(ctx context.Context) (map[string]struct{}, error) {
			return s.snapshotter.ListCommittedBlobs(ctx)
		},
	)

	fileSystem, err := fs.New(ctx, cfg, s.systemd, s.store, s.keychain, s.gc.DaemonStartLock())
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("init nydus file system: %w", err)
	}
	s.fileSystem = fileSystem

	// Initialize the snapshotter.
	snap, err := snapshot.New(cfg.RootDir, s.fileSystem)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("init snapshotter: %w", err)
	}
	s.snapshotter = snap

	// Initialize the metrics server if metrics is enabled.
	if cfg.Metrics.Addr != "" {
		metricsServer, err := metrics.NewServer(cfg.Metrics.Addr, s.fileSystem)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.metricsServer = metricsServer
	}

	// Initialize the health server, which answers NOT_SERVING until the
	// registry credentials are synced.
	s.healthServer = health.NewServer()
	s.healthServer.SetServingStatus("", grpc_health_v1.HealthCheckResponse_NOT_SERVING)

	// Initialize the gRPC server. It matches containerd's proxy client
	// limits, and lets Stop wait for in-flight handlers before the stores
	// close. The preheat and health services share its socket.
	s.grpcServer = grpc.NewServer(
		grpc.MaxRecvMsgSize(defaults.DefaultMaxRecvMsgSize),
		grpc.MaxSendMsgSize(defaults.DefaultMaxSendMsgSize),
		grpc.WaitForHandlers(true),
	)
	snapshotsapi.RegisterSnapshotsServer(s.grpcServer, snapshotservice.FromSnapshotter(s.snapshotter))
	s.resolver = preheat.NewResolver(cfg.Containerd.Addr, s.snapshotter)
	nydussnapshotterv1.RegisterNydusSnapshotterServer(s.grpcServer, preheat.NewServer(s.resolver, s.fileSystem))
	grpc_health_v1.RegisterHealthServer(s.grpcServer, s.healthServer)

	return s, nil
}

// Serve starts the snapshotter server and blocks until ctx is done, a fatal
// serve error occurs or the file system cannot run, then gracefully shuts
// down. Daemons and their mounts keep running.
//
//	[1] bind gRPC unix socket
//	    listen    <grpc.addr> (default /run/nydus-snapshotter/nydus-snapshotter.sock)
//
//	[2] launch background tasks & notify systemd ready
//	    snapshotter.Run, gc.Run, fileSystem.Run, cfg.Watch, health SERVING, metricsServer.Serve
//	    SdNotify  READY=1
//
//	[3] serve gRPC until ctx.Done() or serve error, then graceful shutdown
//	    cancel ─▶ SdNotify STOPPING=1 ─▶ gRPC GracefulStop ─▶ metricsServer.Close ─▶ wg.Wait ─▶ Close()
func (s *Server) Serve(ctx context.Context) error {
	defer s.Close()

	if ctx.Err() != nil {
		return nil
	}

	listener, err := s.newGRPCListener()
	if err != nil {
		return err
	}
	defer listener.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg     sync.WaitGroup
		runErr error
	)
	wg.Go(func() { s.snapshotter.Run(ctx) })
	wg.Go(func() { s.gc.Run(ctx) })
	wg.Go(func() {
		// A file system that cannot run stops the server.
		if runErr = s.fileSystem.Run(ctx); runErr != nil {
			cancel()
		}
	})
	wg.Go(func() { s.cfg.Watch(ctx, s.fileSystem.ReloadConfig) })

	// Serve the health status, which is SERVING once the registry
	// credentials are synced.
	wg.Go(func() {
		if !s.waitForCredentialSync(ctx) {
			return
		}

		s.healthServer.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
	})

	// Serve the metrics server.
	if s.metricsServer != nil {
		wg.Go(func() {
			if err := s.metricsServer.Serve(); err != nil {
				log.G(ctx).WithError(err).Error("serve metrics")
			}
		})
	}

	// Notify systemd. The listener is bound, so containerd's calls queue
	// until the gRPC server accepts them.
	if _, err := sddaemon.SdNotify(false, sddaemon.SdNotifyReady); err != nil {
		log.G(ctx).WithError(err).Warn("notify systemd ready")
	}

	// Serve the gRPC server until ctx is done or Serve fails.
	done := make(chan struct{})
	context.AfterFunc(ctx, func() {
		defer close(done)

		log.G(ctx).Info("stopping nydus-snapshotter")
		if _, err := sddaemon.SdNotify(false, sddaemon.SdNotifyStopping); err != nil {
			log.G(ctx).WithError(err).Warn("notify systemd stopping")
		}

		// Health checks answer NOT_SERVING while in-flight calls drain.
		s.healthServer.Shutdown()

		stopped := make(chan struct{})
		go func() {
			s.grpcServer.GracefulStop()
			close(stopped)
		}()

		timer := time.NewTimer(gracefulStopTimeout)
		defer timer.Stop()

		select {
		case <-stopped:
		case <-timer.C:
			s.grpcServer.Stop()
			<-stopped
		}
	})

	log.G(ctx).WithField("address", s.cfg.GRPC.Addr).Info("serving snapshotter")
	err = s.grpcServer.Serve(listener)

	// A Serve that fails on its own leaves the handlers of open connections
	// running, so stop the server gracefully before the stores close.
	cancel()
	<-done

	if errors.Is(err, grpc.ErrServerStopped) {
		err = nil
	}

	// Stop the metrics server and background tasks before Close tears down
	// preheats, stores and client connections.
	if s.metricsServer != nil {
		s.metricsServer.Close()
	}

	wg.Wait()
	return errors.Join(err, runErr)
}

// Close closes the server's owned resources. It is idempotent and called
// automatically when Serve returns.
func (s *Server) Close() {
	if s.fileSystem != nil {
		s.fileSystem.Close()
	}

	if s.snapshotter != nil {
		if err := s.snapshotter.Close(); err != nil {
			log.L.WithError(err).Warn("close snapshotter")
		}
	}

	if s.store != nil {
		if err := s.store.Close(); err != nil {
			log.L.WithError(err).Warn("close store")
		}
	}

	if s.resolver != nil {
		if err := s.resolver.Close(); err != nil {
			log.L.WithError(err).Warn("close preheat resolver")
		}
	}

	if s.metricsServer != nil {
		s.metricsServer.Close()
	}

	if s.systemd != nil {
		s.systemd.Close()
	}
}

// newGRPCListener returns the listener of the gRPC server, a socket bound at
// grpc.addr.
func (s *Server) newGRPCListener() (net.Listener, error) {
	addr := s.cfg.GRPC.Addr
	if err := os.MkdirAll(filepath.Dir(addr), 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}

	// Remove a stale socket, never one another snapshotter still serves.
	if conn, err := net.DialTimeout("unix", addr, socketDialTimeout); err == nil {
		conn.Close()
		return nil, fmt.Errorf("socket %s is served by another process", addr)
	}

	if err := os.Remove(addr); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}

	listener, err := net.Listen("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}

	if err := os.Chmod(addr, 0o600); err != nil {
		listener.Close()
		return nil, fmt.Errorf("chmod %s: %w", addr, err)
	}

	return listener, nil
}

// waitForCredentialSync waits for the first sync of the registry credentials
// and reports whether they synced before ctx was done.
func (s *Server) waitForCredentialSync(ctx context.Context) bool {
	ticker := time.NewTicker(credentialSyncPollInterval)
	defer ticker.Stop()

	for !s.keychain.Synced() {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return false
		}
	}

	return true
}
