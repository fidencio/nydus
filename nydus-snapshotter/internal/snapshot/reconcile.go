/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"
	"time"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/log"
)

// reconcileInterval is the interval of reconciliation passes besides removals,
// which also catches daemons that exited on their own.
const reconcileInterval = time.Minute

// Run reconciles daemons on every removal and tick until ctx is done. The
// first pass reconciles what a restart or reboot left behind.
func (s *snapshotter) Run(ctx context.Context) {
	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()

	for ctx.Err() == nil {
		// Bound a pass by the interval; what it leaves the next one picks up.
		// A pass that shutdown cut short is no failure.
		passCtx, cancel := context.WithTimeout(ctx, reconcileInterval)
		if err := s.fileSystem.ReconcileDaemons(passCtx, s.listUsedImages); err != nil && ctx.Err() == nil {
			log.G(ctx).WithError(err).Error("reconcile daemons")
		}
		cancel()

		select {
		case <-ctx.Done():
			return
		case <-s.reconcileCh:
		case <-ticker.C:
		}
	}
}

// triggerReconcile wakes the reconciliation loop without blocking.
func (s *snapshotter) triggerReconcile() {
	select {
	case s.reconcileCh <- struct{}{}:
	default:
	}
}

// listUsedImages returns the chain IDs of the bootstrap layers below any
// active or view snapshot, in every namespace. It walks the metastore once.
func (s *snapshotter) listUsedImages(ctx context.Context) (map[string]struct{}, error) {
	infos := make(map[string]snapshots.Info)
	if err := s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		return walkSnapshots(ctx, func(_ context.Context, info snapshots.Info) error {
			infos[info.Name] = info
			return nil
		})
	}); err != nil {
		return nil, err
	}

	used := make(map[string]struct{})
	for _, info := range infos {
		if info.Kind == snapshots.KindCommitted {
			continue
		}

		// A parent that is gone is the zero info, which ends the chain.
		for name := info.Parent; name != ""; name = infos[name].Parent {
			if parent := infos[name]; labels(parent.Labels).isNydusBootstrap() {
				if chainID := parent.Labels[labelSnapshotRef]; chainID != "" {
					used[chainID] = struct{}{}
				}

				break
			}
		}
	}

	return used, nil
}
