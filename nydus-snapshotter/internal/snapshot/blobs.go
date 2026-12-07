/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/log"

	nydusfs "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs"
)

// ListCommittedBlobs returns the IDs of the blobs referenced by committed
// bootstrap layers.
func (s *snapshotter) ListCommittedBlobs(ctx context.Context) (map[string]struct{}, error) {
	var dirs []string
	if err := s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		return walkSnapshots(ctx, func(ctx context.Context, info snapshots.Info) error {
			if info.Kind != snapshots.KindCommitted || !labels(info.Labels).isNydusBootstrap() {
				return nil
			}

			id, _, _, err := storage.GetInfo(ctx, info.Name)
			if err != nil {
				return err
			}

			dirs = append(dirs, s.snapshotFSDir(id))
			return nil
		})
	}); err != nil {
		return nil, err
	}

	blobs := make(map[string]struct{})
	for _, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// A bootstrap layer without a readable image dir never starts a
		// daemon, and must not stop GC of every other blob.
		layer, err := nydusfs.NewBootstrapLayer(dir)
		if err != nil {
			log.G(ctx).WithError(err).WithField("path", dir).Warn("skip unreadable bootstrap layer")
			continue
		}

		ids, err := layer.Blobs()
		if err != nil {
			log.G(ctx).WithError(err).WithField("path", dir).Warn("skip unreadable bootstrap layer")
			continue
		}

		for _, id := range ids {
			blobs[id] = struct{}{}
		}
	}

	return blobs, nil
}
