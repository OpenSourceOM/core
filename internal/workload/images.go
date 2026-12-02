// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import "sort"

// ImageRefs returns the container image references stored on a workload.
// The AMI id in image is not included. That property is a boot image, not a registry ref.
func ImageRefs(props map[string]any) []string {
	if props == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(ref string) {
		if ref == "" {
			return
		}
		if _, ok := seen[ref]; ok {
			return
		}
		seen[ref] = struct{}{}
		out = append(out, ref)
	}
	switch items := props["images"].(type) {
	case []string:
		for _, ref := range items {
			add(ref)
		}
	case []any:
		for _, item := range items {
			ref, ok := item.(string)
			if ok {
				add(ref)
			}
		}
	}
	sort.Strings(out)
	return out
}
