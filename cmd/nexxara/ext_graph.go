//go:build !no_graph

package main

import (
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/graph"
)

func init() {
	registerExtCmd(newGraphCmd)
}
