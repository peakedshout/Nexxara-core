//go:build !no_cluster

package main

func init() {
	registerExtCmd(newClusterCmd)
	registerExtCmd(newJoinCmd)
}
