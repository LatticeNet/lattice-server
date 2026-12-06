// Package boltmmap holds the mmap flags for bbolt stores opened with
// NoFreelistSync.
//
// Such a store keeps no freelist on disk, so every open rebuilds it by
// walking every page of the file. On a cold page cache each page is a
// synchronous 4 KB read: on EBS gp3 the 1.7 GB state store took 202 s to
// open, which was the whole of a slow control-plane restart. Populating the
// mapping first reads the file in offset order with readahead, and the walk
// then runs from memory: 12 s for the same file. It also warms the pages the
// server reads right after open.
package boltmmap
