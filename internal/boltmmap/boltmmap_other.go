//go:build !linux

package boltmmap

// Populate is passed as bolt.Options.MmapFlags. MAP_POPULATE is Linux only,
// so elsewhere the walk faults pages in as before.
const Populate = 0
