package boltmmap

import "syscall"

// Populate is passed as bolt.Options.MmapFlags.
const Populate = syscall.MAP_POPULATE
