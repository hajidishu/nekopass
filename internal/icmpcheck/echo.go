package icmpcheck

import "time"

type Reply struct {
	Received bool
	Elapsed  time.Duration
	HopLimit int
	Bytes    int
}
