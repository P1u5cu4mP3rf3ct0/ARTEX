package server

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"
)

// trafficRetentionSetting is the settings key holding the retention window in
// days. 0 or absent means "keep forever" (no automatic purge).
const trafficRetentionSetting = "traffic_retention_days"

// trafficRetentionDays reads the configured retention window in days (0 = off).
func (s *Server) trafficRetentionDays() int {
	if s.m == nil || s.m.pg == nil {
		return 0
	}
	v, ok, err := s.m.pg.GetSetting(trafficRetentionSetting)
	if err != nil || !ok {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(v))
	if n < 0 {
		n = 0
	}
	return n
}

// runTrafficRetention periodically purges captured traffic older than the
// configured retention window. Captured request/response bodies can contain
// credentials and other sensitive data, so bounding how long they linger is a
// data-minimization control. Evidence already bound to a finding lives in the
// evidence store and is never touched by this purge. With retention set to 0 the
// loop idles. Runs a first pass shortly after start, then hourly.
func (s *Server) runTrafficRetention(ctx context.Context) {
	run := func() {
		tr := s.m.Traffic()
		if tr == nil {
			return
		}
		days := s.trafficRetentionDays()
		if days <= 0 {
			return
		}
		cutoff := time.Now().AddDate(0, 0, -days)
		n, reclaimed, err := tr.DeleteOlderThan(cutoff)
		if err != nil {
			log.Printf("[traffic] retention purge failed: %v", err)
			return
		}
		if n > 0 {
			log.Printf("[traffic] retention purge: deleted %d exchanges older than %d days (reclaimed %d bytes)", n, days, reclaimed)
		}
	}

	timer := time.NewTimer(time.Minute) // first sweep shortly after startup
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			run()
			timer.Reset(time.Hour)
		}
	}
}
