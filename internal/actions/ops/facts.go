package ops

import (
	"context"

	"maccommander/internal/policy"
)

// Facts gathers the machine-wide policy facts cheaply: disk, swap and pressure from the
// collector's latest sample, owner activity from the HID idle clock, the lock state from the
// session dictionary, and the protected-set flags. IdleHours stays empty in M4 (shelved with
// the helper).
func (s *Set) Facts(ctx context.Context) policy.Facts {
	var f policy.Facts
	if s.d.State != nil {
		if m := s.d.State.Metrics(); m != nil {
			if m.Disk.Total > 0 {
				f.DiskFreePct = float64(m.Disk.Free) * 100 / float64(m.Disk.Total)
			}
			f.DiskFreeGB = float64(m.Disk.Free) / 1e9
			f.SwapGB = float64(m.Swap.Used) / 1e9
			f.MemoryPressure = m.Mem.Pressure
		}
	}
	if f.MemoryPressure == "" {
		f.MemoryPressure = "normal"
	}
	// CGEventSourceSecondsSinceLastEventType: no TCC grant is needed to read the idle time.
	if idle := s.idle(); idle >= 0 {
		f.OwnerActive = idle < 600
	}
	if locked, ok := s.locked(); ok {
		f.ScreenLocked = locked
	}
	if s.d.Protected != nil {
		f.ProtectedRunning = s.d.Protected.Running()
		f.ProtectedBuildRunning = s.d.Protected.BuildRunning()
	}
	return f
}
