package ops

import (
	"context"
	"time"

	"maccommander/internal/sysutil"
)

// runCmd runs one absolute binary with an argv (never a shell), bounded and capped.
func runCmd(ctx context.Context, name string, args []string, timeout time.Duration) sysutil.Result {
	return sysutil.Run(ctx, sysutil.Cmd{Name: name, Args: args, Timeout: timeout, Normal: true, MaxOut: 1 << 20})
}

// runTool runs a cache tool's own clean command under background QoS.
func runTool(ctx context.Context, name string, args []string, timeout time.Duration, env []string) sysutil.Result {
	return sysutil.Run(ctx, sysutil.Cmd{Name: name, Args: args, Timeout: timeout, MaxOut: 256 << 10, Env: env})
}
