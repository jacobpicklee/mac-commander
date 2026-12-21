//go:build darwin

package brain

import "syscall"

// exitNotice returns a channel closed when process pid exits, without reaping it (kqueue
// EVFILT_PROC NOTE_EXIT), so cmd.Wait can still collect its status. If the watch cannot be
// set up the channel never closes, and the caller waits for stdout EOF alone.
func exitNotice(pid int) <-chan struct{} {
	ch := make(chan struct{})
	kq, err := syscall.Kqueue()
	if err != nil {
		return ch
	}
	ev := syscall.Kevent_t{Ident: uint64(pid), Filter: syscall.EVFILT_PROC,
		Flags: syscall.EV_ADD | syscall.EV_ONESHOT, Fflags: syscall.NOTE_EXIT}
	if _, err := syscall.Kevent(kq, []syscall.Kevent_t{ev}, nil, nil); err != nil {
		syscall.Close(kq)
		if err == syscall.ESRCH { // already gone
			close(ch)
		}
		return ch
	}
	go func() {
		defer syscall.Close(kq)
		out := make([]syscall.Kevent_t, 1)
		for {
			n, err := syscall.Kevent(kq, nil, out, nil)
			if err == syscall.EINTR {
				continue
			}
			if err == nil && n > 0 {
				close(ch)
			}
			return
		}
	}()
	return ch
}
