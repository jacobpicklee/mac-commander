package sysutil

/*
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <pthread.h>
#include <pthread/qos.h>

typedef struct {
	int64_t bytes, files, dirs, newest;
	uint64_t entries;
	int64_t deadline_ms;
	int partial, denied;
	const char **skip;
	int nskip;
	volatile int *cancel;
	uint64_t *seen;
	uint32_t seen_cap, seen_n;
} mcw;

static int64_t mc_now_ms(void) {
	struct timeval tv; gettimeofday(&tv, NULL);
	return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static void mc_bg(void) {
	pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
	setpriority(PRIO_DARWIN_THREAD, 0, PRIO_DARWIN_BG);
}

// hard links: returns 1 when (fileid) was already counted
static int mc_seen(mcw *w, uint64_t id) {
	if (!w->seen) {
		w->seen_cap = 16384;
		w->seen = calloc(w->seen_cap, sizeof(uint64_t));
		if (!w->seen) return 0;
	}
	if (w->seen_n * 2 >= w->seen_cap) return 0; // table full: stop deduplicating
	uint32_t h = (uint32_t)((id * 0x9E3779B97F4A7C15ULL) >> 40) % w->seen_cap;
	while (w->seen[h]) {
		if (w->seen[h] == id) return 1;
		h = (h + 1) % w->seen_cap;
	}
	w->seen[h] = id;
	w->seen_n++;
	return 0;
}

#define BUFSZ (128 * 1024)
#define VREG 1
#define VDIR 2

static int mc_skipped(mcw *w, const char *path, const char *name) {
	if (!strcmp(name, ".ssh") || !strcmp(name, "Keychains") || !strcmp(name, ".gnupg")) return 1;
	for (int i = 0; i < w->nskip; i++) if (!strcmp(w->skip[i], path)) return 1;
	return 0;
}

static void mc_walk_fd(int dfd, const char *path, mcw *w, int depth) {
	if (depth > 64) { w->partial = 1; return; }
	struct attrlist al;
	memset(&al, 0, sizeof al);
	al.bitmapcount = ATTR_BIT_MAP_COUNT;
	al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | ATTR_CMN_FILEID;
	al.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE;
	char *buf = malloc(BUFSZ);
	if (!buf) { w->partial = 1; return; }
	char **subs = NULL; int nsubs = 0, capsubs = 0;
	for (;;) {
		int n = getattrlistbulk(dfd, &al, buf, BUFSZ, FSOPT_PACK_INVAL_ATTRS);
		if (n < 0) { if (errno == EPERM || errno == EACCES) w->denied++; else w->partial = 1; break; }
		if (n == 0) break;
		char *p = buf;
		for (int i = 0; i < n; i++) {
			char *e = p; uint32_t len; memcpy(&len, e, 4);
			char *f = e + 4;
			attribute_set_t rs; memcpy(&rs, f, sizeof rs); f += sizeof rs;
			const char *name = NULL; uint32_t otype = 0; struct timespec mt = {0, 0}; uint64_t fid = 0;
			if (rs.commonattr & ATTR_CMN_NAME) { attrreference_t ar; memcpy(&ar, f, sizeof ar); name = f + ar.attr_dataoffset; f += sizeof ar; }
			if (rs.commonattr & ATTR_CMN_OBJTYPE) { memcpy(&otype, f, 4); f += 4; }
			if (rs.commonattr & ATTR_CMN_MODTIME) { memcpy(&mt, f, sizeof mt); f += sizeof mt; }
			if (rs.commonattr & ATTR_CMN_FILEID) { memcpy(&fid, f, 8); f += 8; }
			uint32_t nlink = 1; int64_t alloc = 0;
			if (otype != VDIR) {
				if (rs.fileattr & ATTR_FILE_LINKCOUNT) { memcpy(&nlink, f, 4); f += 4; }
				if (rs.fileattr & ATTR_FILE_ALLOCSIZE) { memcpy(&alloc, f, 8); f += 8; }
			}
			p += len;
			if (!name) continue;
			w->entries++;
			if (mt.tv_sec > w->newest) w->newest = mt.tv_sec;
			if ((w->entries & 2047) == 0) {
				usleep(1000);
				if ((w->cancel && *w->cancel) || (w->deadline_ms && mc_now_ms() > w->deadline_ms)) { w->partial = 1; goto done; }
			}
			if (otype == VDIR) {
				char child[1024];
				snprintf(child, sizeof child, "%s/%s", path, name);
				if (mc_skipped(w, child, name)) continue;
				w->dirs++;
				if (nsubs == capsubs) { capsubs = capsubs ? capsubs * 2 : 32; subs = realloc(subs, capsubs * sizeof(char *)); if (!subs) { w->partial = 1; goto done; } }
				subs[nsubs++] = strdup(name);
			} else if (otype == VREG) {
				if (nlink > 1 && fid && mc_seen(w, fid)) continue;
				w->bytes += alloc; w->files++;
			}
		}
	}
done:
	free(buf);
	for (int i = 0; i < nsubs; i++) {
		if (!w->partial) {
			int cfd = openat(dfd, subs[i], O_RDONLY | O_NOFOLLOW | O_DIRECTORY);
			if (cfd >= 0) {
				char child[1024];
				snprintf(child, sizeof child, "%s/%s", path, subs[i]);
				mc_walk_fd(cfd, child, w, depth + 1);
				close(cfd);
			} else if (errno == EPERM || errno == EACCES) w->denied++;
		}
		free(subs[i]);
	}
	free(subs);
}

// mc_job owns everything one walk touches, so Go can abandon a walk stuck in a syscall
// (a pending privacy prompt, a dead network mount) and the last of the two holders frees it.
typedef struct {
	char *path;
	char **skip;
	int nskip;
	int64_t deadline_ms;
	volatile int cancel;
	int refs;
	int rc;
	int64_t bytes, files, dirs, newest;
	int partial, denied;
} mc_job;

static mc_job *mc_job_new(const char *path, int64_t deadline_ms, int nskip) {
	mc_job *j = calloc(1, sizeof *j);
	if (!j) return NULL;
	j->path = strdup(path);
	j->skip = nskip > 0 ? calloc(nskip, sizeof(char *)) : NULL;
	if (!j->path || (nskip > 0 && !j->skip)) { free(j->path); free(j->skip); free(j); return NULL; }
	j->nskip = nskip; j->deadline_ms = deadline_ms; j->refs = 2;
	return j;
}

static void mc_job_skip(mc_job *j, int i, const char *s) { j->skip[i] = strdup(s); }

static void mc_job_cancel(mc_job *j) { __atomic_store_n(&j->cancel, 1, __ATOMIC_SEQ_CST); }

static void mc_job_release(mc_job *j) {
	if (__atomic_sub_fetch(&j->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
	for (int i = 0; i < j->nskip; i++) free(j->skip[i]);
	free(j->skip); free(j->path); free(j);
}

static volatile int mc_hang; // tests: park the walker as a stuck syscall would

static void mc_set_hang(int v) { __atomic_store_n(&mc_hang, v, __ATOMIC_SEQ_CST); }

static void mc_job_run(mc_job *j) {
	while (__atomic_load_n(&mc_hang, __ATOMIC_SEQ_CST)) usleep(1000);
	mcw w; memset(&w, 0, sizeof w);
	w.deadline_ms = j->deadline_ms; w.skip = (const char **)j->skip; w.cancel = &j->cancel;
	for (int i = 0; i < j->nskip; i++) if (!j->skip[i]) { w.nskip = i; goto ready; }
	w.nskip = j->nskip;
ready:;
	int fd = open(j->path, O_RDONLY | O_NOFOLLOW | O_DIRECTORY);
	if (fd < 0) { j->rc = errno; return; }
	mc_walk_fd(fd, j->path, &w, 0);
	close(fd);
	free(w.seen);
	j->bytes = w.bytes; j->files = w.files; j->dirs = w.dirs; j->newest = w.newest; j->partial = w.partial; j->denied = w.denied;
}
*/
import "C"

import (
	"context"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// WalkOpt bounds one DirSize call.
type WalkOpt struct {
	Deadline time.Time // zero = none
	Skip     []string  // absolute directory paths that are not descended into
}

// WalkResult is the measurement of one folder tree.
type WalkResult struct {
	Bytes   int64 // allocated (physical) bytes
	Files   int64
	Dirs    int64
	Newest  time.Time // newest mtime of anything in the tree (zero when empty)
	Partial bool      // stopped at the deadline, a cancel or the depth cap
	Denied  int       // directories that could not be opened (permissions)
}

// BackgroundThread locks the calling goroutine to its OS thread and drops it to background
// QoS (STO-05). The goroutine must exit while still locked so the thread is discarded
// instead of reused for foreground work.
func BackgroundThread() {
	runtime.LockOSThread()
	C.mc_bg()
}

// DirSize measures path with getattrlistbulk (STO-04). A plain file returns its allocated
// size. Symlinks are never followed; a symlink root is reported as zero bytes.
func DirSize(ctx context.Context, path string, o WalkOpt) (WalkResult, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return WalkResult{}, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return WalkResult{}, nil
	}
	if !fi.IsDir() {
		r := WalkResult{Files: 1, Newest: fi.ModTime()}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			r.Bytes = st.Blocks * 512
		}
		return r, nil
	}
	if _, busy := stuck.Load(path); busy {
		return WalkResult{Partial: true, Denied: 1}, nil
	}
	cp := C.CString(path)
	j := C.mc_job_new(cp, walkDeadline(o.Deadline), C.int(len(o.Skip)))
	C.free(unsafe.Pointer(cp))
	if j == nil {
		return WalkResult{}, syscall.ENOMEM
	}
	for i, s := range o.Skip {
		cs := C.CString(s)
		C.mc_job_skip(j, C.int(i), cs)
		C.free(unsafe.Pointer(cs))
	}
	fin := make(chan struct{})
	go func() {
		BackgroundThread() // exits locked: the thread is discarded (STO-05)
		C.mc_job_run(j)
		close(fin)
		C.mc_job_release(j)
	}()
	var expire <-chan time.Time
	if !o.Deadline.IsZero() {
		t := time.NewTimer(time.Until(o.Deadline) + stuckGrace)
		defer t.Stop()
		expire = t.C
	}
	select {
	case <-fin:
	case <-ctx.Done():
		C.mc_job_cancel(j)
		select {
		case <-fin:
		case <-time.After(stuckGrace):
			abandon(path, fin, j)
			return WalkResult{Partial: true}, ctx.Err()
		}
	case <-expire:
		// Past the deadline and the walker has not checked in: it is blocked in a syscall.
		C.mc_job_cancel(j)
		abandon(path, fin, j)
		return WalkResult{Partial: true, Denied: 1}, nil
	}
	defer C.mc_job_release(j)
	if j.rc != 0 {
		return WalkResult{}, syscall.Errno(j.rc)
	}
	r := WalkResult{Bytes: int64(j.bytes), Files: int64(j.files), Dirs: int64(j.dirs), Partial: j.partial != 0, Denied: int(j.denied)}
	if j.newest > 0 {
		r.Newest = time.Unix(int64(j.newest), 0)
	}
	return r, nil
}

// stuckGrace is how long a walk may overrun its deadline or a cancel before it is abandoned.
var stuckGrace = 2 * time.Second

// stuck holds the roots of abandoned walks until their syscall returns, so a later walk of
// the same root does not park another thread behind the same prompt or mount.
var stuck sync.Map

func abandon(path string, fin <-chan struct{}, j *C.mc_job) {
	stuck.Store(path, struct{}{})
	go func() {
		<-fin
		stuck.Delete(path)
	}()
	C.mc_job_release(j)
}

// setHang makes new walks block until cleared, ignoring cancel and deadline (tests only).
func setHang(on bool) {
	v := C.int(0)
	if on {
		v = 1
	}
	C.mc_set_hang(v)
}

func walkDeadline(t time.Time) C.int64_t {
	if t.IsZero() {
		return 0
	}
	return C.int64_t(t.UnixMilli())
}

// InBackground runs fn on a fresh goroutine locked to a background-QoS thread and waits for
// it. The goroutine exits while locked, so the thread is thrown away afterwards.
func InBackground(fn func()) {
	done := make(chan struct{})
	go func() {
		BackgroundThread()
		defer close(done)
		fn()
	}()
	<-done
}
