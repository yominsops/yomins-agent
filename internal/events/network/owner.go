//go:build linux

package network

import (
	"bufio"
	"bytes"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/yominsops/yomins-agent/internal/events"
)

// socketOwner finds the process holding a socket and the user it runs as.
// Swapped for a fake in tests.
type socketOwner func(l listenEntry) (*events.ProcessDetail, *events.ActorInfo)

// procRoot is /proc, or $HOST_PROC when the agent runs in a container.
func procRoot() string {
	if r := os.Getenv("HOST_PROC"); r != "" {
		return r
	}
	return "/proc"
}

// findSocketOwner looks through /proc/<pid>/fd for the socket's inode. It runs
// only when a new listener is reported, so walking every process is fine.
// Either result is nil when it cannot be told (another user's process without
// root, a socket already closed).
func findSocketOwner(l listenEntry) (*events.ProcessDetail, *events.ActorInfo) {
	return lookupSocketOwner(procRoot(), l)
}

func lookupSocketOwner(root string, l listenEntry) (*events.ProcessDetail, *events.ActorInfo) {
	var actor *events.ActorInfo
	if l.UID >= 0 {
		actor = &events.ActorInfo{UID: l.UID, User: userName(l.UID)}
	}
	if l.Inode == 0 {
		return nil, actor
	}
	pid := pidOfSocket(root, l.Inode)
	if pid == 0 {
		return nil, actor
	}
	return processDetail(root, pid), actor
}

// pidOfSocket is the first process with a descriptor of socket:[inode], 0 if none.
func pidOfSocket(root string, inode uint64) int32 {
	target := "socket:[" + strconv.FormatUint(inode, 10) + "]"
	d, err := os.Open(root)
	if err != nil {
		return 0
	}
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil {
		return 0
	}
	for _, n := range names {
		pid, err := strconv.ParseInt(n, 10, 32)
		if err != nil {
			continue
		}
		fdDir := filepath.Join(root, n, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue // exited, or not ours to read
		}
		for _, fd := range fds {
			if link, err := os.Readlink(filepath.Join(fdDir, fd.Name())); err == nil && link == target {
				return int32(pid)
			}
		}
	}
	return 0
}

// processDetail reads a process's name, parent, binary and command line.
func processDetail(root string, pid int32) *events.ProcessDetail {
	dir := filepath.Join(root, strconv.Itoa(int(pid)))
	p := &events.ProcessDetail{PID: pid}
	if b, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		p.Name = strings.TrimSpace(string(b))
	}
	p.Exe, _ = os.Readlink(filepath.Join(dir, "exe"))
	if raw, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
		p.Cmdline = strings.TrimSpace(string(bytes.ReplaceAll(raw, []byte{0}, []byte{' '})))
	}
	if f, err := os.Open(filepath.Join(dir, "status")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "PPid:"); ok {
				if ppid, err := strconv.ParseInt(strings.TrimSpace(v), 10, 32); err == nil {
					p.PPID = int32(ppid)
				}
				break
			}
		}
		_ = f.Close()
	}
	return p
}

// userName is the account's name, or "" when it has none.
func userName(uid int) string {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return ""
	}
	return u.Username
}
