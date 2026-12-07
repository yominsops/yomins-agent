//go:build linux

package network

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/yominsops/yomins-agent/internal/events"
)

func TestParseProcNetTCP_UIDAndInode(t *testing.T) {
	listeners, _, err := parseProcNetTCP(writeTempFile(t, sampleTCPContent), "tcp")
	if err != nil {
		t.Fatalf("parseProcNetTCP: %v", err)
	}
	if listeners[0].UID != 0 || listeners[0].Inode != 12345 {
		t.Errorf("l0 uid/inode = %d/%d, want 0/12345", listeners[0].UID, listeners[0].Inode)
	}
	if listeners[1].UID != 101 || listeners[1].Inode != 23456 {
		t.Errorf("l1 uid/inode = %d/%d, want 101/23456", listeners[1].UID, listeners[1].Inode)
	}

	// A short line: unknown owner, no inode.
	short := "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A\n"
	listeners, _, err = parseProcNetTCP(writeTempFile(t, short), "tcp")
	if err != nil || len(listeners) != 1 {
		t.Fatalf("short line: %v, %d listeners", err, len(listeners))
	}
	if listeners[0].UID != -1 || listeners[0].Inode != 0 {
		t.Errorf("short line uid/inode = %d/%d, want -1/0", listeners[0].UID, listeners[0].Inode)
	}
}

// fakeProc builds a /proc with one process holding socket:[inode] and one
// holding something else.
func fakeProc(t *testing.T, pid int, inode uint64) string {
	t.Helper()
	root := t.TempDir()
	mk := func(pid int, link string) string {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(link, filepath.Join(dir, "fd", "3")); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	mk(1, "socket:[1]")
	dir := mk(pid, "socket:["+strconv.FormatUint(inode, 10)+"]")
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("comm", "vsftpd\n")
	write("cmdline", "/usr/sbin/vsftpd\x00/etc/vsftpd.conf\x00")
	write("status", "Name:\tvsftpd\nPPid:\t880\nUid:\t0\n")
	if err := os.Symlink("/usr/sbin/vsftpd", filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil { // not a pid
		t.Fatal(err)
	}
	return root
}

func TestLookupSocketOwner(t *testing.T) {
	root := fakeProc(t, 4242, 777)

	proc, actor := lookupSocketOwner(root, listenEntry{LocalPort: 12016, UID: 0, Inode: 777})
	if proc == nil {
		t.Fatal("process not found")
	}
	want := events.ProcessDetail{Name: "vsftpd", PID: 4242, PPID: 880, Exe: "/usr/sbin/vsftpd", Cmdline: "/usr/sbin/vsftpd /etc/vsftpd.conf"}
	if *proc != want {
		t.Errorf("process = %+v, want %+v", *proc, want)
	}
	if actor == nil || actor.UID != 0 || actor.User != "root" {
		t.Errorf("actor = %+v, want root (uid 0)", actor)
	}

	// No process holds the socket: the user only.
	proc, actor = lookupSocketOwner(root, listenEntry{UID: 0, Inode: 999})
	if proc != nil || actor == nil {
		t.Errorf("unknown inode: process %+v, actor %+v", proc, actor)
	}
	// No inode and no owner: nothing.
	proc, actor = lookupSocketOwner(root, listenEntry{UID: -1})
	if proc != nil || actor != nil {
		t.Errorf("unreadable socket: process %+v, actor %+v", proc, actor)
	}
	// No /proc at all.
	if pidOfSocket(filepath.Join(root, "missing"), 777) != 0 {
		t.Error("pid found without /proc")
	}
}

func TestUserNameUnknown(t *testing.T) {
	if n := userName(2147483000); n != "" {
		t.Errorf("userName of a missing uid = %q, want empty", n)
	}
}

func TestProcRoot(t *testing.T) {
	t.Setenv("HOST_PROC", "")
	if procRoot() != "/proc" {
		t.Errorf("procRoot = %q, want /proc", procRoot())
	}
	t.Setenv("HOST_PROC", "/host/proc")
	if procRoot() != "/host/proc" {
		t.Errorf("procRoot = %q, want /host/proc", procRoot())
	}
}

func TestNewCollector_MinListenAgeDefault(t *testing.T) {
	if c := NewCollector(Config{}); c.cfg.MinListenAge != DefaultMinListenAge {
		t.Errorf("MinListenAge = %v, want %v", c.cfg.MinListenAge, DefaultMinListenAge)
	}
	if c := NewCollector(Config{MinListenAge: 5 * time.Second}); c.cfg.MinListenAge != 5*time.Second {
		t.Errorf("MinListenAge = %v, want 5s", c.cfg.MinListenAge)
	}
}

// A listener is reported only after it stayed MinListenAge, with its program;
// one that is gone sooner (a passive FTP port) never is.
func TestPoll_MinListenAge(t *testing.T) {
	cfg := testNetConfig()
	cfg.MinListenAge = time.Minute
	c := newCollectorWithScanner(cfg, makeFakeScanner(nil, 0, nil))
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	vsftpd := &events.ProcessDetail{Name: "vsftpd", PID: 4242}
	c.owner = func(listenEntry) (*events.ProcessDetail, *events.ActorInfo) {
		return vsftpd, &events.ActorInfo{User: "root"}
	}
	step := func(d time.Duration, ls ...listenEntry) []events.Event {
		now = now.Add(d)
		c.scanner = makeFakeScanner(ls, len(ls), nil)
		return c.poll()
	}
	ftp := listenEntry{Proto: "tcp", LocalIP: "5.75.230.132", LocalPort: 12016}
	app := listenEntry{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 8080}

	if evs := step(0, ftp, app); len(evs) != 0 {
		t.Fatalf("first sight: %d events, want 0", len(evs))
	}
	// The FTP port is gone after a few seconds; the app keeps listening.
	if evs := step(5*time.Second, app); len(evs) != 0 {
		t.Fatalf("after 5s: %d events, want 0", len(evs))
	}
	evs := step(time.Minute, app)
	if len(evs) != 2 {
		t.Fatalf("after a minute: %d events, want 2", len(evs))
	}
	sp := evs[1]
	if sp.Type != events.EventNetworkSuspiciousPort || sp.Network.LocalPort != 8080 {
		t.Errorf("event = %s port %d, want suspicious_port 8080", sp.Type, sp.Network.LocalPort)
	}
	if sp.Process != vsftpd || sp.Actor == nil || sp.Actor.User != "root" {
		t.Errorf("event process/actor = %+v / %+v", sp.Process, sp.Actor)
	}
	if evs[0].Process != vsftpd {
		t.Errorf("connection_open process = %+v", evs[0].Process)
	}
	// Known now: not reported again.
	if evs := step(time.Minute, app); len(evs) != 0 {
		t.Fatalf("known listener: %d events, want 0", len(evs))
	}
	// The FTP port came back for a moment: its clock starts over.
	if evs := step(time.Second, app, ftp); len(evs) != 0 {
		t.Fatalf("ftp again: %d events, want 0", len(evs))
	}
	if evs := step(time.Second, app); len(evs) != 0 {
		t.Fatalf("ftp gone: %d events, want 0", len(evs))
	}
	if evs := step(time.Minute, app, ftp); len(evs) != 0 {
		t.Fatalf("ftp back after a gap: %d events, want 0 (its clock started over)", len(evs))
	}
}
