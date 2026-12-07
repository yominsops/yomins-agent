//go:build linux

package network

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/yominsops/yomins-agent/internal/events"
)

// Config holds configuration for the NetworkCollector.
type Config struct {
	PollInterval       time.Duration // default: 5s
	ScanDeltaThreshold int           // minimum connection delta to consider a scan; default: 50
	ScanMultiplier     float64       // alert when count > prev × multiplier; default: 2.0
	// MinListenAge is how long a new listener must stay before it is reported:
	// passive FTP and similar open a listening port for a few seconds per
	// transfer. NewCollector defaults it to DefaultMinListenAge; 0 reports at once.
	MinListenAge time.Duration
	Host         events.HostInfo
	Agent        events.AgentInfo
}

// DefaultMinListenAge: a listener that goes within a minute is not reported.
const DefaultMinListenAge = time.Minute

// listenerScanner is a function that returns the current LISTEN sockets and
// total connection count. Decoupled from /proc to allow injection in tests.
type listenerScanner func() ([]listenEntry, int, error)

// Collector watches for new listening ports and detects connection count bursts.
type Collector struct {
	cfg        Config
	scanner    listenerScanner
	owner      socketOwner
	now        func() time.Time
	prevListen map[string]listenEntry // key → entry: known (reported or there from the start)
	pending    map[string]time.Time   // key → first seen: new, not yet old enough to report
	prevTotal  int
}

// NewCollector creates a new NetworkCollector.
func NewCollector(cfg Config) *Collector {
	if cfg.MinListenAge == 0 {
		cfg.MinListenAge = DefaultMinListenAge
	}
	return newCollectorWithScanner(cfg, scanListeners)
}

// newCollectorWithScanner creates a NetworkCollector with a custom scanner.
// Used in tests to inject fake /proc/net/tcp data without OS interaction.
func newCollectorWithScanner(cfg Config, scanner listenerScanner) *Collector {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	if cfg.ScanDeltaThreshold <= 0 {
		cfg.ScanDeltaThreshold = 50
	}
	if cfg.ScanMultiplier <= 0 {
		cfg.ScanMultiplier = 2.0
	}
	return &Collector{
		cfg:        cfg,
		scanner:    scanner,
		owner:      findSocketOwner,
		now:        func() time.Time { return time.Now().UTC() },
		prevListen: make(map[string]listenEntry),
		pending:    make(map[string]time.Time),
	}
}

func (c *Collector) Name() string { return "network" }

// Run polls /proc/net/tcp for listening port and connection count changes.
func (c *Collector) Run(ctx context.Context, out chan<- events.Event) error {
	// Build initial baseline — no events for pre-existing listeners.
	listeners, total, err := c.scanner()
	if err != nil {
		slog.Warn("network: /proc/net/tcp unavailable, network events disabled", "error", err)
		return nil
	}
	for _, l := range listeners {
		c.prevListen[l.key()] = l
	}
	c.prevTotal = total

	ticker := time.NewTicker(c.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			evs := c.poll()
			for _, ev := range evs {
				select {
				case out <- ev:
				case <-ctx.Done():
					return nil
				}
			}
		}
	}
}

func (c *Collector) poll() []events.Event {
	listeners, total, err := c.scanner()
	if err != nil {
		slog.Warn("network: failed to scan /proc/net/tcp", "error", err)
		return nil
	}

	now := c.now()
	var evs []events.Event

	// Detect new listeners: reported once they have stayed MinListenAge, so a
	// port open for a moment (a passive FTP transfer) is not; one that goes
	// and comes back is new again.
	currentListen := make(map[string]listenEntry, len(listeners))
	pending := make(map[string]time.Time)
	for _, l := range listeners {
		k := l.key()
		if _, known := c.prevListen[k]; known {
			currentListen[k] = l
			continue
		}
		first, seen := c.pending[k]
		if !seen {
			first = now
		}
		if now.Sub(first) < c.cfg.MinListenAge {
			pending[k] = first
			continue
		}
		currentListen[k] = l
		proc, actor := c.owner(l)
		evs = append(evs, c.makeConnectionOpenEvent(l, proc, actor, now))
		evs = append(evs, c.makeSuspiciousPortEvent(l, proc, actor, now))
	}
	c.prevListen = currentListen
	c.pending = pending

	// Detect connection burst.
	delta := total - c.prevTotal
	if c.prevTotal > 0 &&
		delta >= c.cfg.ScanDeltaThreshold &&
		float64(total) >= float64(c.prevTotal)*c.cfg.ScanMultiplier {
		evs = append(evs, c.makeScanDetectedEvent(c.prevTotal, total, delta, now))
	}
	c.prevTotal = total

	return evs
}

func (c *Collector) makeConnectionOpenEvent(l listenEntry, proc *events.ProcessDetail, actor *events.ActorInfo, now time.Time) events.Event {
	return events.Event{
		ID:        uuid.New().String(),
		Timestamp: now,
		Type:      events.EventNetworkConnectionOpen,
		Category:  events.CategorySystemCheck,
		Severity:  events.SeverityInfo,
		Host:      c.cfg.Host,
		Agent:     c.cfg.Agent,
		Network: &events.NetworkDetail{
			LocalIP:   l.LocalIP,
			LocalPort: l.LocalPort,
			Proto:     l.Proto,
		},
		Process: proc,
		Actor:   actor,
		Tags:    []string{"network", "listen"},
	}
}

func (c *Collector) makeSuspiciousPortEvent(l listenEntry, proc *events.ProcessDetail, actor *events.ActorInfo, now time.Time) events.Event {
	return events.Event{
		ID:         uuid.New().String(),
		Timestamp:  now,
		Type:       events.EventNetworkSuspiciousPort,
		Category:   events.CategoryThreatActivity,
		Severity:   events.SeverityWarning,
		Confidence: events.ConfidenceMedium,
		Host:       c.cfg.Host,
		Agent:      c.cfg.Agent,
		Network: &events.NetworkDetail{
			LocalIP:   l.LocalIP,
			LocalPort: l.LocalPort,
			Proto:     l.Proto,
		},
		Process: proc,
		Actor:   actor,
		Tags:    []string{"network", "suspicious_port"},
	}
}

func (c *Collector) makeScanDetectedEvent(prev, current, delta int, now time.Time) events.Event {
	return events.Event{
		ID:        uuid.New().String(),
		Timestamp: now,
		Type:      events.EventNetworkScanDetected,
		Category:  events.CategoryThreatActivity,
		Severity:  events.SeverityCritical,
		Host:      c.cfg.Host,
		Agent:     c.cfg.Agent,
		Context: &events.ContextInfo{
			Reason: "connection_burst",
		},
		Tags: []string{"network", "scan"},
	}
}
