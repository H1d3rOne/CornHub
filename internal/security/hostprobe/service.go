package hostprobe

import (
	"context"
	"sync"
	"time"

	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	log "github.com/sirupsen/logrus"
)

// Service runs the host probe in monitor-only mode and publishes deduplicated
// findings to the security audit bus.
type Service struct {
	mu      sync.RWMutex
	cfg     Config
	scanner Scanner
	bus     securityaudit.Bus
	alerter Alerter

	started bool
	cancel  context.CancelFunc
	done    chan struct{}
	wake    chan struct{}

	seenMu sync.Mutex
	seen   map[string]time.Time

	alertMu     sync.Mutex
	lastAlertAt time.Time
}

// NewService creates a host-probe service. Nil scanner/bus values use the OS
// scanner and the process-local audit bus.
func NewService(cfg Config, scanner Scanner, bus securityaudit.Bus) *Service {
	cfg = normalizeConfig(cfg)
	if scanner == nil {
		scanner = OSScanner{CommandTimeout: cfg.CommandTimeout, InspectProcessArgs: cfg.InspectProcessArgs}
	}
	if bus == nil {
		bus = securityaudit.Default
	}
	return &Service{
		cfg:     cfg,
		scanner: scanner,
		bus:     bus,
		alerter: systemAlerter{},
		wake:    make(chan struct{}, 1),
		seen:    make(map[string]time.Time),
	}
}

// Start launches the background probe loop. It is safe to call once; disabled
// config keeps the loop dormant until UpdateConfig enables it.
func (s *Service) Start(ctx context.Context) {
	if s == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.done = make(chan struct{})
	s.started = true
	s.mu.Unlock()

	go s.loop(runCtx)
}

// UpdateConfig applies runtime config changes and wakes the loop.
func (s *Service) UpdateConfig(cfg Config) {
	if s == nil {
		return
	}
	cfg = normalizeConfig(cfg)
	s.mu.Lock()
	s.cfg = cfg
	if scanner, ok := s.scanner.(OSScanner); ok {
		scanner.CommandTimeout = cfg.CommandTimeout
		scanner.InspectProcessArgs = cfg.InspectProcessArgs
		s.scanner = scanner
	}
	s.mu.Unlock()
	s.wakeLoop()
}

// Stop cancels the loop and waits for it to finish.
func (s *Service) Stop(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return nil
	}
	cancel := s.cancel
	done := s.done
	s.started = false
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) loop(ctx context.Context) {
	defer func() {
		s.mu.Lock()
		if s.done != nil {
			close(s.done)
		}
		s.mu.Unlock()
	}()
	for {
		cfg := s.currentConfig()
		if !cfg.Enabled {
			select {
			case <-ctx.Done():
				return
			case <-s.wake:
				continue
			}
		}
		s.runOnce(ctx, cfg)
		wait := cfg.Interval
		if wait <= 0 {
			wait = DefaultInterval
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			stopTimer(timer)
			return
		case <-s.wake:
			stopTimer(timer)
		case <-timer.C:
		}
	}
}

func (s *Service) runOnce(ctx context.Context, cfg Config) {
	scanCtx := ctx
	if cfg.CommandTimeout > 0 {
		var cancel context.CancelFunc
		scanCtx, cancel = context.WithTimeout(ctx, cfg.CommandTimeout)
		defer cancel()
	}
	snapshot, err := s.scanner.Scan(scanCtx)
	if err != nil {
		if s.shouldPublish("hostprobe.scan_error", time.Now().UTC(), cfg.DedupeWindow) {
			publishScanError(ctx, s.bus, err)
		}
		log.WithError(err).Debug("host probe scan failed")
		return
	}
	findings := ClassifyFindings(snapshot, cfg)
	if len(findings) == 0 {
		return
	}
	observedAt := snapshot.GeneratedAt
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	published := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		if !s.shouldPublish(finding.Key, observedAt, cfg.DedupeWindow) {
			continue
		}
		publishFinding(ctx, s.bus, finding, observedAt)
		published = append(published, finding)
	}
	if len(published) > 0 && cfg.AlertSound && s.shouldAlert(time.Now().UTC(), cfg.AlertCooldown) {
		s.emitAlert(ctx, published, observedAt)
	}
}

func (s *Service) currentConfig() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *Service) shouldPublish(key string, now time.Time, window time.Duration) bool {
	if key == "" {
		return true
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if window <= 0 {
		window = DefaultDedupeWindow
	}
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	if last, ok := s.seen[key]; ok && now.Sub(last) < window {
		return false
	}
	s.seen[key] = now
	for seenKey, last := range s.seen {
		if now.Sub(last) > window*2 {
			delete(s.seen, seenKey)
		}
	}
	return true
}

func (s *Service) shouldAlert(now time.Time, cooldown time.Duration) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if cooldown <= 0 {
		cooldown = DefaultAlertCooldown
	}
	s.alertMu.Lock()
	defer s.alertMu.Unlock()
	if !s.lastAlertAt.IsZero() && now.Sub(s.lastAlertAt) < cooldown {
		return false
	}
	s.lastAlertAt = now
	return true
}

func (s *Service) emitAlert(ctx context.Context, findings []Finding, observedAt time.Time) {
	if s == nil || s.alerter == nil || len(findings) == 0 {
		return
	}
	s.alerter.AlertHostProbeFindings(ctx, findings, observedAt)
	log.WithField("findings", len(findings)).Warn("host probe suspicious activity alert sound emitted")
}

func (s *Service) wakeLoop() {
	if s == nil || s.wake == nil {
		return
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func stopTimer(timer *time.Timer) {
	if timer == nil {
		return
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}
