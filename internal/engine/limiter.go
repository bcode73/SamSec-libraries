package engine

import "time"

// limiter paces outbound requests to a fixed rate. Hammering targets from one
// source IP is the fastest way to get that IP blocked or to trip a WAF, so every
// networked command runs through one of these.
type limiter struct {
	ticks <-chan time.Time
	stop  chan struct{}
}

func newLimiter(perSecond int) *limiter {
	if perSecond <= 0 {
		return &limiter{}
	}
	t := time.NewTicker(time.Second / time.Duration(perSecond))
	l := &limiter{ticks: t.C, stop: make(chan struct{})}
	go func() {
		<-l.stop
		t.Stop()
	}()
	return l
}

func (l *limiter) wait() {
	if l.ticks != nil {
		<-l.ticks
	}
}

func (l *limiter) close() {
	if l.stop != nil {
		close(l.stop)
	}
}
