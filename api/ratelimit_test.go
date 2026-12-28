package api

import (
	"fmt"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	clk := &clock{t: time.Unix(1_000_000, 0)}
	l := newLimiter(60, clk.Now) // 1/s, burst 60
	for i := range 60 {
		if ok, _ := l.allow("k"); !ok {
			t.Fatalf("refused at %d", i)
		}
	}
	ok, wait := l.allow("k")
	if ok || wait <= 0 || wait > time.Second {
		t.Fatalf("61st: ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.allow("other"); !ok {
		t.Fatal("keys share a bucket")
	}
	clk.Add(time.Second)
	if ok, _ := l.allow("k"); !ok {
		t.Fatal("no refill")
	}
	// Clock going back neither refills nor panics.
	clk.Add(-time.Hour)
	if ok, _ := l.allow("k"); ok {
		t.Fatal("refilled by a clock step back")
	}
	// Small rates still allow one request.
	if l2 := newLimiter(1, clk.Now); l2.burst != 1 {
		t.Fatalf("burst %v", l2.burst)
	}
}

func TestLimiterBounded(t *testing.T) {
	clk := &clock{t: time.Unix(1_000_000, 0)}
	l := newLimiter(60, clk.Now)
	l.maxKeys = 10
	for i := range 10 {
		l.allow(fmt.Sprint(i))
	}
	if ok, _ := l.allow("new"); ok {
		t.Fatal("map grew past maxKeys")
	}
	clk.Add(time.Minute) // all refilled → evicted
	if ok, _ := l.allow("new"); !ok || len(l.buckets) != 1 {
		t.Fatalf("evict: ok=%v n=%d", ok, len(l.buckets))
	}
}
