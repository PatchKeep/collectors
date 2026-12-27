package collect

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestClassifySendError(t *testing.T) {
	dnsErr := &net.DNSError{Err: "no such host", Name: "inbound.patkp.com"}
	got := classifySendError(dnsErr)
	if !errors.Is(got, errLost) {
		t.Fatalf("DNS error must still match errors.Is(errLost): %v", got)
	}
	if !strings.Contains(got.Error(), "no network connection") {
		t.Fatalf("expected no-network message for DNS error, got %q", got.Error())
	}
	if strings.Contains(got.Error(), "inbound.patkp.com") {
		t.Fatalf("must not leak raw hostname: %q", got.Error())
	}

	unreachErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: network is unreachable")}
	got = classifySendError(unreachErr)
	if !errors.Is(got, errLost) || !strings.Contains(got.Error(), "no network connection") {
		t.Fatalf("expected no-network message for ENETUNREACH, got %q", got.Error())
	}

	eofErr := io.ErrUnexpectedEOF
	got = classifySendError(eofErr)
	if got != errLost {
		t.Fatalf("expected generic errLost for EOF, got %q", got.Error())
	}
}

func TestSendWithRetryScheduled(t *testing.T) {
	orig := scheduledRetryDelays
	scheduledRetryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { scheduledRetryDelays = orig }()

	t.Run("scheduled retries transient network error and succeeds", func(t *testing.T) {
		attempts := 0
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts++
				if attempts == 1 {
					return nil, &net.DNSError{Err: "no such host", Name: "inbound.patkp.com"}
				}
				return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
			}),
		}
		err := sendWithRetry(context.Background(), client, "https://inbound.test/v1/report", "tok", [][]byte{[]byte(`{}`)}, true)
		if err != nil {
			t.Fatalf("expected retry success, got %v", err)
		}
		if attempts != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts)
		}
	})

	t.Run("interactive does not retry", func(t *testing.T) {
		attempts := 0
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts++
				return nil, &net.DNSError{Err: "no such host", Name: "inbound.patkp.com"}
			}),
		}
		err := sendWithRetry(context.Background(), client, "https://inbound.test/v1/report", "tok", [][]byte{[]byte(`{}`)}, false)
		if !errors.Is(err, errLost) {
			t.Fatalf("expected errLost, got %v", err)
		}
		if attempts != 1 {
			t.Fatalf("expected 1 attempt for non-scheduled send, got %d", attempts)
		}
	})

	t.Run("scheduled does not retry 401", func(t *testing.T) {
		attempts := 0
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts++
				return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(""))}, nil
			}),
		}
		err := sendWithRetry(context.Background(), client, "https://inbound.test/v1/report", "tok", [][]byte{[]byte(`{}`)}, true)
		if !errors.Is(err, err401) {
			t.Fatalf("expected err401, got %v", err)
		}
		if attempts != 1 {
			t.Fatalf("expected 1 attempt on 401, got %d", attempts)
		}
	})
}
