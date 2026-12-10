package filetransfers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func TestClaimedReadRequiresLiveExactStoreCallback(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	other, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := []byte("independent upload readers")
	d := reserveBytes(t, s, a, b, data)
	receiveWhole(t, s, a, d, data)
	if reader, err := s.OpenClaimedRead(context.Background()); err == nil || reader != nil {
		t.Fatal("background context admitted")
	}
	var expired context.Context
	var retained io.ReadSeekCloser
	_, err := s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(ctx context.Context, original io.Reader) (ConsumeOutcome, error) {
		expired = context.WithoutCancel(ctx)
		if reader, err := other.OpenClaimedRead(ctx); err == nil || reader != nil {
			t.Fatal("another store admitted callback")
		}
		one, e := s.OpenClaimedRead(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer one.Close()
		two, e := s.OpenClaimedRead(context.WithValue(ctx, "unrelated", true))
		if e != nil {
			t.Fatal(e)
		}
		retained = two
		head := make([]byte, 5)
		if _, e = io.ReadFull(original, head); e != nil {
			t.Fatal(e)
		}
		for _, reader := range []io.ReadSeekCloser{one, two} {
			got, e := io.ReadAll(reader)
			if e != nil || !bytes.Equal(got, data) {
				t.Fatalf("not independent: %q %v", got, e)
			}
			if _, e = reader.Seek(3, io.SeekStart); e != nil {
				t.Fatal(e)
			}
			got, e = io.ReadAll(reader)
			if e != nil || !bytes.Equal(got, data[3:]) {
				t.Fatalf("seek: %q %v", got, e)
			}
		}
		return ConsumeBeforeEffectFailure, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer retained.Close()
	if _, err := retained.(*claimedReader).file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("callback end did not close underlying file: %v", err)
	}
	if _, err := retained.Read(make([]byte, 1)); err == nil {
		t.Fatal("reader survived callback end")
	}
	if _, err := retained.Seek(0, io.SeekStart); err == nil {
		t.Fatal("seek survived callback end")
	}
	if reader, err := s.OpenClaimedRead(expired); err == nil || reader != nil {
		t.Fatal("WithoutCancel context survived callback end")
	}
	// A new running claim on the same upload never reactivates the old capability.
	_, err = s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(ctx context.Context, _ io.Reader) (ConsumeOutcome, error) {
		if reader, err := s.OpenClaimedRead(expired); err == nil || reader != nil {
			t.Fatal("old callback reactivated")
		}
		reader, e := s.OpenClaimedRead(ctx)
		if e != nil {
			t.Fatal(e)
		}
		reader.Close()
		return ConsumeUncertain, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	status, err := s.Status(a, d.TransferID)
	if err != nil || status.Status != "claimed" {
		t.Fatalf("expected persisted uncertainty: %v %v", status, err)
	}
	if reader, err := s.OpenClaimedRead(expired); err == nil || reader != nil {
		t.Fatal("uncertain claim admitted new read")
	}
}

func TestClaimedReadDeadlineAndDerivedCancellation(t *testing.T) {
	for _, mode := range []string{"deadline", "derived_cancel"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := testStore(t, StoreLimits{})
			a, b := testAccess(), testBinding()
			data := []byte("expires")
			d := reserveBytes(t, s, a, b, data)
			receiveWhole(t, s, a, d, data)
			parent := context.Background()
			cancel := func() {}
			if mode == "deadline" {
				parent, cancel = context.WithTimeout(parent, 100*time.Millisecond)
			}
			defer cancel()
			_, err := s.ConsumeUpload(parent, a, d.TransferID, b, func(ctx context.Context, _ io.Reader) (ConsumeOutcome, error) {
				readCtx, stop := context.WithCancel(ctx)
				defer stop()
				reader, e := s.OpenClaimedRead(readCtx)
				if e != nil {
					t.Fatal(e)
				}
				defer reader.Close()
				if mode == "deadline" {
					<-ctx.Done()
				} else {
					stop()
				}

				// Cancellation closes the descriptor even if the caller never
				// invokes another operation or Close on the returned reader.
				until := time.Now().Add(time.Second)
				for {
					_, statErr := reader.(*claimedReader).file.Stat()
					if errors.Is(statErr, os.ErrClosed) {
						break
					}
					if time.Now().After(until) {
						t.Fatalf("cancellation left descriptor open: %v", statErr)
					}
					time.Sleep(time.Millisecond)
				}
				if _, e = reader.Read(make([]byte, 1)); e == nil {
					t.Fatal("canceled reader usable")
				}
				if _, e = reader.Seek(0, io.SeekStart); e == nil {
					t.Fatal("canceled seeker usable")
				}
				if fresh, e := s.OpenClaimedRead(readCtx); e == nil || fresh != nil {
					t.Fatal("canceled context admitted new reader")
				}
				if mode == "deadline" {
					if fresh, e := s.OpenClaimedRead(context.WithoutCancel(ctx)); e == nil || fresh != nil {
						t.Fatal("WithoutCancel bypassed original deadline")
					}
				} else {
					// Canceling one derived reader does not invalidate the original callback.
					fresh, e := s.OpenClaimedRead(ctx)
					if e != nil {
						t.Fatal(e)
					}
					fresh.Close()
				}
				return ConsumeUncertain, nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
