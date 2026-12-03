package rdclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/bropines/rdcli/pkg/caps"
	"github.com/bropines/rdcli/pkg/pb"
)

// ScreenshotTimeout is how long Screenshot waits for the picture after
// login; RustDesk versions without the feature ignore the request.
const ScreenshotTimeout = 15 * time.Second

// ErrScreenshotTimeout: the device did not answer the screenshot request
// (Classify: StatusTimeout).
var ErrScreenshotTimeout = errors.New("the device did not answer the screenshot request (its RustDesk may be too old for it)")

// ScreenshotError is the device's own reason for not taking a screenshot.
type ScreenshotError struct{ Msg string }

func (e *ScreenshotError) Error() string { return "the device did not take the screenshot: " + e.Msg }

// Remote is a DEFAULT_CONN (remote desktop) session that only watches: no
// audio, clipboard, keyboard or files, low quality and frame rate (rdclient
// uses it for screenshots).
func Remote() Kind {
	no, yes := pb.OptionMessage_No, pb.OptionMessage_Yes
	return Kind{ConnType: pb.ConnType_DEFAULT_CONN, Login: func(lr *pb.LoginRequest) {
		lr.Option = &pb.OptionMessage{ImageQuality: pb.ImageQuality_Low, CustomFps: 5,
			DisableAudio: yes, DisableClipboard: yes, DisableKeyboard: yes, EnableFileTransfer: no}
	}}
}

// Screenshot logs in for a remote desktop session and has the device take
// a screenshot of a display (display < 0: the one it shows first); the
// answer is a lossless PNG. The person at the device sees the connection
// while it lasts (about a second). A device that cannot capture its screen
// gives an error wrapping caps.ErrUnsupported.
func (c *Client) Screenshot(ctx context.Context, t *Target, display int) ([]byte, error) {
	s, err := c.Dial(ctx, t, Remote())
	if err != nil {
		return nil, err
	}
	defer s.Close("")
	if err := caps.FromPeerInfo(s.PeerInfo, pb.ConnType_DEFAULT_CONN).Require(caps.Screen); err != nil {
		return nil, err
	}
	if display < 0 {
		display = int(s.PeerInfo.GetCurrentDisplay())
	}
	var b [8]byte
	rand.Read(b[:])
	sid := "rdcli-" + hex.EncodeToString(b[:])
	if err := s.Send(&pb.Message{Union: &pb.Message_ScreenshotRequest{ScreenshotRequest: &pb.ScreenshotRequest{Display: int32(display), Sid: sid}}}); err != nil {
		return nil, err
	}
	type answer struct {
		r   *pb.ScreenshotResponse
		err error
	}
	got := make(chan answer, 1)
	go func() {
		for {
			m, err := s.Recv()
			if err != nil {
				got <- answer{err: err}
				return
			}
			// Video, cursor and the rest are read and dropped.
			if r := m.GetScreenshotResponse(); r != nil && r.GetSid() == sid {
				got <- answer{r: r}
				return
			}
		}
	}()
	timer := time.NewTimer(ScreenshotTimeout)
	defer timer.Stop()
	select {
	case a := <-got:
		switch {
		case a.err != nil:
			return nil, a.err
		case a.r.GetMsg() != "":
			return nil, &ScreenshotError{Msg: a.r.GetMsg()}
		case len(a.r.GetData()) == 0:
			return nil, &ScreenshotError{Msg: "an empty picture"}
		}
		c.debugf("screenshot of %s display %d: %d bytes", t.Name(), display, len(a.r.GetData()))
		return a.r.GetData(), nil
	case <-timer.C:
		return nil, ErrScreenshotTimeout
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
