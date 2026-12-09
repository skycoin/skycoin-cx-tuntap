package desktop

// What the menu of the tray and the tooltip of its icon say of the tunnel.
// Nothing here is of Windows: the same texts come with the GUI to macOS
// and to Linux.

import (
	"fmt"
	"strings"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/sign"
)

// trayTexts is what the menu of the tray says of the tunnel: the title,
// a line under it, and the one thing to do from there, with the command
// that does it. A hub is not taken down from the tray: the window asks
// first, as a hub takes the tunnel from every client.
func trayTexts(w *world) (title, sub, main string, mainArg []string) {
	switch {
	case w.Fail != nil && w.Fail.Code == 503:
		title = "The service is not running"
		main, mainArg = "Start the service", nil
	case w.Fail != nil && w.Fail.Code == 403:
		title = "tuntap needs administrator rights"
		sub = w.Fail.Text
	case w.Fail != nil:
		title = "The service did not answer"
		sub = w.Fail.Text
	case w.Status == nil:
		title = "tuntap"
	case w.Status.Busy:
		title, sub = "tuntap is busy", "bringing the adapter up or taking it down"
	case w.Badconfig:
		title = "config.json has an error"
	case w.Status.State == api.StateDown && w.Status.Error != "":
		title = "The adapter could not come up"
		main, mainArg = "Try again", []string{"up"}
	case w.Status.State == api.StateUp:
		title = "tuntap is up"
		sub = w.Status.Address
		if w.Status.Role == "hub" {
			sub += fmt.Sprintf(", %d of %d clients heard", heard(w), len(w.Status.Peers))
		} else if len(w.Status.Peers) > 0 {
			sub += ", hub " + w.Status.Peers[0].Address
		}
		if w.Status.Role != "hub" {
			main, mainArg = "Take down", []string{"down"}
		}
	default:
		title, sub = "tuntap is down", w.Status.Address
		main, mainArg = "Bring up", []string{"up"}
	}
	return title, sub, main, mainArg
}

// heard is how many peers made a handshake in the last three minutes.
func heard(w *world) int {
	live := 0
	for _, p := range w.Status.Peers {
		if p.LastHandshake != 0 && time.Now().UnixMilli()-p.LastHandshake < 3*60*1000 {
			live++
		}
	}
	return live
}

// trayTitle is the state of the tunnel in words, for the icon's tooltip.
func trayTitle(state sign.State, _ *world) string {
	switch state {
	case sign.Up:
		return "up"
	case sign.Busy:
		return "busy"
	case sign.Failed:
		return "could not come up"
	case sign.Off:
		return "service not running"
	}
	return "down"
}

// cxMenuNames is what of the CX instances the menu of the tray shows.
func cxMenuNames(w *world) string {
	var names []string
	for _, one := range w.CX {
		names = append(names, one.Name+" "+one.State)
	}
	return strings.Join(names, ",")
}
