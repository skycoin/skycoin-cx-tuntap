# The web GUI of tuntap (M5)

The pages that tuntap-gui serves: the state of the tunnel, the peers, the
two lists, the connection table, and the CX instances with start, stop and
restart. Plain HTML, CSS and JavaScript: no framework, no font and no file
from outside (rule B4).

    index.html    the page: a top bar, and one view for each page
    style.css     the design
    app.js        reads the API every 2 seconds and draws the views
    favicon.svg   the icon
    mock.js       sample data for the design preview. Not embedded

## The design

The tunnel carries traffic, so the page speaks the language of traffic
signs. The status page is a direction sign of the packet path: this
machine, the filter, WireGuard, the routes, and the hub or the clients,
with the CX programs as a dead end off the road, as they are off the
packet path. The sign is blue when the tunnel is up, grey when it is
down, and yellow while the server is busy.

The colours and the marks mean the same on every page:

| Colour            | Mark                       | Means                             |
|-------------------|----------------------------|-----------------------------------|
| Blue, RAL 5017    | disc with an arrow         | up, passes, runs                  |
| Red, RAL 3020     | disc with a bar (no entry) | dropped                           |
| Yellow, RAL 1023  | triangle                   | busy, stopping, starts again      |
| White, red rim    | triangle                   | failed                            |
| Grey, RAL 7043    | ring                       | down, stopped, no handshake       |
| Blue              | square with an i           | a step that is left to do         |

The lettering is DIN, the typeface of German road signs. Windows has it as
Bahnschrift (Windows 10 1709 and later). macOS falls back to DIN Alternate
and DIN Condensed, and other systems to their own sans-serif. Commands,
keys and logs are monospace, on anthracite plates.

The lists and the peers are shown and not changed: they change with the
CLI. Each page gives the commands for it, with a button that copies them.

## The preview

Open `index.html` in a browser. Opened as a file, the page reads sample
data from `mock.js` in place of the server, and a bar in the corner
changes the scenario: a client, a hub with seven clients, a new
installation, busy, down, wintun.dll missing, config.json unreadable, a
warning, the service not running, contact lost, and no access.

Served over HTTP, add `?demo=<scenario>` to the address, for example
`index.html?demo=hub#peers`. `?nobar` leaves the bar out.

## What tuntap-gui is to do

The Go side of M5, as the page expects it:

- It embeds `index.html`, `style.css`, `app.js` and `favicon.svg` with
  go:embed, and not `mock.js`.
- It listens on 127.0.0.1 only, on a random port. It opens the first page
  with a token in the address, puts the token in a cookie (HttpOnly,
  SameSite=Strict), and sends the browser to the address without it.
- It checks the Host header on every request, and the Origin header on
  every change.
- A request without the token gets 403. The page then shows "No access".
- It forwards only what the page calls:

  | Method | Path                                   |
  |--------|----------------------------------------|
  | GET    | `/v1/status`                           |
  | GET    | `/v1/conns`                            |
  | GET    | `/v1/cx`                               |
  | GET    | `/v1/cx/{name}/logs?lines=N`           |
  | POST   | `/v1/cx/{name}/start`, `stop`, `restart` |

- An error is `{"error":"..."}`, as the server sends it. When the local
  socket does not answer, tuntap-gui answers 503 with the text of the CLI:
  `The tuntap service is not running. Start it with "net start tuntap".`
- Every response has these headers (S5):

      Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
        img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none';
        frame-ancestors 'none'
      X-Content-Type-Options: nosniff
      Referrer-Policy: no-referrer
      Cache-Control: no-store

## Escaping

Every value from the server goes into the page as text (`textContent`),
never as HTML: names, addresses, errors and log lines. The marks are SVG
made with `createElementNS`. No element gets an inline style, and the page
has no inline script, so it runs under the policy above. A log line or an
error with a control character is shown with the character escaped, as the
CLI shows it (`\x1b[32m`). Under the policy above the preview gave no
violation, in WebKit, on every page of every scenario.
