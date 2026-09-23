# Pin configuration

Pin roles come from the device's own `user_param_key`, decoded from the stock
firmware. Nothing here is guessed.

| Pin | Function | OpenBeken role | Role id | Channel |
|---|---|---|---|---|
| P8 | relay, active high | `Rel` | 1 | 1 |
| P9 | button, active low | `Btn` | 3 | 1 |
| P10 | net LED, active low | `WifiLED_n` | 9 | - |

No metering pins on this model - the stock config has no `ele`, `vi` or `sel`.

`ch1_stat:2` in the stock config means "restore last state on power-up".

## Setting them

The URL form is the one that worked here:

    /cfg_pins?8=1&r8=1&9=3&r9=1&10=9&r10=0

**Set pins before wifi.** Saving wifi triggers an immediate reboot and a pending
pin write is lost:

    /cfg_pins?8=1&r8=1&9=3&r9=1&10=9&r10=0
    /cfg_wifi_set?ssid=<ssid>&pass=<passphrase>

The web UI does the same thing if you would rather click, and `/api/pins` takes
the same configuration as JSON arrays indexed by pin number - read it first,
change indices 8, 9 and 10, post the whole structure back.

## Verify

    curl http://<ip>/api/pins
    curl "http://<ip>/cm?cmnd=POWER"

The relay is audible. If `/cm?cmnd=POWER` answers `{"POWER":"ON"}` and you can
hear it click, the mapping is right.
