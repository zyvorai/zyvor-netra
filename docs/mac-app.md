# Netra for macOS

The native Mac client for a Netra controller.

[Back to the README](../README.md)

---

## Mac app

A native Mac client for a running Netra controller, for operators who want the dashboard as an app. It is a client of the controller API: it ships no agent and needs a controller to connect to.

**There is no download yet.** *Netra Network Console* has been submitted to the Mac App Store and is awaiting Apple's review. No Mac release or `.dmg` is published on GitHub; until the app is available, use the web console.

### Coming in the next version

These are not released. The version awaiting Mac App Store review does not include them.

- **Pinned pages:** keep sidebar pages on top (right-click, or Cmd-D). Pinned pages also appear in the menu bar.
- **Alerts in the menu bar:** a count of open alerts, the critical and warning totals, the worst alerts and recent status changes.
- **Alerts page:** filter by all, critical, warning or unacknowledged, search by rule, node or chart, and copy the list or one alert.
- **Copy from tables:** copy the rows shown as CSV, or one row or value.
- **Controller problems:** the app shows when the controller stops answering and that the figures are old.
- **Optional notifications** for a controller that stops answering and a node agent that stops reporting. Both are off until you turn them on.

**Two version numbers.** The Netra server (controller, agent, `netractl`, Helm chart, images) and the Mac app are versioned separately, under `v*` and `macos-v*` tags. A Mac app version such as 0.4.2 is not an older server.

| | |
|---|---|
| **Trial key** | The app runs without a key. For a 30-day trial key, email **sales@zyvor.dev**. The app checks the signed key (`ZYV1.`) offline. The 30-day trial applies to the paid production licence and support; no data is lost when it ends. |
| **Requirements** | macOS 15 or later, Apple silicon or Intel |

Production use follows the same terms as the rest of Netra (see [License](../README.md#license)). The Mac app's source code is private.
