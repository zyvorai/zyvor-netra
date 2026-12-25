# Netra for macOS

The native Mac client for a Netra controller.

[Back to the README](../README.md)

---

## Mac app

A native Mac client for a running Netra controller, for operators who want the dashboard as an app. It is a client of the controller API: it ships no agent and needs a controller to connect to.

**Two version numbers.** The Netra server (controller, agent, `netractl`, Helm chart, images) and the Mac app are released separately, under `v*` and `macos-v*` tags. The Mac app version below, **0.4.2**, is not an older server.

| | |
|---|---|
| **Get it** | [Netra 0.4.2](https://github.com/zyvorai/zyvor-netra/releases/tag/macos-v0.4.2): `Netra-0.4.2.dmg` (SHA-256 `edc59dd8909666673d71dd0c709e9c6cd8798e66ee341d3ee697f84b9c1d79c7`, also in the release notes and in `Netra-0.4.2.dmg.sha256`) |
| **Trial key** | The app runs without a key. For a 30-day trial key, email **sales@zyvor.dev**. The app checks the signed key (`ZYV1.`) offline. The 30-day trial applies to the paid production licence and support; no data is lost when it ends. |
| **Requirements** | macOS 15 or later, Apple silicon or Intel |
| **Notarized** | Developer ID signed and notarized by Apple |

Production use follows the same terms as the rest of Netra (see [License](../README.md#license)). The Mac app's source code is private.
