# Monitor development containers

Use Dev Machine Guard (DMG) to monitor Linux development containers and show their
workspace, owner, and lifecycle status in the StepSecurity console. Container
status is separate from scan results: a running container may still have a
failed or pending scan.

## Before you start

- Install a DMG version that includes the `container` commands in your Linux
  container image. Make `stepsecurity-dev-machine-guard` available on `PATH`.
- Obtain your organization's DMG configuration from the StepSecurity console.
- Use the same container user for setup, startup, and shutdown reporting.
- The shutdown script below requires Docker access on the host.

Provide `DMG_CUSTOMER_ID`, `DMG_API_ENDPOINT`, and `DMG_API_KEY` through your
container runtime's secret configuration, or configure DMG inside the container
before starting it. Do not commit credentials to your project or bake a configured
device identity into a reusable image.

## Start DMG with your container

From your project directory on the host, generate the integration scripts using
the same DMG version installed in the container:

```sh
stepsecurity-dev-machine-guard container scripts --output .devcontainer/dmg
```

Add the generated startup command to `.devcontainer/devcontainer.json`:

```json
{
  "postStartCommand": "sh .devcontainer/dmg/start.sh"
}
```

If you already have a `postStartCommand`, incorporate the DMG command into your
existing startup script rather than replacing the other commands.

The startup script runs **inside the container**. It configures that instance if
needed, starts DMG, and waits for it to become ready. Starting DMG again while it
is already running does not launch a second worker.

To start DMG manually inside a container:

```sh
stepsecurity-dev-machine-guard container start
```

## Add ownership and workspace details

The console uses DMG's existing user identity for ownership. When the container
has no usable user identity, configure an explicit user ID before the first
`container setup` or `container start`:

```sh
stepsecurity-dev-machine-guard configure --user-id developer@example.com
```

This does not override a normal user identity detected from the operating system.

Workspace details are optional. Set them **inside the container**, before startup:

```sh
stepsecurity-dev-machine-guard container setup \
  --workspace-name "widgets" \
  --repository-url "https://github.com/example-org/widgets" \
  --environment devcontainer
stepsecurity-dev-machine-guard container start
```

- `--workspace-name`: a friendly label, up to 128 UTF-8 bytes, without control characters.
- `--repository-url`: an HTTPS URL without credentials, query parameters, or fragments.
- `--environment`: a display label: `docker`, `devcontainer`, `codespaces`, or `microvm`.
  Use `microvm` for MicroVM guests. As for the other values, the label does not
  configure startup or shutdown integration for that environment.
  If the backend does not accept the label, the agent logs a warning and continues
  without it; the label is still tried again at the next worker start.

Omitting a flag keeps its configured value; passing an empty value clears it.
Updates appear after the next DMG lifecycle start. Running setup does not interrupt
an active worker. DMG does not automatically discover workspace paths or repository
URLs.

## Stop your container

For an explicit stop report, run the generated wrapper **from the Docker host**:

```sh
sh .devcontainer/dmg/stop.sh example-container vscode
```

Replace `example-container` with the Docker container name and `vscode` with the
user that started DMG inside it. Use `root` only if DMG also started as root.

The wrapper asks DMG to stop scanning and report its stopped state, then stops
the Docker container. If reporting fails, it prints a warning and still stops
the container.

To stop only DMG and leave the container running, execute this inside the container:

```sh
stepsecurity-dev-machine-guard container stop
```

Closing an editor, calling `docker stop` directly, or losing the container's host
can bypass shutdown reporting. In those cases, the console uses missed heartbeats
to show the container as offline.

### Stop reason

A stop report includes the reason DMG stopped:

- `stop_command`: `container stop` (or the generated stop wrapper) stopped DMG.
- `signal:SIGTERM` or `signal:SIGINT`: the DMG worker process received that signal.

### Results of a scan that a stop interrupts

When the StepSecurity backend supports partial uploads and a stop interrupts a
scan, DMG uploads the scan sections that are finished before it reports the
stop. The upload has a time limit of 5 seconds by default. After that limit, DMG
stops the scan and reports the stop without more results.

This applies to `container stop`, the generated stop wrapper, and a SIGTERM or
SIGINT that the DMG worker process itself receives. The startup command starts
the worker in the background, so `docker stop` signals the container's main
process and not the worker. In that case the worker does not upload or report a
stop; the console shows the container as offline. Use the generated stop wrapper
to get the stop report and the upload of finished sections.

## Understand the status

| Status | Meaning |
| --- | --- |
| Running | DMG is sending heartbeats, normally every 30 seconds. |
| Stopped | DMG explicitly reported a stop. |
| Offline | No heartbeat has arrived for two minutes. The container may have stopped or become unreachable. |

Offline does not confirm that a container was deleted. Stopping DMG does not
retire the device or delete its history. Start and stop timestamps are shown when
available; a missing heartbeat does not establish a stop time.

## How often scans run

- The first scan runs when DMG starts in the container.
- After each scan, DMG waits for the scan frequency that you set with
  `configure --scan-frequency` (in hours, default 1 hour), then checks in for
  the next scan. The minimum is 5 minutes. DMG adds a small random delay to
  each wait, so that containers that start together do not all check in at
  the same time.
- The scan interval that is set for your tenant in the StepSecurity dashboard
  is the minimum time between two complete scans of a device. When DMG checks
  in before that time, it skips the scan and uploads nothing. Thus a scan
  frequency that is lower than the tenant interval does not make scans more
  frequent.
- If a scan fails, for example because the network or the backend is not
  available, DMG tries again after 1 minute. Each further failure doubles the
  wait, up to 15 minutes, and never more than the scan frequency. If the first
  scan of a container run fails, its retries are also first scans and can send
  checkpoints.
- Time during which the container is frozen or its virtual machine is
  suspended counts toward the wait. When the container resumes after the next
  scan is due, the scan starts within about one minute.

## Scans of short-lived containers

A container can stop before its first scan is complete. When the StepSecurity
backend supports partial uploads, the first scan after each DMG start sends
checkpoint uploads while it runs. Each checkpoint contains the scan sections that
are finished at that time. The complete upload at the end of the scan replaces
the checkpoints.

By default, the first checkpoint goes at the first point between scan sections
that is at least 20 seconds after the scan started. Each subsequent checkpoint
goes at least 60 seconds after the previous one. A scan sends a maximum of 4
checkpoints. Later scans of the same container run send only the complete upload.

If the container stops after a checkpoint and before the scan is complete, the
console shows **Scan incomplete** for the device. The inventory then contains
only the sections listed as completed. A section that is not listed was not
scanned. An empty result in that section does not mean that nothing was found.
The configuration audit of an ecosystem section (Go, Cargo, Composer, NuGet,
Ruby, Conda, Maven and Gradle, Swift) is sent in a checkpoint together with
its section. The npm, pip, pnpm, Bun and Yarn configuration audits are not sent
in checkpoints. They appear only after a complete scan.

If the container stops before the first checkpoint, the device has no inventory
for that run.

A scan can also stop a section early because the section exceeds its time
budget, or because the scan exceeds its maximum duration
(`STEPSEC_MAX_SCAN_DURATION`, default 60 minutes). When the backend supports
partial uploads, the upload at the end of such a scan is also partial, with the
reason `scan_deadline`. It lists only the sections that finished. The device
keeps its earlier inventory for the other sections, so an item that the scan
did not reach is not recorded as removed. This applies to every scan of the
container run.

### Change the checkpoint and stop timing

Set these variables in the environment of `container start`. Values are
durations such as `30s` or `2m`, except `STEPSEC_CHECKPOINT_MAX`, which is a
number. DMG ignores a value that it cannot read and uses the default.

| Variable | Default | Effect |
| --- | --- | --- |
| `STEPSEC_CHECKPOINT_FIRST_AFTER` | `20s` | Minimum time from the start of the scan to the first checkpoint. `0` sends it at the first point between sections. |
| `STEPSEC_CHECKPOINT_INTERVAL` | `60s` | Minimum time between two checkpoints. `0` sends one at each point between sections, up to the maximum. |
| `STEPSEC_CHECKPOINT_MAX` | `4` | Maximum number of checkpoints in one scan. `0` turns checkpoints off. |
| `STEPSEC_CONTAINER_FLUSH_BUDGET` | `5s` | Time that an interrupted scan has to upload its finished sections. The maximum is `15s`. |

When the backend does not support partial uploads, DMG sends no checkpoints and
an interrupted scan uploads nothing, as in earlier versions.

## Preserve each container's identity

DMG stores private state in the executing user's `~/.stepsecurity/container`.
Stopping and starting the same container preserves its device ID when this state
is retained. Recreating a container without its state creates a new identity.

Keep state outside the shared project directory. Never share it between container
instances or include enrolled state in a reusable image. Direct commands support
`--state-dir DIR`; the generated scripts use the default directory, so use a
consistent path if you write your own wrappers.

If two running containers share the same state, for example because the state
was in an image or was copied, they report as the same device. The backend then
rejects heartbeats from one of them. After 3 such rejections within 10 heartbeat
intervals (about 5 minutes), that container discards its identity, enrols as a
new device, and starts a scan as soon as the backend accepts the new device. `runtime.log` records the old device
ID and the reason.

## Troubleshoot the container agent

The container worker records startup, heartbeat, and scan failures in
`~/.stepsecurity/container/runtime.log` (or your `--state-dir`). Logs rotate during
execution; `runtime.log` and `runtime.log.prev` each retain at most 1 MiB and are
readable only by the container user. Check this file if startup times out or the
console stops receiving heartbeats. Ordinary nonzero scan exits include their
exit code and diagnostic output.

If DMG cannot save its state, for example because the disk is full or the state
directory is read-only, the worker continues to send heartbeats from memory. It
records one `container state save failed` line for each period of failures. If
the worker restarts before a save succeeds, it starts from the last saved state.

Enterprise credentials embedded in the DMG binary take precedence over runtime
credentials. Lifecycle reporting and inventory scans use the same effective
credentials and the same per-container device ID, even when the host environment
sets `STEPSEC_DEVICE_ID`.
