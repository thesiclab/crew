# crew

Crew runs Codex build and review jobs in separate sandboxed workers on systemd Linux. It takes a Git revision and a written task, then produces a patch and a review receipt for the operator.

## Install

See [Installation](INSTALL.md) for supported hosts, gateway login, validation, and rollback. Authenticate only the model gateway. Build and review workers do not hold model credentials.

## Workflow

Give Crew a source revision and a spec that names the change and the checks it should pass. Review the generated patch, verdicts, and receipt before applying anything to your checkout. Crew keeps issue drafts local. It does not apply patches, push branches, publish releases, or restart builds on its own.

After enrolling the gateway, try a build against a disposable repository. The build uses model quota.

```sh
demo=$(mktemp -d)
git init "$demo"
printf '# Example\n' > "$demo/README.md"
git -C "$demo" add README.md
git -C "$demo" -c user.name=Example -c user.email=example@example.com commit -m 'Add README'
printf 'Add a sentence to README.md explaining that this is a Crew demo.\n' > "$demo/task.md"
crew doctor
crew build --src "$demo" --ref HEAD --spec "$demo/task.md" --name demo
crew status
```

To review an existing revision without starting a builder:

```sh
crew review --src . --ref HEAD --prompt review.md
```

Send only repositories and specs you are authorized to share with the configured model provider. Workers are isolated from provider credentials, but their prompts and selected source context can still reach the provider through the gateway.

## Tracker and Boss

Tracker records each builder attempt, including the builder and any fix builder run by the pipeline. `crew status` includes slot and open-build status; `crew status BUILD` shows one build's artifacts and lifecycle. Use a full build ID if a label is ambiguous. A verified builder result is **landed**, not applied or merged. Use `crew mark BUILD reviewing` or `crew mark BUILD pr-open PR_URL`, and `crew close BUILD merged PR_URL` or `crew close BUILD set-aside 'reason'` to record what you did. These commands do not change Git or stop builds. You can set aside an interrupted attempt once its caller is confirmed gone. `crew history --backfill` repairs missing timing rows and imports older portable build receipts for estimates.

- `crew boss status [--stale-seconds N]` is a read-only JSON snapshot. `crew boss check [--stale-seconds N]` takes one pass and queues any new questions locally (default: 900 seconds). Neither command schedules another pass.
- A fresh broker poll confirms liveness without resetting the phase clock. A live caller and recent broker observation are required to call a model or collection phase **stalled**; a stall is not proof of a hung worker. Missing or old evidence yields **unknown**. Staging and local patch verification never raise a stall question. Once the builder finishes, its Boss state stays **terminal**, including during later review.
- In a private operator session, run `crew boss inbox` and recheck `crew boss status` before deciding. Verify the exact build and episode IDs match the current stall; a saved question can outlive its stall. Then run `crew boss decide BUILD_ID EPISODE_ID continue` or `crew boss decide BUILD_ID EPISODE_ID manual-stop-restart`. This records your decision only. If you choose to stop or start a build, do it separately and manually. Do not run commands from model output.

The inbox is under `~/builds/.boss-inbox` (directory `0700`, entries `0600`). The saved question and its deduplication receipt are the same record, so lost `check` output does not lose the question. Keep decided entries to retain deduplication. No Boss service, timer, or network destination is installed.

## License

Crew's source license is [Apache-2.0](LICENSE). Crew does not bundle the [Oh My Pi binary](https://github.com/can1357/oh-my-pi/blob/v19.4.10/LICENSE) or the system tools and proxy listed in [Installation](INSTALL.md). Those are installed separately and keep their own licenses.
