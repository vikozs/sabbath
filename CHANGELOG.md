# Changelog

## [Unreleased]

### Changed (read before upgrading)

- `uninstall` keeps the namespace. Use `--delete-namespace` to delete it too.
- `kubectl scale` by hand and changes to Namespace objects are gated by default.
- `system:cluster-admins` (OpenShift) and the control-plane components
  (`exemptSystemComponents`) are exempt by default.
- Times are strict 24-hour `HH:MM`; `10:30pm` and `25:00` are errors.
- Invalid configurations are refused before anything is applied: an empty
  `gatedResources`, a window name with a colon, a window without an end time.

### Fixed

- `install --mode off` and a changed `--backend` remove the objects that enforced
  before, and `uninstall` removes both backends.
- `install` over a running installation keeps the live freeze state.
- The clock writes nothing when it could not read the param, and its write is
  conditional on what it read, so an active `lift` is never overwritten.
- The webhook pods roll when mode or exemptions change, reload a renewed serving
  certificate, log errors reading the freeze flag, and are not ready before the
  first successful read. Requests up to 16 MiB are decided.
- The service account token is read before every request, so a rotated token works.
- `lift --until HH:MM` uses the timezone of the installation, and refuses a time
  in the past.
- List entries in the config file no longer inherit fields from the defaults.
- The rendered policy and `simulate` agree on exempt namespaces and on explicitly
  gated service accounts; names with quotes or backslashes are escaped.
- The shown end of a freeze is right on the days the clocks change and when
  windows overlap.
- `reconcile --dry-run` takes an active lift into account.
- The Windows binary finds its time zones.

### Added

- Audit annotations and a log line for requests the webhook denies or, in warn
  mode, would deny.
- The controller image defaults to the version of the CLI. Prereleases no longer
  move the `latest` image tag.
