## Summary

Describe the change and why it is needed.

## Related issue

Closes #

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Accuracy or performance improvement
- [ ] Probe, script, or fixture
- [ ] Documentation
- [ ] Packaging or release tooling
- [ ] Refactor with no behavior change

## Testing

Describe the commands and evidence used to validate the change.

```bash
# Example
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
python3 -m unittest discover -s bench/tests -t . -v
```

For raw-network, accuracy, or performance changes, include the relevant lab or
benchmark result and the exact command used.

## Documentation

- [ ] User-facing documentation is updated.
- [ ] `CHANGELOG.md` has an entry under `Unreleased`.
- [ ] New flags, formats, probes, or scripts are documented.
- [ ] Compatibility or migration notes are included when behavior changes.

## Safety and authorization

- [ ] The change does not add unsafe default behavior.
- [ ] No secrets, credentials, private keys, customer data, or third-party scan
      results are included.
- [ ] Any network testing used authorized targets only.
- [ ] Security-sensitive changes were discussed privately when appropriate.

## Checklist

- [ ] The change is focused and does not include unrelated formatting or
      dependency updates.
- [ ] Tests cover the new behavior or the bug being fixed.
- [ ] `make ci` passes locally, or the reason it could not be run is documented.
- [ ] The pull request links the relevant issue or discussion.
