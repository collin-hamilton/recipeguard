# recipeguard

recipeguard captures machine settings, compares them with an approved baseline and explains every configuration drift through a small policy. it is meant for the awkward failure where the code did not change but a speed, delay, threshold or camera setting did.

the default example compares a plc and camera export. it needs no controller or vendor sdk.

## features

- stores versioned snapshots from JSON-compatible machine exports.
- produces deterministic canonical data for signatures and hashes.
- signs snapshots with HMAC-SHA256 when a local key is supplied.
- verifies signatures without exposing the key in the snapshot.
- compares nested dictionaries and arrays by stable parameter path.
- supports path patterns, numeric tolerances, severity and ignored values.
- sorts critical drift before warning and informational changes.
- generates a self-contained html report.
- appends comparison events to a hash-chained audit log.
- exits with code 2 when critical drift is present.

## quick start

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
recipeguard compare examples/baseline.json examples/current.json --policy examples/policy.json
```

the example ignores the small speed difference, reports camera exposure as a warning, and reports the reject-delay change as critical.

create a signed snapshot without putting a key in a config file:

```sh
export RECIPEGUARD_KEY="replace-with-a-long-local-secret"
recipeguard snapshot examples/baseline.json approved.json --source line-1 --key-env RECIPEGUARD_KEY
```

## policy

rules use shell-style path patterns. the last matching rule wins. a numeric tolerance is absolute, not percentage-based. parameters without a rule are reported as warnings with zero tolerance.

## running tests

```sh
python -m unittest discover -s tests -v
```

the tests verify tolerance and severity selection, signed-snapshot tamper detection and audit-chain tamper detection.

## important limitation

a hash stored beside the file cannot prove that both were not replaced. keep signed baselines and audit-log checkpoints in an access-controlled location outside the machine when tamper evidence matters. snapshots can also contain sensitive configuration, so collect only the values required for drift detection.

