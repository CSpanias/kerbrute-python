# kerbrute-python

A Python port of [Kerbrute](https://github.com/ropnop/kerbrute), based on
[CSpanias/kerbrute](https://github.com/CSpanias/kerbrute).

**Work in progress:** this repository does not yet contain a working Kerberos
client or command-line interface. Continue using the Go version for actual
enumeration and password testing.

The port is intended to run from Python without building release binaries.
The initial work covers username normalization, disk-backed duplicate
detection, safe output handling, and a live terminal progress display.

## Development

Use Python 3.11 or newer:

```shell
python -m pip install -e .
python -m unittest discover -s tests
```

## Licensing

Code derived from Kerbrute is available under Apache-2.0. The independent
progress display in `src/kerbrute_python/progress.py` and its tests are
available under MIT. See [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT),
and [NOTICE](NOTICE). Apache-2.0 continues to apply to inherited material;
the MIT license does not replace those terms.
