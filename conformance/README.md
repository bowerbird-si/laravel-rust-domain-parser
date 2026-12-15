# Conformance

PHP is the oracle. The pinned PHP project in `php/` runs every case in `cases/` through
`jeremykendall/php-domain-parser` v6.5.0 and writes the inputs and outputs to `fixtures/`. Both
the Rust port and the Go port test against these committed fixtures.

```text
conformance/
├── cases/       inputs, one case per call or scenario, each with a stable id
├── php/         the Composer project pinning jeremykendall/php-domain-parser 6.5.0
├── fixtures/    PHP's inputs and outputs, generated and committed, with provenance
└── generate.sh  the regeneration command named in parity.toml
```

Fixture count (`[fixtures] count` in `parity.toml`) is the total number of case entries across
all JSON files in `conformance/fixtures/`.

Regenerate in the pinned image (`[environment] image` in `parity.toml`), then compare:

```sh
scripts/kit parity regenerate
scripts/kit parity check     # fails if the committed fixtures differ from what PHP generates
```

Never edit a fixture by hand. The `php-parity` skill describes cases, diffs and differences from PHP.
