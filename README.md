# Quantum vulnerability of cryptography in embedded systems: data and program

The data behind the article [“Quantum vulnerability of cryptography in embedded systems: a
primitive-by-primitive analysis”](https://www.astralink.com.co/articles/quantum-vulnerability-embedded-cryptography),
by Cesar Edwardo Almeida Leon (Astralink Labs), and the program that generates its tables.

The main table is an inventory of secure boot: which signature algorithms the immutable code of 25 groups of
microcontrollers accepts, each with its document, a quote that supports it, and a link.

## Run it

Python 3.11, no dependencies.

```sh
python3 analysis.py                  # the tables in the article
python3 analysis.py --curves256 80   # what changes if 256-bit curves turn out to be weaker
python3 analysis.py --json out.json  # also write the results as JSON
python3 -m unittest -v               # the tests; one compares sizes with OpenSSL 3.5 or later
```

## Files

| File | What it holds |
|---|---|
| `data/boot.csv` | what the immutable code of each group of chips verifies |
| `data/primitives.csv` | the uses of cryptography in a device, with the answers the rule needs |
| `data/sizes.csv` | public key and signature sizes, in bytes, with the standard that sets them |
| `data/devices.csv` | the three example devices |
| `analysis.py` | the rule, the count, the dates, and the sizes |
| `test_analysis.py` | the tests |

Columns in `boot.csv` that need explaining:

- `class`: `classical` (only signatures that a quantum computer breaks), `hybrid` (the chip can also require a
  post-quantum one), `symmetric` (an authentication code with a key stored in the chip), or `announced` (the
  manufacturer has announced it, and we found no technical documentation that confirms it).
- `only_256`: whether the only signatures it accepts use curves of 256 bits or fewer (P-256, secp256k1, Ed25519,
  P-192). `na` if the row is not `classical`.
- `quote`: the sentence in the document that supports the row, verbatim.

## Limits

- The data was collected up to December 22, 2026. Chips and documentation change: check the linked document before
  deciding anything.
- The sample is purposive: families in common use in connected devices, not every family that exists.
- Everything comes from public documentation. Nothing was tested on a board.

## Corrections

To correct a row or add another, open an issue or a pull request with the public document, the place in it, and the
sentence that supports the change.

## License

The program is under the [MIT license](LICENSE). The tables in `data/` are under
[CC BY 4.0](data/LICENSE): you can reuse them if you credit Astralink Labs. The text in the `quote` column belongs to
the owners of each document and is reproduced only as a citation. Product names are trademarks of their owners.
