# Contributing

Bug reports and fixes are welcome.

## Reporting a bug

Open an issue with the two smallest `.tex` files (or project zips) that show it, what you got and what you expected. For a security problem, see [SECURITY.md](SECURITY.md) instead.

## Sending a fix

1. Fork, make a branch, make the change.
2. Add a test that fails before your change and passes after it (`qa/`).
3. Build the image and run the tests (see "Tests" in the README). Everything must pass.
4. Open a pull request saying what it fixes and why.

Keep changes small and focused. A change to `sandbox.py`, or to how the Dockerfile installs bubblewrap, must keep the proof-of-containment test passing (SECURITY.md section 4).

## Licence

By sending a contribution you agree it is licensed under Apache 2.0, as the licence's section 5 says.
