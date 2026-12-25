# Third-party notices

Engineering Gate distributes its own source under the MIT License (`LICENSE`).
It depends on the following third-party packages. The packages are not vendored
in this repository; where a binary or wheel distribution includes them, include
the applicable license text from the package distribution.

## Runtime dependencies

### cryptography

- Declared range: `cryptography>=46,<51`; tested version: `49.0.0`.
- License: **Apache License 2.0 OR BSD 3-Clause** (dual-licensed; this project
  may be redistributed under either option).
- Copyright/attribution: Python Cryptographic Authority and individual
  contributors.
- Source: https://github.com/pyca/cryptography
- License files distributed with the package: `LICENSE`, `LICENSE.APACHE`,
  `LICENSE.BSD`.

### cffi

- Transitive CPython dependency of cryptography; tested version `2.0.0`.
- License: **MIT No Attribution (MIT-0)**.
- Copyright: Armin Rigo and contributors.
- Source: https://github.com/python-cffi/cffi

### pycparser

- Transitive dependency of cffi; tested version `3.0`.
- License: **BSD 3-Clause**.
- Copyright (c) 2008-2022, Eli Bendersky. All rights reserved.
- Source: https://github.com/eliben/pycparser

### pywin32

- Required on native Windows; tested version `312`.
- License: **Python Software Foundation License 2.0 (PSF-2.0)**.
- Copyright: Mark Hammond and contributors / Python Software Foundation.
- Source: https://github.com/mhammond/pywin32

## Development and test dependencies

These are not required for production runtime deployment.

### pytest

- Tested version `9.0.3`; License: **MIT**.
- Copyright (c) 2004 Holger Krekel and others.
- Source: https://github.com/pytest-dev/pytest

### pluggy

- Tested version `1.6.0`; License: **MIT**.
- Copyright (c) 2015 holger krekel.
- Source: https://github.com/pytest-dev/pluggy

### iniconfig

- Tested version `2.3.0`; License: **MIT**.
- Copyright (c) 2010-2023 Holger Krekel and others.
- Source: https://github.com/pytest-dev/iniconfig

### packaging

- Tested version `26.2`; License: **Apache License 2.0 OR BSD 2-Clause**.
- Copyright: Donald Stufft and individual contributors.
- Source: https://github.com/pypa/packaging
- License files distributed with the package: `LICENSE`, `LICENSE.APACHE`,
  `LICENSE.BSD`.

### Pygments

- Tested version `2.19.2`; License: **BSD 2-Clause**.
- Copyright (c) 2006-2022 by the respective authors (see package AUTHORS).
- Source: https://pygments.org/

## External harnesses (not redistributed)

- **Hermes 1.0.3** is an external host runtime; it is not bundled or
  redistributed by Engineering Gate. Refer to its own license and notices.
- **Claude Code 2.1.143** is an external CLI/runtime; it is not bundled or
  redistributed by Engineering Gate. Refer to its own license and notices.

Complete dependency metadata is in [`docs/legal/SBOM.cdx.json`](docs/legal/SBOM.cdx.json)
and the licensing analysis is in [`docs/legal/LICENSING_AUDIT.md`](docs/legal/LICENSING_AUDIT.md).
