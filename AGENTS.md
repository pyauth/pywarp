# Agent guidance

Ask the maintainer before narrowing the package's supported registration or authentication behavior.

Ask the maintainer before introducing any new API knob, including a parameter, flag, or configuration option.

## Documentation

- Write project documentation in `README.rst` and document public APIs in their Python docstrings.
- Do not edit `docs/*.rst` directly. Sphinx includes the README and renders the API docstrings.
- Keep Sphinx autodoc configuration and directives generic. Do not list individual symbols or members.
- The release process generates `Changes.rst`. Do not edit it by hand.
- Do not add any details about building the documentation to `README.rst`. That file contains only user-facing information, not contributor-facing information.

## Python API signatures

Package functions and static methods may accept at most one positional argument. For instance methods, class methods, and handwritten constructors, allow at most one positional argument after `self` or `cls`. Declare every subsequent parameter keyword-only and pass it by name.

Use `*` before the first keyword-only parameter in a function or method signature. Dataclasses may use their default generated constructor signatures.

For example, declare `def verify(self, signature: bytes, *, signed_data: bytes) -> None` and call it as `credential.verify(signature, signed_data=data)`.
