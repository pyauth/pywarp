# Agent guidance

## Python API signatures

Package functions and static methods may accept at most one positional argument. For instance methods, class methods, and constructors, allow at most one positional argument after `self` or `cls`. Declare every subsequent parameter keyword-only and pass it by name.

Use `*` before the first keyword-only parameter in a function or method signature. In a dataclass with a generated constructor, use `dataclasses.KW_ONLY` before the second constructor field.

For example, declare `def verify(self, signature: bytes, *, signed_data: bytes) -> None` and call it as `credential.verify(signature, signed_data=data)`.
