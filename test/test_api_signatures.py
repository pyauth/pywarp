import inspect
import unittest
from collections.abc import Callable
from importlib import import_module
from pkgutil import walk_packages

import pywarp
from pywarp.backends import CredentialStorageBackend


class TestAPISignatures(unittest.TestCase):
    def check_signature(self, function: Callable[..., object], *, has_receiver: bool) -> None:
        with self.subTest(function=function.__qualname__):
            parameters = list(inspect.signature(function).parameters.values())[int(has_receiver) :]
            for parameter in parameters[1:]:
                self.assertIn(parameter.kind, (parameter.KEYWORD_ONLY, parameter.VAR_KEYWORD), parameter.name)
            self.assertFalse(any(parameter.kind == parameter.VAR_POSITIONAL for parameter in parameters))

    def test_custom_backend_requires_only_ceremony_operations(self) -> None:
        self.assertEqual(
            CredentialStorageBackend.__abstractmethods__,
            {
                "get_credential_ids_for_user",
                "get_or_create_user_handle",
                "get_credential_for_user",
                "add_credential_for_user",
                "save_challenge",
                "get_challenge_account",
                "consume_challenge",
                "complete_assertion",
            },
        )

    def test_credential_public_key_is_required(self) -> None:
        signature = inspect.signature(pywarp.Credential)
        with self.assertRaises(TypeError):
            signature.bind()
        signature.bind(credential_public_key=b"key")

    def test_only_first_argument_can_be_positional(self) -> None:
        submodules = (import_module(entry.name) for entry in walk_packages(pywarp.__path__, prefix="pywarp."))
        for module in (pywarp, *submodules):
            for name, member in vars(module).items():
                if name.startswith("_") or not (inspect.isfunction(member) or inspect.isclass(member)):
                    continue
                if member.__module__ != module.__name__:
                    continue
                if inspect.isfunction(member):
                    self.check_signature(member, has_receiver=False)
                    continue
                for method_name, method in vars(member).items():
                    if method_name.startswith("_") and method_name not in {"__init__", "__new__", "__call__"}:
                        continue
                    has_receiver = not isinstance(method, staticmethod)
                    if isinstance(method, (classmethod, staticmethod)):
                        method = method.__func__
                    # Dataclass-generated constructors have no definition in the module's source file.
                    if inspect.isfunction(method) and inspect.getfile(inspect.unwrap(method)) == module.__file__:
                        self.check_signature(method, has_receiver=has_receiver)
