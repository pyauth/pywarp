import base64
import unittest
from unittest.mock import call, patch

from pynamodb.exceptions import UpdateError, VerboseClientError
from pynamodb.expressions.operand import Path

from pywarp import Credential, VerificationError
from pywarp.backends import DynamoBackend
from test import make_ec_credential


class TestDynamoCredentials(unittest.TestCase):
    email = "owner@example.org"
    legacy_id = b"old"
    sibling_id = b"sibling"

    def setUp(self) -> None:
        self.legacy_key = bytes(make_ec_credential(self.legacy_id)[0].public_key)
        self.sibling_key = bytes(make_ec_credential(self.sibling_id)[0].public_key)
        with patch("pynamodb.models.Model.create_table"):
            self.backend = DynamoBackend()
        self.model = self.backend.UserModel
        self.legacy_row = self.model.from_raw_data(
            {
                "email": {"S": self.email},
                "credential_id": {"B": base64.b64encode(self.legacy_id)},
                "credential_public_key": {"B": base64.b64encode(self.legacy_key)},
            }
        )

    def test_account_scoped_legacy_and_multi_key_lookup(self) -> None:
        with patch.object(self.model, "get", return_value=self.legacy_row) as read:
            self.assertEqual(self.backend.get_credential_ids_for_user(self.email), [self.legacy_id])
            self.assertEqual(bytes(self.backend.get_credential_by_email(self.email).public_key), self.legacy_key)
            self.legacy_row.credential_keys = {self.sibling_id.hex(): self.sibling_key}
            self.assertCountEqual(
                self.backend.get_credential_ids_for_user(self.email), [self.legacy_id, self.sibling_id]
            )
            for credential_id, key in ((self.legacy_id, self.legacy_key), (self.sibling_id, self.sibling_key)):
                credential = self.backend.get_credential_for_user(self.email, credential_id)
                self.assertEqual(credential.id, credential_id)
                self.assertEqual(bytes(credential.public_key), key)
            with self.assertRaisesRegex(VerificationError, "get_credential_for_user"):
                self.backend.get_credential_by_email(self.email)
            with self.assertRaises(VerificationError):
                self.backend.get_credential_for_user(self.email, b"missing")
            self.assertTrue(
                all(invocation == call(self.email, consistent_read=True) for invocation in read.call_args_list)
            )

        with patch.object(self.model, "get", side_effect=self.model.DoesNotExist) as read:
            self.assertEqual(self.backend.get_credential_ids_for_user("other@example.org"), [])
            with self.assertRaises(VerificationError):
                self.backend.get_credential_for_user("other@example.org", self.sibling_id)
            read.assert_called_with("other@example.org", consistent_read=True)

    def test_add_sets_only_one_map_entry(self) -> None:
        credential = Credential(self.sibling_id, self.sibling_key)
        keys = self.model.credential_keys
        entry = Path(keys)[self.sibling_id.hex()]
        with patch.object(self.model, "update") as update:
            self.backend.add_credential_for_user(self.email, credential)
        initialize, append = update.call_args_list
        self.assertEqual(str(initialize.kwargs["actions"]), str([keys.set(keys | {})]))
        self.assertEqual(append.kwargs["actions"], [entry.set(self.sibling_key)])
        self.assertIn(str(entry.does_not_exist()), str(append.kwargs["condition"]))
        self.assertIn(str(self.model.credential_id != self.sibling_id), str(append.kwargs["condition"]))

    def test_replace_checks_source_and_destination_in_one_write(self) -> None:
        new_id = b"new"
        replacement = Credential(new_id, self.sibling_key)
        keys = Path(self.model.credential_keys)
        self.legacy_row.credential_keys = {self.sibling_id.hex(): self.sibling_key}
        with (
            patch.object(self.model, "get", return_value=self.legacy_row),
            patch.object(self.model, "update") as update,
        ):
            self.backend.replace_credential_for_user(self.email, replacement, expected_credential_id=self.legacy_id)
            self.assertEqual(
                update.call_args.kwargs["actions"],
                [
                    self.model.credential_id.set(new_id),
                    self.model.credential_public_key.set(self.sibling_key),
                ],
            )
            self.assertIn(str(self.model.credential_id == self.legacy_id), str(update.call_args.kwargs["condition"]))
            self.assertIn(str(keys[new_id.hex()].does_not_exist()), str(update.call_args.kwargs["condition"]))

            self.backend.replace_credential_for_user(self.email, replacement, expected_credential_id=self.sibling_id)
            self.assertEqual(
                update.call_args.kwargs["actions"],
                [
                    keys[new_id.hex()].set(self.sibling_key),
                    keys[self.sibling_id.hex()].remove(),
                ],
            )
            self.assertIn(str(keys[self.sibling_id.hex()].exists()), str(update.call_args.kwargs["condition"]))
            self.assertIn(str(keys[new_id.hex()].does_not_exist()), str(update.call_args.kwargs["condition"]))
            self.assertIn(str(self.model.credential_id != new_id), str(update.call_args.kwargs["condition"]))

            conflict = UpdateError(
                cause=VerboseClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
            )
            update.side_effect = conflict
            with self.assertRaises(VerificationError):
                self.backend.replace_credential_for_user(self.email, replacement, expected_credential_id=b"missing")

    def test_get_user_handle_uses_the_winning_conditional_update(self) -> None:
        user = self.model(self.email)
        stored = b"persisted by a concurrent request"

        def apply_update(*, actions: object) -> None:
            self.assertIn("if_not_exists", str(actions))
            user.user_handle = stored

        with (
            patch.object(self.model, "get", return_value=user),
            patch.object(user, "update", side_effect=apply_update) as update,
        ):
            self.assertEqual(self.backend.get_user_handle(self.email), stored)
            self.assertEqual(self.backend.get_user_handle(self.email), stored)
            update.assert_called_once()
