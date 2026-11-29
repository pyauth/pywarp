import base64
import hashlib
import unittest
from unittest.mock import call, patch

from pynamodb.exceptions import CancellationReason, TransactWriteError, VerboseClientError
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
        self.owners = self.backend.CredentialOwnerModel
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
        with (
            patch.object(self.backend, "migrate_credential_owners"),
            patch.object(self.model, "update") as update,
            patch("pynamodb.transactions.TransactWrite") as write,
        ):
            self.backend.add_credential_for_user(self.email, credential)
        transaction = write.return_value.__enter__.return_value
        owner = transaction.save.call_args.args[0]
        self.assertEqual(owner.email, self.email)
        self.assertEqual(owner.key, hashlib.sha256(self.sibling_id).hexdigest())
        self.assertEqual(str(transaction.save.call_args.kwargs["condition"]), str(self.owners.key.does_not_exist()))
        self.assertEqual(str(update.call_args.kwargs["actions"]), str([keys.set(keys | {})]))
        append = transaction.update.call_args
        self.assertEqual(append.kwargs["actions"], [entry.set(self.sibling_key)])
        self.assertIn(str(entry.does_not_exist()), str(append.kwargs["condition"]))
        self.assertIn(str(self.model.credential_id != self.sibling_id), str(append.kwargs["condition"]))

    def test_replace_checks_source_and_destination_in_one_write(self) -> None:
        new_id = b"new"
        replacement = Credential(new_id, self.sibling_key)
        keys = Path(self.model.credential_keys)
        self.legacy_row.credential_keys = {self.sibling_id.hex(): self.sibling_key}
        with (
            patch.object(self.backend, "migrate_credential_owners"),
            patch.object(self.model, "get", return_value=self.legacy_row),
            patch("pynamodb.transactions.TransactWrite") as write,
        ):
            transaction = write.return_value.__enter__.return_value
            update = transaction.update
            self.backend.replace_credential_for_user(self.email, replacement, expected_credential_id=self.legacy_id)
            self.assertEqual(transaction.delete.call_args.args[0].key, hashlib.sha256(self.legacy_id).hexdigest())
            self.assertEqual(
                str(transaction.delete.call_args.kwargs["condition"]), str(self.owners.email == self.email)
            )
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

            conflict = TransactWriteError(
                "Transaction cancelled",
                cause=VerboseClientError(
                    {"Error": {"Code": "TransactionCanceledException"}},
                    "TransactWriteItems",
                    cancellation_reasons=[CancellationReason("ConditionalCheckFailed")],
                ),
            )
            update.side_effect = conflict
            with self.assertRaises(VerificationError):
                self.backend.replace_credential_for_user(self.email, replacement, expected_credential_id=b"missing")

    def test_backfill_covers_both_legacy_key_layouts(self) -> None:
        self.legacy_row.credential_keys = {self.sibling_id.hex(): self.sibling_key}
        with (
            patch.object(self.owners, "get", side_effect=self.owners.DoesNotExist),
            patch.object(self.model, "scan", return_value=[self.legacy_row]) as scan,
            patch("pynamodb.transactions.TransactWrite") as write,
            patch.object(self.owners, "save", autospec=True) as save,
        ):
            self.backend.migrate_credential_owners()
            self.backend.migrate_credential_owners()
        scan.assert_called_once_with(consistent_read=True)
        transaction = write.return_value.__enter__.return_value
        self.assertEqual(
            [entry.args[0].key for entry in transaction.update.call_args_list],
            [hashlib.sha256(key).hexdigest() for key in (self.legacy_id, self.sibling_id)],
        )
        self.assertEqual(transaction.condition_check.call_count, 2)
        self.assertEqual(save.call_args.args[0].key, "migration-complete")
