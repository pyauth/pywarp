import unittest
from unittest.mock import call, patch

from pynamodb.exceptions import UpdateError, VerboseClientError
from pynamodb.expressions.operand import Path

from pywarp import Credential, CredentialError, RelyingPartyManager, VerificationError
from pywarp.backends import Challenge, DynamoBackend
from test import make_ec_credential


class TestDynamoCredentials(unittest.TestCase):
    email = "owner@example.org"
    first_id = b"first"
    sibling_id = b"sibling"

    def setUp(self) -> None:
        self.first_key = bytes(make_ec_credential(self.first_id)[0].public_key)
        self.sibling_key = bytes(make_ec_credential(self.sibling_id)[0].public_key)
        with patch("pynamodb.models.Model.create_table"):
            self.backend = DynamoBackend()
        self.model = self.backend.UserModel
        self.row = self.model.from_raw_data(
            {
                "email": {"S": self.email},
                "credentials": {
                    "M": {
                        self.first_id.hex(): {"M": {"public_key": {"B": self.first_key}, "sign_count": {"N": "4"}}},
                        self.sibling_id.hex(): {"M": {"public_key": {"B": self.sibling_key}, "sign_count": {"N": "7"}}},
                    }
                },
            }
        )

    def test_account_scoped_multi_key_lookup(self) -> None:
        with patch.object(self.model, "get", return_value=self.row) as read:
            self.assertCountEqual(
                self.backend.get_credential_ids_for_user(self.email), [self.first_id, self.sibling_id]
            )
            for credential_id, key in ((self.first_id, self.first_key), (self.sibling_id, self.sibling_key)):
                credential = self.backend.get_credential_for_user(self.email, credential_id=credential_id)
                self.assertEqual(credential.id, credential_id)
                self.assertEqual(bytes(credential.public_key), key)
            with self.assertRaises(VerificationError):
                self.backend.get_credential_for_user(self.email, credential_id=b"missing")
            self.assertTrue(
                all(invocation == call(self.email, consistent_read=True) for invocation in read.call_args_list)
            )

        with patch.object(self.model, "get", side_effect=self.model.DoesNotExist) as read:
            self.assertEqual(self.backend.get_credential_ids_for_user("other@example.org"), [])
            with self.assertRaises(VerificationError):
                self.backend.get_credential_for_user("other@example.org", credential_id=self.sibling_id)
            read.assert_called_with("other@example.org", consistent_read=True)

    def test_sign_in_reads_once_and_writes_only_the_challenge(self) -> None:
        rp = RelyingPartyManager("Example", rp_id="example.org", credential_storage_backend=self.backend)
        self.row.user_handle = b"registered user"
        for row in (self.row, self.model(self.email), None):
            with (
                self.subTest(row=row),
                patch.object(
                    self.model, "get", return_value=row, side_effect=self.model.DoesNotExist if row is None else None
                ) as read,
                patch.object(self.model, "update") as update_user,
                patch.object(self.backend.ChallengeModel, "save", autospec=True) as save,
            ):
                options = rp.start_authentication(self.email, session_id="session")
                self.assertNotIn("allowCredentials", options)
                read.assert_called_once_with(self.email, consistent_read=True)
                update_user.assert_not_called()
                save.assert_called_once()
                challenge = save.call_args.args[0]
                if row is self.row:
                    self.assertEqual(challenge.credential_ids, {self.first_id, self.sibling_id})
                    self.assertEqual(challenge.user_handle, b"registered user")
                else:
                    self.assertFalse(challenge.credential_ids)

    def test_add_sets_only_one_map_entry(self) -> None:
        credential = Credential(self.sibling_id, credential_public_key=self.sibling_key)
        credentials = self.model.credentials
        entry = Path(credentials)[self.sibling_id.hex()]
        with patch.object(self.model, "update") as update:
            self.backend.add_credential_for_user(self.email, credential=credential, sign_count=7)
        initialize, append = update.call_args_list
        self.assertEqual(str(initialize.kwargs["actions"]), str([credentials.set(credentials | {})]))
        self.assertEqual(append.kwargs["actions"], [entry.set({"public_key": self.sibling_key, "sign_count": 7})])
        self.assertEqual(str(append.kwargs["condition"]), str(entry.does_not_exist()))

    def test_replace_checks_source_and_destination_in_one_write(self) -> None:
        replacement = Credential(b"new", credential_public_key=self.sibling_key)
        credentials = Path(self.model.credentials)
        source = credentials[self.sibling_id.hex()]
        destination = credentials[b"new".hex()]
        with patch.object(self.model, "update") as update:
            self.backend.replace_credential_for_user(
                self.email, credential=replacement, expected_credential_id=self.sibling_id, sign_count=2
            )
            update.assert_called_once()
            self.assertEqual(
                update.call_args.kwargs["actions"],
                [destination.set({"public_key": self.sibling_key, "sign_count": 2}), source.remove()],
            )
            self.assertEqual(
                str(update.call_args.kwargs["condition"]), str(destination.does_not_exist() & source.exists())
            )
            update.side_effect = UpdateError(
                cause=VerboseClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
            )
            with self.assertRaises(VerificationError):
                self.backend.replace_credential_for_user(
                    self.email, credential=replacement, expected_credential_id=b"missing", sign_count=2
                )

    def test_remove_checks_and_deletes_one_credential_in_one_write(self) -> None:
        entry = Path(self.model.credentials)[self.first_id.hex()]
        with patch.object(self.model, "update", autospec=True) as update:
            self.backend.remove_credential_for_user(self.email, credential_id=self.first_id)
            update.assert_called_once()
            self.assertEqual(update.call_args.args[0].email, self.email)
            self.assertEqual(update.call_args.kwargs["actions"], [entry.remove()])
            self.assertEqual(str(update.call_args.kwargs["condition"]), str(entry.exists()))
            update.side_effect = UpdateError(
                cause=VerboseClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
            )
            with self.assertRaises(CredentialError):
                self.backend.remove_credential_for_user(self.email, credential_id=self.first_id)
            update.side_effect = UpdateError(
                cause=VerboseClientError({"Error": {"Code": "ProvisionedThroughputExceededException"}}, "UpdateItem")
            )
            with self.assertRaises(UpdateError):
                self.backend.remove_credential_for_user(self.email, credential_id=self.first_id)

    def test_get_or_create_user_handle_uses_the_winning_conditional_update(self) -> None:
        user = self.model(self.email)
        stored = b"persisted by a concurrent request"

        def apply_update(*, actions: object) -> None:
            self.assertIn("if_not_exists", str(actions))
            user.user_handle = stored

        with (
            patch.object(self.model, "get", return_value=user),
            patch.object(user, "update", side_effect=apply_update) as update,
        ):
            self.assertEqual(self.backend.get_or_create_user_handle(self.email), stored)
            self.assertEqual(self.backend.get_or_create_user_handle(self.email), stored)
            update.assert_called_once()

    def test_assertion_commits_counter_and_consumption_together(self) -> None:
        attempt = Challenge.for_session(bytes(32), session_id="session", purpose="authentication")
        credential = Credential(self.sibling_id, credential_public_key=self.sibling_key)
        connection = self.model._get_connection().connection
        with patch.object(connection, "transact_write_items", return_value={}) as commit:
            self.backend.complete_assertion(attempt, email=self.email, credential=credential, sign_count=12)
        args = commit.call_args.kwargs
        (advance,) = args["update_items"]
        self.assertEqual(advance["TableName"], "pywarp-users")
        self.assertIn("<", advance["ConditionExpression"])
        self.assertEqual(
            set(advance["ExpressionAttributeNames"].values()),
            {"credentials", self.sibling_id.hex(), "public_key", "sign_count"},
        )
        self.assertIn({"B": self.sibling_key}, advance["ExpressionAttributeValues"].values())
        self.assertIn({"N": "12"}, advance["ExpressionAttributeValues"].values())
        (delete,) = args["delete_items"]
        self.assertEqual(delete["TableName"], "pywarp-challenges")
        self.assertEqual(
            set(delete["ExpressionAttributeNames"].values()), {"purpose", "email", "session_binding", "expires_at"}
        )
