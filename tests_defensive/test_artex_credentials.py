from __future__ import annotations

import unittest
from unittest.mock import patch

from mythic_brain.artex_adapter import ArtexClient, ArtexError
from mythic_brain.artex_credentials import configure_service_credentials


SERVICE_TOKEN = "artex_srv_" + ("A" * 43)
IDENTITY = {
    "account_type": "service",
    "service_principal_id": 41,
    "service_principal_name": "mythic-service",
    "service_scopes": ["inventory:read", "tasks:read"],
    "task_read_verified": True,
    "task_count": 0,
    "findings_read_verified": True,
    "findings_retrieved": 0,
    "findings_snapshot_complete": True,
}


class ServiceCredentialTests(unittest.TestCase):
    def test_service_client_loads_vault_credential_once_and_reuses_token(self) -> None:
        with patch(
            "mythic_brain.artex_credentials.load_credentials",
            return_value=("mythic-service", SERVICE_TOKEN),
        ) as load:
            client = ArtexClient(credential_profile="service")
            client._ensure_token()
            client._ensure_token()

        self.assertEqual(client._token, SERVICE_TOKEN)
        load.assert_called_once_with(client.base_url, profile="service")

    def test_configure_verifies_before_and_after_credential_manager_write(self) -> None:
        store: dict[str, tuple[str, str] | None] = {"value": None}
        calls: list[str] = []

        class FakeClient:
            def __init__(self, base_url: str, *, token: str | None = None, credential_profile: str = "service") -> None:
                self.credential_profile = credential_profile
                self.token = token
                calls.append("client")

            def verify_service_identity(self) -> dict:
                calls.append("verify")
                return dict(IDENTITY)

        def save(username: str, password: str, base_url: str, *, profile: str = "operator") -> None:
            self.assertEqual(profile, "service")
            store["value"] = (username, password)

        def load(base_url: str, *, profile: str = "operator"):
            self.assertEqual(profile, "service")
            return store["value"]

        with (
            patch("mythic_brain.artex_credentials.ArtexClient", FakeClient),
            patch("mythic_brain.artex_credentials.save_credentials", save),
            patch("mythic_brain.artex_credentials.load_credentials", load),
        ):
            result = configure_service_credentials(SERVICE_TOKEN)

        self.assertEqual(result, IDENTITY)
        self.assertEqual(store["value"], ("mythic-service", SERVICE_TOKEN))
        self.assertEqual(calls, ["client", "verify", "client", "verify"])
        self.assertNotIn(SERVICE_TOKEN, repr(result))

    def test_failed_persisted_verification_restores_previous_service_credential(self) -> None:
        previous = ("mythic-service", "artex_srv_" + ("B" * 43))
        store: dict[str, tuple[str, str] | None] = {"value": previous}
        instance_count = 0

        class FakeClient:
            def __init__(self, base_url: str, *, token: str | None = None, credential_profile: str = "service") -> None:
                nonlocal instance_count
                instance_count += 1
                self.instance = instance_count

            def verify_service_identity(self) -> dict:
                if self.instance == 2:
                    raise ArtexError("persisted service identity could not be verified")
                return dict(IDENTITY)

        def save(username: str, password: str, base_url: str, *, profile: str = "operator") -> None:
            store["value"] = (username, password)

        def load(base_url: str, *, profile: str = "operator"):
            return store["value"]

        def delete(base_url: str, *, profile: str = "operator") -> bool:
            store["value"] = None
            return True

        with (
            patch("mythic_brain.artex_credentials.ArtexClient", FakeClient),
            patch("mythic_brain.artex_credentials.save_credentials", save),
            patch("mythic_brain.artex_credentials.load_credentials", load),
            patch("mythic_brain.artex_credentials.delete_credentials", delete),
            self.assertRaisesRegex(ArtexError, "persisted service identity"),
        ):
            configure_service_credentials(SERVICE_TOKEN)
        self.assertEqual(store["value"], previous)

    def test_invalid_token_is_rejected_before_any_network_or_vault_access(self) -> None:
        with self.assertRaisesRegex(ValueError, "service token format"):
            configure_service_credentials("not-a-service-token")


if __name__ == "__main__":
    unittest.main(verbosity=2)
