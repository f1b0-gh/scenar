"""Loopback-only Mockway IAM client for disposable, single-run instances."""

import http.client
import json
from contextlib import ExitStack, contextmanager
from typing import Iterator, Literal

from pydantic import BaseModel, ConfigDict, Field

from scenar.io import canonical

_API = "/iam/v1alpha1"
_LIMIT = 1024 * 1024
Permission = Literal["IAMReadOnly"]


class Reply(BaseModel):
    # Only read the upstream fields used by the exercise. Never persist raw replies.
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)


class Created(Reply):
    id: str = Field(pattern=r"^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")


class Key(Reply):
    access_key: str = Field(pattern=r"^SCW[A-Za-z0-9]{17}$", repr=False)
    application_id: str


class Inventory(Reply):
    api_keys: list[Key]
    total_count: int = Field(ge=0)


class Rule(Reply):
    policy_id: str
    permission_set_names: list[Permission]


class Rules(Reply):
    rules: list[Rule]
    total_count: int


class State(Reply):
    applications: list[object]
    policies: list[object]
    api_keys: list[object]


def request(port: int, method: str, path: str, body: dict | None = None) -> dict:
    """Issue a single request. No ambient credentials, proxies, redirects or retries."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(
            method,
            path,
            body=canonical(body) if body is not None else None,
            headers={"X-Auth-Token": "scenar-local-only", "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status != (204 if method == "DELETE" else 200):
            raise RuntimeError(f"Mockway {method} returned HTTP {response.status}")
        if method == "DELETE":
            return {}
        raw = response.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            raise RuntimeError("Mockway reply exceeded the local size limit")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError
        return result
    except (http.client.HTTPException, OSError, ValueError) as error:
        raise RuntimeError(
            f"Mockway {method} failed on loopback ({type(error).__name__})"
        ) from None
    finally:
        connection.close()


def require_empty(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ValueError("Invalid Mockway port")
    state = State.model_validate(request(port, "GET", "/mock/state/iam"))
    if state.applications or state.api_keys or state.policies:
        raise ValueError(
            "Use a fresh Mockway instance with empty IAM applications, policies and keys"
        )


class Application:
    def __init__(self, port: int, app_id: str):
        self.port = port
        self.id = app_id
        self.active: set[str] = set()

    def create_key(self) -> str:
        key = Key.model_validate(
            request(self.port, "POST", f"{_API}/api-keys", {"application_id": self.id})
        )
        if key.application_id != self.id or key.access_key in self.active:
            raise ValueError("Unexpected Mockway key binding")
        self.active.add(key.access_key)
        return key.access_key

    def delete_key(self, key: str) -> None:
        if key in self.active:
            request(self.port, "DELETE", f"{_API}/api-keys/{key}")
            self.active.remove(key)

    def inventory(self) -> set[str]:
        listing = Inventory.model_validate(request(self.port, "GET", f"{_API}/api-keys"))
        keys = {k.access_key for k in listing.api_keys}
        if (
            len(keys) != len(listing.api_keys)
            or len(keys) != listing.total_count
            or any(k.application_id != self.id for k in listing.api_keys)
            or keys != self.active
        ):
            raise ValueError("Incomplete or inconsistent Mockway key inventory")
        return keys


@contextmanager
def provision(port: int, name: str) -> Iterator[tuple[Application, Permission]]:
    """Clean up only resources created during this exercise, including on failure."""
    with ExitStack() as stack:
        app_id = Created.model_validate(
            request(port, "POST", f"{_API}/applications", {"name": name})
        ).id
        stack.callback(request, port, "DELETE", f"{_API}/applications/{app_id}")
        app = Application(port, app_id)
        policy = {
            "name": name,
            "application_id": app_id,
            "rules": [
                {
                    "organization_id": "11111111-1111-4111-8111-111111111111",
                    "permission_set_names": ["IAMReadOnly"],
                }
            ],
        }
        policy_id = Created.model_validate(request(port, "POST", f"{_API}/policies", policy)).id
        stack.callback(request, port, "DELETE", f"{_API}/policies/{policy_id}")
        scoped = Rules.model_validate(request(port, "GET", f"{_API}/rules?policy_id={policy_id}"))
        if (
            scoped.total_count != 1
            or len(scoped.rules) != 1
            or scoped.rules[0].policy_id != policy_id
            or scoped.rules[0].permission_set_names != ["IAMReadOnly"]
        ):
            raise ValueError("Mockway policy readback did not match the test application")
        try:
            yield app, scoped.rules[0].permission_set_names[0]
        finally:
            for key in list(app.active):
                stack.callback(app.delete_key, key)
    require_empty(port)
