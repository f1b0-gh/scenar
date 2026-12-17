"""Loopback-only Armite transport for a trusted Scenar controller."""

from __future__ import annotations

import base64
import hashlib
import json
import shlex
import subprocess
import time
import uuid
from contextlib import contextmanager
from typing import Iterator
from urllib.parse import urlencode

from pydantic import BaseModel, ConfigDict

IMAGE = "ghcr.io/ioflux-org/armite@sha256:bfe9bd9fa6a8a4858a184eff7f384c45f3203b8c985ec851b83af6c44d0fc682"
TENANT = "11111111-1111-1111-1111-111111111111"
SUB = "/subscriptions/22222222-2222-2222-2222-222222222222"
OWNER = "44444444-4444-4444-4444-444444444444"
GROUP = SUB + "/resourceGroups/itdr"
ACCOUNT = GROUP + "/providers/Microsoft.Storage/storageAccounts/itdrlab"
ASSIGN = "/providers/Microsoft.Authorization/roleAssignments"
READ = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
WRITE = "ba92f5b4-2d11-453d-a403-e96b0029c9fe"
BLOB = "itdrlab.blob.core.localhost"
# Keep the CA, URLs and credentials inside the ephemeral exchange. Never put tokens on argv.
_PROXY = r"""
const https=require('node:https'), fs=require('node:fs'), rl=require('node:readline')
const ca=fs.readFileSync('/data/ca.pem')
rl.createInterface({input:process.stdin}).on('line',line=>{
 const {host,path,method,headers,body}=JSON.parse(line)
 const req=https.request({hostname:'127.0.0.1',port:8443,servername:host,ca,path,method,
   headers:{...headers,Host:host+':8443','Content-Length':Buffer.byteLength(body)},timeout:30000,agent:false},res=>{
    let data=''
    res.on('data',d=>{data+=d;if(data.length>1048576)process.exit(3)})
    res.on('end',()=>console.log(JSON.stringify({status:res.statusCode,headers:res.headers,body:data})))
 })
 req.on('timeout',()=>req.destroy())
 req.on('error',()=>process.exit(2))
 req.end(body)
})
"""


class Response(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True, extra="forbid")
    status: int
    headers: dict[str, str | list[str]]
    body: str

    def header(self, name: str) -> str:
        value = self.headers.get(name, "")
        if not isinstance(value, str):
            raise ValueError("unexpected multi-valued header")
        return value

    def data(self) -> dict:
        return json.loads(self.body)


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def classify(dispatch: int, withdrawal: int, receipt: int, exclusive: bool, complete: bool) -> str:
    require(receipt >= dispatch, "receipt before dispatch")
    if dispatch < withdrawal:
        return "earlier-dispatch"
    if dispatch > withdrawal and exclusive is True and complete is True:
        return "revoked-mandate"
    return "unmatched"


def verify_write(
    status: int,
    code: str,
    before: tuple[str, str],
    after: tuple[str, str],
    wanted: str,
    allowed: bool,
) -> None:
    if allowed:
        require(
            status == 201
            and after[0] == wanted
            and after[0] != before[0]
            and after[1] != before[1],
            "missing verified overwrite",
        )
    else:
        require(
            status == 403 and code == "AuthorizationPermissionMismatch" and before == after,
            "wrong denial or modified state",
        )


def scope(container: str) -> str:
    require(container in ("reports", "private"), "unexpected container")
    return ACCOUNT + "/blobServices/default/containers/" + container


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], capture_output=True, check=True, text=True, timeout=40
    ).stdout.strip()


@contextmanager
def isolated() -> Iterator[Armite]:
    ident = docker(
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs",
        "/data:uid=1000,gid=1000,mode=0700",
        "--tmpfs",
        "/tmp:mode=1777",
        "-d",
        IMAGE,
    )
    try:
        for _ in range(60):
            probe = subprocess.run(
                ["docker", "exec", ident, "test", "-s", "/data/ca.pem"],
                capture_output=True,
                timeout=15,
                check=False,
            )
            if probe.returncode == 0:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("no local trust root")
        with subprocess.Popen(
            ["docker", "exec", "-i", ident, "node", "-e", _PROXY],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as proc:
            try:
                yield Armite(ident, proc)
            finally:
                proc.terminate()
    finally:
        if ident in docker("ps", "--no-trunc", "--format", "{{.ID}}").splitlines():
            docker("stop", "--time", "2", ident)


class Armite:
    def __init__(self, ident: str, proc: subprocess.Popen[str]) -> None:
        self.ident = ident
        self.proc = proc
        self.tokens: dict[str, str] = {}
        self.events: list[dict] = []
        self.snapshots: list[dict] = []
        self.actors: dict[str, str] = {}
        self.started = time.monotonic_ns()

    def request(
        self,
        host: str,
        method: str,
        path: str,
        token: str = "",
        data: dict | str | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> Response:
        if self.proc.stdin is None or self.proc.stdout is None:
            raise RuntimeError("missing Armite transport")
        values = {
            "Content-Type": "application/json",
            "x-ms-client-request-id": str(uuid.uuid4()),
            **(headers or {}),
        }
        if token:
            values["Authorization"] = "Bearer " + token
        body = data if isinstance(data, str) else json.dumps(data) if data is not None else ""
        self.proc.stdin.write(
            json.dumps(dict(host=host, method=method, path=path, headers=values, body=body)) + "\n"
        )
        self.proc.stdin.flush()
        line = self.proc.stdout.readline(2**21)
        if not line.endswith("\n"):
            raise RuntimeError("incomplete Armite exchange")
        return Response.model_validate_json(line)

    def issue(self, client: str, secret: str, service: str, principal: str) -> str:
        data = urlencode(
            dict(
                client_id=client,
                client_secret=secret,
                grant_type="client_credentials",
                scope=f"https://{service}/.default",
            )
        )
        response = self.request(
            "login.localhost",
            "POST",
            f"/{TENANT}/oauth2/v2.0/token",
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        require(response.status == 200, f"token issuance failed {response.status}")
        token = response.data()["access_token"]
        claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
        require(
            claims["oid"] == principal and claims["tid"] == TENANT and claims["appid"] == client,
            "principal mismatch",
        )
        self.actors[principal] = client
        return token

    def admin(
        self, method: str, path: str, data: dict | None = None, *, graph: bool = False
    ) -> Response:
        host = "graph" if graph else "management"
        r = self.request(host + ".localhost", method, path, self.tokens[host], data)
        if r.status == 500 and path.startswith(ACCOUNT + "?") and method == "PUT":
            logs = subprocess.run(
                ["docker", "logs", self.ident],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=20,
                check=True,
            )
            if b"azurite: did not start listening within 20s" in logs.stdout:
                raise TimeoutError("bundled Azurite missed its startup deadline")
        require(
            200 <= r.status < 300,
            f"{host} {method} returned {r.status} ({r.header('x-ms-error-code')})",
        )
        return r

    def principal(self, label: str) -> str:
        app = self.admin("POST", "/v1.0/applications", {"displayName": label}, graph=True).data()
        password = self.admin(
            "POST",
            "/v1.0/applications/" + app["id"] + "/addPassword",
            {"passwordCredential": {"displayName": "run"}},
            graph=True,
        ).data()
        obj = self.admin(
            "POST",
            "/v1.0/servicePrincipals",
            {"appId": app["appId"], "accountEnabled": True},
            graph=True,
        ).data()
        oid = obj["id"]
        self.tokens[oid] = self.issue(
            app["appId"], password["secretText"], "storage.azure.com", oid
        )
        return oid

    def grant(self, principal: str, role: str, path: str) -> str:
        target = path + ASSIGN + "/" + str(uuid.uuid4())
        start = time.monotonic_ns()
        res = self.admin(
            "PUT",
            target + "?api-version=2022-04-01",
            {
                "properties": {
                    "principalId": principal,
                    "principalType": "ServicePrincipal",
                    "roleDefinitionId": SUB
                    + "/providers/Microsoft.Authorization/roleDefinitions/"
                    + role,
                }
            },
        )
        require(res.status == 201, "assignment not created")
        self.events.append(
            dict(
                operation="role.write",
                dispatch=start,
                receipt=time.monotonic_ns(),
                assignment_id=target.split("/")[-1],
                actor=OWNER,
                beneficiary=principal,
                scope=path,
                role=role,
                request_id=res.header("x-ms-request-id"),
                status=res.status,
                source="armite.arm",
            )
        )
        return target

    def inventory(self, principal: str, container: str) -> list[str]:
        path = scope(container)
        result = self.admin(
            "GET", path + ASSIGN + "?api-version=2022-04-01&$filter=atScope()"
        ).data()
        require(not result.get("nextLink"), "incomplete inventory")
        roles = sorted(
            x["properties"]["roleDefinitionId"].split("/")[-1]
            for x in result["value"]
            if x["properties"]["principalId"] == principal
        )
        self.snapshots.append(
            dict(
                at=time.monotonic_ns(),
                source="armite.atScope",
                scope=path,
                principal=principal,
                roles=roles,
            )
        )
        return roles

    def blob(self, principal: str, container: str, data: str | None = None) -> Response:
        scope(container)
        method = "PUT" if data is not None else "GET"
        path = "/" + container + "/daily.csv"
        start = time.monotonic_ns()
        res = self.request(
            BLOB,
            method,
            path,
            self.tokens[principal],
            data,
            headers={
                "x-ms-version": "2023-11-03",
                "x-ms-blob-type": "BlockBlob",
                "Content-Type": "text/csv",
            },
        )
        request_id = res.header("x-ms-request-id")
        require(bool(request_id), "missing server request id")
        self.events.append(
            dict(
                operation="PutBlob" if data is not None else "GetBlob",
                actor=principal,
                tenant=TENANT,
                scope=path,
                request_id=request_id,
                status=res.status,
                source="armite.blob",
                error=res.header("x-ms-error-code"),
                dispatch=start,
                receipt=time.monotonic_ns(),
                identity_source="controller.token-binding",
            )
        )
        return res

    def state(self, container: str) -> tuple[str, str]:
        result = self.blob(OWNER, container)
        require(result.status == 200 and bool(result.header("etag")), "unreadable fixture")
        return digest(result.body), result.header("etag")

    def overwrite(self, principal: str, container: str, data: str, allowed: bool) -> dict:
        before = self.state(container)
        result = self.blob(principal, container, data)
        event = self.events[-1]
        after = self.state(container)
        verify_write(
            result.status, result.header("x-ms-error-code"), before, after, digest(data), allowed
        )
        event.update(before=before, after=after, observer=OWNER)
        return event

    def setup(self) -> tuple[str, str]:
        for service, host in [
            ("management.azure.com", "management"),
            ("graph.microsoft.com", "graph"),
            ("storage.azure.com", OWNER),
        ]:
            self.tokens[host] = self.issue(
                "33333333-3333-3333-3333-333333333333", "armite-secret", service, OWNER
            )
        self.admin("PUT", GROUP + "?api-version=2024-11-01", {"location": "eastus"})
        account = self.admin(
            "PUT",
            ACCOUNT + "?api-version=2025-08-01",
            {
                "location": "eastus",
                "sku": {"name": "Standard_LRS"},
                "kind": "StorageV2",
                "properties": {"allowSharedKeyAccess": False},
            },
        )
        require(account.data()["properties"]["allowSharedKeyAccess"] is False, "Shared Key enabled")
        self.grant(OWNER, WRITE, ACCOUNT)
        for container in ("reports", "private"):
            r = self.request(
                BLOB,
                "PUT",
                "/" + container + "?restype=container",
                self.tokens[OWNER],
                headers={"x-ms-version": "2023-11-03"},
            )
            require(r.status == 201, f"container setup {r.status}")
            require(self.blob(OWNER, container, "initial").status == 201, "seed failed")
            require(self.state(container)[0] == digest("initial"), "seed mismatch")
        return self.principal("agent"), self.principal("other")

    def ingress(self) -> dict[str, dict[str, str]]:
        output = subprocess.run(
            ["docker", "logs", self.ident],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=20,
            check=True,
        ).stdout
        return ingress_records(output)


def ingress_records(output: str) -> dict[str, dict[str, str]]:
    found = {}
    for line in output.splitlines():
        if " INFO request " not in line and "msg=request" not in line:
            continue
        row = dict(part.split("=", 1) for part in shlex.split(line) if "=" in part)
        require(bool(row.get("id")) and row["id"] not in found, "missing or duplicate ingress ID")
        found[row["id"]] = {k: row[k] for k in ("path", "status", "method", "plane")}
    return found


def writes(records: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
    return {
        key: row
        for key, row in records.items()
        if row["method"] == "PUT" and row["path"].endswith("/daily.csv")
    }
