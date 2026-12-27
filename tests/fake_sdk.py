# Prepended only in lab builds. No SDK import or network, even on a cold start.
import os
import pathlib
import sys
import types
import uuid
import time

class FakeClient:
    def __init__(self, settings):
        self.root = pathlib.Path(sys.argv[6])
        assert settings["api_url"] == "https://api.bitwarden.com"

    def auth(self):
        return self

    def login_access_token(self, credential):
        assert credential == "synthetic-" + self.root.name.removesuffix("-keys")
        assert all(credential not in x for x in [*sys.argv, *os.environ.values()])
        return types.SimpleNamespace(success=True, data=types.SimpleNamespace(authenticated=True))

    def secrets(self):
        return self

    def get(self, secret):
        print("synthetic-control", flush=True)
        print("synthetic-control", file=sys.stderr)
        _, _, alias, org, project, expected, _ = sys.argv
        problem = (self.root / (alias + ".problem")).read_text()
        if problem == "offline":
            raise ValueError("synthetic-control")
        if problem == "timeout":
            time.sleep(30)
        assert secret == expected
        item = types.SimpleNamespace(organization_id=uuid.UUID(org), project_id=uuid.UUID(project),
            id=uuid.UUID(secret), key=alias, value=(self.root / ("michiru" if problem == "pin" else alias)).read_text())
        if problem in ("organization_id", "project_id", "id", "key", "value"):
            setattr(item, problem, "wrong")
        return types.SimpleNamespace(success=True, data=item)

sys.modules["bitwarden_sdk"] = types.SimpleNamespace(__version__="2.1.0",
    ClientSettings=dict, BitwardenClient=FakeClient, DeviceType=types.SimpleNamespace(SDK=0))
