from io import BytesIO

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_post_analyze_json_detects_password_and_sets_critical():
    resp = client.post("/analyze", json={"text": 'user=john password="SuperSecret1234"'})
    assert resp.status_code == 200
    j = resp.json()
    assert j["risk"]["final_risk_level"] == "Critical"
    assert any(
        f["finding_type"] == "password" for f in j["findings"].get("password", [])
    ), "Expected at least one password finding"


def test_post_analyze_multipart_file_detects_token():
    # Upload as a .log file.
    content = b"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def\n"
    files = {"files": ("attack.log", BytesIO(content), "text/plain")}
    resp = client.post("/analyze", data={"text": ""}, files=files)
    assert resp.status_code == 200
    j = resp.json()
    token_findings = j["findings"].get("token", [])
    assert len(token_findings) >= 1

