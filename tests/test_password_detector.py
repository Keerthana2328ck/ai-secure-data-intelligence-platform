from app.detectors.password_detector import PasswordDetector


def test_password_detector_detects_password_assignment():
    d = PasswordDetector()
    findings = d.process_line(
        line='POST /login password="SuperSecret1234" status=200',
        line_number=10,
        filename="auth.log",
    )
    assert any(f.finding_type == "password" for f in findings)
    pw = next(f for f in findings if f.finding_type == "password")
    assert pw.severity == "Critical"
    assert pw.value_masked is not None
    assert pw.value_masked != "SuperSecret1234"

