from app.detectors.email_detector import EmailDetector


def test_email_detector_finds_email():
    d = EmailDetector()
    findings = d.process_line(
        line="User john.doe@example.com logged in",
        line_number=1,
        filename="test.log",
    )
    assert len(findings) == 1
    assert findings[0].finding_type == "email"
    assert findings[0].severity == "Low"
    assert "@" in findings[0].evidence.matched_fragment

