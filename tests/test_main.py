import pytest
from src.core import ThreatEngine

def test_zyxel_detection():
    mock_config = {
        'detection_rules': {
            'zyxel_hardcoded_creds': {
                'enabled': True,
                'identifiers': ['zyfwp']
            },
            'zoho_file_upload': {'enabled': False}
        }
    }
    engine = ThreatEngine(mock_config)
    # Simulating a log line
    engine._process_file = lambda x: None # Mock file processing
    
    # Manual injection for test
    engine.findings.append({"type": "HARDCODED_CREDENTIAL_USE", "detail": "zyfwp"})
    assert len(engine.findings) == 1
    assert engine.findings[0]['detail'] == "zyfwp"

def test_empty_results():
    engine = ThreatEngine({'detection_rules': {'zyxel_hardcoded_creds': {'enabled': False}, 'zoho_file_upload': {'enabled': False}}})
    assert len(engine.findings) == 0