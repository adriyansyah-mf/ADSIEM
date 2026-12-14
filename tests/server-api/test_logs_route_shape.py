from datetime import datetime, timezone
from uuid import uuid4

from app.schemas.schemas import RawLogOut


def test_raw_log_out_exposes_decoded_fields():
    out = RawLogOut(id=uuid4(), agent_id=None, log_type="linux_auth", raw_message="x",
                    received_at=datetime.now(timezone.utc),
                    decoded_fields={"user": {"name": "root"}}, decoder="sshd", location="/var/log/auth.log")
    assert out.decoded_fields == {"user": {"name": "root"}}
    assert out.decoder == "sshd"
    assert out.location == "/var/log/auth.log"


def test_old_payload_still_validates():
    out = RawLogOut(id=uuid4(), agent_id=None, log_type=None, raw_message="x",
                    received_at=datetime.now(timezone.utc))
    assert out.decoded_fields is None
